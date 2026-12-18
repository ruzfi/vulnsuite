package builder

import (
	"archive/tar"
	"context"
	"errors"
	"io"
	"io/fs"
	"os"
	"path/filepath"
	"runtime"
	"sort"
	"strings"
	"testing"
	"time"

	"github.com/ruzfi/vulnsuite/pkg/contract"
	"github.com/ruzfi/vulnsuite/pkg/engine/enginetest"
)

func write(t *testing.T, root, rel, body string) {
	t.Helper()
	p := filepath.Join(root, filepath.FromSlash(rel))
	if err := os.MkdirAll(filepath.Dir(p), 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(p, []byte(body), 0o644); err != nil {
		t.Fatal(err)
	}
}

func symlink(t *testing.T, target, link string) {
	t.Helper()
	if err := os.Symlink(target, link); err != nil {
		t.Skipf("symlinks unavailable here: %v", err)
	}
}

type entry struct {
	typ  byte
	body string
	link string
}

func readTar(t *testing.T, r io.Reader) map[string]entry {
	t.Helper()
	got := map[string]entry{}
	tr := tar.NewReader(r)
	for {
		h, err := tr.Next()
		if errors.Is(err, io.EOF) {
			return got
		}
		if err != nil {
			t.Fatal(err)
		}
		b, _ := io.ReadAll(tr)
		got[h.Name] = entry{typ: h.Typeflag, body: string(b), link: h.Linkname}
	}
}

// TestBuildContextTree checks what the streamed context carries (#47 item 7):
// symlinks as symlinks (they used to be dropped), .dockerignore honoured but
// never for the Dockerfile or .dockerignore itself, every .git left out (a
// nested one too, as the content hash leaves it out: #93 item 3), and
// generated files replacing tree files of the same name.
func TestBuildContextTree(t *testing.T) {
	root := t.TempDir()
	write(t, root, "Dockerfile", "FROM scratch\n")
	write(t, root, ".dockerignore", "# comment\n*.log\n!keep.log\nsecret\nDockerfile\n.dockerignore\n**/*.tmp\n")
	write(t, root, "app/main.py", "print(1)\n")
	write(t, root, "app/cache/x.tmp", "tmp")
	write(t, root, "debug.log", "noise")
	write(t, root, "keep.log", "kept")
	write(t, root, "secret/key", "k")
	write(t, root, ".git/config", "[core]")
	write(t, root, "app/vendor/lib/.git/HEAD", "ref: refs/heads/main\n")
	write(t, root, "app.py", "original")
	symlink(t, "app/main.py", filepath.Join(root, "main.py"))
	symlink(t, "/etc/passwd", filepath.Join(root, "abs-link"))

	bc := newBuildContext(root)
	bc.add("app.py", []byte("generated"), 0o755)
	s := bc.stream("Dockerfile")
	got := readTar(t, s)
	if err := s.Close(); err != nil {
		t.Fatal(err)
	}
	var names []string
	for n := range got {
		names = append(names, n)
	}
	sort.Strings(names)
	want := []string{".dockerignore", "Dockerfile", "abs-link", "app.py", "app/", "app/cache/", "app/main.py", "app/vendor/", "app/vendor/lib/", "keep.log", "main.py"}
	if strings.Join(names, " ") != strings.Join(want, " ") {
		t.Fatalf("context:\n got  %v\n want %v", names, want)
	}
	if e := got["main.py"]; e.typ != tar.TypeSymlink || e.link != "app/main.py" {
		t.Fatalf("relative symlink: %+v", e)
	}
	// Carried as a link for the daemon to resolve inside the context; the
	// host file it names is never read.
	if e := got["abs-link"]; e.typ != tar.TypeSymlink || e.link != "/etc/passwd" || e.body != "" {
		t.Fatalf("absolute symlink: %+v", e)
	}
	if got["app.py"].body != "generated" {
		t.Fatalf("generated file must replace the tree file: %+v", got["app.py"])
	}
}

// TestBuildContextModTimeFollowsContent checks that a context entry's ModTime
// comes from its content: a BuildKit daemon keeps the copy of a file it
// already holds when path, size, mode and ModTime match, so two states with
// same-size overlays of the same name got the first state's file. The file's
// own mtime is not used, so the context still depends on content only.
func TestBuildContextModTimeFollowsContent(t *testing.T) {
	modTimes := func(tree, generated string, mtime time.Time) map[string]time.Time {
		t.Helper()
		root := t.TempDir()
		write(t, root, "SUMS", tree)
		if err := os.Chtimes(filepath.Join(root, "SUMS"), mtime, mtime); err != nil {
			t.Fatal(err)
		}
		bc := newBuildContext(root)
		bc.add("overlay_0_SUMS", []byte(generated), 0)
		s := bc.stream("Dockerfile")
		got := map[string]time.Time{}
		tr := tar.NewReader(s)
		for {
			h, err := tr.Next()
			if errors.Is(err, io.EOF) {
				break
			}
			if err != nil {
				t.Fatal(err)
			}
			got[h.Name] = h.ModTime
		}
		if err := s.Close(); err != nil {
			t.Fatal(err)
		}
		return got
	}
	a := modTimes("AAAA", "aaaa", time.Unix(1000, 0))
	b := modTimes("BBBB", "bbbb", time.Unix(1000, 0))
	again := modTimes("AAAA", "aaaa", time.Unix(2000, 0))
	for _, n := range []string{"SUMS", "overlay_0_SUMS"} {
		if a[n].Equal(b[n]) {
			t.Errorf("%s: same ModTime %v for different content of the same size", n, a[n])
		}
		if !a[n].Equal(again[n]) {
			t.Errorf("%s: ModTime %v then %v for the same content", n, a[n], again[n])
		}
	}
}

func TestBuildContextCloseWithoutReading(t *testing.T) {
	root := t.TempDir()
	write(t, root, "Dockerfile", "FROM scratch\n")
	write(t, root, "big", strings.Repeat("x", 1<<20))
	s := newBuildContext(root).stream("Dockerfile")
	if _, err := s.Read(make([]byte, 10)); err != nil {
		t.Fatal(err)
	}
	// The daemon gave up early: Close must stop the writer, not hang.
	if err := s.Close(); err != nil {
		t.Fatalf("close after a partial read: %v", err)
	}
}

func TestBuildContextErrorReachesBuild(t *testing.T) {
	root := t.TempDir()
	write(t, root, "ctx/Dockerfile", "FROM scratch\n")
	write(t, root, "ctx/.dockerignore", "[unterminated\n")
	c := &contract.Contract{Folder: root, Base: contract.Base{Kind: contract.BaseBuild, Context: "ctx"}}
	st := &contract.State{Name: "vulnerable"}
	fe := enginetest.New()
	err := New(fe).buildLocal(context.Background(), c, st, "t:1", Options{})
	if err == nil || !strings.Contains(err.Error(), ".dockerignore line 1") {
		t.Fatalf("want the .dockerignore error, got %v", err)
	}
}

func TestBakeEnvRefusesSymlinkedDockerfile(t *testing.T) {
	root := t.TempDir()
	outside := t.TempDir()
	write(t, outside, "Dockerfile", "FROM scratch\n")
	symlink(t, filepath.Join(outside, "Dockerfile"), filepath.Join(root, "Dockerfile"))
	err := bakeEnv(newBuildContext(root), "Dockerfile", map[string]string{"A": "b"})
	if !errors.Is(err, contract.ErrPathEscapes) {
		t.Fatalf("a Dockerfile symlinked out of the context must not be read through: %v", err)
	}
	// Nor through a symlinked parent directory.
	symlink(t, outside, filepath.Join(root, "out"))
	err = bakeEnv(newBuildContext(root), "out/Dockerfile", map[string]string{"A": "b"})
	if !errors.Is(err, contract.ErrPathEscapes) {
		t.Fatalf("a Dockerfile under a directory symlinked out of the context must not be read: %v", err)
	}
	write(t, root, "sub/Dockerfile", "FROM scratch\n")
	bc := newBuildContext(root)
	if err := bakeEnv(bc, "sub/Dockerfile", map[string]string{"A": "b"}); err != nil {
		t.Fatal(err)
	}
	if df := string(bc.files["sub/Dockerfile"].data); df != "FROM scratch\nENV A=b\n" {
		t.Fatalf("baked: %q", df)
	}
}

// A Dockerfile symlinked to another file inside the context is accepted by
// validate and by the daemon, so baking environment into it must work too
// (it used to fail with "is a symlink" as soon as a state set environment).
func TestBakeEnvFollowsInContextSymlink(t *testing.T) {
	root := t.TempDir()
	write(t, root, "docker/Dockerfile.prod", "FROM scratch\n")
	symlink(t, "docker/Dockerfile.prod", filepath.Join(root, "Dockerfile"))
	write(t, root, "real/Dockerfile", "FROM busybox\n")
	symlink(t, "real", filepath.Join(root, "alias"))
	for name, want := range map[string]string{
		"Dockerfile":       "FROM scratch\nENV A=b\n",
		"alias/Dockerfile": "FROM busybox\nENV A=b\n",
	} {
		bc := newBuildContext(root)
		if err := bakeEnv(bc, name, map[string]string{"A": "b"}); err != nil {
			t.Fatalf("%s: %v", name, err)
		}
		if df := string(bc.files[name].data); df != want {
			t.Fatalf("%s baked: %q", name, df)
		}
	}
}

func TestCopyTreeKeepsSymlinks(t *testing.T) {
	src := t.TempDir()
	write(t, src, "a.txt", "a")
	symlink(t, "a.txt", filepath.Join(src, "l"))
	dst := filepath.Join(t.TempDir(), "ctx")
	if err := copyTree(src, dst); err != nil {
		t.Fatal(err)
	}
	if link, err := os.Readlink(filepath.Join(dst, "l")); err != nil || link != "a.txt" {
		t.Fatalf("symlink not copied: %q %v", link, err)
	}
}

func TestDockerignorePatterns(t *testing.T) {
	cases := []struct {
		patterns string
		path     string
		excluded bool
	}{
		{"*.log", "a.log", true},
		{"*.log", "dir/a.log", false}, // * does not cross directories
		{"**/*.log", "dir/sub/a.log", true},
		{"**/*.log", "a.log", true},
		{"vendor", "vendor/a/b.go", true}, // a parent match excludes children
		{"/vendor/", "vendor/x", true},
		{"a?c", "abc", true},
		{"a?c", "a/c", false},
		{"[a-c].txt", "b.txt", true},
		{"[!a-c].txt", "b.txt", true}, // "!" is a literal in the class, as in Docker
		{"[^a-c].txt", "b.txt", false},
		{"docs/**", "docs/x/y.md", true},
		{"docs/**", "docsx", false},
		{"*\n!keep", "keep", false},
		{"*\n!keep", "other", true},
		{"!keep\n*", "keep", true}, // the last matching pattern wins
		{".", "anything", false},   // "." and "/" exclude nothing in Docker
		{"/", "anything", false},
	}
	if runtime.GOOS != "windows" {
		// "\\" escapes only off Windows; there it is a path separator, as in Docker.
		cases = append(cases, []struct {
			patterns string
			path     string
			excluded bool
		}{{"x\\*y", "x*y", true}, {"x\\*y", "xay", false}}...)
	} else {
		cases = append(cases, struct {
			patterns string
			path     string
			excluded bool
		}{"dir\\*.log", "dir/a.log", true})
	}
	for _, tc := range cases {
		d, err := parseDockerignore([]byte(tc.patterns))
		if err != nil {
			t.Fatalf("%q: %v", tc.patterns, err)
		}
		if got := d.excludes(tc.path); got != tc.excluded {
			t.Errorf("patterns %q, path %q: excluded=%v, want %v", tc.patterns, tc.path, got, tc.excluded)
		}
	}
}

// A Dockerfile inside a directory .dockerignore excludes is still sent, as
// the Docker CLI does by adding "!<dockerfile>" to the excludes; the rest of
// that directory stays out.
func TestBuildContextKeepsDockerfileInIgnoredDir(t *testing.T) {
	root := t.TempDir()
	write(t, root, ".dockerignore", "docker\n")
	write(t, root, "docker/Dockerfile", "FROM scratch\n")
	write(t, root, "docker/secret", "s")
	write(t, root, "docker/sub/x", "x")
	write(t, root, "app.py", "x")
	s := newBuildContext(root).stream("docker/Dockerfile")
	got := readTar(t, s)
	if err := s.Close(); err != nil {
		t.Fatal(err)
	}
	var names []string
	for n := range got {
		names = append(names, n)
	}
	sort.Strings(names)
	want := []string{".dockerignore", "app.py", "docker/Dockerfile"}
	if strings.Join(names, " ") != strings.Join(want, " ") {
		t.Fatalf("context:\n got  %v\n want %v", names, want)
	}
}

// Docker reads "#" as a comment only in the first column and refuses a bare
// "!" (which used to re-include everything excluded before it).
func TestDockerignoreDockerParity(t *testing.T) {
	for _, p := range []string{"*.log\n!\n", "*.log\n!  \n"} {
		if _, err := parseDockerignore([]byte(p)); err == nil || !strings.Contains(err.Error(), `illegal exclusion pattern: "!"`) {
			t.Errorf("%q: want the illegal exclusion error, got %v", p, err)
		}
	}
	d, err := parseDockerignore([]byte("  # notes\n# real comment\n"))
	if err != nil {
		t.Fatal(err)
	}
	if !d.excludes("# notes") || d.excludes("# real comment") {
		t.Errorf("indented # must be a pattern, column-0 # a comment: rules=%d", len(d.rules))
	}
}

// #93 item 3: the content hash and the context agree on .git. Editing a
// nested .git directory used to change what the daemon got (and what
// `COPY . /` baked) but not the image tag, so a stale image was reused. Now it
// changes neither.
func TestNestedGitNeitherSentNorHashed(t *testing.T) {
	dir := t.TempDir()
	write(t, dir, "src/Dockerfile", "FROM scratch\nCOPY . /\n")
	write(t, dir, "src/vendor/lib/a.go", "package lib\n")
	write(t, dir, "src/vendor/lib/.git/HEAD", "ref: refs/heads/main\n")
	c, err := contract.Parse([]byte("apiVersion: vulnsuite/v1\nkind: Target\nmetadata: { id: nested-git, summary: x }\n" +
		"base: { kind: build, context: src }\nservice: { ports: [ { container: 80 } ] }\nstates:\n  vulnerable: {}\n"))
	if err != nil {
		t.Fatal(err)
	}
	c.Folder = dir
	snapshot := func() (string, map[string]entry) {
		s := newBuildContext(filepath.Join(dir, "src")).stream("Dockerfile")
		got := readTar(t, s)
		if err := s.Close(); err != nil {
			t.Fatal(err)
		}
		return c.ContentHash("vulnerable"), got
	}
	h1, ctx1 := snapshot()
	write(t, dir, "src/vendor/lib/.git/HEAD", "0123456789abcdef0123456789abcdef01234567\n")
	h2, ctx2 := snapshot()
	if h1 != h2 {
		t.Errorf("a nested .git must not enter the hash: %s -> %s", h1, h2)
	}
	for n := range ctx2 {
		if strings.Contains("/"+n, "/.git/") {
			t.Errorf("nested .git sent to the daemon: %s", n)
		}
	}
	if len(ctx1) != len(ctx2) {
		t.Errorf("context changed: %d -> %d entries", len(ctx1), len(ctx2))
	}
	// A real source change still changes both.
	write(t, dir, "src/vendor/lib/a.go", "package lib // edited\n")
	if h3, _ := snapshot(); h3 == h2 {
		t.Error("a source edit must change the hash")
	}
}

// #147: Windows reports 0666 for every file, so the exec bit is added (and
// group/other write dropped) exactly as the Docker CLI does; elsewhere the
// host permission is kept.
func TestContextPerm(t *testing.T) {
	for _, tc := range []struct {
		perm fs.FileMode
		goos string
		want fs.FileMode
	}{
		{0o666, "windows", 0o755},
		{0o777, "windows", 0o755},
		{0o444, "windows", 0o555},
		{0o600, "windows", 0o711},
		{0o644, "linux", 0o644},
		{0o755, "linux", 0o755},
		{0o666, "darwin", 0o666},
	} {
		if got := contextPerm(tc.perm, tc.goos); got != tc.want {
			t.Errorf("contextPerm(%o, %s) = %o, want %o", tc.perm, tc.goos, got, tc.want)
		}
	}
}

// #172: dockerfile: ./Dockerfile used to be stored uncleaned, so the tar held
// both the tree's Dockerfile and a generated ./Dockerfile (the daemon took the
// last). The baked one now replaces the tree's under one name.
func TestBakeEnvDotSlashDockerfileOneEntry(t *testing.T) {
	root := t.TempDir()
	write(t, root, "Dockerfile", "FROM scratch\n")
	bc := newBuildContext(root)
	if err := bakeEnv(bc, "./Dockerfile", map[string]string{"A": "b"}); err != nil {
		t.Fatal(err)
	}
	s := bc.stream("./Dockerfile")
	defer s.Close()
	tr := tar.NewReader(s)
	var names []string
	var body string
	for {
		h, err := tr.Next()
		if errors.Is(err, io.EOF) {
			break
		}
		if err != nil {
			t.Fatal(err)
		}
		if strings.HasSuffix(h.Name, "Dockerfile") {
			names = append(names, h.Name)
			b, _ := io.ReadAll(tr)
			body = string(b)
		}
	}
	if len(names) != 1 || names[0] != "Dockerfile" || body != "FROM scratch\nENV A=b\n" {
		t.Fatalf("Dockerfile entries %q, body %q", names, body)
	}
}

// The walk decides as Docker's does (MatchesUsingParentResults): an exception
// that names a directory does not bring back a file in it that a pattern
// excludes on its own name, and a file an exception brought back stays in
// when a later pattern matches only its directory.
func TestBuildContextIgnoreFollowsDockerWalk(t *testing.T) {
	root := t.TempDir()
	write(t, root, ".dockerignore", "**/*.md\n!docs\nbuild\n!build/keep\n**/build\n")
	write(t, root, "Dockerfile", "FROM scratch\n")
	write(t, root, "docs/a.md", "x")
	write(t, root, "docs/a.txt", "x")
	write(t, root, "build/keep", "x")
	write(t, root, "build/drop", "x")
	s := newBuildContext(root).stream("Dockerfile")
	got := readTar(t, s)
	if err := s.Close(); err != nil {
		t.Fatal(err)
	}
	var names []string
	for n := range got {
		names = append(names, n)
	}
	sort.Strings(names)
	want := []string{".dockerignore", "Dockerfile", "build/keep", "docs/", "docs/a.txt"}
	if strings.Join(names, " ") != strings.Join(want, " ") {
		t.Fatalf("context:\n got  %v\n want %v", names, want)
	}
}
