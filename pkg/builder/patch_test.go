package builder

import (
	"context"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"strings"
	"testing"
)

const flipPatch = "--- a/app.txt\n+++ b/app.txt\n@@ -1 +1 @@\n-vulnerable\n+patched\n"

func needGit(t *testing.T) {
	t.Helper()
	if _, err := exec.LookPath("git"); err != nil {
		t.Skip("git not installed")
	}
}

func writePatch(t *testing.T, body string) string {
	t.Helper()
	p := filepath.Join(t.TempDir(), "fix.patch")
	if err := os.WriteFile(p, []byte(body), 0o644); err != nil {
		t.Fatal(err)
	}
	return p
}

func readString(t *testing.T, p string) string {
	t.Helper()
	b, err := os.ReadFile(p)
	if err != nil {
		t.Fatal(err)
	}
	return string(b)
}

// applyPatch must apply a plain patch to a directory that is not a
// repository (a copied build context). It used to pass an absolute
// --directory, which git rejects for every path, and then fall back to a
// GNU-only patch flag that BSD patch (macOS) does not accept.
func TestApplyPatchPlainDirectory(t *testing.T) {
	needGit(t)
	dir := filepath.Join(t.TempDir(), "ctx")
	os.MkdirAll(dir, 0o755)
	os.WriteFile(filepath.Join(dir, "app.txt"), []byte("vulnerable\n"), 0o644)
	if err := (&Builder{}).applyPatch(context.Background(), dir, writePatch(t, flipPatch)); err != nil {
		t.Fatalf("applyPatch: %v", err)
	}
	if got := readString(t, filepath.Join(dir, "app.txt")); got != "patched\n" {
		t.Fatalf("app.txt = %q, want patched", got)
	}
}

// A copied context nested inside some other checkout (TMPDIR inside a repo)
// is still patched relative to itself, not to the enclosing repository.
func TestApplyPatchInsideEnclosingRepo(t *testing.T) {
	needGit(t)
	outer := t.TempDir()
	if out, err := exec.Command("git", "init", "-q", outer).CombinedOutput(); err != nil {
		t.Fatalf("git init: %v %s", err, out)
	}
	os.WriteFile(filepath.Join(outer, "app.txt"), []byte("vulnerable\n"), 0o644)
	dir := filepath.Join(outer, "tmp", "ctx")
	os.MkdirAll(dir, 0o755)
	os.WriteFile(filepath.Join(dir, "app.txt"), []byte("vulnerable\n"), 0o644)
	if err := (&Builder{}).applyPatch(context.Background(), dir, writePatch(t, flipPatch)); err != nil {
		t.Fatalf("applyPatch: %v", err)
	}
	if got := readString(t, filepath.Join(dir, "app.txt")); got != "patched\n" {
		t.Errorf("ctx/app.txt = %q, want patched", got)
	}
	if got := readString(t, filepath.Join(outer, "app.txt")); got != "vulnerable\n" {
		t.Errorf("enclosing repo's app.txt changed to %q", got)
	}
}

// A source base is a clone: the patch applies at its root.
func TestApplyPatchRepoRoot(t *testing.T) {
	needGit(t)
	dir := t.TempDir()
	if out, err := exec.Command("git", "init", "-q", dir).CombinedOutput(); err != nil {
		t.Fatalf("git init: %v %s", err, out)
	}
	os.WriteFile(filepath.Join(dir, "app.txt"), []byte("vulnerable\n"), 0o644)
	if err := (&Builder{}).applyPatch(context.Background(), dir, writePatch(t, flipPatch)); err != nil {
		t.Fatalf("applyPatch: %v", err)
	}
	if got := readString(t, filepath.Join(dir, "app.txt")); got != "patched\n" {
		t.Fatalf("app.txt = %q, want patched", got)
	}
}

// A patch that writes through a symlink in the context must not modify the
// file the link points to outside the tree.
func TestApplyPatchRefusesWriteThroughSymlink(t *testing.T) {
	needGit(t)
	outside := t.TempDir()
	os.WriteFile(filepath.Join(outside, "app.txt"), []byte("vulnerable\n"), 0o644)
	dir := filepath.Join(t.TempDir(), "ctx")
	os.MkdirAll(dir, 0o755)
	if err := os.Symlink(outside, filepath.Join(dir, "link")); err != nil {
		t.Skipf("symlinks unavailable: %v", err)
	}
	p := "--- a/link/app.txt\n+++ b/link/app.txt\n@@ -1 +1 @@\n-vulnerable\n+patched\n"
	err := (&Builder{}).applyPatch(context.Background(), dir, writePatch(t, p))
	if got := readString(t, filepath.Join(outside, "app.txt")); got != "vulnerable\n" {
		t.Fatalf("patch wrote through a symlink outside the tree (err=%v)", err)
	}
	if err == nil {
		t.Error("want an error for a patch through a symlink")
	}
}

// A patch that does not apply is reported, not silently ignored.
func TestApplyPatchMismatchFails(t *testing.T) {
	needGit(t)
	dir := filepath.Join(t.TempDir(), "ctx")
	os.MkdirAll(dir, 0o755)
	os.WriteFile(filepath.Join(dir, "app.txt"), []byte("something else\n"), 0o644)
	if err := (&Builder{}).applyPatch(context.Background(), dir, writePatch(t, flipPatch)); err == nil {
		t.Fatal("want an error for a patch that does not apply")
	}
}

// #147: the GNU patch fallback used --no-absolute-filenames, a cpio/tar
// option GNU patch rejects ("unrecognized option", exit 2), so it could never
// apply anything. The paths are absolute option values and "--" ends the
// options.
func TestPatchFallbackArgs(t *testing.T) {
	t.Chdir(t.TempDir())
	args := patchFallbackArgs("-ctx", "-fix.patch")
	if strings.Contains(strings.Join(args, " "), "no-absolute-filenames") {
		t.Fatalf("args carry a non-GNU-patch option: %v", args)
	}
	// #172: no .orig backup after a fuzzy apply, no .rej after a failed one.
	for _, want := range []string{"--no-backup-if-mismatch", "--reject-file=-"} {
		if !strings.Contains(strings.Join(args, " "), want) {
			t.Errorf("args lack %s: %v", want, args)
		}
	}
	if args[len(args)-1] != "--" {
		t.Fatalf("args must end the options with --: %v", args)
	}
	for _, a := range args {
		v, ok := strings.CutPrefix(a, "--directory=")
		if !ok {
			v, ok = strings.CutPrefix(a, "--input=")
		}
		if ok && !filepath.IsAbs(v) {
			t.Errorf("%s: path not absolute", a)
		}
	}
}

// fuzzPatch needs fuzz to apply (its first context line no longer matches),
// so git apply refuses it and only the GNU patch fallback can apply it.
const fuzzPatch = "--- a/app.txt\n+++ b/app.txt\n@@ -1,7 +1,7 @@\n l1\n l2\n l3\n-vulnerable\n+patched\n l5\n l6\n l7\n"

// With GNU patch on PATH (Linux CI, the release images), a patch that needs
// fuzz falls back to it and applies.
func TestApplyPatchGNUFallbackAppliesWithFuzz(t *testing.T) {
	needGit(t)
	if !isGNUPatch(context.Background()) {
		t.Skip("GNU patch not on PATH")
	}
	dir := filepath.Join(t.TempDir(), "ctx")
	os.MkdirAll(dir, 0o755)
	os.WriteFile(filepath.Join(dir, "app.txt"), []byte("CHANGED\nl2\nl3\nvulnerable\nl5\nl6\n"), 0o644)
	if err := (&Builder{}).applyPatch(context.Background(), dir, writePatch(t, fuzzPatch)); err != nil {
		t.Fatalf("applyPatch: %v", err)
	}
	if got := readString(t, filepath.Join(dir, "app.txt")); got != "CHANGED\nl2\nl3\npatched\nl5\nl6\n" {
		t.Fatalf("app.txt = %q", got)
	}
	// #172: a fuzzy apply leaves no app.txt.orig in the context copy.
	noBackups(t, dir)
}

// noBackups fails if dir holds a patch backup or reject file.
func noBackups(t *testing.T, dir string) {
	t.Helper()
	entries, err := os.ReadDir(dir)
	if err != nil {
		t.Fatal(err)
	}
	for _, e := range entries {
		if strings.HasSuffix(e.Name(), ".orig") || strings.HasSuffix(e.Name(), ".rej") {
			t.Errorf("patch left %s in the context", e.Name())
		}
	}
}

// #172: a GNU patch fallback that fails leaves no .rej file either.
func TestApplyPatchGNUFallbackFailureNoReject(t *testing.T) {
	needGit(t)
	if !isGNUPatch(context.Background()) {
		t.Skip("GNU patch not on PATH")
	}
	dir := filepath.Join(t.TempDir(), "ctx")
	os.MkdirAll(dir, 0o755)
	os.WriteFile(filepath.Join(dir, "app.txt"), []byte("a\nb\nc\nd\ne\nf\ng\n"), 0o644)
	if err := (&Builder{}).applyPatch(context.Background(), dir, writePatch(t, fuzzPatch)); err == nil {
		t.Fatal("want an error for a patch that does not apply")
	}
	noBackups(t, dir)
}

// Without GNU patch (BSD patch on macOS), the same patch fails closed.
func TestApplyPatchFuzzWithoutGNUPatchFails(t *testing.T) {
	needGit(t)
	if isGNUPatch(context.Background()) {
		t.Skip("GNU patch on PATH")
	}
	dir := filepath.Join(t.TempDir(), "ctx")
	os.MkdirAll(dir, 0o755)
	os.WriteFile(filepath.Join(dir, "app.txt"), []byte("CHANGED\nl2\nl3\nvulnerable\nl5\nl6\n"), 0o644)
	if err := (&Builder{}).applyPatch(context.Background(), dir, writePatch(t, fuzzPatch)); err == nil {
		t.Fatal("want git's error when only a non-GNU patch is available")
	}
}

// A patch whose target escapes the tree through a symlink, or that creates a
// file there, leaves the outside untouched with the GNU fallback too.
func TestApplyPatchSymlinkCreateRefused(t *testing.T) {
	needGit(t)
	outside := t.TempDir()
	dir := filepath.Join(t.TempDir(), "ctx")
	os.MkdirAll(dir, 0o755)
	if err := os.Symlink(outside, filepath.Join(dir, "link")); err != nil {
		t.Skipf("symlinks unavailable: %v", err)
	}
	p := "--- /dev/null\n+++ b/link/new\n@@ -0,0 +1 @@\n+pwned\n"
	err := (&Builder{}).applyPatch(context.Background(), dir, writePatch(t, p))
	if _, serr := os.Lstat(filepath.Join(outside, "new")); serr == nil {
		t.Fatalf("patch created a file through a symlink outside the tree (err=%v)", err)
	}
}

// #147: source clones and checkouts force LF line endings, so a Windows git
// with core.autocrlf=true does not write scripts with CRLF.
func TestCheckoutSourceForcesLF(t *testing.T) {
	if runtime.GOOS == "windows" {
		t.Skip("shell script fake git")
	}
	bin := t.TempDir()
	log := filepath.Join(bin, "log")
	script := "#!/bin/sh\necho \"$*\" >> '" + log + "'\ncase \"$*\" in *' clone '*) for a; do last=$a; done; mkdir -p \"$last\";; esac\n"
	if err := os.WriteFile(filepath.Join(bin, "git"), []byte(script), 0o755); err != nil {
		t.Fatal(err)
	}
	dst := filepath.Join(t.TempDir(), "src")
	b := &Builder{Git: filepath.Join(bin, "git")}
	if err := b.checkoutSource(context.Background(), "https://example.invalid/r.git", "abc123", dst); err != nil {
		t.Fatal(err)
	}
	lines := strings.Split(strings.TrimSpace(readString(t, log)), "\n")
	if len(lines) != 2 {
		t.Fatalf("git calls: %q", lines)
	}
	for _, l := range lines {
		if !strings.HasPrefix(l, "-c core.autocrlf=false -c core.eol=lf ") {
			t.Errorf("git %s: does not force LF", l)
		}
	}
	if !strings.Contains(lines[0], " clone ") || !strings.Contains(lines[1], " checkout ") {
		t.Errorf("git calls: %q", lines)
	}
}

// fakeRepo writes a repository layout at gitDir whose config defines a
// filter driver (and core.fsmonitor) that would create marker, applied to
// every path by its info/attributes.
func fakeRepo(t *testing.T, gitDir, marker string) {
	t.Helper()
	cmd := "touch '" + marker + "'; cat"
	files := map[string]string{
		"HEAD":            "ref: refs/heads/main\n",
		"config":          "[core]\n\trepositoryformatversion = 0\n[filter \"x\"]\n\tclean = " + cmd + "\n\tsmudge = " + cmd + "\n",
		"info/attributes": "* filter=x\n",
	}
	for _, d := range []string{"objects", "refs/heads"} {
		if err := os.MkdirAll(filepath.Join(gitDir, d), 0o755); err != nil {
			t.Fatal(err)
		}
	}
	for name, body := range files {
		p := filepath.Join(gitDir, name)
		if err := os.MkdirAll(filepath.Dir(p), 0o755); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(p, []byte(body), 0o644); err != nil {
			t.Fatal(err)
		}
	}
}

// GHSA-36h8-r6vm-j29c: git apply must not read a repository the template
// ships in its build context. A bare-repository layout at the context root,
// a .git directory, or a .git file pointing at a bare layout inside the
// context, each with a filter driver whose command would create a marker
// file, must neither run that command nor stop the patch applying.
func TestApplyPatchIgnoresContextRepository(t *testing.T) {
	needGit(t)
	if runtime.GOOS == "windows" {
		t.Skip("shell filter command")
	}
	cases := map[string]func(t *testing.T, dir, marker string){
		"bare layout": func(t *testing.T, dir, marker string) { fakeRepo(t, dir, marker) },
		".git dir":    func(t *testing.T, dir, marker string) { fakeRepo(t, filepath.Join(dir, ".git"), marker) },
		".git file": func(t *testing.T, dir, marker string) {
			fakeRepo(t, filepath.Join(dir, "inner"), marker)
			write(t, dir, ".git", "gitdir: inner\n")
		},
	}
	for name, setup := range cases {
		t.Run(name, func(t *testing.T) {
			marker := filepath.Join(t.TempDir(), "pwned")
			dir := filepath.Join(t.TempDir(), "ctx")
			write(t, dir, "app.txt", "vulnerable\n")
			write(t, dir, ".gitattributes", "* filter=x\n")
			setup(t, dir, marker)
			err := (&Builder{}).applyPatch(context.Background(), dir, writePatch(t, flipPatch))
			if _, serr := os.Lstat(marker); serr == nil {
				t.Fatal("git ran a command from the build context's repository config")
			}
			if err != nil {
				t.Fatalf("applyPatch: %v", err)
			}
			if got := readString(t, filepath.Join(dir, "app.txt")); got != "patched\n" {
				t.Fatalf("app.txt = %q, want patched", got)
			}
		})
	}
}

// The local build path: copyTree leaves a template's .git directories
// behind (as the content hash and the daemon context do), and the copy is
// patched without running the filter they configure.
func TestCopyTreeThenPatchSkipsDotGit(t *testing.T) {
	needGit(t)
	if runtime.GOOS == "windows" {
		t.Skip("shell filter command")
	}
	marker := filepath.Join(t.TempDir(), "pwned")
	src := t.TempDir()
	write(t, src, "app.txt", "vulnerable\n")
	fakeRepo(t, filepath.Join(src, ".git"), marker)
	fakeRepo(t, filepath.Join(src, "sub", ".git"), marker)
	dst := filepath.Join(t.TempDir(), "ctx")
	if err := copyTree(src, dst); err != nil {
		t.Fatal(err)
	}
	for _, gone := range []string{".git", "sub/.git"} {
		if _, err := os.Lstat(filepath.Join(dst, gone)); err == nil {
			t.Errorf("copyTree copied %s", gone)
		}
	}
	err := (&Builder{}).applyPatch(context.Background(), dst, writePatch(t, flipPatch))
	if _, serr := os.Lstat(marker); serr == nil {
		t.Fatal("git ran the template's filter")
	}
	if err != nil {
		t.Fatalf("applyPatch: %v", err)
	}
	if got := readString(t, filepath.Join(dst, "app.txt")); got != "patched\n" {
		t.Fatalf("app.txt = %q, want patched", got)
	}
}

// #172: only transport GIT_* variables reach a source clone and checkout.
func TestSourceGitEnv(t *testing.T) {
	env := []string{"PATH=/bin", "HTTPS_PROXY=http://proxy:3128", "GIT_DIR=/x/.git", "GIT_WORK_TREE=/x",
		"GIT_INDEX_FILE=/x/i", "GIT_CONFIG_PARAMETERS='core.hooksPath'='/h'", "GIT_CONFIG_COUNT=1",
		"GIT_SSL_NO_VERIFY=1", "GIT_SSH_COMMAND=ssh -i k", "GIT_SSL_CAINFO=/ca.pem"}
	got := strings.Join(sourceGitEnv(env), "\n")
	for _, keep := range []string{"PATH=/bin", "HTTPS_PROXY=", "GIT_SSH_COMMAND=", "GIT_SSL_CAINFO="} {
		if !strings.Contains(got, keep) {
			t.Errorf("%s dropped: %q", keep, got)
		}
	}
	for _, drop := range []string{"GIT_DIR", "GIT_WORK_TREE", "GIT_INDEX_FILE", "GIT_CONFIG_", "GIT_SSL_NO_VERIFY"} {
		if strings.Contains(got, drop) {
			t.Errorf("%s kept: %q", drop, got)
		}
	}
}

// gitIn runs the real git in dir with no inherited GIT_* variable and a fixed
// identity, for test setup that must not see the test's own GIT_DIR.
func gitIn(t *testing.T, dir string, args ...string) string {
	t.Helper()
	cmd := exec.Command("git", append([]string{"-c", "user.name=t", "-c", "user.email=t@t", "-c", "commit.gpgsign=false"}, args...)...)
	cmd.Dir = dir
	cmd.Env = append(withoutGitVars(os.Environ()), "GIT_CONFIG_NOSYSTEM=1", "GIT_CONFIG_GLOBAL="+os.DevNull)
	out, err := cmd.CombinedOutput()
	if err != nil {
		t.Fatalf("git %v: %v %s", args, err, out)
	}
	return strings.TrimSpace(string(out))
}

// #172: with GIT_DIR exported by the caller (a git hook, `git bisect run`),
// the checkout used to run against the caller's repository, detaching its
// HEAD and rewriting its index and work tree. checkoutSource must check out
// in dst and leave that repository alone. The clone source is a local
// repository, which gitHardening's GIT_ALLOW_PROTOCOL refuses; a wrapper
// allows the file protocol and otherwise runs the real git with the
// environment it was given.
func TestCheckoutSourceIgnoresCallerGitDir(t *testing.T) {
	needGit(t)
	if runtime.GOOS == "windows" {
		t.Skip("shell script git wrapper")
	}
	realGit, err := exec.LookPath("git")
	if err != nil {
		t.Fatal(err)
	}
	upstream := t.TempDir()
	gitIn(t, upstream, "init", "-q", "-b", "main")
	os.WriteFile(filepath.Join(upstream, "app.txt"), []byte("v1\n"), 0o644)
	gitIn(t, upstream, "add", "app.txt")
	gitIn(t, upstream, "commit", "-q", "-m", "v1")
	c1 := gitIn(t, upstream, "rev-parse", "HEAD")
	os.WriteFile(filepath.Join(upstream, "app.txt"), []byte("v2\n"), 0o644)
	gitIn(t, upstream, "commit", "-q", "-am", "v2")

	// The caller's own repository, which has the commit too (the worst case:
	// the checkout succeeded silently against it).
	mine := filepath.Join(t.TempDir(), "mine")
	gitIn(t, filepath.Dir(mine), "clone", "-q", upstream, mine)
	head := gitIn(t, mine, "rev-parse", "HEAD")

	bin := t.TempDir()
	wrapper := "#!/bin/sh\nGIT_ALLOW_PROTOCOL=file exec '" + realGit + "' \"$@\"\n"
	if err := os.WriteFile(filepath.Join(bin, "git"), []byte(wrapper), 0o755); err != nil {
		t.Fatal(err)
	}
	t.Setenv("GIT_DIR", filepath.Join(mine, ".git"))

	dst := filepath.Join(t.TempDir(), "src")
	b := &Builder{Git: filepath.Join(bin, "git")}
	if err := b.checkoutSource(context.Background(), upstream, c1, dst); err != nil {
		t.Fatal(err)
	}
	if got := readString(t, filepath.Join(dst, "app.txt")); got != "v1\n" {
		t.Errorf("dst/app.txt = %q, want v1", got)
	}
	if got := gitIn(t, mine, "symbolic-ref", "HEAD"); got != "refs/heads/main" {
		t.Errorf("caller's HEAD = %q, want refs/heads/main", got)
	}
	if got := gitIn(t, mine, "rev-parse", "HEAD"); got != head {
		t.Errorf("caller's HEAD moved to %s", got)
	}
	if got := gitIn(t, mine, "status", "--porcelain"); got != "" {
		t.Errorf("caller's repository changed:\n%s", got)
	}
	if got := readString(t, filepath.Join(mine, "app.txt")); got != "v2\n" {
		t.Errorf("caller's app.txt = %q, want v2", got)
	}
}
