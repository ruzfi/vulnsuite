package builder

import (
	"archive/tar"
	"crypto/sha256"
	"encoding/binary"
	"errors"
	"fmt"
	"io"
	"io/fs"
	"os"
	"path"
	"path/filepath"
	"regexp"
	"runtime"
	"sort"
	"strings"
	"time"

	"github.com/ruzfi/vulnsuite/pkg/contract"
)

// buildContext is a Docker build context: an optional directory tree plus a
// few generated files (overlays, a Dockerfile with baked env) that are added
// on top of it, replacing any tree file of the same name. It is written out
// as a tar stream on demand, so a large tree is never held in memory.
type buildContext struct {
	root  string             // tree to include ("" = none)
	files map[string]memFile // generated entries, keyed by slash path
}

type memFile struct {
	data []byte
	mode int64
}

func newBuildContext(root string) *buildContext {
	return &buildContext{root: root, files: map[string]memFile{}}
}

func (m *buildContext) add(name string, data []byte, mode int64) {
	if mode == 0 {
		mode = 0o644
	}
	m.files[filepath.ToSlash(name)] = memFile{data: data, mode: mode}
}

// readFile returns a context file's content: a generated entry, or a regular
// file of the tree. A symlink on the way is followed only while it resolves
// inside the context (as the daemon does); one that leads out of it, which
// may point anywhere on the host, is refused.
func (m *buildContext) readFile(name string) (memFile, bool, error) {
	name = filepath.ToSlash(filepath.Clean(name))
	if f, ok := m.files[name]; ok {
		return f, true, nil
	}
	if m.root == "" || name == ".." || strings.HasPrefix(name, "../") || path.IsAbs(name) {
		return memFile{}, false, nil
	}
	p, err := contract.ConfinedPath(m.root, name)
	if errors.Is(err, fs.ErrNotExist) {
		return memFile{}, false, nil
	}
	if err != nil {
		return memFile{}, false, err
	}
	info, err := os.Stat(p)
	if err != nil {
		return memFile{}, false, err
	}
	if !info.Mode().IsRegular() {
		return memFile{}, false, fmt.Errorf("%s is not a regular file", name)
	}
	data, err := os.ReadFile(p)
	if err != nil {
		return memFile{}, false, err
	}
	return memFile{data: data, mode: int64(contextPerm(info.Mode().Perm(), runtime.GOOS))}, true, nil
}

// stream writes the context as a tar through a pipe. dockerfile is the
// Dockerfile's path in the context, which -- like .dockerignore -- is always
// sent even when .dockerignore excludes it (as the Docker CLI does). Close the
// returned stream once the build is done so the writer goroutine stops even
// when the daemon did not read it to the end.
func (m *buildContext) stream(dockerfile string) *contextStream {
	pr, pw := io.Pipe()
	cs := &contextStream{pr: pr, done: make(chan struct{})}
	go func() {
		defer close(cs.done)
		err := m.writeTar(pw, dockerfile)
		cs.err = err
		pw.CloseWithError(err)
	}()
	return cs
}

type contextStream struct {
	pr   *io.PipeReader
	done chan struct{}
	err  error // the writer's error, valid once done is closed
}

func (s *contextStream) Read(p []byte) (int, error) { return s.pr.Read(p) }

// Close stops the writer and returns the error it hit, if any (an error from
// reading the tree, which explains a failed build better than the daemon's
// "unexpected EOF").
func (s *contextStream) Close() error {
	s.pr.CloseWithError(errContextClosed)
	<-s.done
	if errors.Is(s.err, errContextClosed) {
		return nil
	}
	return s.err
}

var errContextClosed = errors.New("build context closed")

func (m *buildContext) writeTar(w io.Writer, dockerfile string) error {
	tw := tar.NewWriter(w)
	if m.root != "" {
		ign, err := readDockerignore(m.root)
		if err != nil {
			return err
		}
		keep := map[string]bool{".dockerignore": true, filepath.ToSlash(filepath.Clean(dockerfile)): true}
		if err := m.walkTree(tw, ign, keep); err != nil {
			return err
		}
	}
	names := make([]string, 0, len(m.files))
	for n := range m.files {
		names = append(names, n)
	}
	sort.Strings(names)
	for _, n := range names {
		f := m.files[n]
		sum := sha256.Sum256(f.data)
		if err := tw.WriteHeader(&tar.Header{Name: n, Mode: f.mode, Size: int64(len(f.data)), ModTime: contentModTime(sum[:]), Typeflag: tar.TypeReg}); err != nil {
			return err
		}
		if _, err := tw.Write(f.data); err != nil {
			return err
		}
	}
	return tw.Close()
}

// walkTree writes the tree's directories, regular files and symlinks (as
// symlinks: the daemon resolves them inside the context, never on the host).
// Every .git directory (nested ones too, e.g. a vendored checkout), names
// .dockerignore excludes, and names a generated file replaces are left out.
// The .git rule must match the content hash (contract.hashTree): anything sent
// but not hashed could change the image without changing its tag.
func (m *buildContext) walkTree(tw *tar.Writer, ign *dockerignore, keep map[string]bool) error {
	root := m.root
	// The directories above the current path, with what .dockerignore
	// matched for each.
	type ignoredDir struct {
		prefix  string
		matched []bool
	}
	var parents []ignoredDir
	return filepath.WalkDir(root, func(p string, d fs.DirEntry, err error) error {
		if err != nil {
			return err
		}
		if p == root {
			return nil
		}
		rel, err := filepath.Rel(root, p)
		if err != nil {
			return err
		}
		name := filepath.ToSlash(rel)
		if d.IsDir() && d.Name() == ".git" {
			return filepath.SkipDir
		}
		for len(parents) > 0 && !strings.HasPrefix(name, parents[len(parents)-1].prefix) {
			parents = parents[:len(parents)-1]
		}
		var parent []bool
		if len(parents) > 0 {
			parent = parents[len(parents)-1].matched
		}
		excluded, matched := ign.excludesIn(name, parent)
		if d.IsDir() {
			parents = append(parents, ignoredDir{prefix: name + "/", matched: matched})
		}
		if !keep[name] && excluded {
			// An excluded directory is still walked when it holds a kept
			// file (the Docker CLI adds "!<dockerfile>" to the excludes, so
			// "docker" in .dockerignore does not drop docker/Dockerfile).
			if d.IsDir() && !ign.hasExceptions && !holdsKept(name, keep) {
				return filepath.SkipDir
			}
			return nil
		}
		if _, generated := m.files[name]; generated {
			return nil
		}
		info, err := d.Info()
		if err != nil {
			return err
		}
		// ModTime comes from the content, not the file: the context (and so
		// the build cache) depends on content only.
		hdr := &tar.Header{Name: name, Mode: int64(contextPerm(info.Mode().Perm(), runtime.GOOS))}
		var f *os.File
		switch {
		case info.IsDir():
			hdr.Typeflag, hdr.Name = tar.TypeDir, name+"/"
		case info.Mode()&fs.ModeSymlink != 0:
			target, err := os.Readlink(p)
			if err != nil {
				return err
			}
			hdr.Typeflag, hdr.Linkname, hdr.Mode = tar.TypeSymlink, filepath.ToSlash(target), 0o777
		case info.Mode().IsRegular():
			hdr.Typeflag, hdr.Size = tar.TypeReg, info.Size()
			if f, err = os.Open(p); err != nil {
				return err
			}
			defer f.Close()
			h := sha256.New()
			if _, err := io.CopyN(h, f, hdr.Size); err != nil {
				return err
			}
			hdr.ModTime = contentModTime(h.Sum(nil))
			if _, err := f.Seek(0, io.SeekStart); err != nil {
				return err
			}
		default:
			return nil // devices, sockets, pipes are not carried
		}
		if err := tw.WriteHeader(hdr); err != nil {
			return err
		}
		if hdr.Typeflag != tar.TypeReg {
			return nil
		}
		_, err = io.CopyN(tw, f, hdr.Size)
		return err
	})
}

// contentModTime is a context entry's ModTime, taken from its content's
// SHA-256 in whole seconds. A BuildKit daemon syncs a build context
// incrementally and keeps a file whose path, size, mode and ModTime match the
// copy it already holds, so a fixed ModTime let a same-size file with other
// content (another state's overlay) reach the build stale.
func contentModTime(sum []byte) time.Time {
	return time.Unix(int64(binary.BigEndian.Uint32(sum)), 0)
}

// holdsKept reports whether dir is a parent directory of a kept path.
func holdsKept(dir string, keep map[string]bool) bool {
	for k := range keep {
		if strings.HasPrefix(k, dir+"/") {
			return true
		}
	}
	return false
}

// overlayDockerfile generates the tiny Dockerfile that bakes overlay files and
// environment into a prebuilt image, so the running container needs no volume
// mounts and the result is a portable image. esc is the Dockerfile escape
// character in effect where the lines end up.
//
// Every value is template-controlled, so nothing may break out of its line:
// the base reference is re-checked against Docker's reference grammar (#165),
// dest is re-checked (a plain path, no whitespace or shell metacharacters),
// env keys/values may not contain control characters, and values are quoted
// with $ escaped so they are baked literally.
func overlayDockerfile(baseRef string, overlays []overlayEntry, env map[string]string, esc rune) (string, error) {
	// "" is bakeEnv's call, which drops the FROM line.
	if baseRef != "" {
		if err := contract.CheckImageRef(baseRef); err != nil {
			return "", fmt.Errorf("base image: %w", err)
		}
	}
	var b strings.Builder
	fmt.Fprintf(&b, "FROM %s\n", baseRef)
	for _, o := range overlays {
		if err := contract.CheckOverlayDest(o.dest, true); err != nil {
			return "", fmt.Errorf("overlay dest %q: %w", o.dest, err)
		}
		// The file's mode is set in the build-context tar header and COPY
		// keeps it, so no RUN chmod (which fails on non-root or shell-less bases).
		fmt.Fprintf(&b, "COPY %s %s\n", o.local, o.dest)
	}
	keys := make([]string, 0, len(env))
	for k := range env {
		keys = append(keys, k)
	}
	sort.Strings(keys)
	for _, k := range keys {
		if err := contract.CheckEnv(k, env[k]); err != nil {
			return "", fmt.Errorf("environment: %w", err)
		}
		fmt.Fprintf(&b, "ENV %s=%s\n", k, dockerfileQuote(env[k], esc))
	}
	return b.String(), nil
}

var modeRe = regexp.MustCompile(`^0[0-7]{3}$`)

type overlayEntry struct {
	local string // file name inside the build context
	dest  string // absolute path inside the image
}

// plainValueRe is an ENV value that needs no quoting.
var plainValueRe = regexp.MustCompile(`^[A-Za-z0-9_./:@%+,=-]*$`)

// dockerfileQuote renders an ENV value so the Dockerfile parser reads it back
// literally: anything beyond a plain token is double-quoted, and the escape
// character, '"' and '$' (variable expansion) are escaped with esc.
func dockerfileQuote(v string, esc rune) string {
	if plainValueRe.MatchString(v) && v != "" {
		return v
	}
	e := string(esc)
	return `"` + strings.NewReplacer(e, e+e, `"`, e+`"`, `$`, e+`$`).Replace(v) + `"`
}

// directiveRe matches a Dockerfile parser directive line ("# escape=`"),
// with BuildKit's rule for the name: letters and digits only.
var directiveRe = regexp.MustCompile(`^#\s*([A-Za-z][A-Za-z0-9]*)\s*=\s*(\S+)\s*$`)

// escapeToken returns the escape character a Dockerfile declares with the
// "# escape=" parser directive, or the default backslash.
func escapeToken(dockerfile []byte) rune {
	for _, line := range strings.Split(string(dockerfile), "\n") {
		m := directiveRe.FindStringSubmatch(strings.TrimSpace(strings.TrimPrefix(line, "\ufeff")))
		if m == nil {
			break // directives only appear before any other line
		}
		switch strings.ToLower(m[1]) {
		case "escape":
			if m[2] == "`" {
				return '`'
			}
		case "syntax", "check":
		default:
			// BuildKit reads an unknown directive as a comment, and stops
			// looking for directives there.
			return '\\'
		}
	}
	return '\\'
}

// endsInContinuation reports whether the last line of a Dockerfile that is
// neither blank nor a comment (the parser skips both inside a continued
// instruction) ends with a single escape character esc, so the instruction
// continues past the end of the file. A doubled escape is a literal one.
func endsInContinuation(dockerfile []byte, esc rune) bool {
	lines := strings.Split(string(dockerfile), "\n")
	for i := len(lines) - 1; i >= 0; i-- {
		line := strings.TrimSpace(lines[i])
		if line == "" || strings.HasPrefix(line, "#") {
			continue
		}
		e := string(esc)
		return strings.HasSuffix(line, e) && !strings.HasSuffix(line, e+e)
	}
	return false
}

// contextPerm is the permission a build-context entry carries. Windows has
// no exec bit (Go reports 0666 for a file, 0777 for a directory), so, as the
// Docker CLI does (chmodTarEntry in its archive package), every
// entry is made executable there and loses its group and other write bits:
// otherwise an entrypoint.sh sent from Windows arrives non-executable.
func contextPerm(perm fs.FileMode, goos string) fs.FileMode {
	if goos == "windows" {
		return (perm & 0o755) | 0o111
	}
	return perm
}
