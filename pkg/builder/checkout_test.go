package builder

import (
	"context"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

// gitRun runs git in dir with a fixed identity and no system or global
// config, failing the test on error.
func gitRun(t *testing.T, dir string, args ...string) string {
	t.Helper()
	cmd := exec.Command("git", args...)
	cmd.Dir = dir
	cmd.Env = append(withoutGitVars(os.Environ()),
		"GIT_AUTHOR_NAME=t", "GIT_AUTHOR_EMAIL=t@example.invalid",
		"GIT_COMMITTER_NAME=t", "GIT_COMMITTER_EMAIL=t@example.invalid",
		"GIT_CONFIG_NOSYSTEM=1", "GIT_CONFIG_GLOBAL="+os.DevNull)
	out, err := cmd.CombinedOutput()
	if err != nil {
		t.Fatalf("git %v: %v\n%s", args, err, out)
	}
	return strings.TrimSpace(string(out))
}

// A base.commit that looks like an option is never read as one by git
// checkout, so --pathspec-from-file cannot copy a host file into the build
// error; a full or abbreviated commit id, a tag and a branch (the default one
// or another) still check out.
func TestCheckoutCommitEndOfOptions(t *testing.T) {
	needGit(t)
	tmp := t.TempDir()
	src := filepath.Join(tmp, "src")
	if err := os.MkdirAll(src, 0o755); err != nil {
		t.Fatal(err)
	}
	gitRun(t, src, "init", "--quiet")
	gitRun(t, src, "symbolic-ref", "HEAD", "refs/heads/main")
	commit := func(body string) string {
		if err := os.WriteFile(filepath.Join(src, "app.txt"), []byte(body), 0o644); err != nil {
			t.Fatal(err)
		}
		gitRun(t, src, "add", "app.txt")
		gitRun(t, src, "commit", "--quiet", "-m", body)
		return gitRun(t, src, "rev-parse", "HEAD")
	}
	first := commit("one\n")
	gitRun(t, src, "tag", "v1")
	gitRun(t, src, "checkout", "--quiet", "-b", "feature")
	feature := commit("feature\n")
	gitRun(t, src, "checkout", "--quiet", "main")
	main := commit("two\n")

	secret := filepath.Join(tmp, "secret.txt")
	if err := os.WriteFile(secret, []byte("TOPSECRETVALUE\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	// The clone mirrors checkoutSource's (a local path, which its
	// GIT_ALLOW_PROTOCOL would refuse).
	clone := func() string {
		dst := filepath.Join(t.TempDir(), "clone")
		gitRun(t, tmp, "clone", "--quiet", "--no-checkout", "--", src, dst)
		return dst
	}
	b := &Builder{}
	ctx := context.Background()
	for c, want := range map[string]string{
		first: first, main[:12]: main, "v1": first, "main": main, "feature": feature, "origin/feature": feature,
	} {
		dst := clone()
		if err := b.checkoutCommit(ctx, dst, c); err != nil {
			t.Errorf("checkout %s: %v", c, err)
			continue
		}
		if got := gitRun(t, dst, "rev-parse", "HEAD"); got != want {
			t.Errorf("checkout %s: HEAD is %s, want %s", c, got, want)
		}
	}
	for _, c := range []string{"--pathspec-from-file=" + secret, "-p", ""} {
		err := b.checkoutCommit(ctx, clone(), c)
		if err == nil {
			t.Errorf("checkout %q succeeded", c)
		} else if strings.Contains(err.Error(), "TOPSECRETVALUE") {
			t.Errorf("checkout %q leaks the file: %v", c, err)
		}
	}
	// git itself, without the guard in front: after --end-of-options the
	// value is a revision that does not resolve, not an option.
	out, err := b.git(ctx, clone(), time.Minute, "checkout", "--quiet", "--end-of-options", "--pathspec-from-file="+secret)
	if err == nil || strings.Contains(out, "TOPSECRETVALUE") {
		t.Errorf("git checkout read the value as an option: err=%v, output %q", err, out)
	}
}
