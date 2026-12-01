package contract

import (
	"os"
	"regexp"
	"strconv"
	"strings"
	"testing"
)

// sourceDoc returns a valid contract with a source base whose repo and commit
// are the given values.
func sourceDoc(t *testing.T, repo, commit string) []byte {
	t.Helper()
	data, err := os.ReadFile("testdata/bad/base-source-empty-repo.yaml")
	if err != nil {
		t.Fatal(err)
	}
	// A Windows checkout may give the file CRLF line endings; normalise them
	// so the edits below match. The file's patched state names an image,
	// which a source base does not allow; drop it so the document is valid
	// apart from repo and commit.
	s := strings.ReplaceAll(string(data), "\r\n", "\n")
	s = strings.Replace(s, "    image: httpd:2.4.51\n", "", 1)
	s = regexp.MustCompile(`(?m)^  repo: .*$`).ReplaceAllLiteralString(s, "  repo: "+strconv.Quote(repo))
	s = regexp.MustCompile(`(?m)^  commit: .*$`).ReplaceAllLiteralString(s, "  commit: "+strconv.Quote(commit))
	return []byte(s)
}

// A source base's commit is a commit id or a branch or tag name, never
// something git could read as an option or a revision expression, and its
// repo does not start with '-'; the decoder and the schema agree on each.
func TestSourceBaseCommitAndRepo(t *testing.T) {
	schema := loadSchema(t)
	const sha = "0123456789abcdef0123456789abcdef01234567"
	const url = "https://example.com/r.git"
	for _, tc := range []struct {
		repo, commit string
		ok           bool
	}{
		{url, sha, true},
		{url, strings.ToUpper(sha), true},
		{url, sha + strings.Repeat("a", 24), true},
		{url, "abc1234", true},
		{url, "main", true},
		{url, "v1.2.3", true},
		{url, "release/2.4.x", true},
		{url, "origin/feature-x", true},
		{url, "release-1.0_rc1+build", true},
		{url, "@scope/pkg@1.0.0", true},
		{url, "1.0", true},
		{"git@github.com:owner/repo.git", sha, true},
		{"ssh://git@example.com/r.git", sha, true},

		{url, "--pathspec-from-file=/etc/passwd", false},
		{url, "-p", false},
		{url, "-", false},
		{url, ".hidden", false},
		{url, "v1..v2", false},
		{url, "v1.", false},
		{url, "a//b", false},
		{url, "a/", false},
		{url, "/a", false},
		{url, "a/.b", false},
		{url, "main v2", false},
		{url, " main", false},
		{url, "main\n", false},
		{url, "main\t", false},
		{url, "HEAD~1", false},
		{url, "v1^{commit}", false},
		{url, "HEAD@{1}", false},
		{url, ":/fix", false},
		{url, "a*", false},
		{url, "a?b", false},
		{url, "a[b]", false},
		{url, `a\b`, false},
		{url, "mäin", false},
		{"--upload-pack=id", sha, false},
		{"-u", sha, false},
		{" https://example.com/r.git", sha, false},
		{"https://example.com/a b.git", sha, false},
		{"https://example.com/r.git\n", sha, false},
		{"https://example.com/r .git", sha, false},
	} {
		data := sourceDoc(t, tc.repo, tc.commit)
		_, err := Parse(data)
		if (err == nil) != tc.ok {
			t.Errorf("repo %q commit %q: Parse error %v, want ok=%v", tc.repo, tc.commit, err, tc.ok)
		}
		if d := disagreement(schema, data); d != "" {
			t.Errorf("repo %q commit %q: %s", tc.repo, tc.commit, d)
		}
	}
}

// The decoder's commit and repo patterns are the schema's.
func TestSourceBasePatternsMatchSchema(t *testing.T) {
	var source map[string]any
	for _, alt := range loadSchema(t)["properties"].(map[string]any)["base"].(map[string]any)["oneOf"].([]any) {
		props := alt.(map[string]any)["properties"].(map[string]any)
		if k, _ := props["kind"].(map[string]any); k["const"] == "source" {
			source = props
		}
	}
	if source == nil {
		t.Fatal("no kind: source alternative in the schema's base")
	}
	for name, re := range map[string]*regexp.Regexp{"commit": commitRe, "repo": repoRe} {
		p, _ := source[name].(map[string]any)["pattern"].(string)
		want := ecmaUnicodeEscape.ReplaceAllString(p, `\x{$1}`)
		if re.String() != want {
			t.Errorf("base/%s: decoder pattern %s, schema pattern %s", name, re, p)
		}
	}
}
