package scanners

import (
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/ruzfi/vulnsuite/pkg/contract"
)

func fakeCheckout(t *testing.T) *Index {
	t.Helper()
	root := t.TempDir()
	write := func(rel, body string) {
		p := filepath.Join(root, filepath.FromSlash(rel))
		os.MkdirAll(filepath.Dir(p), 0o755)
		os.WriteFile(p, []byte(body), 0o644)
	}
	write("http/cves/2021/CVE-2021-41773.yaml", "id: CVE-2021-41773\ninfo:\n  name: Apache traversal\n  severity: high\n  tags: cve,cve2021,apache\n  classification:\n    cve-id: CVE-2021-41773\n")
	write("http/exposures/laravel-env.yaml", "id: laravel-env\ninfo:\n  name: Laravel .env\n  severity: high\n")
	write("http/misc/combo.yaml", "id: apache-combo\ninfo:\n  name: combo\n  classification:\n    cve-id:\n      - CVE-2021-41773\n      - CVE-2021-42013\n")
	write("README.md", "CVE-2000-0001 in prose does not count")
	write(".hidden/skip.yaml", "id: hidden\n")
	idx, err := Load(root)
	if err != nil {
		t.Fatal(err)
	}
	return idx
}

func TestIndexAndRefs(t *testing.T) {
	idx := fakeCheckout(t)
	if idx.Count != 3 || len(idx.ByCVE["CVE-2021-41773"]) != 2 || idx.ByCVE["CVE-2021-42013"][0].ID != "apache-combo" {
		t.Fatalf("%+v", idx)
	}
	if idx.ByID["laravel-env"].Path != "http/exposures/laravel-env.yaml" {
		t.Fatal(idx.ByID["laravel-env"])
	}
	if r := ParseRef("nuclei:x"); r.Scanner != "nuclei" || r.ID != "x" {
		t.Fatal(r)
	}
	if r := ParseRef("CVE-2021-41773"); r.Scanner != "nuclei" || r.ID != "CVE-2021-41773" {
		t.Fatal("bare id defaults to nuclei")
	}
	if r := ParseRef("Mercury:ATB-1"); r.Scanner != "mercury" {
		t.Fatal(r)
	}
}

func contractWith(detection string, detectedBy, refs []string) *contract.Contract {
	return &contract.Contract{Metadata: contract.Metadata{ID: "t", Detection: detection, DetectedBy: detectedBy, VulnRefs: refs}, SourcePath: "/x/t/contract.yaml"}
}

func TestMatch(t *testing.T) {
	idx := fakeCheckout(t)
	// declared + verified, resolved to a file
	r := Match(contractWith("scanner", []string{"nuclei:laravel-env"}, nil), idx)
	if len(r.Declared) != 1 || !r.Declared[0].Verified || r.Declared[0].Template == nil || r.Declared[0].Missing {
		t.Fatalf("%+v", r)
	}
	if lines := strings.Join(r.Lines(contractWith("scanner", nil, nil)), "\n"); !strings.Contains(lines, "verified") || strings.Contains(lines, "not yet verified") {
		t.Fatal(lines)
	}
	// declared but unknown id, plus a CVE suggestion
	r = Match(contractWith("", []string{"nuclei:nope"}, []string{"CVE-2021-41773"}), idx)
	if !r.Declared[0].Missing || len(r.Suggested) != 2 {
		t.Fatalf("%+v", r)
	}
	lines := strings.Join(r.Lines(contractWith("", nil, nil)), "\n")
	for _, want := range []string{"not found in the local", "not yet verified", "also matching", "nuclei:apache-combo"} {
		if !strings.Contains(lines, want) {
			t.Fatalf("missing %q in\n%s", want, lines)
		}
	}
	// nothing declared, CVE has templates -> suggest
	r = Match(contractWith("", nil, []string{"cve-2021-42013"}), idx)
	if len(r.Suggested) != 1 || r.Covered() {
		t.Fatalf("%+v", r)
	}
	if !strings.Contains(strings.Join(r.Lines(contractWith("", nil, nil)), "\n"), "add it to detected_by") {
		t.Fatal("expected the add-it hint")
	}
	// custom-only
	lines = strings.Join(Match(contractWith("custom-only", nil, nil), idx).Lines(contractWith("custom-only", nil, nil)), "\n")
	if !strings.Contains(lines, "custom-only") || !strings.Contains(lines, UpstreamURL) {
		t.Fatal(lines)
	}
	// a real gap: CVE, nothing anywhere
	c := contractWith("", nil, []string{"CVE-2018-15473"})
	lines = strings.Join(Match(c, idx).Lines(c), "\n")
	if !strings.Contains(lines, "detection gap") || !strings.Contains(lines, "has none for CVE-2018-15473") || !strings.Contains(lines, "t/contract.yaml") {
		t.Fatal(lines)
	}
	// no checkout at all
	lines = strings.Join(Match(c, nil).Lines(c), "\n")
	if !strings.Contains(lines, "-nuclei-templates DIR") {
		t.Fatal(lines)
	}
}

func TestResolveDir(t *testing.T) {
	dir := t.TempDir()
	if ResolveDir(dir) != dir {
		t.Fatal("explicit dir")
	}
	t.Setenv(Env, dir)
	if ResolveDir("") != dir {
		t.Fatal("env dir")
	}
	t.Setenv(Env, filepath.Join(dir, "missing"))
	t.Setenv("HOME", dir)
	t.Setenv("USERPROFILE", dir)
	if ResolveDir("") != "" {
		t.Fatal("expected none")
	}
}

func TestParseRefScannersAndKnown(t *testing.T) {
	cases := []struct {
		in      string
		scanner string
		id      string
		known   bool
	}{
		{"nuclei:CVE-2021-41773", "nuclei", "CVE-2021-41773", true},
		{"nmap:http-aspnet-debug", "nmap", "http-aspnet-debug", true},
		{"laravel-env", "nuclei", "laravel-env", true}, // bare id defaults to nuclei
		{"NMAP:Foo", "nmap", "Foo", true},              // scanner lowercased
		{"bogus:x", "bogus", "x", false},
		{"nuclei: CVE-2021-41773", "nuclei", "CVE-2021-41773", true}, // space after the colon (#145)
		{" nuclei :CVE-2021-41773 ", "nuclei", "CVE-2021-41773", true},
	}
	for _, c := range cases {
		r := ParseRef(c.in)
		if r.Scanner != c.scanner || r.ID != c.id {
			t.Errorf("ParseRef(%q) = %+v, want %s:%s", c.in, r, c.scanner, c.id)
		}
		if r.Known() != c.known {
			t.Errorf("ParseRef(%q).Known() = %v, want %v", c.in, r.Known(), c.known)
		}
	}
}

// A ref written with space around the colon matches its template and is not
// suggested again as undeclared (#145).
func TestSpacedRefMatches(t *testing.T) {
	idx := fakeCheckout(t)
	r := Match(contractWith("", []string{"nuclei: apache-combo"}, []string{"CVE-2021-42013"}), idx)
	if len(r.Suggested) != 0 {
		t.Errorf("spaced ref still suggested: %+v", r.Suggested)
	}
}

// Suggestions are keyed by (scanner, id): an nmap ref that shares a nuclei
// template's id does not suppress that template's suggestion, while the same
// nuclei ref does.
func TestSuggestionsKeyedByScanner(t *testing.T) {
	idx := fakeCheckout(t)
	r := Match(contractWith("", []string{"nmap:apache-combo"}, []string{"CVE-2021-42013"}), idx)
	if len(r.Suggested) != 1 || r.Suggested[0].ID != "apache-combo" {
		t.Fatalf("nmap:apache-combo hid the nuclei suggestion: %+v", r.Suggested)
	}
	r = Match(contractWith("", []string{"nuclei:apache-combo"}, []string{"CVE-2021-42013"}), idx)
	if len(r.Suggested) != 0 {
		t.Fatalf("a declared nuclei template is still suggested: %+v", r.Suggested)
	}
	r = Match(contractWith("", []string{"apache-combo"}, []string{"CVE-2021-42013"}), idx)
	if len(r.Suggested) != 0 {
		t.Fatalf("a bare id is a nuclei ref: %+v", r.Suggested)
	}
}

// A template id declared by two files is indexed and counted once.
func TestDuplicateIDsCountedOnce(t *testing.T) {
	root := t.TempDir()
	for _, rel := range []string{"a/dup.yaml", "b/dup.yaml"} {
		p := filepath.Join(root, filepath.FromSlash(rel))
		if err := os.MkdirAll(filepath.Dir(p), 0o755); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(p, []byte("id: dup-id\ninfo:\n  classification:\n    cve-id: CVE-2021-44228\n"), 0o644); err != nil {
			t.Fatal(err)
		}
	}
	idx, err := Load(root)
	if err != nil {
		t.Fatal(err)
	}
	if idx.Count != 1 || len(idx.ByID) != 1 || len(idx.ByCVE["CVE-2021-44228"]) != 1 || idx.ByID["dup-id"].Path != "a/dup.yaml" {
		t.Fatalf("count=%d byID=%d byCVE=%d first=%s", idx.Count, len(idx.ByID), len(idx.ByCVE["CVE-2021-44228"]), idx.ByID["dup-id"].Path)
	}
	nroot := t.TempDir()
	for _, rel := range []string{"x/http-title.nse", "y/http-title.nse"} {
		p := filepath.Join(nroot, filepath.FromSlash(rel))
		_ = os.MkdirAll(filepath.Dir(p), 0o755)
		_ = os.WriteFile(p, []byte("--"), 0o644)
	}
	nidx, err := LoadNmap(nroot)
	if err != nil || nidx.Count != 1 {
		t.Fatalf("nmap count %d, %v", nidx.Count, err)
	}
}
