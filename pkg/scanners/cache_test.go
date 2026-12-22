package scanners

import (
	"os"
	"path/filepath"
	"reflect"
	"strings"
	"testing"
	"time"
)

func TestLoadCachedReusesAndInvalidates(t *testing.T) {
	root := fakeCheckout(t).Root
	cacheDir := t.TempDir()
	want, err := Load(root)
	if err != nil {
		t.Fatal(err)
	}

	// First call builds the index and writes the cache.
	got, err := LoadCached(root, cacheDir)
	if err != nil {
		t.Fatal(err)
	}
	if !reflect.DeepEqual(got, want) {
		t.Fatalf("LoadCached = %+v, want %+v", got, want)
	}
	files, _ := filepath.Glob(filepath.Join(cacheDir, "nuclei-index-*.json"))
	if len(files) != 1 {
		t.Fatalf("cache files: %v", files)
	}

	// Second call is served from the cache: equal to Load, and without
	// parsing (a doctored cache entry shows through).
	if got, err = LoadCached(root, cacheDir); err != nil || !reflect.DeepEqual(got, want) {
		t.Fatalf("cached LoadCached = %+v, %v", got, err)
	}
	data, _ := os.ReadFile(files[0])
	doctored := strings.Replace(string(data), "Laravel .env", "from-cache", 1)
	if doctored == string(data) {
		t.Fatal("cache does not hold the template name")
	}
	os.WriteFile(files[0], []byte(doctored), 0o644)
	if got, _ = LoadCached(root, cacheDir); got.ByID["laravel-env"].Name != "from-cache" {
		t.Fatalf("cache not used: %+v", got.ByID["laravel-env"])
	}

	// Editing a template (size or mtime) invalidates it.
	p := filepath.Join(root, "http", "exposures", "laravel-env.yaml")
	os.WriteFile(p, []byte("id: laravel-env\ninfo:\n  name: Laravel env file\n  severity: high\n"), 0o644)
	if got, _ = LoadCached(root, cacheDir); got.ByID["laravel-env"].Name != "Laravel env file" {
		t.Fatalf("edit not picked up: %+v", got.ByID["laravel-env"])
	}
	later := time.Now().Add(time.Hour)
	os.WriteFile(p, []byte("id: laravel-env\ninfo:\n  name: Laravel env FILE\n  severity: high\n"), 0o644) // same size
	os.Chtimes(p, later, later)
	if got, _ = LoadCached(root, cacheDir); got.ByID["laravel-env"].Name != "Laravel env FILE" {
		t.Fatalf("same-size edit with a new mtime not picked up: %+v", got.ByID["laravel-env"])
	}

	// A new template and a removed one invalidate it.
	os.WriteFile(filepath.Join(root, "http", "new.yaml"), []byte("id: brand-new\ninfo:\n  classification:\n    cve-id: CVE-2024-0001\n"), 0o644)
	os.Remove(filepath.Join(root, "http", "misc", "combo.yaml"))
	got, _ = LoadCached(root, cacheDir)
	want, _ = Load(root)
	if !reflect.DeepEqual(got, want) || got.ByID["brand-new"] == nil || got.ByID["apache-combo"] != nil {
		t.Fatalf("add/remove not picked up: %+v", got)
	}

	// A corrupt cache is rebuilt, not an error.
	os.WriteFile(files[0], []byte("{not json"), 0o644)
	if got, err = LoadCached(root, cacheDir); err != nil || !reflect.DeepEqual(got, want) {
		t.Fatalf("corrupt cache: %+v, %v", got, err)
	}
}

// A cache directory that cannot be written leaves the index intact.
func TestLoadCachedUnwritableCacheDir(t *testing.T) {
	root := fakeCheckout(t).Root
	blocker := filepath.Join(t.TempDir(), "file")
	os.WriteFile(blocker, []byte("x"), 0o644)
	want, _ := Load(root)
	got, err := LoadCached(root, blocker)
	if err != nil || !reflect.DeepEqual(got, want) {
		t.Fatalf("%+v, %v", got, err)
	}
}

// ResolveDir accepts a symlink to the checkout, so Load, LoadNmap and the
// cache fingerprint must walk through it. WalkDir does not follow a symlink
// root, and the index used to come back empty with no error.
func TestSymlinkedCheckoutIsIndexed(t *testing.T) {
	real := fakeCheckout(t).Root
	os.WriteFile(filepath.Join(real, "http-vuln-x.nse"), []byte("-- nse"), 0o644)
	link := filepath.Join(t.TempDir(), "nuclei-templates")
	if err := os.Symlink(real, link); err != nil {
		t.Skipf("symlinks unavailable: %v", err)
	}
	if got := ResolveDir(link); got == "" {
		t.Fatal("ResolveDir rejected the symlinked checkout")
	}
	want, _ := Load(real)
	got, err := Load(link)
	if err != nil || got.Count != want.Count || got.Count == 0 {
		t.Fatalf("Load via symlink: %d templates, %v; want %d", got.Count, err, want.Count)
	}
	if got.Root != link {
		t.Errorf("Root = %q, want the path as given %q", got.Root, link)
	}
	if tpl := got.ByID["CVE-2021-41773"]; tpl == nil || tpl.Path != want.ByID["CVE-2021-41773"].Path {
		t.Errorf("relative path via symlink: %+v", tpl)
	}
	if nse, err := LoadNmap(link); err != nil || nse.ByID["http-vuln-x"] == nil {
		t.Errorf("LoadNmap via symlink: %+v, %v", nse, err)
	}
	fpLink, err1 := fingerprint(link)
	fpReal, err2 := fingerprint(real)
	if err1 != nil || err2 != nil || fpLink != fpReal {
		t.Errorf("fingerprint via symlink %q (%v) != direct %q (%v)", fpLink, err1, fpReal, err2)
	}
	if cached, err := LoadCached(link, t.TempDir()); err != nil || cached.Count != want.Count {
		t.Errorf("LoadCached via symlink: %v", err)
	}
}

// A template file that is a symlink is fingerprinted by the file it points
// to, which is what Load reads: editing that file rebuilds the index.
func TestLoadCachedSeesEditBehindSymlink(t *testing.T) {
	root, cacheDir := t.TempDir(), t.TempDir()
	real := filepath.Join(t.TempDir(), "one.yaml")
	if err := os.WriteFile(real, []byte("id: first-id\ninfo:\n  name: a\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	if err := os.Symlink(real, filepath.Join(root, "one.yaml")); err != nil {
		t.Skipf("symlinks unavailable: %v", err)
	}
	if idx, err := LoadCached(root, cacheDir); err != nil || idx.ByID["first-id"] == nil {
		t.Fatalf("LoadCached: %+v, %v", idx, err)
	}
	if err := os.WriteFile(real, []byte("id: second-id\ninfo:\n  name: b\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	later := time.Now().Add(time.Hour)
	if err := os.Chtimes(real, later, later); err != nil {
		t.Fatal(err)
	}
	if idx, err := LoadCached(root, cacheDir); err != nil || idx.ByID["second-id"] == nil || idx.ByID["first-id"] != nil {
		t.Fatalf("LoadCached after the edit: %+v, %v", idx, err)
	}
}
