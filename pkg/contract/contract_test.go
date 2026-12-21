package contract

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
)

const minimal = `apiVersion: vulnsuite/v1
kind: Target
metadata:
  id: demo-target
  summary: demo
  vuln_refs: [CVE-2021-41773, VS-DEMO-1, GHSA-abcd-1234]
  severity: high
base:
  kind: image
  image: httpd:2.4.49
  digest: sha256:0000000000000000000000000000000000000000000000000000000000000000
service:
  ports: [ { container: 80, protocol: http } ]
  command: "httpd-foreground"
  healthcheck: { http: { path: /, status: 200 }, timeout: 60s }
states:
  vulnerable:
    verify:
      - http: { raw_path: "/a/..%2e/etc/passwd", status: 200, body_matches: "root:" }
  patched:
    image: httpd:2.4.51
    verify:
      - http: { raw_path: "/a/..%2e/etc/passwd", status_in: [403, 404] }
`

func TestParseMinimal(t *testing.T) {
	c, err := Parse([]byte(minimal))
	if err != nil {
		t.Fatal(err)
	}
	if c.ID() != "demo-target" || c.Base.Kind != BaseImage || !c.HasPatched() {
		t.Fatalf("unexpected contract %+v", c)
	}
	if got := c.Service.Command; len(got) != 1 || got[0] != "httpd-foreground" {
		t.Fatalf("string command not accepted: %v", got)
	}
	if c.Base.ImageRef() != "httpd:2.4.49@sha256:"+strings.Repeat("0", 64) {
		t.Fatalf("pinned ref: %s", c.Base.ImageRef())
	}
	if c.BuildKind("vulnerable") != BuildKindImage || c.BuildKind("patched") != BuildKindImage {
		t.Fatal("pure image states must not need a build")
	}
	if c.States["patched"].EffectiveImage(c.Base) != "httpd:2.4.51" {
		t.Fatal("per-state image override must win")
	}
	if c.ImageRef("vulnerable") != c.Base.ImageRef() {
		t.Fatal("image kind runs the base ref")
	}
	if ContainerName("a/b", "patched") != "vulnsuite-a-b-patched" {
		t.Fatal(ContainerName("a/b", "patched"))
	}
	id, st, ok := ParseContainerName("vulnsuite-demo-target-vulnerable")
	if !ok || id != "demo-target" || st != "vulnerable" {
		t.Fatalf("parse name: %q %q %v", id, st, ok)
	}
}

func TestFidelity(t *testing.T) {
	c, _ := Parse([]byte(minimal))
	if c.Fidelity() != FidelityReal || c.IsSimulated() {
		t.Fatal("default fidelity must be real")
	}
	doc := strings.Replace(minimal, "severity: high", "severity: high\n  fidelity: simulated", 1)
	c, err := Parse([]byte(doc))
	if err != nil || !c.IsSimulated() {
		t.Fatalf("simulated: %v", err)
	}
	if _, err := Parse([]byte(strings.Replace(minimal, "severity: high", "severity: high\n  fidelity: fake", 1))); err == nil {
		t.Fatal("bad fidelity must reject")
	}
}

func TestHostPublishPorts(t *testing.T) {
	doc := strings.Replace(minimal,
		"ports: [ { container: 80, protocol: http } ]",
		"ports:\n    - { container: 9999, protocol: http }\n    - { container: 8091, protocol: http, publish: true }\n    - { container: 1234 }",
		1)
	c, err := Parse([]byte(doc))
	if err != nil {
		t.Fatal(err)
	}
	// The primary (first HTTP port) is always published and comes first; a
	// secondary port joins only with publish: true; an unmarked port stays
	// internal.
	pub := c.Service.HostPublishPorts()
	if len(pub) != 2 || pub[0].Container != 9999 || pub[1].Container != 8091 {
		t.Fatalf("published ports: %+v", pub)
	}
	if c.Service.PrimaryPort().Container != 9999 {
		t.Fatalf("primary: %+v", c.Service.PrimaryPort())
	}
}

func TestParseRejects(t *testing.T) {
	cases := map[string]string{
		"unknown field":   strings.Replace(minimal, "summary: demo", "summary: demo\n  bogus: 1", 1),
		"bad id":          strings.Replace(minimal, "id: demo-target", "id: Demo_Target", 1),
		"bad vuln ref":    strings.Replace(minimal, "VS-DEMO-1", "demo1", 1),
		"bad apiVersion":  strings.Replace(minimal, "vulnsuite/v1", "vulnsuite/v9", 1),
		"bad digest":      strings.Replace(minimal, "sha256:0000", "sha256:zz00", 1),
		"no ports":        strings.Replace(minimal, "ports: [ { container: 80, protocol: http } ]", "ports: []", 1),
		"two probe kinds": strings.Replace(minimal, "- http: { raw_path: \"/a/..%2e/etc/passwd\", status: 200, body_matches: \"root:\" }", "- { http: { path: / }, tcp: { port: 80 } }", 1),
		"unknown state":   strings.Replace(minimal, "  patched:", "  fixed:", 1),
		"image+context":   strings.Replace(minimal, "  image: httpd:2.4.49", "  image: httpd:2.4.49\n  context: src", 1),
		"duplicate port":  strings.Replace(minimal, "ports: [ { container: 80, protocol: http } ]", "ports: [ { container: 80, protocol: http }, { container: 80 } ]", 1),
	}
	for name, doc := range cases {
		if _, err := Parse([]byte(doc)); err == nil {
			t.Errorf("%s: expected an error", name)
		}
	}
}

func TestContentHash(t *testing.T) {
	dir := t.TempDir()
	os.MkdirAll(filepath.Join(dir, "files"), 0o755)
	os.WriteFile(filepath.Join(dir, "files", "v.conf"), []byte("vuln"), 0o644)
	os.WriteFile(filepath.Join(dir, "files", "p.conf"), []byte("fixed"), 0o644)
	doc := `apiVersion: vulnsuite/v1
kind: Target
metadata: { id: hash-demo, summary: x }
base: { kind: image, image: nginx:1 }
service: { ports: [ { container: 80, protocol: http } ] }
states:
  vulnerable:
    overlay: [ { src: files/v.conf, dest: /etc/x.conf } ]
  patched:
    overlay: [ { src: files/p.conf, dest: /etc/x.conf } ]
`
	c, err := Parse([]byte(doc))
	if err != nil {
		t.Fatal(err)
	}
	c.Folder = dir
	h1, h2 := c.ContentHash("vulnerable"), c.ContentHash("patched")
	if len(h1) != 12 || h1 == h2 {
		t.Fatalf("overlay content must change the hash: %s %s", h1, h2)
	}
	if c.ContentHash("vulnerable") != h1 {
		t.Fatal("hash must be stable")
	}
	if !strings.HasPrefix(c.ImageTag("vulnerable"), ImageRepoPrefix+"/hash-demo:vulnerable-") {
		t.Fatal(c.ImageTag("vulnerable"))
	}
	// same dest, same content -> same hash
	os.WriteFile(filepath.Join(dir, "files", "p.conf"), []byte("vuln"), 0o644)
	if c.ContentHash("vulnerable") != c.ContentHash("patched") {
		t.Fatal("identical overlay content must hash identically")
	}
	if c.BuildKind("vulnerable") != BuildKindOverlay {
		t.Fatal("overlay kind expected")
	}
}

func TestRequires(t *testing.T) {
	c, _ := Parse([]byte(minimal))
	if !c.Requires.Empty() || !c.Requires.EmulationAllowed() {
		t.Fatal("default requires empty, emulation allowed")
	}
	doc := strings.Replace(minimal, "service:", "requires:\n  host_os: [linux]\n  arch: [amd64]\n  kvm: true\n  emulation: false\nservice:", 1)
	c, err := Parse([]byte(doc))
	if err != nil {
		t.Fatal(err)
	}
	if c.Requires.Empty() || !c.Requires.KVM || c.Requires.EmulationAllowed() || c.Requires.Arch[0] != "amd64" {
		t.Fatalf("requires: %+v", c.Requires)
	}
	if _, err := Parse([]byte(strings.Replace(minimal, "service:", "requires:\n  arch: [sparc]\nservice:", 1))); err == nil {
		t.Fatal("bad arch must reject")
	}
	if _, err := Parse([]byte(strings.Replace(minimal, "service:", "requires:\n  host_os: [macos]\nservice:", 1))); err == nil {
		t.Fatal("bad host_os must reject")
	}
}

func TestClassAndDisclosed(t *testing.T) {
	// valid class + disclosed parse and expose derivation helpers.
	src := strings.Replace(minimal, "  severity: high\n",
		"  severity: high\n  class: [vuln, exposure]\n  disclosed: \"2021-10-05\"\n", 1)
	c, err := Parse([]byte(src))
	if err != nil {
		t.Fatal(err)
	}
	if !c.HasClass("vuln") || !c.HasClass("exposure") || c.HasClass("misconfig") {
		t.Fatalf("classes = %v", c.Classes())
	}
	// minimal carries CVE-2021-41773 in vuln_refs.
	if !c.IsCVETracked() || len(c.CVEs()) != 1 || c.CVEs()[0] != "CVE-2021-41773" {
		t.Fatalf("CVEs = %v", c.CVEs())
	}
	// HasRef matches any vuln_refs entry, case-insensitively, across forms.
	if !c.HasRef("CVE-2021-41773") || !c.HasRef("cve-2021-41773") || !c.HasRef("vs-demo-1") || !c.HasRef("GHSA-abcd-1234") {
		t.Fatalf("HasRef missed a ref: %v", c.Metadata.VulnRefs)
	}
	if c.HasRef("CVE-2000-0000") {
		t.Fatal("HasRef matched a ref not present")
	}
	// IsVulnRef recognises ref-shaped tokens (any case) and rejects others.
	for _, ok := range []string{"CVE-2021-41773", "cve-2021-41773", "GHSA-abcd-1234", "GO-2024-1234", "VS-REDIS-NOAUTH"} {
		if !IsVulnRef(ok) {
			t.Fatalf("IsVulnRef(%q) = false", ok)
		}
	}
	// Non-ref-shaped: no PREFIX-ID form (no dash, single-letter prefix, or a
	// digit prefix). The PREFIX-ID shape is deliberately loose (it mirrors
	// vuln_refs), but the selector fallback only reaches it after folder/id
	// resolution, so a hyphenated id/category is resolved before ref matching.
	for _, no := range []string{"grafana", "", "nodash", "x-1", "123-456"} {
		if IsVulnRef(no) {
			t.Fatalf("IsVulnRef(%q) = true", no)
		}
	}
	if c.Year() != "2021" || c.DisclosedDate() != "2021-10-05" {
		t.Fatalf("year=%q disclosed=%q", c.Year(), c.DisclosedDate())
	}

	// With no disclosed date, Year/DisclosedDate fall back to the CVE-id year.
	noDate := strings.Replace(minimal, "  severity: high\n", "  severity: high\n  class: [vuln]\n", 1)
	c2, err := Parse([]byte(noDate))
	if err != nil {
		t.Fatal(err)
	}
	if c2.Year() != "2021" || c2.DisclosedDate() != "2021-01-01" {
		t.Fatalf("fallback year=%q disclosed=%q", c2.Year(), c2.DisclosedDate())
	}

	// rejections
	if _, err := Parse([]byte(strings.Replace(minimal, "  severity: high\n", "  severity: high\n  class: [bogus]\n", 1))); err == nil {
		t.Fatal("unknown class must reject")
	}
	if _, err := Parse([]byte(strings.Replace(minimal, "  severity: high\n", "  severity: high\n  class: [vuln, vuln]\n", 1))); err == nil {
		t.Fatal("duplicate class must reject")
	}
	if _, err := Parse([]byte(strings.Replace(minimal, "  severity: high\n", "  severity: high\n  disclosed: \"10-05-2021\"\n", 1))); err == nil {
		t.Fatal("bad disclosed date must reject")
	}
}

func TestDurations(t *testing.T) {
	for in, want := range map[string]string{"60s": "1m0s", "5m": "5m0s", "1h": "1h0m0s", "": "1m0s"} {
		d, err := ParseDuration(in, 60e9)
		if err != nil || d.String() != want {
			t.Errorf("%q -> %v %v", in, d, err)
		}
	}
	if _, err := ParseDuration("10 seconds", 0); err == nil {
		t.Fatal("expected error")
	}
}

// Issue #93 item 7: with several invalid states (or state sidecar overrides),
// Parse reports the same error every time: names first, then the states in
// canonical order, sidecar overrides by name. It used to range over the maps.
func TestParseErrorsAreDeterministic(t *testing.T) {
	badDigest := "    digest: sha256:zz\n"
	cases := map[string]struct{ doc, want string }{
		"two invalid states": {
			strings.Replace(withVulnerable(minimal, badDigest), "    image: httpd:2.4.51\n", "    image: httpd:2.4.51\n"+badDigest, 1),
			"states/vulnerable/digest",
		},
		"unknown and invalid state": {
			withVulnerable(minimal, badDigest) + "  fixed: {}\n",
			"states/fixed: unknown state",
		},
		"two invalid sidecar overrides": {
			withVulnerable(strings.Replace(minimal, "  command: \"httpd-foreground\"\n",
				"  command: \"httpd-foreground\"\n  sidecars: [ { name: a, image: x }, { name: b, image: y } ]\n", 1),
				"    sidecars: { b: { image: \"\" }, a: { image: \"\" } }\n"),
			"states/vulnerable/sidecars/a/image",
		},
	}
	for name, tc := range cases {
		for i := 0; i < 50; i++ {
			_, err := Parse([]byte(tc.doc))
			if err == nil || !strings.Contains(err.Error(), tc.want) {
				t.Fatalf("%s (run %d): want an error containing %q, got %v", name, i, tc.want, err)
			}
		}
	}
}

// A command's program may not be empty, in either form; an empty argument
// after it is an ordinary argument.
func TestCommandProgramNotEmpty(t *testing.T) {
	for cmd, ok := range map[string]bool{
		`command: ""`:               false,
		`command: [""]`:             false,
		`command: ["", "-c"]`:       false,
		`command: []`:               true,
		`command: ["sh", "-c", ""]`: true,
	} {
		for _, doc := range []string{
			strings.Replace(minimal, `command: "httpd-foreground"`, cmd, 1),
			strings.Replace(minimal, "    image: httpd:2.4.51\n", "    image: httpd:2.4.51\n    "+cmd+"\n", 1),
		} {
			if _, err := Parse([]byte(doc)); (err == nil) != ok {
				t.Errorf("%s: err = %v, want ok = %v", cmd, err, ok)
			}
		}
	}
}
