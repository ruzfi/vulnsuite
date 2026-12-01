package contract

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
)

// FuzzParse checks that no input makes Parse or DecodeYAML (the loader's
// peek) panic, as empty YAML tags once did in goccy's decoder (#145), and
// that the decoder and schemas/contract.schema.json agree on every input
// (#152): the schema may reject only what the decoder rejects, and the
// decoder may reject what the schema accepts only by a decoderOnly rule. The
// seed corpus is every contract in testdata plus the issues' reproducers.
// Run it with: go test ./pkg/contract -run '^$' -fuzz FuzzParse -fuzztime 60s
func FuzzParse(f *testing.F) {
	schema := loadSchema(f)
	files, _ := filepath.Glob(filepath.Join("testdata", "*", "*.yaml"))
	for _, p := range files {
		data, err := os.ReadFile(p)
		if err != nil {
			f.Fatal(err)
		}
		f.Add(data)
	}
	for _, s := range []string{
		"metadata: {vuln_refs: !x}\n",
		"service: {ports: !!seq}\n",
		"metadata: {class: !!null}\n",
		"metadata:\n  vuln_refs: !x\n  summary: y\n",
		"metadata:\n  class: !!seq\n  summary: y\n",
		"a0: &m0 {k: v}\na1: &m1 {<<: [*m0, *m0, *m0, *m0]}\na2: {<<: [*m1, *m1, *m1, *m1]}\n",
		"states:\n  vulnerable:\n    verify:\n      - net: { port: 80, steps: [ { send: x, read: 1000000000000000 } ] }\n",
		"service:\n  healthcheck: { timeout: 99999999999999999999h }\n",
		// #152
		"metadata: {summary: !!str 123}\n",
		"service: {ports: [{container: !!str 80}]}\n",
		"r: &r {path: /, status: 200}\nstates: {vulnerable: {verify: [{http: {<<: *r, status: 404}}]}}\n",
		"r: &r {path: /, status: 200}\nstates: {vulnerable: {verify: [{http: {status: 404, <<: *r}}]}}\n",
		"metadata: {variant: x}\n",
		"base: {kind: image}\nstates: {vulnerable: {overlay: [{src: a, dest: b}]}}\n",
		"requires: {probe: {run: x, reason: y, timeout: 0s}}\n",
		// #158
		"service: {environment: {\"A=B\": x, \"\": y}}\n",
		"service: {environment: {1.0: x, 1: y}}\n",
		"states: {vulnerable: {environment: {~: x}}}\n",
		"base: {kind: image, image: \"nginx@sha256:abc\"}\n",
		// GHSA-2hj7-8hjf-gvp6
		"base: {kind: source, repo: https://example.com/r.git, commit: --pathspec-from-file=/etc/passwd}\n",
		"base: {kind: source, repo: https://example.com/r.git, commit: \"HEAD~1\"}\n",
		"base: {kind: source, repo: https://example.com/r.git, commit: release/v1.2}\n",
		"base: {kind: source, repo: --upload-pack=id, commit: main}\n",
	} {
		f.Add([]byte(s))
	}
	f.Fuzz(func(t *testing.T, data []byte) {
		c, err := Parse(data)
		if err == nil && c == nil {
			t.Fatal("Parse returned neither a contract nor an error")
		}
		var peek struct {
			Metadata struct {
				ID       string   `yaml:"id"`
				VulnRefs []string `yaml:"vuln_refs"`
				Group    string   `yaml:"group"`
				Variant  string   `yaml:"variant"`
				Primary  bool     `yaml:"primary"`
			} `yaml:"metadata"`
		}
		_ = DecodeYAML(data, &peek)
		// A contract that parses never hands git a source repo or commit it
		// could read as an option.
		if err == nil && c.Base.Kind == BaseSource {
			if strings.HasPrefix(c.Base.Repo, "-") || strings.HasPrefix(c.Base.Commit, "-") {
				t.Fatalf("source base accepted with an option-like value: repo %q, commit %q", c.Base.Repo, c.Base.Commit)
			}
			if !commitRe.MatchString(c.Base.Commit) {
				t.Fatalf("source base accepted with commit %q", c.Base.Commit)
			}
		}
		if d := disagreement(schema, data); d != "" {
			t.Fatal(d)
		}
	})
}
