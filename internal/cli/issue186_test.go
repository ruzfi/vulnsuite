package cli

import (
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/ruzfi/vulnsuite/pkg/engine/enginetest"
)

// #186 item 2: two different state words made takeState return an error and
// no state, which stamp ignored: both words became selectors and the command
// failed with "vulnerable: no template found" (exit 1). Any state argument to
// stamp is a usage error.
func TestStampTwoStateWordsIsUsage186(t *testing.T) {
	for _, args := range [][]string{
		{"stamp", "vulnerable"},
		{"stamp", "vulnerable", "patched"},
		{"stamp", "grafana", "patched", "vulnerable"},
	} {
		code, out, errOut := run(t, enginetest.New(), append([]string{"-T", fixtures(t)}, args...)...)
		if code != ExitUsage || !strings.Contains(errOut, "stamp runs every declared state") {
			t.Errorf("%v: exit %d\n%s\n%s", args, code, out, errOut)
		}
	}
}

// #186 item 3: a selectors file saved with a UTF-8 BOM. The BOM stayed on
// line 1, so a leading comment was read as a selector, and a leading selector
// matched nothing.
func TestSelectorFileBOM186(t *testing.T) {
	for body, want := range map[string]string{
		"\xef\xbb\xbf# my regression set\r\ngrafana\r\n": "grafana",
		"\xef\xbb\xbfgrafana\n# note\n":                  "grafana",
	} {
		f := filepath.Join(t.TempDir(), "suite.txt")
		os.WriteFile(f, []byte(body), 0o644)
		lines, err := parseSelectorFile(f)
		if err != nil {
			t.Fatal(err)
		}
		if len(lines) != 1 || lines[0].text != want {
			t.Errorf("%q: lines = %+v", body, lines)
		}
	}
}
