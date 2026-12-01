package cli

import (
	"strings"
	"testing"
)

// #164 items 5 and 6: -host-port next to a -host-port-map entry for the
// primary port, and -network outside internal mode, were silently dropped.
// Both are usage errors (exit 2), caught before the engine is touched.
func TestRunSilentlyDroppedFlags164(t *testing.T) {
	root := lifecycleTemplates(t, nil, "foo")
	runArgs := func(extra ...string) []string {
		return append([]string{"-T", root, "run", "-t", "foo", "-detach", "-no-verify", "-ready-timeout", "1s", "-nuclei-templates", t.TempDir()}, extra...)
	}
	for _, tc := range []struct {
		name string
		args []string
		want string
	}{
		{"host-port and host-port-map on the primary", runArgs("-expose", "host", "-host-port", "39001", "-host-port-map", "8080=39002"),
			"-host-port 39001 and -host-port-map 8080=39002 both pin foo's primary port 8080"},
		{"network with host", runArgs("-expose", "host", "-network", "other-net"), "-network is used only by -expose internal (the mode is host)"},
		{"network with macvlan", runArgs("-expose", "macvlan", "-parent", "eth0", "-network", "other-net"), "-network is used only by -expose internal (the mode is macvlan)"},
		{"stamp network with host", []string{"-T", root, "stamp", "-dry-run", "-expose", "host", "-network", "other-net", "-t", "foo"}, "-network is used only by -expose internal (the mode is host)"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			fe := lifecycleFake(t)
			code, out, errOut := run(t, fe, tc.args...)
			if code != ExitUsage || !strings.Contains(errOut, tc.want) {
				t.Fatalf("exit %d, want %d with %q\nstdout: %s\nstderr: %s", code, ExitUsage, tc.want, out, errOut)
			}
			if len(fe.Containers) != 0 || len(fe.Builds) != 0 || len(fe.Pulls) != 0 {
				t.Fatalf("a usage error must not touch the engine: containers=%d builds=%d pulls=%v", len(fe.Containers), len(fe.Builds), fe.Pulls)
			}
		})
	}

	// -network in internal mode is still accepted.
	fe := lifecycleFake(t)
	if code, out, errOut := run(t, fe, runArgs("-network", "other-net")...); code != ExitOK {
		t.Fatalf("internal mode with -network: %d\n%s\n%s", code, out, errOut)
	}
}
