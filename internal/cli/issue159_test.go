package cli

import (
	"encoding/json"
	"strings"
	"testing"

	"github.com/ruzfi/vulnsuite/pkg/engine"
	"github.com/ruzfi/vulnsuite/pkg/engine/enginetest"
	"github.com/ruzfi/vulnsuite/pkg/runner"
)

// #159 bug 1: stop -prune-net on a network that does not exist (a typo in
// -network, say) reports nothing removed and warns, in text and -json.
func TestStopPruneMissingNetwork(t *testing.T) {
	fe := enginetest.New()
	code, out, errOut := run(t, fe, "stop", "-prune-net", "-network", "vulnsute-net")
	if code != ExitOK || strings.Contains(out, "removed network") || !strings.Contains(errOut, "network vulnsute-net does not exist") {
		t.Fatalf("stop -prune-net, missing network: %d\nstdout: %s\nstderr: %s", code, out, errOut)
	}
	code, out, errOut = run(t, fe, "-json", "stop", "-prune-net", "-network", "vulnsute-net")
	var res struct {
		NetworkRemoved *bool `json:"network_removed"`
	}
	if code != ExitOK || json.Unmarshal([]byte(out), &res) != nil || res.NetworkRemoved == nil || *res.NetworkRemoved ||
		!strings.Contains(errOut, "does not exist") {
		t.Fatalf("-json stop -prune-net, missing network: %d\nstdout: %s\nstderr: %s", code, out, errOut)
	}
	// A managed network that is there is still removed and reported.
	fe.Networks[runner.DefaultNetwork] = engine.NetworkSpec{Name: runner.DefaultNetwork,
		Labels: map[string]string{engine.LabelManaged: "true"}}
	code, out, errOut = run(t, fe, "-json", "stop", "-prune-net")
	if code != ExitOK || json.Unmarshal([]byte(out), &res) != nil || res.NetworkRemoved == nil || !*res.NetworkRemoved {
		t.Fatalf("-json stop -prune-net, managed network: %d\nstdout: %s\nstderr: %s", code, out, errOut)
	}
	if _, ok := fe.Networks[runner.DefaultNetwork]; ok {
		t.Fatal("the managed network was not removed")
	}
}

// #159 bug 2: images -json and images -rm -json print valid JSON on stdout
// when the engine is unreachable (and fail).
func TestImagesJSONOnUnreachableEngine(t *testing.T) {
	t.Setenv("DOCKER_TLS_VERIFY", "")
	host := closedPort(t)
	for _, tc := range []struct {
		args []string
		want func(any) bool
	}{
		{[]string{"images"}, func(v any) bool { l, ok := v.([]any); return ok && len(l) == 0 }},
		{[]string{"images", "-rm"}, func(v any) bool {
			m, ok := v.(map[string]any)
			r, rok := m["removed"].([]any)
			f, fok := m["failed"].([]any)
			return ok && rok && fok && len(r) == 0 && len(f) == 0
		}},
	} {
		args := append([]string{"-json", "-engine", "api", "-docker-host", host}, tc.args...)
		code, out, errOut := runReal(t, args...)
		var v any
		if code != ExitFail || json.Unmarshal([]byte(out), &v) != nil || !tc.want(v) {
			t.Errorf("%v -json, engine unreachable: %d\nstdout: %s\nstderr: %s", tc.args, code, out, errOut)
		}
	}
}

// #159 bug 3: a bad $VULNSUITE_ENGINE does not break -version, help or the
// commands that need no engine; it is refused only when an engine is used.
// The -engine flag stays strict (TestUnknownEngineIsUsageError).
func TestBadEngineEnvOnlyWhenUsed(t *testing.T) {
	root := fixtures(t)
	t.Setenv("VULNSUITE_ENGINE", "Docker")
	for _, args := range [][]string{
		{"-version"},
		{"-json", "-version"},
		{"version"},
		{"help"},
		{"help", "ps"},
		{"-T", root, "list"},
		{"-T", root, "info", "redis-unauthenticated-access"},
	} {
		if code, _, errOut := runReal(t, args...); code != ExitOK {
			t.Errorf("VULNSUITE_ENGINE=Docker %v: %d %s", args, code, errOut)
		}
	}
	for _, args := range [][]string{{"ps"}, {"-json", "ps"}, {"images"}} {
		code, out, errOut := runReal(t, args...)
		if code != ExitUsage || !strings.Contains(errOut, `unknown engine "Docker" from $VULNSUITE_ENGINE`) {
			t.Errorf("VULNSUITE_ENGINE=Docker %v: %d\nstdout: %s\nstderr: %s", args, code, out, errOut)
		}
	}
}

// #159: -version takes no arguments.
func TestVersionFlagRejectsArgs(t *testing.T) {
	code, out, errOut := run(t, nil, "-version", "extra")
	if code != ExitUsage || out != "" || !strings.Contains(errOut, "-version takes no arguments") {
		t.Fatalf("-version extra: %d\nstdout: %s\nstderr: %s", code, out, errOut)
	}
}
