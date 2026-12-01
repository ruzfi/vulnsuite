package cli

import (
	"encoding/json"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/ruzfi/vulnsuite/pkg/engine/enginetest"
)

// #166 item 1: build -json (bare and -summary) and list -json -runnable
// print a document on stdout when the engine is unreachable, with the load
// failures and the jobs that were never attempted.
func TestBuildJSONOnUnreachableEngine(t *testing.T) {
	t.Setenv("DOCKER_TLS_VERIFY", "")
	t.Setenv("HOME", t.TempDir())
	root, _ := brokenFixtures(t)
	host := closedPort(t)
	eng := []string{"-json", "-engine", "api", "-docker-host", host, "-T", root}

	code, out, errOut := runReal(t, append(eng, "build", "-all", "-summary")...)
	var sum buildSummary
	if code != ExitFail || json.Unmarshal([]byte(out), &sum) != nil {
		t.Fatalf("build -all -summary, engine unreachable: %d\nstdout: %s\nstderr: %s", code, out, errOut)
	}
	if len(sum.Failed) != 2 || len(sum.Built) != 0 || len(sum.Skipped) == 0 {
		t.Fatalf("summary: %+v", sum)
	}
	for _, s := range sum.Skipped {
		if s.Reason != reasonAborted || s.State == "" {
			t.Fatalf("skipped entry %+v, want aborted jobs", s)
		}
	}

	code, out, errOut = runReal(t, append(eng, "build", "-t", "apache", "-state", "vulnerable")...)
	var res []buildResult
	if code != ExitFail || json.Unmarshal([]byte(out), &res) != nil || len(res) != 1 ||
		res[0].State != "vulnerable" || res[0].Error == "" {
		t.Fatalf("build -json, engine unreachable: %d\nstdout: %s\nstderr: %s", code, out, errOut)
	}

	code, out, errOut = runReal(t, append(eng, "list", "-runnable")...)
	var rows []any
	if code != ExitFail || json.Unmarshal([]byte(out), &rows) != nil || len(rows) != 0 {
		t.Fatalf("list -json -runnable, engine unreachable: %d\nstdout: %s\nstderr: %s", code, out, errOut)
	}

	// A usage error prints nothing on stdout.
	code, out, _ = runReal(t, append(eng, "build", "-all", "-push")...)
	if code != ExitUsage || out != "" {
		t.Fatalf("build -push without -registry: %d %q", code, out)
	}
}

// #166 item 1: nothing to build prints [] with bare -json too.
func TestBuildJSONNothingToBuild(t *testing.T) {
	code, out, errOut := run(t, enginetest.New(), "-json", "-T", fixtures(t), "build", "patched", "-t", "multiport-console-demo")
	var res []buildResult
	if code != ExitFail || json.Unmarshal([]byte(out), &res) != nil || len(res) != 0 || !strings.Contains(errOut, "nothing to build") {
		t.Fatalf("build -json, nothing to build: %d\nstdout: %s\nstderr: %s", code, out, errOut)
	}
}

// #166 item 2: -refresh-kev without -kev/-no-kev selects nothing on
// run/build/stamp, on the command line or in a -f / suite filter line, and is
// a usage error rather than silently ignored.
func TestRefreshKEVNeedsKEVFilter(t *testing.T) {
	root := fixtures(t)
	sel := filepath.Join(t.TempDir(), "sel.txt")
	if err := os.WriteFile(sel, []byte("apache\n-refresh-kev -class misconfig\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	for _, cmd := range []string{"run", "build", "stamp"} {
		for _, args := range [][]string{
			{"-t", "apache", "-refresh-kev"},
			{"-refresh-kev", "-class", "misconfig"},
			{"-refresh-kev"},
			{"-f", sel},
		} {
			full := append([]string{"-T", root, cmd}, args...)
			code, out, errOut := run(t, enginetest.New(), full...)
			if code != ExitUsage || !strings.Contains(errOut, "-refresh-kev") || !strings.Contains(errOut, "-kev") {
				t.Errorf("%v: %d\nstdout: %s\nstderr: %s", full, code, out, errOut)
			}
		}
	}
	// list keeps -refresh-kev alone: it fills the KEV column. A failed
	// fetch is not a usage error.
	t.Setenv("HOME", t.TempDir())
	t.Setenv("XDG_CACHE_HOME", t.TempDir())
	t.Setenv("HTTPS_PROXY", closedPort(t))
	t.Setenv("NO_PROXY", "")
	if code, _, errOut := run(t, nil, "-T", root, "list", "-refresh-kev"); code == ExitUsage {
		t.Fatalf("list -refresh-kev: usage error %s", errOut)
	}
}

// #166 item 3: build -j below 1 is a usage error.
func TestBuildJobsAtLeastOne(t *testing.T) {
	for _, j := range []string{"0", "-5"} {
		fe := enginetest.New()
		code, out, errOut := run(t, fe, "-T", fixtures(t), "build", "-t", "apache", "-j", j)
		if code != ExitUsage || !strings.Contains(errOut, "-j must be at least 1") || len(fe.Pulls)+len(fe.Builds) != 0 {
			t.Fatalf("build -j %s: %d\nstdout: %s\nstderr: %s", j, code, out, errOut)
		}
	}
}

// #166 item 4: images lists, and images -rm removes, the registry tags
// build -push added to built images (they carry the dev.vulnsuite.id
// label), but never an unrelated image.
func TestImagesIncludesPushedTags(t *testing.T) {
	root := fixtures(t)
	fe := enginetest.New()
	fe.Images["docker.io/library/redis:7"] = true
	const reg = "registry.example/team/vs"
	code, out, errOut := run(t, fe, "-json", "-T", root, "build", "-t", "apache", "-push", "-registry", reg)
	var res []buildResult
	if code != ExitOK || json.Unmarshal([]byte(out), &res) != nil {
		t.Fatalf("build -push: %d\n%s\n%s", code, out, errOut)
	}
	var pushedBuilt []string
	for _, r := range res {
		if r.Built {
			pushedBuilt = append(pushedBuilt, r.Pushed...)
		}
	}
	if len(pushedBuilt) == 0 {
		t.Fatalf("no built image was pushed: %+v", res)
	}
	code, out, _ = run(t, fe, "-json", "images")
	var refs []string
	if code != ExitOK || json.Unmarshal([]byte(out), &refs) != nil {
		t.Fatalf("images -json: %d %s", code, out)
	}
	for _, p := range pushedBuilt {
		if !has(refs, p) {
			t.Errorf("images -json misses pushed tag %s: %v", p, refs)
		}
	}
	if has(refs, "docker.io/library/redis:7") {
		t.Errorf("images lists an unrelated image: %v", refs)
	}
	code, out, _ = run(t, fe, "images")
	if code != ExitOK || !strings.Contains(out, reg+"/apache-httpd-2.4.49-cve-2021-41773") {
		t.Fatalf("images: %d %s", code, out)
	}
	code, out, _ = run(t, fe, "-json", "images", "-rm")
	if code != ExitOK {
		t.Fatalf("images -rm: %d %s", code, out)
	}
	for _, p := range pushedBuilt {
		if fe.Images[p] {
			t.Errorf("images -rm left pushed tag %s", p)
		}
	}
	if !fe.Images["docker.io/library/redis:7"] {
		t.Error("images -rm removed an unrelated image")
	}
}

func TestSplitImageRef(t *testing.T) {
	for ref, want := range map[string][3]string{
		"vulnsuite/grafana:vulnerable-0123456789ab":           {"grafana", "vulnerable", "0123456789ab"},
		"vulnsuite/grafana:sidecar-db-x-0123456789ab":         {"grafana", "sidecar-db-x", "0123456789ab"},
		"localhost:5000/team/vs/grafana:patched":              {"grafana", "patched", ""},
		"ghcr.io/team/vs/grafana:sidecar-db":                  {"grafana", "sidecar-db", ""},
		"ghcr.io/team/vs/grafana:patched-0123456789ab":        {"grafana", "patched", "0123456789ab"},
		"registry.example:443/vs/redis-unauth:vulnerable-abc": {"redis-unauth", "vulnerable-abc", ""},
	} {
		id, state, hash := splitImageRef(ref)
		if got := [3]string{id, state, hash}; got != want {
			t.Errorf("splitImageRef(%s) = %v, want %v", ref, got, want)
		}
	}
}
