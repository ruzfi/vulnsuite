package cli

import (
	"archive/tar"
	"bytes"
	"context"
	"encoding/json"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/ruzfi/vulnsuite/pkg/builder"
	"github.com/ruzfi/vulnsuite/pkg/engine"
	"github.com/ruzfi/vulnsuite/pkg/engine/enginetest"
)

const apacheID = "apache-httpd-2.4.49-cve-2021-41773"

// dockerfileTar is a build context holding only a Dockerfile.
func dockerfileTar(t *testing.T, dockerfile string) *bytes.Buffer {
	t.Helper()
	var buf bytes.Buffer
	tw := tar.NewWriter(&buf)
	if err := tw.WriteHeader(&tar.Header{Name: "Dockerfile", Mode: 0o644, Size: int64(len(dockerfile))}); err != nil {
		t.Fatal(err)
	}
	if _, err := tw.Write([]byte(dockerfile)); err != nil {
		t.Fatal(err)
	}
	if err := tw.Close(); err != nil {
		t.Fatal(err)
	}
	return &buf
}

// #173 item 1: labels are inherited through FROM, so an image a user builds
// FROM a vulnsuite image carries dev.vulnsuite.id too; images and images -rm
// must leave it alone, and so must an upstream image that is a published
// vulnsuite image (as a prebuilt state would run), while the -push tags of
// vulnsuite's own builds are still listed and removed.
func TestImagesSkipDerivedAndUpstreamImages(t *testing.T) {
	root := fixtures(t)
	fe := enginetest.New()
	const reg = "registry.example/team/vs"
	code, out, errOut := run(t, fe, "-json", "-T", root, "build", "-t", "apache", "-push", "-registry", reg)
	var res []buildResult
	if code != ExitOK || json.Unmarshal([]byte(out), &res) != nil {
		t.Fatalf("build -push: %d\n%s\n%s", code, out, errOut)
	}
	var local string
	var pushed []string
	for _, r := range res {
		if r.Built {
			local = r.Ref
			pushed = append(pushed, r.Pushed...)
		}
	}
	if local == "" || len(pushed) == 0 {
		t.Fatalf("no built, pushed image: %+v", res)
	}
	_, state, _ := splitImageRef(local)

	// A user's image FROM the vulnsuite image, under its own name and under
	// a push-tag-like name whose hash is not the image's.
	derived := []string{"audit-userimg/myapp:1", "ghcr.io/me/" + apacheID + ":" + state + "-ffffffffffff", "ghcr.io/me/" + apacheID + ":v1"}
	err := fe.ImageBuild(context.Background(), engine.BuildOptions{
		Context: dockerfileTar(t, "FROM "+local+"\nLABEL owner=me\n"),
		Tags:    derived,
		Labels:  map[string]string{"owner": "me"},
	}, nil)
	if err != nil {
		t.Fatal(err)
	}
	if fe.ImageLabels[derived[0]][builder.LabelID] != apacheID {
		t.Fatalf("the fake must inherit labels through FROM: %v", fe.ImageLabels[derived[0]])
	}
	// An upstream image that is a published vulnsuite image of a template
	// not built here (a prebuilt state's image).
	upstream := "ghcr.io/up/vs/other-tmpl:vulnerable-0123456789ab"
	fe.RegistryLabels = map[string]map[string]string{upstream: {
		builder.LabelID: "other-tmpl", builder.LabelState: "vulnerable", builder.LabelHash: "0123456789ab",
	}}
	if err := fe.ImagePull(context.Background(), upstream, "", nil); err != nil {
		t.Fatal(err)
	}
	if fe.ImageLabels[upstream][builder.LabelID] != "other-tmpl" {
		t.Fatalf("the fake must keep a pulled image's labels: %v", fe.ImageLabels[upstream])
	}

	code, out, _ = run(t, fe, "-json", "images")
	var refs []string
	if code != ExitOK || json.Unmarshal([]byte(out), &refs) != nil {
		t.Fatalf("images -json: %d %s", code, out)
	}
	for _, p := range append([]string{local}, pushed...) {
		if !has(refs, p) {
			t.Errorf("images misses %s: %v", p, refs)
		}
	}
	for _, r := range append(derived, upstream) {
		if has(refs, r) {
			t.Errorf("images lists %s, which is not vulnsuite's: %v", r, refs)
		}
	}
	if code, out, _ = run(t, fe, "-json", "images", "-rm"); code != ExitOK {
		t.Fatalf("images -rm: %d %s", code, out)
	}
	for _, p := range pushed {
		if fe.Images[p] {
			t.Errorf("images -rm left pushed tag %s", p)
		}
	}
	for _, r := range append(derived, upstream) {
		if !fe.Images[r] {
			t.Errorf("images -rm removed %s, which is not vulnsuite's", r)
		}
	}
}

func TestPublishedFrom(t *testing.T) {
	st := map[string]string{builder.LabelID: "app", builder.LabelState: "vulnerable", builder.LabelHash: "0123456789ab"}
	sc := map[string]string{builder.LabelID: "app", builder.LabelSidecar: "db", builder.LabelHash: "ba9876543210"}
	for _, tc := range []struct {
		ref    string
		labels map[string]string
		local  string
	}{
		{"ghcr.io/you/vs/app:vulnerable", st, "vulnsuite/app:vulnerable-0123456789ab"},
		{"ghcr.io/you/vs/app:vulnerable-0123456789ab", st, "vulnsuite/app:vulnerable-0123456789ab"},
		{"localhost:5000/app:vulnerable", st, "vulnsuite/app:vulnerable-0123456789ab"},
		{"ghcr.io/you/vs/app:sidecar-db", sc, "vulnsuite/app:sidecar-db-ba9876543210"},
		{"ghcr.io/you/vs/app:sidecar-db-ba9876543210", sc, "vulnsuite/app:sidecar-db-ba9876543210"},
		{"ghcr.io/you/vs/app:vulnerable-ffffffffffff", st, ""}, // hash is not the image's
		{"ghcr.io/you/vs/app:patched", st, ""},                 // state is not the image's
		{"ghcr.io/you/vs/myapp:vulnerable", st, ""},            // repo is not the id
		{"audit-userimg/myapp:1", st, ""},
		{"app:vulnerable", st, ""}, // no registry
		{"ghcr.io/you/vs/app:sidecar-db", st, ""},
		{"ghcr.io/you/vs/app:vulnerable", map[string]string{builder.LabelID: "app"}, ""},
	} {
		local, ok := builder.PublishedFrom(tc.ref, tc.labels)
		if local != tc.local || ok != (tc.local != "") {
			t.Errorf("PublishedFrom(%s) = %q %v, want %q", tc.ref, local, ok, tc.local)
		}
	}
}

// #173 item 2: stamp -json reports load failures, and the targets it never
// attempted, as failed entries instead of [].
func TestStampJSONReportsLoadFailures(t *testing.T) {
	root, _ := brokenFixtures(t)
	code, out, errOut := run(t, enginetest.New(), "-json", "-T", root, "stamp", "-all", "-dry-run")
	var res []stampResult
	if code != ExitFail || json.Unmarshal([]byte(out), &res) != nil || len(res) == 0 {
		t.Fatalf("stamp -json with a broken contract: %d\nstdout: %s\nstderr: %s", code, out, errOut)
	}
	load, other := 0, 0
	for _, r := range res {
		if r.Outcome != stampFailed || r.Detail == "" {
			t.Errorf("entry %+v, want failed with a detail", r)
		}
		if strings.HasPrefix(r.Detail, "not attempted: ") {
			other++
		} else {
			load++
		}
	}
	if load != 2 || other == 0 {
		t.Fatalf("want the 2 load failures and the unattempted targets: %s", out)
	}

	// An unreachable engine: every selected target, as failed.
	t.Setenv("DOCKER_TLS_VERIFY", "")
	t.Setenv("HOME", t.TempDir())
	code, out, errOut = runReal(t, "-json", "-engine", "api", "-docker-host", closedPort(t), "-T", fixtures(t), "stamp", "-t", "apache", "-dry-run")
	res = nil
	if code != ExitFail || json.Unmarshal([]byte(out), &res) != nil || len(res) != 1 || res[0].ID != apacheID || res[0].Outcome != stampFailed {
		t.Fatalf("stamp -json, engine unreachable: %d\nstdout: %s\nstderr: %s", code, out, errOut)
	}
}

// #173 item 3: a usage error prints nothing on stdout under -json, on every
// command.
func TestJSONQuietOnUsageError(t *testing.T) {
	t.Setenv("VULNSUITE_ENGINE", "bogus")
	root := fixtures(t)
	for _, args := range [][]string{
		{"run", "-t", "apache"},
		{"build", "-t", "apache"},
		{"stamp", "-t", "apache", "-dry-run"},
		{"list", "-runnable"},
		{"ps"},
		{"targets"},
		{"images"},
		{"images", "-rm"},
		{"stop"},
		{"host"},
	} {
		full := append([]string{"-json", "-T", root}, args...)
		code, out, errOut := runReal(t, full...)
		if code != ExitUsage || out != "" || !strings.Contains(errOut, "bogus") {
			t.Errorf("%v: %d\nstdout: %q\nstderr: %s", args, code, out, errOut)
		}
	}
}

// #173 item 4: -registry and -platform are checked before anything is
// resolved or built.
func TestRegistryAndPlatformCheckedUpFront(t *testing.T) {
	root := fixtures(t)
	for _, args := range [][]string{
		{"build", "-t", "apache", "-push", "-registry", "bad registry!!"},
		{"build", "-t", "apache", "-push", "-registry", "ghcr.io/You/vs"},
		{"build", "-t", "apache", "-push", "-registry", "ghcr.io/you/vs:tag"},
		{"build", "-t", "apache", "-push", "-registry", "ghcr.io/you/vs@sha256:" + strings.Repeat("0", 64)},
		{"build", "-t", "apache", "-platform", "bogus"},
		{"build", "-t", "apache", "-platform", "linux/amd64 "},
		{"run", "-t", "apache", "-platform", "bogus"},
	} {
		fe := enginetest.New()
		code, out, errOut := run(t, fe, append([]string{"-json", "-T", root}, args...)...)
		if code != ExitUsage || out != "" || len(fe.Builds)+len(fe.Pulls)+len(fe.Pushes) != 0 {
			t.Errorf("%v: %d builds=%d\nstdout: %s\nstderr: %s", args, code, len(fe.Builds), out, errOut)
		}
	}
	for _, reg := range []string{"localhost:5000/vs", "ghcr.io/you/vulnsuite/", "registry.example"} {
		fe := enginetest.New()
		if code, out, errOut := run(t, fe, "-T", root, "build", "-t", "apache", "-push", "-registry", reg, "-platform", "linux/arm64/v8"); code != ExitOK {
			t.Errorf("-registry %s: %d\n%s\n%s", reg, code, out, errOut)
		}
	}
}

// #173 item 5: stop -variants without a selector is a usage error, and list
// over a suite whose filter line is a lone -refresh-kev is not.
func TestStopVariantsNeedsSelectorAndListSuiteRefreshKEV(t *testing.T) {
	code, _, errOut := run(t, enginetest.New(), "stop", "-variants")
	if code != ExitUsage || !strings.Contains(errOut, "-variants") {
		t.Fatalf("stop -variants: %d %s", code, errOut)
	}

	root, _ := kevRoot(t, time.Now().UTC().Format("2006.01.02"))
	if err := os.MkdirAll(filepath.Join(root, "suites"), 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(root, "suites", "k.txt"), []byte(apacheID+"\n-refresh-kev\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	// list does not fetch here: its own -refresh-kev is not given, and the
	// suite line is not a fetch for list (it fills its column on its own).
	code, out, errOut := run(t, nil, "-T", root, "list", "suite:k")
	if code != ExitOK || !strings.Contains(out, apacheID) {
		t.Fatalf("list suite:k: %d\n%s\n%s", code, out, errOut)
	}
	// run/build still refuse it.
	if code, _, errOut := run(t, enginetest.New(), "-T", root, "build", "suite:k"); code != ExitUsage || !strings.Contains(errOut, "-refresh-kev") {
		t.Fatalf("build suite:k: %d %s", code, errOut)
	}
}

// #173 enhancements: the stale-KEV warning on build/stamp when -kev filters,
// and the worker count clamped to the job count.
func TestBuildStaleKEVWarningAndWorkerCount(t *testing.T) {
	root, _ := kevRoot(t, "2020.01.15")
	for _, cmd := range [][]string{{"build", "-kev"}, {"stamp", "-kev", "-dry-run"}} {
		_, out, errOut := run(t, enginetest.New(), append([]string{"-T", root}, cmd...)...)
		if !strings.Contains(errOut, "warning: the KEV data is") {
			t.Errorf("%v: no stale-KEV warning\nstdout: %s\nstderr: %s", cmd, out, errOut)
		}
	}
	code, out, errOut := run(t, enginetest.New(), "-T", fixtures(t), "build", "-t", apacheID, "-j", "99999")
	if code != ExitOK || !strings.Contains(out, "building 2 image(s) with 2 worker(s)") {
		t.Fatalf("build -j 99999: %d\n%s\n%s", code, out, errOut)
	}
}
