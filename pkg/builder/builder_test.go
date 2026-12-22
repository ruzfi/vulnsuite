package builder

import (
	"context"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/ruzfi/vulnsuite/pkg/contract"
	"github.com/ruzfi/vulnsuite/pkg/engine/enginetest"
	"github.com/ruzfi/vulnsuite/pkg/loader"
)

func store(t *testing.T) *loader.Store {
	t.Helper()
	root, _ := filepath.Abs(filepath.Join("..", "..", "testdata", "templates"))
	return loader.New(root)
}

func TestImageKindPullsAndReuses(t *testing.T) {
	fe := enginetest.New()
	b := New(fe)
	c, err := store(t).LoadSelector("grafana-8.3.0-cve-2021-43798")
	if err != nil {
		t.Fatal(err)
	}
	ctx := context.Background()
	r, err := b.Resolve(ctx, c, "vulnerable", Options{Pull: true})
	if err != nil || r.Ref != "grafana/grafana:8.3.0" || !r.Pulled || r.Built {
		t.Fatalf("%+v %v", r, err)
	}
	r, err = b.Resolve(ctx, c, "patched", Options{Pull: true})
	if err != nil || r.Ref != "grafana/grafana:8.3.1" || !r.Pulled {
		t.Fatalf("%+v %v", r, err)
	}
	r, err = b.Resolve(ctx, c, "vulnerable", Options{Pull: true})
	if err != nil || r.Pulled || r.Built {
		t.Fatalf("second resolve must reuse: %+v %v", r, err)
	}
	if len(fe.Pulls) != 2 || len(fe.Builds) != 0 {
		t.Fatalf("pulls=%v builds=%d", fe.Pulls, len(fe.Builds))
	}
	// pull disabled and image missing -> error
	if _, err := New(enginetest.New()).Resolve(ctx, c, "vulnerable", Options{Pull: false}); err == nil {
		t.Fatal("expected error with pulling disabled")
	}
}

func TestOverlayBuildGeneratesDockerfile(t *testing.T) {
	fe := enginetest.New()
	b := New(fe)
	c, err := store(t).LoadSelector("apache-httpd-2.4.49-cve-2021-41773")
	if err != nil {
		t.Fatal(err)
	}
	ctx := context.Background()
	r, err := b.Resolve(ctx, c, "vulnerable", Options{Pull: true})
	if err != nil || !r.Built || r.BuildKind != contract.BuildKindOverlay {
		t.Fatalf("%+v %v", r, err)
	}
	if fe.Pulls[0] != "httpd:2.4.49" {
		t.Fatalf("base must be pulled first: %v", fe.Pulls)
	}
	bl := fe.Builds[0]
	df := bl.Files["Dockerfile"]
	if !strings.HasPrefix(df, "FROM httpd:2.4.49\n") || !strings.Contains(df, "COPY overlay_0_httpd.conf /usr/local/apache2/conf/httpd.conf") {
		t.Fatalf("dockerfile:\n%s", df)
	}
	want, _ := os.ReadFile(filepath.Join(c.Folder, "files", "vuln", "httpd.conf"))
	if bl.Files["overlay_0_httpd.conf"] != string(want) {
		t.Fatal("overlay content must be carried into the context")
	}
	if bl.Labels[LabelID] != c.ID() || bl.Labels[LabelState] != "vulnerable" || bl.Labels[LabelHash] != c.ContentHash("vulnerable") {
		t.Fatalf("labels: %v", bl.Labels)
	}
	if bl.Tags[0] != c.ImageTag("vulnerable") || r.Ref != bl.Tags[0] {
		t.Fatalf("tag: %v vs %s", bl.Tags, r.Ref)
	}
	// content-addressed reuse
	r2, err := b.Resolve(ctx, c, "vulnerable", Options{Pull: true})
	if err != nil || r2.Built || len(fe.Builds) != 1 {
		t.Fatal("expected reuse")
	}
	// force rebuilds
	r3, err := b.Resolve(ctx, c, "vulnerable", Options{Pull: true, Force: true, NoCache: true})
	if err != nil || !r3.Built || len(fe.Builds) != 2 || !fe.Builds[1].NoCache {
		t.Fatal("expected a forced rebuild")
	}
	// redis: overlay + env baked in
	rc, _ := store(t).LoadSelector("redis-unauthenticated-access")
	if _, err := b.Resolve(ctx, rc, "patched", Options{Pull: true}); err != nil {
		t.Fatal(err)
	}
	if df := fe.Builds[len(fe.Builds)-1].Files["Dockerfile"]; !strings.Contains(df, "/etc/redis/redis.conf") {
		t.Fatal(df)
	}
}

func TestLocalBuildContextAndEnv(t *testing.T) {
	fe := enginetest.New()
	b := New(fe)
	c, err := store(t).LoadSelector("exposed-dotenv-file")
	if err != nil {
		t.Fatal(err)
	}
	ctx := context.Background()
	r, err := b.Resolve(ctx, c, "patched", Options{})
	if err != nil || !r.Built || r.BuildKind != contract.BuildKindBuild {
		t.Fatalf("%+v %v", r, err)
	}
	bl := fe.Builds[0]
	if _, ok := bl.Files["app.py"]; !ok {
		t.Fatalf("context files: %v", keys(bl.Files))
	}
	if !strings.Contains(bl.Files["Dockerfile"], "\nENV MODE=patched\n") {
		t.Fatalf("state env must be baked into the image:\n%s", bl.Files["Dockerfile"])
	}
	// iot: patched overlays app.py onto the context
	ic, _ := store(t).LoadSelector("iot-camera-auth-bypass")
	if _, err := b.Resolve(ctx, ic, "patched", Options{}); err != nil {
		t.Fatal(err)
	}
	patched, _ := os.ReadFile(filepath.Join(ic.Folder, "files", "app_patched.py"))
	if fe.Builds[1].Files["app.py"] != string(patched) {
		t.Fatal("overlay must replace the context file")
	}
	if ic.ContentHash("vulnerable") == ic.ContentHash("patched") {
		t.Fatal("overlayed context must change the hash")
	}
}

func TestResolveAllParallelAndPublish(t *testing.T) {
	fe := enginetest.New()
	b := New(fe)
	s := store(t)
	var jobs []Job
	for _, id := range []string{"apache-httpd-2.4.49-cve-2021-41773", "grafana-8.3.0-cve-2021-43798", "exposed-dotenv-file"} {
		c, err := s.LoadSelector(id)
		if err != nil {
			t.Fatal(err)
		}
		for _, st := range contract.StateNames {
			jobs = append(jobs, Job{Contract: c, State: st})
		}
	}
	var done int
	out := b.ResolveAll(context.Background(), jobs, 3, Options{Pull: true}, func(Outcome) { done++ })
	if done != 6 || len(out) != 6 {
		t.Fatalf("done=%d out=%d", done, len(out))
	}
	for _, o := range out {
		if o.Err != nil {
			t.Fatalf("%s/%s: %v", o.Job.Contract.ID(), o.Job.State, o.Err)
		}
	}
	// publish the apache vulnerable image
	pushed, err := b.Publish(context.Background(), jobs[0].Contract, "vulnerable", "ghcr.io/ruzfi/vulnsuite/", nil)
	if err != nil || len(pushed) != 2 {
		t.Fatalf("%v %v", pushed, err)
	}
	if pushed[1] != "ghcr.io/ruzfi/vulnsuite/apache-httpd-2.4.49-cve-2021-41773:vulnerable" ||
		!strings.HasPrefix(pushed[0], pushed[1]+"-") {
		t.Fatalf("refs: %v", pushed)
	}
	// a failing build is reported per job with its log
	fe2 := enginetest.New()
	fe2.FailBuild = "boom"
	res := New(fe2).ResolveAll(context.Background(), jobs[:1], 1, Options{Pull: true}, nil)
	if res[0].Err == nil || !strings.Contains(res[0].Log, "Step 1/1") {
		t.Fatalf("expected failure with log: %+v", res[0])
	}
}

func TestOverlayDockerfileQuoting(t *testing.T) {
	df, err := overlayDockerfile("img:1", []overlayEntry{{local: "f", dest: "/etc/f"}}, map[string]string{"B": "x y", "A": `q"uote`}, '\\')
	if err != nil {
		t.Fatal(err)
	}
	want := "FROM img:1\nCOPY f /etc/f\nENV A=\"q\\\"uote\"\nENV B=\"x y\"\n"
	if df != want {
		t.Fatalf("got:\n%s\nwant:\n%s", df, want)
	}
}

func keys(m map[string]string) []string {
	var out []string
	for k := range m {
		out = append(out, k)
	}
	return out
}

func TestValidateRepoURL(t *testing.T) {
	ok := []string{
		"https://github.com/x/y", "http://h/x", "git://h/x.git",
		"ssh://git@h/x.git", "git@github.com:x/y.git",
	}
	bad := []string{
		"", "ext::sh -c 'id'", "fd::17/foo", "file:///etc/passwd",
		"-u/evil", "--upload-pack=touch /tmp/x", "/local/path", "./rel",
	}
	for _, r := range ok {
		if err := validateRepoURL(r); err != nil {
			t.Errorf("validateRepoURL(%q) = %v, want nil", r, err)
		}
	}
	for _, r := range bad {
		if err := validateRepoURL(r); err == nil {
			t.Errorf("validateRepoURL(%q) = nil, want error", r)
		}
	}
}

func TestPatchStaysInTree(t *testing.T) {
	dir := t.TempDir()
	write := func(name, body string) string {
		p := filepath.Join(dir, name)
		os.WriteFile(p, []byte(body), 0o644)
		return p
	}
	good := write("ok.patch", "--- a/app.py\n+++ b/app.py\n@@ -1 +1 @@\n-x\n+y\n")
	if err := patchStaysInTree(good); err != nil {
		t.Errorf("good patch rejected: %v", err)
	}
	trav := write("trav.patch", "--- a/x\n+++ b/../../../../etc/cron.d/evil\n@@ -0,0 +1 @@\n+* * * * * root id\n")
	if err := patchStaysInTree(trav); err == nil {
		t.Error("traversal patch should be rejected")
	}
	abs := write("abs.patch", "--- /dev/null\n+++ /root/.ssh/authorized_keys\n@@ -0,0 +1 @@\n+ssh-rsa AAAA\n")
	if err := patchStaysInTree(abs); err == nil {
		t.Error("absolute-path patch should be rejected")
	}
	for name, body := range map[string]string{
		"quoted-dotdot":   "--- \"a/\\056\\056/evil\"\n+++ \"b/\\056\\056/evil\"\n@@ -0,0 +1 @@\n+x\n",
		"quoted-plain":    "--- \"a/../evil\"\n+++ b/ok\n",
		"quoted-abs":      "+++ \"/etc/evil\"\n",
		"diff-git":        "diff --git a/ok b/../evil\n",
		"diff-git-quoted": "diff --git \"a/ok\" \"b/\\056\\056/evil\"\n",
		"rename-to":       "diff --git a/ok b/ok2\nsimilarity index 100%\nrename from ok\nrename to ../evil\n",
		"rename-from-abs": "rename from /etc/passwd\nrename to ok\n",
		"copy-to-quoted":  "copy from ok\ncopy to \"\\056\\056/evil\"\n",
		"crlf":            "--- a/ok\r\n+++ b/../evil\r\n",
		"backslash":       "+++ b/..\\evil\n",
		"unterminated":    "+++ \"b/../evil\n",
		// #158: a context diff's *** header and GNU patch's Index: header
		"context-old":  "*** a/../../etc/x\t2024-01-01 00:00:00\n--- a/ok\t2024-01-01 00:00:00\n",
		"context-abs":  "*** /etc/x\n--- b/ok\n",
		"index-dotdot": "Index: ../../etc/x\n===================================================================\n",
		"index-abs":    "Index: /etc/passwd\n",
	} {
		if err := patchStaysInTree(write(name+".patch", body)); err == nil {
			t.Errorf("%s: patch should be rejected", name)
		}
	}
	for name, body := range map[string]string{
		"quoted-ok":   "diff --git \"a/sp ace\\tx\" \"b/sp ace\\tx\"\n--- \"a/sp ace\\tx\"\n+++ \"b/sp ace\\tx\"\n",
		"rename-ok":   "diff --git a/old b/new\nrename from old\nrename to dir/new\n",
		"timestamp":   "--- a/app.py\t2024-01-01 00:00:00\n+++ b/app.py\t2024-01-01 00:00:00\n",
		"dotdot-name": "--- a/x..y\n+++ b/x..y\n",
		"context-ok": "Index: app.py\n*** a/app.py\t2024-01-01 00:00:00\n--- b/app.py\t2024-01-01 00:00:00\n" +
			"***************\n*** 1,2 ****\n! x\n--- 1,2 ----\n! y\n",
	} {
		if err := patchStaysInTree(write(name+".patch", body)); err != nil {
			t.Errorf("%s: patch rejected: %v", name, err)
		}
	}
}

// A hunk's body is content, not headers: a removed "-- /x" line (an SQL or
// Lua comment) reads "--- /x" in the diff and used to be refused as a path.
// Only the lines the "@@" counts cover are skipped.
func TestPatchStaysInTreeSkipsHunkBodies(t *testing.T) {
	dir := t.TempDir()
	write := func(name, body string) string {
		p := filepath.Join(dir, name)
		os.WriteFile(p, []byte(body), 0o644)
		return p
	}
	const head = "--- a/init.sql\n+++ b/init.sql\n"
	for name, body := range map[string]string{
		"removed-abs":    head + "@@ -1,3 +1,2 @@\n SELECT 1;\n--- /usr/share/app/schema.sql\n SELECT 2;\n",
		"removed-colon":  head + "@@ -1,3 +1,2 @@\n SELECT 1;\n--- N: number of rows\n SELECT 2;\n",
		"removed-dotdot": head + "@@ -1,3 +1,2 @@\n SELECT 1;\n--- ../include/common.lua\n SELECT 2;\n",
		"added":          head + "@@ -1 +1,2 @@\n x\n+++ ../y\n",
		"no-count":       head + "@@ -1 +1 @@\n--- /old\n+++ /new\n",
		"no-newline":     head + "@@ -1 +1 @@\n--- /old\n\\ No newline at end of file\n+++ /new\n\\ No newline at end of file\n",
		"blank-context":  head + "@@ -1,3 +1,2 @@\n\n--- /x\n y\n",
		"crlf":           "--- a/f\r\n+++ b/f\r\n@@ -1 +0,0 @@\r\n--- /x\r\n",
		"two-files":      head + "@@ -1 +0,0 @@\n--- /x\n--- a/other\n+++ b/other\n@@ -0,0 +1 @@\n+++ /y\n",
	} {
		if err := patchStaysInTree(write(name+".patch", body)); err != nil {
			t.Errorf("%s: patch rejected: %v", name, err)
		}
	}
	for name, body := range map[string]string{
		"after-hunk":    head + "@@ -1 +1 @@\n-x\n+y\n--- a/ok\n+++ b/../evil\n@@ -0,0 +1 @@\n+x\n",
		"past-counts":   head + "@@ -1 +1 @@\n-x\n+y\n+++ b/../evil\n",
		"short-hunk":    head + "@@ -1,9 +1,9 @@\n x\ndiff --git a/ok b/../evil\n",
		"old-exhausted": head + "@@ -0,0 +1,9 @@\n--- a/ok\n+++ b/../evil\n",
		"huge-count":    head + "@@ -1,99999999999999999999 +1,99999999999999999999 @@\n--- /etc/x\n",
		"not-a-hunk":    "@@ some text\n+++ b/../evil\n",
	} {
		if err := patchStaysInTree(write(name+".patch", body)); err == nil {
			t.Errorf("%s: patch should be rejected", name)
		}
	}
}

func TestUnquoteCPath(t *testing.T) {
	for in, want := range map[string]string{
		`"a/\056\056/x"`: "a/../x",
		`"a\"b\\c"`:      `a"b\c`,
		`"t\tn\n"`:       "t\tn\n",
		`"\303\251"`:     "\u00e9",
	} {
		got, _, ok := unquoteCPath(in)
		if !ok || got != want {
			t.Errorf("unquoteCPath(%s) = %q, %v; want %q", in, got, ok, want)
		}
	}
	for _, in := range []string{`"abc`, `"\0"`, `"\08a"`, `"x\`} {
		if _, _, ok := unquoteCPath(in); ok {
			t.Errorf("unquoteCPath(%s) ok, want failure", in)
		}
	}
}
