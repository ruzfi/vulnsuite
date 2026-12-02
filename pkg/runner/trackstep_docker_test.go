package runner

import (
	"fmt"
	"os"
	"os/exec"
	"strings"
	"testing"
	"time"
)

// trackStepImages are the images the Docker test of trackStepPID runs in
// when they are present locally (it never pulls): a dash and a busybox sh.
var trackStepImages = []string{"debian:bookworm-slim", "busybox:latest", "alpine:3.21"}

// #171: under real Docker execs, in a dash and a busybox image, the wrapped
// command keeps the signal dispositions of a plain sh -c (no SIGINT/SIGQUIT
// ignored) and its output; on a read-only root the PID file write neither
// leaks into the output nor stops the kill, which falls back to /dev/shm; and
// the kill on timeout still ends the step's whole tree.
func TestTrackStepPIDDocker(t *testing.T) {
	if os.Getenv("VULNSUITE_E2E") == "" {
		t.Skip("set VULNSUITE_E2E=1 to run against a Docker daemon")
	}
	if _, err := exec.LookPath("docker"); err != nil {
		t.Skip("no docker CLI")
	}
	ran := false
	for _, img := range trackStepImages {
		if exec.Command("docker", "image", "inspect", img).Run() != nil {
			continue
		}
		ran = true
		for _, readOnly := range []bool{false, true} {
			t.Run(fmt.Sprintf("%s/read-only=%v", img, readOnly), func(t *testing.T) {
				testTrackStepPIDDocker(t, img, readOnly)
			})
		}
	}
	if !ran {
		t.Skipf("none of %v is present locally", trackStepImages)
	}
}

func testTrackStepPIDDocker(t *testing.T, img string, readOnly bool) {
	name := fmt.Sprintf("vulnsuite-test-trackstep-%d-%d", os.Getpid(), time.Now().UnixNano())
	args := []string{"run", "-d", "--rm", "--name", name, "--network", "none", "--label", "dev.vulnsuite.managed=true"}
	if readOnly {
		args = append(args, "--read-only")
	}
	args = append(args, img, "tail", "-f", "/dev/null")
	if out, err := exec.Command("docker", args...).CombinedOutput(); err != nil {
		t.Fatalf("docker run: %v %s", err, out)
	}
	t.Cleanup(func() { _ = exec.Command("docker", "rm", "-f", name).Run() })
	dexec := func(script string) (string, error) {
		out, err := exec.Command("docker", "exec", name, "sh", "-c", script).CombinedOutput()
		return string(out), err
	}

	// Same signal dispositions and output (stdout and stderr apart: docker
	// exec does not keep their order) as the plain command.
	split := func(script string) (string, string) {
		var stdout, stderr strings.Builder
		c := exec.Command("docker", "exec", name, "sh", "-c", script)
		c.Stdout, c.Stderr = &stdout, &stderr
		if err := c.Run(); err != nil {
			t.Fatalf("exec: %v %s%s", err, stdout.String(), stderr.String())
		}
		return stdout.String(), stderr.String()
	}
	const sig = `grep -E '^Sig(Ign|Blk|Cgt):' /proc/self/status; echo out; echo err >&2`
	plainOut, plainErr := split(sig)
	wrappedOut, wrappedErr := split(trackStepPID(sig, stepPIDFile()))
	if wrappedOut != plainOut || wrappedErr != plainErr {
		t.Errorf("wrapped command output\n%s%s\nwant the plain command's\n%s%s", wrappedOut, wrappedErr, plainOut, plainErr)
	}
	if !strings.Contains(plainOut, "SigIgn:\t") {
		t.Fatalf("no SigIgn line: %q", plainOut)
	}

	// The exit code is the command's.
	out, err := dexec(trackStepPID("echo ok; exit 5", stepPIDFile()))
	if ee, ok := err.(*exec.ExitError); !ok || ee.ExitCode() != 5 || out != "ok\n" {
		t.Errorf("exit: %v, output %q; want 5 and %q", err, out, "ok\n")
	}

	// A command killed by a signal: its exit code and output, without the
	// shell's "Segmentation fault" / "Aborted" report.
	for _, sig := range []string{"SEGV", "ABRT", "KILL"} {
		cmd := "echo ok; echo err >&2; kill -s " + sig + " $$"
		plainOut, plainErr := splitAny(t, name, cmd)
		wrappedOut, wrappedErr := splitAny(t, name, trackStepPID(cmd, stepPIDFile()))
		if wrappedOut != plainOut || wrappedErr != plainErr {
			t.Errorf("SIG%s: wrapped command output %q %q, want the plain command's %q %q", sig, wrappedOut, wrappedErr, plainOut, plainErr)
		}
		_, err := dexec(trackStepPID(cmd, stepPIDFile()))
		_, perr := dexec(cmd)
		if ee, ok := err.(*exec.ExitError); !ok || ee.ExitCode() != perr.(*exec.ExitError).ExitCode() {
			t.Errorf("SIG%s: exit %v, want %v", sig, err, perr)
		}
	}

	// A step that would run on, with a background job: the kill ends it all.
	pidFile := stepPIDFile()
	run := exec.Command("docker", "exec", name, "sh", "-c", trackStepPID("sleep 300 & sleep 300", pidFile))
	if err := run.Start(); err != nil {
		t.Fatal(err)
	}
	done := make(chan struct{})
	go func() { _ = run.Wait(); close(done) }()
	where := pidFile
	if readOnly {
		where = stepPIDFallback(pidFile)
	}
	// Live (not zombie) sleep processes: tail as PID 1 reaps no orphans.
	const countSleeps = `n=0; for s in /proc/[0-9]*/status; do nm=; while read -r k v; do case "$k" in ` +
		`Name:) nm=$v;; State:) [ "$nm" = sleep ] && [ "${v%% *}" != Z ] && n=$((n+1)); break;; esac; done 2>/dev/null < "$s"; done; echo $n`
	for start := time.Now(); ; time.Sleep(50 * time.Millisecond) {
		if n, _ := dexec(countSleeps); strings.TrimSpace(n) == "2" {
			if _, err := dexec("test -r " + shellQuote(where)); err == nil {
				break
			}
		}
		if time.Since(start) > 15*time.Second {
			t.Fatalf("the step did not start, or its PID file is not at %s", where)
		}
	}
	if out, err := dexec(killStepScript(pidFile)); err != nil {
		t.Fatalf("kill: %v %s", err, out)
	}
	select {
	case <-done:
	case <-time.After(15 * time.Second):
		t.Fatal("the step's exec did not end after the kill")
	}
	for start := time.Now(); ; time.Sleep(50 * time.Millisecond) {
		n, _ := dexec(countSleeps)
		if strings.TrimSpace(n) == "0" {
			break
		}
		if time.Since(start) > 5*time.Second {
			t.Fatalf("%s sleep processes survived the kill", strings.TrimSpace(n))
		}
	}
	if out, _ := dexec("ls -a /tmp /dev/shm 2>/dev/null | grep -c vulnsuite-step"); strings.TrimSpace(out) != "0" {
		t.Errorf("PID files left behind: %s", out)
	}
}

// splitAny runs script in container name with docker exec and returns its
// stdout and stderr apart, whatever its exit code.
func splitAny(t *testing.T, name, script string) (string, string) {
	t.Helper()
	var stdout, stderr strings.Builder
	c := exec.Command("docker", "exec", name, "sh", "-c", script)
	c.Stdout, c.Stderr = &stdout, &stderr
	if err := c.Run(); err != nil {
		if _, ok := err.(*exec.ExitError); !ok {
			t.Fatalf("exec: %v", err)
		}
	}
	return stdout.String(), stderr.String()
}
