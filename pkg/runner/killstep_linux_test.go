//go:build linux

package runner

import (
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"strconv"
	"strings"
	"syscall"
	"testing"
	"time"
)

// #146: killStep kills the step's whole process tree (a pipeline, a
// background job, a grandchild), with setsid and, through the /proc walk,
// without it.
func TestKillStepScriptKillsProcessTree(t *testing.T) {
	if _, err := os.Stat("/proc/self/status"); err != nil {
		t.Skip("needs /proc (Linux)")
	}
	sh, err := exec.LookPath("sh")
	if err != nil {
		t.Skip("no sh")
	}
	for _, setsid := range []bool{true, false} {
		t.Run(fmt.Sprintf("setsid=%v", setsid), func(t *testing.T) {
			if _, err := exec.LookPath("setsid"); setsid && err != nil {
				t.Skip("no setsid")
			}
			dir := t.TempDir()
			pidFile, pids := filepath.Join(dir, "step.pid"), filepath.Join(dir, "pids")
			q := shellQuote(pids)
			// Every process of the tree records its PID, then sleeps.
			rec := fmt.Sprintf(`sh -c 'echo $$ >> %s; exec sleep 300'`, q)
			step := fmt.Sprintf(`%s | %s & (%s & wait) & %s; wait`, rec, rec, rec, rec)
			w := trackStepPID(step, pidFile)
			if !setsid {
				w = strings.Replace(w, "command -v setsid", "command -v no-such-setsid", 1)
			}
			run := exec.Command(sh, "-c", w)
			if err := run.Start(); err != nil {
				t.Fatal(err)
			}
			done := make(chan struct{})
			go func() { _ = run.Wait(); close(done) }()
			var list []string
			for start := time.Now(); time.Since(start) < 10*time.Second; time.Sleep(20 * time.Millisecond) {
				b, _ := os.ReadFile(pids)
				if list = strings.Fields(string(b)); len(list) == 4 {
					break
				}
			}
			if len(list) != 4 {
				t.Fatalf("the tree did not start: %v", list)
			}
			pf, _ := os.ReadFile(pidFile)
			if got := strings.HasSuffix(strings.TrimSpace(string(pf)), " g"); got != setsid {
				t.Fatalf("PID file %q: group mark %v, want %v", pf, got, setsid)
			}
			if out, err := exec.Command(sh, "-c", killStepScript(pidFile)).CombinedOutput(); err != nil {
				t.Fatalf("kill: %v %s", err, out)
			}
			select {
			case <-done:
			case <-time.After(10 * time.Second):
				t.Fatal("the step's wrapper did not end")
			}
			for start := time.Now(); ; time.Sleep(20 * time.Millisecond) {
				var alive []string
				for _, p := range list {
					if b, err := os.ReadFile("/proc/" + p + "/status"); err == nil && !strings.Contains(string(b), "\nState:\tZ") {
						alive = append(alive, p)
					}
				}
				if len(alive) == 0 {
					break
				}
				if time.Since(start) > 5*time.Second {
					for _, p := range alive {
						if n, err := strconv.Atoi(p); err == nil {
							_ = syscall.Kill(n, syscall.SIGKILL)
						}
					}
					t.Fatalf("processes of the step survived the kill: %v of %v", alive, list)
				}
			}
		})
	}
}

// #171: the wrapped command runs in the foreground, so it ignores no signal
// a plain sh -c does not (a background job of sh ignores SIGINT and SIGQUIT),
// with setsid and without it.
func TestTrackStepPIDKeepsSignals(t *testing.T) {
	if _, err := os.Stat("/proc/self/status"); err != nil {
		t.Skip("needs /proc (Linux)")
	}
	sh, err := exec.LookPath("sh")
	if err != nil {
		t.Skip("no sh")
	}
	const cmd = `grep -E '^Sig(Ign|Blk|Cgt):' /proc/self/status`
	plain, err := exec.Command(sh, "-c", cmd).Output()
	if err != nil || !strings.Contains(string(plain), "SigIgn:") {
		t.Fatalf("plain: %v %q", err, plain)
	}
	for _, setsid := range []bool{true, false} {
		w := trackStepPID(cmd, filepath.Join(t.TempDir(), "step.pid"))
		if !setsid {
			w = strings.Replace(w, "command -v setsid", "command -v no-such-setsid", 1)
		}
		got, err := exec.Command(sh, "-c", w).Output()
		if err != nil {
			t.Fatalf("setsid=%v: %v", setsid, err)
		}
		if string(got) != string(plain) {
			t.Errorf("setsid=%v: wrapped\n%s\nwant plain\n%s", setsid, got, plain)
		}
	}
}

// #171: when the PID file cannot be written, the PID goes to /dev/shm and
// the kill still finds the step there.
func TestTrackStepPIDFallbackKill(t *testing.T) {
	if _, err := os.Stat("/proc/self/status"); err != nil {
		t.Skip("needs /proc (Linux)")
	}
	sh, err := exec.LookPath("sh")
	if err != nil {
		t.Skip("no sh")
	}
	pidFile := filepath.Join(t.TempDir(), "missing", filepath.Base(stepPIDFile()))
	fallback := stepPIDFallback(pidFile)
	if f, err := os.Create(fallback); err != nil {
		t.Skipf("/dev/shm not writable: %v", err)
	} else {
		_ = f.Close()
		_ = os.Remove(fallback)
	}
	run := exec.Command(sh, "-c", trackStepPID("sleep 300", pidFile))
	if err := run.Start(); err != nil {
		t.Fatal(err)
	}
	done := make(chan struct{})
	go func() { _ = run.Wait(); close(done) }()
	for start := time.Now(); ; time.Sleep(10 * time.Millisecond) {
		if _, err := os.Stat(fallback); err == nil {
			break
		}
		if time.Since(start) > 5*time.Second {
			_ = run.Process.Kill()
			t.Fatal("no PID file in /dev/shm")
		}
	}
	if out, err := exec.Command(sh, "-c", killStepScript(pidFile)).CombinedOutput(); err != nil {
		t.Fatalf("kill: %v %s", err, out)
	}
	select {
	case <-done:
	case <-time.After(10 * time.Second):
		_ = run.Process.Kill()
		t.Fatal("the step was not killed through the fallback PID file")
	}
	if _, err := os.Stat(fallback); err == nil {
		t.Errorf("fallback PID file left behind")
	}
}
