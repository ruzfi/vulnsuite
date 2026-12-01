package runner

import (
	"context"
	"errors"
	"net"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"github.com/ruzfi/vulnsuite/pkg/contract"
	"github.com/ruzfi/vulnsuite/pkg/engine/enginetest"
)

// closedTCPPort is a local port with nothing listening on it.
func closedTCPPort(t *testing.T) int {
	t.Helper()
	l, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	port := l.Addr().(*net.TCPAddr).Port
	l.Close()
	return port
}

// #164 item 2: in macvlan mode with a remote daemon, readiness already reached
// the address, so a refused verify probe is a failed verify, not "skipped"
// with a -bind hint (-bind does not apply in macvlan).
func TestMacvlanRemoteRefusedProbeFailsVerify(t *testing.T) {
	port := closedTCPPort(t)
	r := New(enginetest.New())
	c := load(t, "redis-unauthenticated-access")
	c.Service.Ports = []contract.Port{{Container: port}}
	st := &contract.State{Verify: []contract.Probe{{TCP: &contract.TCPProbe{Timeout: 1}}}}
	h := &Handle{ID: c.ID(), State: "vulnerable", Container: "vulnsuite-test", Ready: true,
		Exposure: Exposure{Mode: ModeMacvlan}, IP: "127.0.0.1", DaemonRemote: true}
	r.verify(context.Background(), c, st, h)
	if h.VerifyOK == nil || *h.VerifyOK {
		t.Fatalf("verify = %v, want failed: %q", deref(h.VerifyOK), h.VerifyDetail)
	}
	if strings.Contains(h.VerifyDetail, "-bind") {
		t.Errorf("macvlan verify detail must not suggest -bind: %q", h.VerifyDetail)
	}

	// Host mode with a remote daemon keeps the addressing hint.
	h = hostModeHandle(port)
	h.DaemonRemote, h.EndpointHost = true, "127.0.0.2"
	h.Exposure.Bind = "127.0.0.2"
	r.verify(context.Background(), c, st, h)
	if h.VerifyOK != nil || !strings.Contains(h.VerifyDetail, "-bind") {
		t.Fatalf("host mode + remote daemon: verify = %v, want skipped with a -bind hint: %q", deref(h.VerifyOK), h.VerifyDetail)
	}
}

// #164 item 3: a sequence without expect_sanitizer runs on an image whose
// sanitizer log_dir does not exist (a patched build without ASan).
func TestSequenceLogDirOnlyForExpectSanitizer(t *testing.T) {
	f := newSeqFix(t)
	f.c.Service.Sanitizer.LogDir = "/no/such/dir"
	r := f.run(context.Background(), &contract.SequenceProbe{Steps: []contract.SequenceStep{execStep("driver", "/trigger fire")}})
	if !r.OK {
		t.Fatalf("an exec-only sequence failed on a missing log_dir: %s", r.Detail)
	}
	r = f.run(context.Background(), &contract.SequenceProbe{Steps: raceSteps(expectNone())})
	if r.OK || !strings.Contains(r.Detail, "/no/such/dir does not exist") {
		t.Fatalf("expect_sanitizer must still need the log_dir: ok=%v %s", r.OK, r.Detail)
	}
}

// #164 item 4: an http healthcheck path without a leading "/" is requested
// as "/path", as the in-container check (httpScript) does.
func TestHTTPHealthcheckPathNormalised(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, req *http.Request) {
		if req.RequestURI != "/healthz" {
			w.WriteHeader(http.StatusBadRequest)
			return
		}
		w.WriteHeader(http.StatusOK)
	}))
	t.Cleanup(srv.Close)
	port := srv.Listener.Addr().(*net.TCPAddr).Port
	r := New(enginetest.New())
	c := load(t, "redis-unauthenticated-access")
	c.Service.Ports = []contract.Port{{Container: port}}
	c.Service.Healthcheck.TCP = nil
	c.Service.Healthcheck.HTTP = &contract.HTTPHealth{Path: "healthz", Status: 200}
	h := &Handle{Exposure: Exposure{Mode: ModeInternal}, IP: "127.0.0.1", Container: "vulnsuite-test", Scheme: "http"}
	r.waitReady(context.Background(), c, h, 3*time.Second)
	if !h.Ready {
		t.Fatal(`healthcheck path "healthz" was not requested as "/healthz"`)
	}
}

// #164 item 5: -host-port and a -host-port-map entry for the primary port
// both pin it; the runner refuses instead of dropping one.
func TestPinnedHostPortsPrimaryConflict(t *testing.T) {
	pubs := []contract.Port{{Container: 80}, {Container: 443}}
	if _, err := pinnedHostPorts(Exposure{HostPort: 18080, HostPortMap: map[int]int{80: 18081}}, pubs, false); err == nil ||
		!strings.Contains(err.Error(), "both requested for the primary container port 80") {
		t.Fatalf("err = %v", err)
	}
	got, err := pinnedHostPorts(Exposure{HostPort: 18080, HostPortMap: map[int]int{443: 18443}}, pubs, false)
	if err != nil || got[80] != 18080 || got[443] != 18443 {
		t.Fatalf("got %v, %v", got, err)
	}
}

// #164 item 7: a seed step or an exec probe that times out is killed with
// its process tree, as a sequence exec step is, instead of running on.
func TestTimedOutSeedAndExecProbeKilled(t *testing.T) {
	f := newSeqFix(t)
	f.setExec(func(_, cmd string) (int, string, error) {
		if strings.HasSuffix(cmd, " hang") {
			return -1, "", errors.New("exec timed out")
		}
		return 0, "", nil
	})
	killedFor := func(run string) bool {
		t.Helper()
		var pidFile string
		for _, e := range f.fe.Execs {
			_, cmd, _ := strings.Cut(e, ": ")
			if orig, pf, ok := untrackStepPID(cmd); ok && orig == run {
				pidFile = pf
			}
		}
		if pidFile == "" {
			t.Fatalf("%q did not run wrapped by trackStepPID: %q", run, f.fe.Execs)
		}
		f.mu.Lock()
		defer f.mu.Unlock()
		for _, k := range f.kills {
			if k == f.target+": "+killStepScript(pidFile) {
				return true
			}
		}
		return false
	}

	st := f.c.States["vulnerable"]
	st.Seed = []contract.SeedStep{{Run: "/seed ok"}, {Run: "/seed hang"}}
	res := f.r.runSeeds(context.Background(), st, f.h)
	if len(res) != 2 || !res[0].OK || res[1].OK || !strings.Contains(res[1].Error, "timed out") {
		t.Fatalf("seeds: %+v", res)
	}
	if !killedFor("/seed hang") {
		t.Errorf("the timed-out seed was not killed: kills %q", f.kills)
	}
	if killedFor("/seed ok") {
		t.Error("a seed that exited was killed")
	}
	for i, to := range f.fe.ExecTimeouts {
		if _, cmd, _ := strings.Cut(f.fe.Execs[i], ": "); untracked(cmd) == "/seed hang" && to != SeedTimeout {
			t.Errorf("seed exec timeout = %s, want %s", to, SeedTimeout)
		}
	}

	st.Verify = []contract.Probe{{Exec: &contract.ExecProbe{Run: "/probe hang", Timeout: 1}}}
	f.r.runProbes(context.Background(), f.c, st, f.h)
	if f.h.VerifyOK == nil || *f.h.VerifyOK {
		t.Fatalf("verify = %v: %s", deref(f.h.VerifyOK), f.h.VerifyDetail)
	}
	if !killedFor("/probe hang") {
		t.Errorf("the timed-out exec probe was not killed: kills %q", f.kills)
	}
}
