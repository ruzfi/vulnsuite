package runner

import (
	"context"
	"net"
	"testing"
	"time"

	"github.com/ruzfi/vulnsuite/pkg/contract"
	"github.com/ruzfi/vulnsuite/pkg/engine/enginetest"
	"github.com/ruzfi/vulnsuite/pkg/probes"
)

// #157 bug 1: a macvlan IP is a LAN address, reachable from every machine but
// the daemon's own host, so with a remote daemon it is still where probes go.
// Only internal mode (a bridge IP on the remote machine) is left to the inside
// check.
func TestMacvlanRemoteDaemonProbesIP(t *testing.T) {
	r := New(enginetest.New())
	c := load(t, "redis-unauthenticated-access")
	for _, tc := range []struct {
		mode   string
		remote bool
		want   string
	}{
		{ModeMacvlan, true, "192.168.1.50"},
		{ModeMacvlan, false, "192.168.1.50"},
		{ModeInternal, false, "192.168.1.50"},
		{ModeInternal, true, ""},
	} {
		h := &Handle{Exposure: Exposure{Mode: tc.mode}, IP: "192.168.1.50", DaemonRemote: tc.remote, Container: "vulnsuite-test"}
		host, port := r.probeAddress(h, c)
		if host != tc.want {
			t.Errorf("%s remote=%v: probeAddress = %q, want %q", tc.mode, tc.remote, host, tc.want)
		}
		if tc.want != "" && port != 6379 {
			t.Errorf("%s remote=%v: port = %d, want 6379", tc.mode, tc.remote, port)
		}
		if tc.mode == ModeMacvlan && tc.remote {
			if tgt, why := r.networkTarget(c, h, nil); why != "" || tgt.Host != tc.want {
				t.Errorf("macvlan + remote daemon: network probes cannot run: host=%q why=%q", tgt.Host, why)
			}
		}
	}
}

// acceptCloseListener accepts every connection and closes it at once without
// a byte, as a tcpwrapped service that rejects this client does.
func acceptCloseListener(t *testing.T) int {
	t.Helper()
	l, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { l.Close() })
	go func() {
		for {
			c, err := l.Accept()
			if err != nil {
				return
			}
			c.Close()
		}
	}()
	return l.Addr().(*net.TCPAddr).Port
}

// #157 bug 2: in internal (and macvlan) mode there is no port proxy, so a
// service that accepts and closes at once is listening: readiness must agree
// with the tcp probe and call it ready.
func TestInternalReadinessAcceptThenClose(t *testing.T) {
	port := acceptCloseListener(t)
	r := New(enginetest.New()) // the real probes.Reachability
	c := load(t, "redis-unauthenticated-access")
	c.Service.Ports = []contract.Port{{Container: port}}
	c.Service.Healthcheck.TCP = &contract.TCPHealth{Port: port}
	h := &Handle{Exposure: Exposure{Mode: ModeInternal}, IP: "127.0.0.1", Container: "vulnsuite-test"}
	r.waitReady(context.Background(), c, h, 3*time.Second)
	if !h.Ready {
		t.Fatal("an accept-then-close service in internal mode is not ready, though a tcp probe passes on it")
	}
	if h.IP == "" {
		t.Error("the address was judged unreachable")
	}
	// The tcp verify probe on the same port passes too.
	tgt, why := r.networkTarget(c, h, nil)
	if why != "" {
		t.Fatal(why)
	}
	if res := probes.Run(context.Background(), contract.Probe{TCP: &contract.TCPProbe{Timeout: 1}}, tgt); !res.OK {
		t.Fatalf("tcp probe: %s", res.Detail)
	}
}

// #157 bug 3: one deadline bounds the whole wait. Two slow reachability checks
// and the pause between them ran before the timeout started (up to ~5s over),
// and the inside fallback restarted the clock.
func TestWaitReadyHonoursOneDeadline(t *testing.T) {
	fe := enginetest.New()
	fe.ExecFn = func(string, string) (int, string, error) { return insideNotReady, "", nil }
	r := New(fe)
	var budgets []time.Duration
	r.Reach = func(_ string, _ int, timeout time.Duration, _ bool) probes.Reach {
		budgets = append(budgets, timeout)
		time.Sleep(timeout) // a dial that times out
		return probes.Unreachable
	}
	c := load(t, "redis-unauthenticated-access")
	h := &Handle{Exposure: Exposure{Mode: ModeInternal}, IP: "10.255.255.1", Container: "vulnsuite-test"}
	const timeout = time.Second
	start := time.Now()
	r.waitReady(context.Background(), c, h, timeout)
	el := time.Since(start)
	if h.Ready {
		t.Fatal("ready on a check that never passes")
	}
	// One inside exec may start at the deadline with insideMinExecTimeout,
	// and a reachability dial gets reachMinTimeout; both return at once here.
	if el > timeout+reachMinTimeout+time.Second {
		t.Fatalf("waitReady took %s for a %s timeout", el, timeout)
	}
	for _, b := range budgets {
		if b > timeout {
			t.Errorf("reachability dial budget %s exceeds the %s timeout", b, timeout)
		}
	}
	if h.IP != "" {
		t.Error("an unreachable internal IP should be cleared so verify explains")
	}
}
