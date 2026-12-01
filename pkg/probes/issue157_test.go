package probes

import (
	"context"
	"io"
	"net"
	"strings"
	"testing"
	"time"

	"github.com/ruzfi/vulnsuite/pkg/contract"
)

// #157 bug 2: outside host mode (no port proxy) a connection that is accepted
// and closed at once means something listens, as runTCP already treats it.
// Readiness must agree, or a tcpwrapped-style service is never ready while a
// tcp probe on the same port passes.
func TestReadinessAcceptThenCloseNotProxied(t *testing.T) {
	ctx := context.Background()
	port := proxyServer(t) // accepts and closes without a byte

	if got := Reachability("127.0.0.1", port, time.Second, false); got != Open {
		t.Errorf("Reachability(not proxied) = %v, want Open", got)
	}
	if got := Reachability("127.0.0.1", port, time.Second, true); got != Refused {
		t.Errorf("Reachability(proxied) = %v, want Refused", got)
	}
	start := time.Now()
	if !WaitForPort(ctx, "127.0.0.1", port, 2*time.Second, false) {
		t.Error("WaitForPort(not proxied): not ready on a service that accepts")
	}
	if el := time.Since(start); el > time.Second {
		t.Errorf("WaitForPort(not proxied) took %s", el)
	}
	if WaitForPort(ctx, "127.0.0.1", port, 800*time.Millisecond, true) {
		t.Error("WaitForPort(proxied): ready on a port proxy with nothing behind it")
	}
	// The tcp probe uses the same rule (PortMap nil = not proxied).
	r := Run(ctx, contract.Probe{TCP: &contract.TCPProbe{Timeout: 1}}, Target{Host: "127.0.0.1", Port: port})
	if !r.OK {
		t.Errorf("tcp probe (not proxied) failed: %s", r.Detail)
	}
}

// #157 bug 3: WaitForHTTP clamps each request to the time left, so a peer that
// accepts and never answers does not hold the wait past its timeout.
func TestWaitForHTTPClampedToTimeout(t *testing.T) {
	port := silentServer(t)
	start := time.Now()
	if WaitForHTTP(context.Background(), "127.0.0.1", port, "http", "/", 0, 700*time.Millisecond) {
		t.Fatal("ready on a peer that never answers")
	}
	if el := time.Since(start); el > 2*time.Second {
		t.Fatalf("WaitForHTTP took %s for a 700ms timeout (request not clamped)", el)
	}
}

// #157 bug 3: WaitForPort does not overrun its timeout either.
func TestWaitForPortClampedToTimeout(t *testing.T) {
	port := proxyServer(t)
	start := time.Now()
	if WaitForPort(context.Background(), "127.0.0.1", port, 600*time.Millisecond, true) {
		t.Fatal("ready behind a port proxy with nothing listening")
	}
	if el := time.Since(start); el > 1200*time.Millisecond {
		t.Fatalf("WaitForPort took %s for a 600ms timeout", el)
	}
}

// #164 item 1: near the deadline the listener check must not shrink below
// ListenerGrace, or a port proxy that closes its accepted connection after
// ~20ms reads as a listener. A tiny timeout must report not ready, and the
// wait overruns the deadline by at most about one ListenerGrace.
func TestWaitForPortTinyTimeoutSlowProxyClose(t *testing.T) {
	port := serve(t, func(c net.Conn) {
		time.Sleep(20 * time.Millisecond)
		c.Close()
	})
	for i := range 10 {
		start := time.Now()
		if WaitForPort(context.Background(), "127.0.0.1", port, 5*time.Millisecond, true) {
			t.Fatalf("attempt %d: ready on a port proxy that closes after 20ms with nothing behind it", i)
		}
		if el := time.Since(start); el > ListenerGrace+time.Second {
			t.Fatalf("attempt %d: WaitForPort took %s for a 5ms timeout", i, el)
		}
	}
}

// #157: only a failed dial is a transport failure for an http probe. A peer
// that connects and then answers with garbage, or speaks plain text to a TLS
// client, answered: that is a failed probe, not "could not reach".
func TestHTTPProbeTransportOnlyOnDial(t *testing.T) {
	ctx := context.Background()
	garbage := serve(t, func(c net.Conn) {
		defer c.Close()
		_, _ = c.Read(make([]byte, 4096))
		_, _ = io.WriteString(c, "NOT-HTTP garbage\r\n\r\n")
	})
	r := Run(ctx, contract.Probe{HTTP: &contract.HTTPProbe{Path: "/", Timeout: 2}}, Target{Host: "127.0.0.1", Port: garbage, Scheme: "http"})
	if r.OK || r.Transport {
		t.Errorf("bad status line: ok=%v transport=%v detail=%q, want a non-transport failure", r.OK, r.Transport, r.Detail)
	}

	plain := serve(t, func(c net.Conn) {
		defer c.Close()
		_, _ = io.WriteString(c, "HTTP/1.1 400 Bad Request\r\nContent-Length: 0\r\n\r\n")
	})
	r = Run(ctx, contract.Probe{HTTP: &contract.HTTPProbe{Path: "/", Timeout: 2}}, Target{Host: "127.0.0.1", Port: plain, Scheme: "https"})
	if r.OK || r.Transport {
		t.Errorf("TLS error after connect: ok=%v transport=%v detail=%q, want a non-transport failure", r.OK, r.Transport, r.Detail)
	}

	l, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	closed := l.Addr().(*net.TCPAddr).Port
	l.Close()
	r = Run(ctx, contract.Probe{HTTP: &contract.HTTPProbe{Path: "/", Timeout: 2}}, Target{Host: "127.0.0.1", Port: closed, Scheme: "http"})
	if r.OK || !r.Transport {
		t.Errorf("refused dial: ok=%v transport=%v detail=%q, want a transport failure", r.OK, r.Transport, r.Detail)
	}
	if !strings.Contains(r.Detail, "/ ->") {
		t.Errorf("detail lost its path prefix: %q", r.Detail)
	}
}
