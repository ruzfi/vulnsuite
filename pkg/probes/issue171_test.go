package probes

import (
	"context"
	"net"
	"strings"
	"testing"
	"time"

	"github.com/ruzfi/vulnsuite/pkg/contract"
)

// #171 item 2: in host mode a tcp probe's listener check watches the full
// ListenerGrace whatever its timeout. With timeout 0.02 against a port proxy
// that closes its accepted connection after 50ms (nothing behind it), the
// open probe must fail and the closed: probe pass; Reachability must say
// refused.
func TestTCPProbeTinyTimeoutSlowProxyClose(t *testing.T) {
	port := serve(t, func(c net.Conn) {
		time.Sleep(50 * time.Millisecond)
		c.Close()
	})
	ctx := context.Background()
	tgt := Target{Host: "127.0.0.1", Port: port, PortMap: map[int]int{}}
	for i := range 5 {
		r := Run(ctx, contract.Probe{TCP: &contract.TCPProbe{Timeout: 0.02}}, tgt)
		if r.OK || !strings.Contains(r.Detail, "nothing is listening") {
			t.Fatalf("attempt %d: open probe: ok=%v %s", i, r.OK, r.Detail)
		}
		r = Run(ctx, contract.Probe{TCP: &contract.TCPProbe{Timeout: 0.02, Closed: true}}, tgt)
		if !r.OK || !strings.Contains(r.Detail, "closed as expected") {
			t.Fatalf("attempt %d: closed probe: ok=%v %s", i, r.OK, r.Detail)
		}
		if got := Reachability("127.0.0.1", port, 20*time.Millisecond, true); got != Refused {
			t.Fatalf("attempt %d: Reachability = %v, want refused", i, got)
		}
	}
}
