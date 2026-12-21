package probes

import (
	"context"
	"net"
	"strings"
	"testing"
	"time"

	"github.com/ruzfi/vulnsuite/pkg/contract"
)

// keepAliveServer answers every connection with resp and then holds it open
// (ignoring Connection: close), like a keep-alive server would.
func keepAliveServer(t *testing.T, resp string) (string, int) {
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
			go func(c net.Conn) {
				defer c.Close()
				buf := make([]byte, 4096)
				_, _ = c.Read(buf)
				_, _ = c.Write([]byte(resp))
				time.Sleep(10 * time.Second)
			}(c)
		}
	}()
	a := l.Addr().(*net.TCPAddr)
	return a.IP.String(), a.Port
}

func TestRawHTTPStopsAtFraming(t *testing.T) {
	cases := []struct {
		name, method, resp string
		status             int
		body               string
	}{
		{"content-length", "GET", "HTTP/1.1 200 OK\r\nContent-Length: 2\r\n\r\nok", 200, "ok"},
		{"chunked", "GET", "HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\n\r\n2\r\nok\r\n3;x=y\r\n!!!\r\n0\r\n\r\n", 200, "ok!!!"},
		{"chunked-trailer", "GET", "HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\n\r\n2\r\nok\r\n0\r\nX-T: 1\r\n\r\n", 200, "ok"},
		{"no-content", "GET", "HTTP/1.1 204 No Content\r\n\r\n", 204, ""},
		{"head", "HEAD", "HTTP/1.1 200 OK\r\nContent-Length: 99\r\n\r\n", 200, ""},
		{"interim", "GET", "HTTP/1.1 100 Continue\r\n\r\nHTTP/1.1 200 OK\r\nContent-Length: 1\r\n\r\nx", 200, "x"},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			host, port := keepAliveServer(t, tc.resp)
			start := time.Now()
			resp, err := RawHTTP(context.Background(), host, port, tc.method, "/", nil, "", 5*time.Second, false)
			if err != nil {
				t.Fatal(err)
			}
			if el := time.Since(start); el > 2*time.Second {
				t.Fatalf("RawHTTP waited %s on a keep-alive server; it should stop at the end of the response", el)
			}
			if resp.Status != tc.status {
				t.Fatalf("status %d, want %d", resp.Status, tc.status)
			}
			if resp.Body != tc.body {
				t.Fatalf("body %q, want %q", resp.Body, tc.body)
			}
		})
	}
}

func TestResponseCompleteIsConservative(t *testing.T) {
	incomplete := []string{
		"HTTP/1.1 200 OK\r\nContent-Length: 5\r\n\r\nabc",
		"HTTP/1.1 200 OK\r\nContent-Length: 5\r\n",
		"HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\n\r\n5\r\nab",
		"HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\n\r\n2\r\nok\r\n0\r\nX-T: 1\r\n",
		"HTTP/1.1 200 OK\r\nTransfer-Encoding: gzip\r\n\r\nxx",
		"HTTP/1.1 200 OK\r\n\r\nread until close",
		"HTTP/1.1 200 OK\r\nContent-Length: nope\r\n\r\nx",
		"HTTP/1.1 100 Continue\r\n\r\n",
	}
	for _, s := range incomplete {
		if responseComplete([]byte(s), "GET") {
			t.Errorf("complete(%q) = true, want false", s)
		}
	}
	if !responseComplete([]byte("HTTP/1.0 200 OK\nContent-Length: 1\n\nx"), "GET") {
		t.Error("LF-only head with Content-Length should be complete")
	}
	if !responseComplete([]byte("HTTP/1.1 304 Not Modified\r\nContent-Length: 10\r\n\r\n"), "GET") {
		t.Error("304 has no body")
	}
}

// An LF-only head is not split at a CRLF CRLF in its body.
func TestLFHeadWithCRLFBody(t *testing.T) {
	resp := "HTTP/1.0 200 OK\nContent-Type: text/plain\nContent-Length: 16\n\nline1\r\n\r\nline2\r\n"
	if !responseComplete([]byte(resp), "GET") {
		t.Error("complete LF-only response with CRLF CRLF in the body: responseComplete = false")
	}
	r, err := parseHTTP([]byte(resp))
	if err != nil {
		t.Fatal(err)
	}
	if want := "line1\r\n\r\nline2\r\n"; r.Body != want {
		t.Errorf("body = %q, want %q", r.Body, want)
	}
}

// closingServer answers every connection with resp and closes it.
func closingServer(t *testing.T, resp string) (string, int) {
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
			go func(c net.Conn) {
				defer c.Close()
				buf := make([]byte, 4096)
				_, _ = c.Read(buf)
				_, _ = c.Write([]byte(resp))
			}(c)
		}
	}()
	a := l.Addr().(*net.TCPAddr)
	return a.IP.String(), a.Port
}

// A response that is known to be cut short cannot show that something is
// absent: body_absent and header_absent fail on it instead of passing. A
// response delimited by close, positive matches and the status are judged as
// before.
func TestAbsentAssertionsFailOnIncompleteResponse(t *testing.T) {
	big := strings.Repeat("a", MaxBody+10) + "SECRET"
	cases := []struct {
		name, resp string
		stall      bool // the server holds the connection: the probe timeout cuts the read
		probe      contract.HTTPProbe
		incomplete bool
		ok         bool
		detail     string
	}{
		{name: "short of content-length", resp: "HTTP/1.1 200 OK\r\nContent-Length: 4096\r\n\r\n<html>pad", stall: true,
			probe: contract.HTTPProbe{BodyAbsent: "root:"}, incomplete: true, detail: "response incomplete (9 body bytes read), so body_absent cannot be judged"},
		{name: "closed short of content-length", resp: "HTTP/1.1 200 OK\r\nContent-Length: 4096\r\n\r\n<html>pad",
			probe: contract.HTTPProbe{BodyAbsent: "root:"}, incomplete: true, detail: "body_absent cannot be judged"},
		{name: "chunked without its last chunk", resp: "HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\n\r\n4\r\nhead\r\n",
			probe: contract.HTTPProbe{BodyAbsent: "secret"}, incomplete: true, detail: "response incomplete (4 body bytes read)"},
		{name: "cut at MaxBody", resp: "HTTP/1.1 200 OK\r\n\r\n" + big,
			probe: contract.HTTPProbe{BodyAbsent: "SECRET"}, incomplete: true, detail: "body_absent cannot be judged"},
		{name: "head never completed", resp: "HTTP/1.1 200 OK\r\nServer: x\r\n",
			probe: contract.HTTPProbe{HeaderAbsent: []string{"Set-Cookie"}}, incomplete: true, detail: "response head incomplete, so header_absent cannot be judged"},
		{name: "a match in what did arrive still says so", resp: "HTTP/1.1 200 OK\r\nContent-Length: 4096\r\n\r\nroot:x",
			probe: contract.HTTPProbe{BodyAbsent: "root:"}, incomplete: true, detail: "body unexpectedly ~ /root:/"},
		{name: "headers of a short body are all there", resp: "HTTP/1.1 200 OK\r\nContent-Length: 4096\r\n\r\npad",
			probe: contract.HTTPProbe{HeaderAbsent: []string{"Set-Cookie"}}, incomplete: true, ok: true},
		{name: "positive match on a short body", resp: "HTTP/1.1 200 OK\r\nContent-Length: 4096\r\n\r\nroot:x:0:0:",
			probe: contract.HTTPProbe{BodyMatches: "root:.*:0:0:"}, incomplete: true, ok: true},
		{name: "delimited by close", resp: "HTTP/1.1 200 OK\r\n\r\nall there is",
			probe: contract.HTTPProbe{BodyAbsent: "root:", HeaderAbsent: []string{"Set-Cookie"}}, ok: true},
		{name: "complete", resp: "HTTP/1.1 200 OK\r\nContent-Length: 2\r\n\r\nok",
			probe: contract.HTTPProbe{BodyAbsent: "root:", HeaderAbsent: []string{"Set-Cookie"}}, ok: true},
		{name: "no body to wait for", resp: "HTTP/1.1 304 Not Modified\r\nContent-Length: 10\r\n\r\n",
			probe: contract.HTTPProbe{BodyAbsent: "root:"}, ok: true},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			serve := closingServer
			if tc.stall {
				serve = keepAliveServer
			}
			host, port := serve(t, tc.resp)
			resp, err := RawHTTP(context.Background(), host, port, "GET", "/", nil, "", 300*time.Millisecond, false)
			if err != nil {
				t.Fatal(err)
			}
			if resp.Incomplete != tc.incomplete {
				t.Fatalf("Incomplete = %v, want %v", resp.Incomplete, tc.incomplete)
			}
			p := tc.probe
			p.Timeout = 0.3
			r := Run(context.Background(), contract.Probe{HTTP: &p}, Target{Host: host, Port: port, Scheme: "http"})
			if r.OK != tc.ok || !strings.Contains(r.Detail, tc.detail) {
				t.Fatalf("ok = %v, detail %q; want ok = %v, detail with %q", r.OK, r.Detail, tc.ok, tc.detail)
			}
		})
	}
}
