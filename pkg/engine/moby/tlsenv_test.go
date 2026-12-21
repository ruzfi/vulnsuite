package moby

import (
	"context"
	"encoding/pem"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

// DOCKER_TLS_VERIFY on its own turns TLS on, with the certificates in the
// docker config directory, as for the docker CLI and the api engine. The
// SDK's FromEnv configures TLS only when DOCKER_CERT_PATH is set, so this
// engine used to speak plain HTTP to a TLS daemon; and with DOCKER_CERT_PATH
// naming a directory that holds only ca.pem it failed on the missing cert.pem.
func TestNewHonoursDockerTLSVerifyAlone(t *testing.T) {
	cfg := isolate(t)
	secure := httptest.NewTLSServer(pingDaemon("tls"))
	defer secure.Close()
	host := "tcp://" + strings.TrimPrefix(secure.URL, "https://")
	ca := pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: secure.Certificate().Raw})
	if err := os.WriteFile(filepath.Join(cfg, "ca.pem"), ca, 0o600); err != nil {
		t.Fatal(err)
	}
	ping := func(name, arg string) {
		t.Helper()
		e, err := New(arg)
		if err != nil {
			t.Fatalf("%s: %v", name, err)
		}
		if v, err := e.Ping(context.Background()); err != nil || !strings.HasPrefix(v, "tls ") {
			t.Fatalf("%s: ping = %q, %v", name, v, err)
		}
	}

	t.Setenv("DOCKER_TLS_VERIFY", "1")
	ping("explicit host, certs in the config directory", host)
	t.Setenv("DOCKER_HOST", host)
	ping("DOCKER_HOST, certs in the config directory", "")

	// A CA-only DOCKER_CERT_PATH: server authentication without a client
	// certificate.
	certs := t.TempDir()
	if err := os.WriteFile(filepath.Join(certs, "ca.pem"), ca, 0o600); err != nil {
		t.Fatal(err)
	}
	t.Setenv("DOCKER_CONFIG", t.TempDir())
	t.Setenv("DOCKER_CERT_PATH", certs)
	ping("DOCKER_CERT_PATH with only ca.pem", "")

	// Verification is real: without the CA the handshake is refused.
	t.Setenv("DOCKER_CERT_PATH", t.TempDir())
	e, err := New("")
	if err == nil {
		_, err = e.Ping(context.Background())
	}
	if err == nil {
		t.Fatal("DOCKER_TLS_VERIFY accepted a server no CA vouches for")
	}

	// DOCKER_CERT_PATH without DOCKER_TLS_VERIFY: TLS, unverified.
	t.Setenv("DOCKER_TLS_VERIFY", "")
	ping("DOCKER_CERT_PATH without DOCKER_TLS_VERIFY", "")
}

// DOCKER_TLS on its own turns TLS on without verifying the server, as for the
// docker CLI (its --tls) and the api engine.
func TestNewHonoursDockerTLSAlone(t *testing.T) {
	isolate(t)
	secure := httptest.NewTLSServer(pingDaemon("tls"))
	defer secure.Close()
	host := "tcp://" + strings.TrimPrefix(secure.URL, "https://")
	t.Setenv("DOCKER_TLS", "1")
	e, err := New(host)
	if err != nil {
		t.Fatal(err)
	}
	if v, err := e.Ping(context.Background()); err != nil || !strings.HasPrefix(v, "tls ") {
		t.Fatalf("ping = %q, %v", v, err)
	}

	// With DOCKER_TLS_VERIFY beside it the server is verified.
	t.Setenv("DOCKER_TLS_VERIFY", "1")
	e, err = New(host)
	if err == nil {
		_, err = e.Ping(context.Background())
	}
	if err == nil {
		t.Fatal("DOCKER_TLS_VERIFY accepted a server no CA vouches for")
	}
}

// An https:// host always uses TLS, as in the api engine. The TLS settings
// used to be kept for a tcp:// host only, so this engine spoke plain HTTP to
// the daemon the api engine reached.
func TestNewHTTPSHostUsesTLS(t *testing.T) {
	isolate(t)
	secure := httptest.NewTLSServer(pingDaemon("tls"))
	defer secure.Close()
	certs := t.TempDir()
	ca := pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: secure.Certificate().Raw})
	if err := os.WriteFile(filepath.Join(certs, "ca.pem"), ca, 0o600); err != nil {
		t.Fatal(err)
	}
	t.Setenv("DOCKER_TLS_VERIFY", "1")
	t.Setenv("DOCKER_CERT_PATH", certs)
	e, err := New(secure.URL)
	if err != nil {
		t.Fatal(err)
	}
	if v, err := e.Ping(context.Background()); err != nil || !strings.HasPrefix(v, "tls ") {
		t.Fatalf("ping = %q, %v", v, err)
	}

	// Without any TLS environment it is still TLS, verified against the
	// system roots, which do not vouch for the test server.
	t.Setenv("DOCKER_TLS_VERIFY", "")
	t.Setenv("DOCKER_CERT_PATH", "")
	e, err = New(secure.URL)
	if err == nil {
		_, err = e.Ping(context.Background())
	}
	if err == nil || strings.Contains(err.Error(), "HTTP request to an HTTPS server") {
		t.Fatalf("https:// host without TLS settings: %v, want a failed TLS verification", err)
	}

	// An http:// host stays plain whatever the environment says.
	plain := httptest.NewServer(pingDaemon("plain"))
	defer plain.Close()
	t.Setenv("DOCKER_TLS", "1")
	e, err = New(plain.URL)
	if err != nil {
		t.Fatal(err)
	}
	if v, err := e.Ping(context.Background()); err != nil || !strings.HasPrefix(v, "plain ") {
		t.Fatalf("http:// host: ping = %q, %v", v, err)
	}
}
