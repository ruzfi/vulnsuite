// Package docker implements engine.Engine against the Docker Engine HTTP API,
// spoken directly over the daemon socket with the standard library. It works
// with Docker Engine, Docker Desktop, OrbStack, Colima and Podman's
// Docker-compatible socket, and honours DOCKER_HOST, DOCKER_TLS,
// DOCKER_TLS_VERIFY, DOCKER_CERT_PATH and docker contexts (DOCKER_CONTEXT /
// currentContext).
package docker

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/url"
	"os"
	"path/filepath"
	"runtime"
	"strconv"
	"strings"
	"sync"
	"time"

	"github.com/ruzfi/vulnsuite/pkg/engine"
)

// API versions this client speaks. The version actually used is negotiated
// with the daemon on the first request (see negotiate), like the docker CLI.
const (
	// MinAPIVersion is the oldest Engine API we need (Docker 20.10), and the
	// version assumed when the daemon does not advertise one.
	MinAPIVersion = "1.41"
	// MaxAPIVersion is the newest Engine API this client has been checked
	// against; newer daemons are spoken to at this version.
	MaxAPIVersion = "1.47"
)

// DialTimeout bounds connecting to the daemon and the TLS handshake.
const DialTimeout = 30 * time.Second

// Client talks to one daemon.
type Client struct {
	http    *http.Client
	baseURL string // http://docker (host is a placeholder for unix sockets)
	host    string // what DOCKER_HOST resolved to, for messages

	mu      sync.Mutex
	version string // negotiated API version ("1.47"); empty until negotiated
}

// Error is an API error with the daemon's message.
type Error struct {
	Status  int
	Message string
}

func (e *Error) Error() string { return fmt.Sprintf("docker api: %d: %s", e.Status, e.Message) }

// IsNotFound reports whether err is a 404 from the daemon.
func IsNotFound(err error) bool {
	var e *Error
	return errors.As(err, &e) && e.Status == http.StatusNotFound
}

// IsConflict reports whether err is the daemon's 409 Conflict (e.g. a network
// or container name already in use).
func IsConflict(err error) bool {
	var e *Error
	return errors.As(err, &e) && e.Status == http.StatusConflict
}

// DefaultHost is the socket used when DOCKER_HOST is unset.
func DefaultHost() string {
	if h := os.Getenv("DOCKER_HOST"); h != "" {
		return h
	}
	if runtime.GOOS == "windows" {
		return "npipe:////./pipe/docker_engine"
	}
	// Prefer the rootless / Desktop per-user socket when present.
	if home, err := os.UserHomeDir(); err == nil {
		for _, p := range []string{
			filepath.Join(home, ".docker", "run", "docker.sock"),
			filepath.Join(home, ".orbstack", "run", "docker.sock"),
			filepath.Join(home, ".colima", "default", "docker.sock"),
		} {
			if _, err := os.Stat(p); err == nil {
				if _, err := os.Stat("/var/run/docker.sock"); err != nil {
					return "unix://" + p
				}
			}
		}
	}
	return "unix:///var/run/docker.sock"
}

// New connects to host. An empty host resolves like the docker CLI (see
// ResolveEndpoint): DOCKER_HOST, then the docker context, then the local
// socket. A tcp:// host uses TLS as DOCKER_TLS / DOCKER_TLS_VERIFY /
// DOCKER_CERT_PATH ask.
func New(host string) (*Client, error) {
	if host == "" {
		ep, err := ResolveEndpoint()
		if err != nil {
			return nil, err
		}
		return NewEndpoint(ep)
	}
	return NewEndpoint(HostEndpoint(host))
}

// NewEndpoint connects to an explicit endpoint. Its TLS settings apply to a
// tcp:// host (an https:// host always uses TLS); sockets ignore them.
func NewEndpoint(ep Endpoint) (*Client, error) {
	host := ep.Host
	c := &Client{host: host}
	// A daemon that cannot be reached must not hang the CLI: connecting and
	// the TLS handshake are bounded, as the Moby SDK does. There is no
	// ResponseHeaderTimeout: the same transport serves builds, pulls, logs,
	// attach and waits, which can take long before the first byte. A daemon
	// that accepts but never answers is caught by the caller's deadline on
	// the first Ping.
	dialer := &net.Dialer{Timeout: DialTimeout, KeepAlive: 30 * time.Second}
	transport := &http.Transport{
		DialContext:           dialer.DialContext,
		TLSHandshakeTimeout:   DialTimeout,
		MaxIdleConns:          8,
		IdleConnTimeout:       90 * time.Second,
		ResponseHeaderTimeout: 0,
		Proxy:                 nil,
	}
	switch {
	case strings.HasPrefix(host, "unix://"):
		path := strings.TrimPrefix(host, "unix://")
		transport.DialContext = func(ctx context.Context, _, _ string) (net.Conn, error) {
			return dialer.DialContext(ctx, "unix", path)
		}
		c.baseURL = "http://docker"
	case strings.HasPrefix(host, "tcp://"), strings.HasPrefix(host, "http://"), strings.HasPrefix(host, "https://"):
		u, err := url.Parse(host)
		if err != nil {
			return nil, err
		}
		files := ep.TLS
		if u.Scheme == "http" {
			files = nil
		} else if u.Scheme == "https" && files == nil {
			files = &TLSFiles{}
		}
		if files == nil {
			c.baseURL = "http://" + u.Host
			break
		}
		cfg, err := files.tlsConfig(u.Hostname())
		if err != nil {
			return nil, fmt.Errorf("TLS for %s: %w", host, err)
		}
		transport.TLSClientConfig = cfg
		c.baseURL = "https://" + u.Host
	case strings.HasPrefix(host, "npipe://"):
		return nil, fmt.Errorf("npipe DOCKER_HOST is not supported yet; expose the daemon over tcp:// or use WSL")
	default:
		return nil, fmt.Errorf("unsupported DOCKER_HOST %q", host)
	}
	c.http = &http.Client{Transport: transport}
	if v := os.Getenv("DOCKER_API_VERSION"); v != "" {
		// As with the docker CLI, an explicit version disables negotiation.
		c.version = strings.TrimPrefix(v, "v")
	}
	return c, nil
}

// APIVersion returns the Engine API version requests are sent at,
// negotiating it with the daemon first if that has not happened yet.
func (c *Client) APIVersion(ctx context.Context) (string, error) {
	c.mu.Lock()
	defer c.mu.Unlock()
	if c.version != "" {
		return c.version, nil
	}
	// /_ping is unversioned, so it works whatever range the daemon accepts.
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, c.baseURL+"/_ping", nil)
	if err != nil {
		return "", err
	}
	resp, err := c.http.Do(req)
	if err != nil {
		return "", c.wrapDialError(err)
	}
	io.Copy(io.Discard, io.LimitReader(resp.Body, 64*1024))
	resp.Body.Close()
	// The header is set even on error responses; only its absence (very old
	// daemons, some proxies) leaves us guessing.
	c.version = negotiate(resp.Header.Get("API-Version"))
	return c.version, nil
}

// negotiate picks the API version to use given the daemon's advertised one:
// min(server, MaxAPIVersion), or MinAPIVersion when the daemon gave none.
func negotiate(server string) string {
	server = strings.TrimPrefix(strings.TrimSpace(server), "v")
	if _, _, ok := parseVersion(server); !ok {
		return MinAPIVersion
	}
	if versionLess(MaxAPIVersion, server) {
		return MaxAPIVersion
	}
	return server
}

func parseVersion(v string) (major, minor int, ok bool) {
	a, b, found := strings.Cut(v, ".")
	if !found {
		return 0, 0, false
	}
	major, err1 := strconv.Atoi(a)
	minor, err2 := strconv.Atoi(b)
	if err1 != nil || err2 != nil || major < 0 || minor < 0 {
		return 0, 0, false
	}
	return major, minor, true
}

// versionLess reports whether a < b; both must parse.
func versionLess(a, b string) bool {
	amaj, amin, _ := parseVersion(a)
	bmaj, bmin, _ := parseVersion(b)
	if amaj != bmaj {
		return amaj < bmaj
	}
	return amin < bmin
}

// Host returns the daemon address in use.
func (c *Client) Host() string { return c.host }

func (c *Client) url(version, path string, q url.Values) string {
	u := c.baseURL + "/v" + version + path
	if len(q) > 0 {
		u += "?" + q.Encode()
	}
	return u
}

// do performs a request and returns the response; non-2xx is turned into *Error.
func (c *Client) do(ctx context.Context, method, path string, q url.Values, body io.Reader, headers map[string]string) (*http.Response, error) {
	version, err := c.APIVersion(ctx)
	if err != nil {
		return nil, err
	}
	req, err := http.NewRequestWithContext(ctx, method, c.url(version, path, q), body)
	if err != nil {
		return nil, err
	}
	for k, v := range headers {
		req.Header.Set(k, v)
	}
	resp, err := c.http.Do(req)
	if err != nil {
		return nil, c.wrapDialError(err)
	}
	// Like the SDK, only 4xx and 5xx are errors: dockerd answers 304 Not
	// Modified when a container is already in the asked-for state (starting
	// a running container, stopping a stopped one), which is a no-op.
	if resp.StatusCode >= 400 {
		defer resp.Body.Close()
		b, _ := io.ReadAll(io.LimitReader(resp.Body, 64*1024))
		msg := strings.TrimSpace(string(b))
		var je struct {
			Message string `json:"message"`
		}
		if json.Unmarshal(b, &je) == nil && je.Message != "" {
			msg = je.Message
		}
		return nil, &Error{Status: resp.StatusCode, Message: msg}
	}
	return resp, nil
}

func (c *Client) wrapDialError(err error) error {
	var ne *net.OpError
	if errors.As(err, &ne) || strings.Contains(err.Error(), "connect:") {
		return fmt.Errorf("cannot reach the Docker daemon at %s (is Docker running? set DOCKER_HOST to point elsewhere): %w", c.host, err)
	}
	return err
}

// doJSON performs a request with an optional JSON body and decodes a JSON response into out.
func (c *Client) doJSON(ctx context.Context, method, path string, q url.Values, in, out any) error {
	var body io.Reader
	headers := map[string]string{}
	if in != nil {
		b, err := json.Marshal(in)
		if err != nil {
			return err
		}
		body = bytes.NewReader(b)
		headers["Content-Type"] = "application/json"
	}
	resp, err := c.do(ctx, method, path, q, body, headers)
	if err != nil {
		return err
	}
	defer resp.Body.Close()
	if out == nil || resp.StatusCode == http.StatusNotModified {
		io.Copy(io.Discard, resp.Body)
		return nil
	}
	return json.NewDecoder(resp.Body).Decode(out)
}

// Ping returns the daemon version.
func (c *Client) Ping(ctx context.Context) (string, error) {
	var v struct {
		Version    string `json:"Version"`
		APIVersion string `json:"ApiVersion"`
		Os         string `json:"Os"`
		Arch       string `json:"Arch"`
	}
	if err := c.doJSON(ctx, http.MethodGet, "/version", nil, nil, &v); err != nil {
		return "", err
	}
	return fmt.Sprintf("%s (api %s, %s/%s)", v.Version, v.APIVersion, v.Os, v.Arch), nil
}

// Info returns the daemon OS/arch.
func (c *Client) Info(ctx context.Context) (engine.HostInfo, error) {
	var v struct {
		Os   string `json:"Os"`
		Arch string `json:"Arch"`
	}
	if err := c.doJSON(ctx, http.MethodGet, "/version", nil, nil, &v); err != nil {
		return engine.HostInfo{}, err
	}
	return engine.HostInfo{OS: v.Os, Arch: v.Arch}, nil
}

// streamMessage is one line of a JSON progress stream (build, pull, push).
type streamMessage struct {
	Stream      string `json:"stream"`
	Status      string `json:"status"`
	Progress    string `json:"progress"`
	ID          string `json:"id"`
	Error       string `json:"error"`
	ErrorDetail *struct {
		Message string `json:"message"`
	} `json:"errorDetail"`
	Aux json.RawMessage `json:"aux"`
	// ProgressDetail carries a progress tick's counters; daemons since API
	// 1.48 send no "progress" text with it.
	ProgressDetail struct {
		Current int64 `json:"current"`
		Total   int64 `json:"total"`
	} `json:"progressDetail"`
}

// err returns the failure m reports, or nil. Daemons have sent it in two
// forms, a top-level "error" string and an "errorDetail" object (dockerd sends
// both; the Moby API module dropped "error"), so either one alone fails the
// stream, as it does for the SDK engine.
func (m streamMessage) err() error {
	if m.Error == "" && m.ErrorDetail == nil {
		return nil
	}
	msg := m.Error
	if m.ErrorDetail != nil && strings.TrimSpace(m.ErrorDetail.Message) != "" {
		msg = m.ErrorDetail.Message
	}
	if msg = strings.TrimSpace(msg); msg == "" {
		msg = "the daemon reported an error with no message"
	}
	return errors.New(msg)
}

// drainStream consumes a JSON progress stream, writing human text to out and
// returning the first error the daemon reported.
func drainStream(r io.Reader, out io.Writer) error {
	dec := json.NewDecoder(r)
	var lastStatus string
	for {
		var m streamMessage
		if err := dec.Decode(&m); err != nil {
			if errors.Is(err, io.EOF) {
				return nil
			}
			return fmt.Errorf("reading daemon stream: %w", err)
		}
		if err := m.err(); err != nil {
			return err
		}
		if out == nil {
			continue
		}
		switch {
		case m.Stream != "":
			io.WriteString(out, m.Stream)
		case m.Status != "":
			// pull/push progress: collapse per-layer noise to status changes
			line := m.Status
			if m.ID != "" {
				line = m.ID + ": " + line
			}
			if line != lastStatus && m.Progress == "" && m.ProgressDetail.Current == 0 && m.ProgressDetail.Total == 0 {
				io.WriteString(out, line+"\n")
				lastStatus = line
			}
		}
	}
}
