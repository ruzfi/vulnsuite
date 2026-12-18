package runner

import (
	"context"
	"net"
	"path/filepath"
	"strconv"
	"strings"
	"testing"
	"time"

	"github.com/ruzfi/vulnsuite/pkg/builder"
	"github.com/ruzfi/vulnsuite/pkg/contract"
	"github.com/ruzfi/vulnsuite/pkg/engine"
	"github.com/ruzfi/vulnsuite/pkg/engine/enginetest"
	"github.com/ruzfi/vulnsuite/pkg/loader"
	"github.com/ruzfi/vulnsuite/pkg/probes"
)

func load(t *testing.T, id string) *contract.Contract {
	t.Helper()
	root, _ := filepath.Abs(filepath.Join("..", "..", "testdata", "templates"))
	c, err := loader.New(root).LoadSelector(id)
	if err != nil {
		t.Fatal(err)
	}
	return c
}

func TestRunningCarriesHostBinding(t *testing.T) {
	fe := enginetest.New()
	// A target published on a specific host address (what -bind does for a
	// remote daemon): Running must surface that address, not just the port.
	name := contract.ContainerNamePrefix + "grafana-8.3.0-cve-2021-43798-vulnerable"
	fe.Containers[name] = &enginetest.Container{
		ID: "c1", Running: true, IP: "172.17.0.2",
		Spec: engine.ContainerSpec{
			Name:   name,
			Labels: map[string]string{LabelManaged: "true"},
			Ports:  []engine.PortBinding{{HostIP: "203.0.113.9", HostPort: 49154, ContainerPort: 3000, Protocol: "tcp"}},
		},
	}
	rows, err := New(fe).Running(context.Background(), DefaultNetwork)
	if err != nil {
		t.Fatal(err)
	}
	if len(rows) != 1 {
		t.Fatalf("rows: %+v", rows)
	}
	if rows[0].HostIP != "203.0.113.9" || rows[0].HostPort != 49154 {
		t.Fatalf("host binding dropped: %+v", rows[0])
	}
}

func TestRemoteDaemonHostClassification(t *testing.T) {
	remote := []string{"tcp://10.0.0.5:2375", "ssh://user@box", "tcp://host.example:2376", "https://10.1.2.3:2376"}
	local := []string{"", "unix:///var/run/docker.sock", "npipe:////./pipe/docker_engine", "tcp://127.0.0.1:2375", "tcp://localhost:2375", "tcp://[::1]:2375", "tcp://LOCALHOST:2375", "tcp://[::1]"}
	for _, h := range remote {
		if !remoteDaemonHost(h) {
			t.Errorf("%q should be remote", h)
		}
	}
	for _, h := range local {
		if remoteDaemonHost(h) {
			t.Errorf("%q should be local", h)
		}
	}
}

func TestVerifyRemoteDaemonWildcardBind(t *testing.T) {
	// Host mode, -bind 0.0.0.0 (dialed here as 127.0.0.1), against a remote
	// daemon: the target lives on the daemon's host, so probing from here can
	// only fail. Report it as unreachable-with-a-fix, not as a wrong state, and
	// don't burn the healthcheck timeout doing it.
	fe := enginetest.New()
	fe.HostAddr = "tcp://10.0.0.5:2375"
	r := New(fe)
	c := load(t, "grafana-8.3.0-cve-2021-43798")
	exp := Exposure{Mode: ModeHost, Bind: "0.0.0.0"}
	start := time.Now()
	h, err := r.Run(context.Background(), c, "vulnerable", exp, Options{Verify: true, ReadyTimeout: time.Minute, Build: builder.Options{Pull: true}})
	if err != nil {
		t.Fatal(err)
	}
	if !h.DaemonRemote {
		t.Fatal("daemon should be detected as remote")
	}
	if h.VerifyOK != nil {
		t.Fatalf("verify should be reported as unverifiable, not pass/fail: %v", *h.VerifyOK)
	}
	if !strings.Contains(h.VerifyDetail, "-bind") || !strings.Contains(h.VerifyDetail, "remote") {
		t.Fatalf("detail should name the fix: %q", h.VerifyDetail)
	}
	if elapsed := time.Since(start); elapsed > 20*time.Second {
		t.Fatalf("burned the healthcheck timeout against an unreachable address: %s", elapsed)
	}
}

func TestRunInternalBuildsSpecAndFleet(t *testing.T) {
	fe := enginetest.New()
	r := New(fe)
	r.Reach = func(string, int, time.Duration, bool) probes.Reach { return probes.Unreachable }
	c := load(t, "apache-httpd-2.4.49-cve-2021-41773")
	ctx := context.Background()
	// The fake's container IPs are not routable, so readiness falls back to
	// "running" and verification is skipped with an explanation.
	h, err := r.Run(ctx, c, "vulnerable", DefaultExposure(), Options{Verify: true, Build: builder.Options{Pull: true}})
	if err != nil {
		t.Fatal(err)
	}
	if h.Container != "vulnsuite-apache-httpd-2.4.49-cve-2021-41773-vulnerable" || h.EndpointHost != c.ID()+"-vulnerable" || h.EndpointPort != 80 || h.Scheme != "http" {
		t.Fatalf("handle: %+v", h)
	}
	if h.ScannerTarget() != "http://apache-httpd-2.4.49-cve-2021-41773-vulnerable:80" {
		t.Fatal(h.ScannerTarget())
	}
	if !h.Ready || h.VerifyOK != nil || h.VerifyDetail == "" {
		t.Fatalf("ready=%v verify=%v detail=%q", h.Ready, h.VerifyOK, h.VerifyDetail)
	}
	spec := fe.Containers[h.Container].Spec
	if spec.Network == nil || spec.Network.Name != DefaultNetwork || spec.Network.Aliases[0] != c.ID()+"-vulnerable" {
		t.Fatalf("network: %+v", spec.Network)
	}
	if len(spec.SecurityOpt) != 1 || spec.SecurityOpt[0] != "no-new-privileges:true" {
		t.Fatalf("hardening: %v", spec.SecurityOpt)
	}
	if spec.Labels[LabelManaged] != "true" || spec.Labels[builder.LabelID] != c.ID() {
		t.Fatalf("labels: %v", spec.Labels)
	}
	if _, ok := fe.Networks[DefaultNetwork]; !ok {
		t.Fatal("internal network must be created")
	}
	rows, err := r.Running(ctx, DefaultNetwork)
	if err != nil || len(rows) != 1 || rows[0].ID != c.ID() || rows[0].State != "vulnerable" || rows[0].IP == "" {
		t.Fatalf("running: %v %+v", err, rows)
	}
	// re-running the same state replaces the container instead of conflicting
	if _, err := r.Run(ctx, c, "vulnerable", DefaultExposure(), Options{}); err != nil {
		t.Fatalf("replace: %v", err)
	}
	removed, err := r.StopAll(ctx, "")
	if err != nil || len(removed) != 1 {
		t.Fatalf("stop: %v %v", err, removed)
	}
	if rows, _ := r.Running(ctx, DefaultNetwork); len(rows) != 0 {
		t.Fatal("still running after stop")
	}
}

func TestRunHostModeAndEnvCommandDevices(t *testing.T) {
	fe := enginetest.New()
	r := New(fe)
	r.Reach = func(string, int, time.Duration, bool) probes.Reach { return probes.Unreachable }
	c := load(t, "redis-unauthenticated-access")
	ctx := context.Background()
	exp := Exposure{Mode: ModeHost, Bind: "127.0.0.1", HostPort: 0}
	h, err := r.Run(ctx, c, "patched", exp, Options{ReadyTimeout: time.Second, Build: builder.Options{Pull: true}})
	if err != nil {
		t.Fatal(err)
	}
	spec := fe.Containers[h.Container].Spec
	if len(spec.Ports) != 1 || spec.Ports[0].ContainerPort != 6379 || spec.Ports[0].HostPort == 0 || h.EndpointPort != spec.Ports[0].HostPort {
		t.Fatalf("ports: %+v %d", spec.Ports, h.EndpointPort)
	}
	if h.Scheme != "" || h.ScannerTarget() != FormatTarget("", "127.0.0.1", h.EndpointPort) {
		t.Fatalf("raw tcp target: %q", h.ScannerTarget())
	}
	if len(spec.Cmd) != 2 || spec.Cmd[0] != "redis-server" {
		t.Fatalf("command: %v", spec.Cmd)
	}
	// macvlan needs a parent
	if _, err := r.Run(ctx, c, "patched", Exposure{Mode: ModeMacvlan}, Options{}); err == nil {
		t.Fatal("macvlan without -parent must fail")
	}
	// unknown mode
	if _, err := r.Run(ctx, c, "patched", Exposure{Mode: "bogus"}, Options{}); err == nil {
		t.Fatal("unknown mode must fail")
	}
}

func TestSidecarCommandReachesEngine(t *testing.T) {
	fe := enginetest.New()
	r := New(fe)
	c := &contract.Contract{
		APIVersion: contract.APIVersion,
		Kind:       "Target",
		Metadata:   contract.Metadata{ID: "sidecar-cmd-test"},
		Service: contract.Service{
			Sidecars: []contract.Sidecar{{
				Name:    "node2",
				Image:   "minio/minio:vuln",
				Command: []string{"server", "http://node1/data", "http://node2/data"},
			}},
		},
	}
	// patched state swaps the sidecar image to the fixed version.
	st := &contract.State{
		Name:     "patched",
		Sidecars: map[string]contract.SidecarOverride{"node2": {Image: "minio/minio:fixed"}},
	}
	if _, err := fe.NetworkEnsure(context.Background(), engine.NetworkSpec{Name: "scnet"}); err != nil {
		t.Fatal(err)
	}
	names, err := r.startSidecars(context.Background(), c, st, "patched", "scnet", "")
	if err != nil {
		t.Fatal(err)
	}
	if len(names) != 1 {
		t.Fatalf("expected 1 sidecar, got %v", names)
	}
	sc := fe.Containers[names[0]]
	if sc == nil {
		t.Fatalf("sidecar %q not recorded", names[0])
	}
	cmd := sc.Spec.Cmd
	if len(cmd) != 3 || cmd[0] != "server" || cmd[2] != "http://node2/data" {
		t.Fatalf("sidecar command not threaded: %v", cmd)
	}
	// the per-state override wins over the sidecar's own image
	if sc.Spec.Image != "minio/minio:fixed" {
		t.Fatalf("sidecar override not applied: %s", sc.Spec.Image)
	}
	// and it joins the network under its bare name, so peers can resolve it
	if sc.Spec.Network == nil || sc.Spec.Network.Name != "scnet" || len(sc.Spec.Network.Aliases) != 1 || sc.Spec.Network.Aliases[0] != "node2" {
		t.Fatalf("sidecar alias: %+v", sc.Spec.Network)
	}
}

func TestMergeEnvAndNames(t *testing.T) {
	env := mergeEnv(map[string]string{"A": "1", "B": "2"}, map[string]string{"B": "3"})
	if len(env) != 2 || env[0] != "A=1" || env[1] != "B=3" {
		t.Fatal(env)
	}
	if FormatTarget("https", "::1", 443) != "https://[::1]:443" {
		t.Fatal(FormatTarget("https", "::1", 443))
	}
}

func TestRefusesHostAccessWithoutConsent(t *testing.T) {
	fe := enginetest.New()
	r := New(fe)
	r.Reach = func(string, int, time.Duration, bool) probes.Reach { return probes.Unreachable }
	ctx := context.Background()
	exp := Exposure{Mode: ModeInternal, Network: DefaultNetwork}

	mk := func(dev []string, caps []string) *contract.Contract {
		return &contract.Contract{
			APIVersion: contract.APIVersion, Kind: "Target",
			Metadata: contract.Metadata{ID: "hosttest"},
			Base:     contract.Base{Kind: contract.BaseImage, Image: "alpine"},
			Service: contract.Service{
				Ports:   []contract.Port{{Container: 80, Protocol: "http"}},
				Devices: dev,
				CapAdd:  caps,
			},
			States: map[string]*contract.State{
				contract.StateVulnerable: {Name: contract.StateVulnerable, Verify: []contract.Probe{{TCP: &contract.TCPProbe{Port: 80}}}},
			},
		}
	}

	// device passthrough is refused without consent
	if _, err := r.Run(ctx, mk([]string{"/dev/kvm"}, nil), contract.StateVulnerable, exp, Options{}); err == nil || !strings.Contains(err.Error(), "allow-host-access") {
		t.Fatalf("device run should be refused without consent, got %v", err)
	}
	// an elevated capability is refused
	if _, err := r.Run(ctx, mk(nil, []string{"SYS_ADMIN"}), contract.StateVulnerable, exp, Options{}); err == nil || !strings.Contains(err.Error(), "allow-host-access") {
		t.Fatalf("SYS_ADMIN run should be refused without consent, got %v", err)
	}
	// a benign capability is allowed (reaches the engine, no refusal)
	if _, err := r.Run(ctx, mk(nil, []string{"NET_BIND_SERVICE"}), contract.StateVulnerable, exp, Options{Build: builder.Options{Pull: true}}); err != nil && strings.Contains(err.Error(), "allow-host-access") {
		t.Fatalf("benign cap should not be gated: %v", err)
	}
	// with consent, device passthrough is honored (reaches the engine)
	if _, err := r.Run(ctx, mk([]string{"/dev/kvm"}, nil), contract.StateVulnerable, exp, Options{AllowHostAccess: true, Build: builder.Options{Pull: true}}); err != nil && strings.Contains(err.Error(), "allow-host-access") {
		t.Fatalf("consent should allow device passthrough: %v", err)
	}
}

func freeTestPort(t *testing.T) int {
	t.Helper()
	l, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	p := l.Addr().(*net.TCPAddr).Port
	l.Close()
	return p
}

func TestHostModeMultiPort(t *testing.T) {
	fe := enginetest.New()
	r := New(fe)
	r.Reach = func(string, int, time.Duration, bool) probes.Reach { return probes.Unreachable }
	c := &contract.Contract{
		APIVersion: contract.APIVersion,
		Kind:       "Target",
		Metadata:   contract.Metadata{ID: "multiport-test"},
		Base:       contract.Base{Kind: contract.BaseImage, Image: "example:latest"},
		Service: contract.Service{Ports: []contract.Port{
			{Container: 9999, Protocol: "http"},
			{Container: 8091, Protocol: "http", Publish: true},
			{Container: 1234}, // internal-only: not published
		}},
		States: map[string]*contract.State{"vulnerable": {Name: "vulnerable"}},
	}
	ctx := context.Background()
	mapped := freeTestPort(t)
	exp := Exposure{Mode: ModeHost, Bind: "127.0.0.1", HostPortMap: map[int]int{8091: mapped}}
	h, err := r.Run(ctx, c, "vulnerable", exp, Options{ReadyTimeout: time.Second, Build: builder.Options{Pull: true}})
	if err != nil {
		t.Fatal(err)
	}
	// the primary port plus the one publish:true port are bound on the host; the
	// unmarked port stays internal.
	spec := fe.Containers[h.Container].Spec
	if len(spec.Ports) != 2 {
		t.Fatalf("want 2 host bindings, got %+v", spec.Ports)
	}
	if len(h.PublishedPorts) != 2 || h.PublishedPorts[0].ContainerPort != 9999 || h.PublishedPorts[1].ContainerPort != 8091 {
		t.Fatalf("published (primary first): %+v", h.PublishedPorts)
	}
	byCP := map[int]int{}
	for _, p := range h.PublishedPorts {
		byCP[p.ContainerPort] = p.HostPort
	}
	if byCP[8091] != mapped {
		t.Fatalf("-host-port-map ignored: %+v", h.PublishedPorts)
	}
	if byCP[9999] == 0 || byCP[9999] == mapped {
		t.Fatalf("primary should get a distinct free port: %+v", h.PublishedPorts)
	}
	if h.EndpointPort != byCP[9999] {
		t.Fatalf("primary endpoint should stay the primary port: %d vs %d", h.EndpointPort, byCP[9999])
	}
	pts := h.PortTargets()
	if len(pts) != 2 || pts[0].ContainerPort != 9999 || !strings.HasSuffix(pts[1].URL, ":"+strconv.Itoa(mapped)) {
		t.Fatalf("port targets: %+v", pts)
	}
}

func TestPinnedHostPorts(t *testing.T) {
	pubs := []contract.Port{{Container: 9999}, {Container: 8091}}
	// unpinned ports are left to the daemon (host port 0)
	alloc, err := pinnedHostPorts(Exposure{Bind: "127.0.0.1"}, pubs, true)
	if err != nil || len(alloc) != 0 {
		t.Fatalf("unpinned: %v %+v", err, alloc)
	}
	// the same host port for two container ports is rejected before create
	p := freeTestPort(t)
	if _, err := pinnedHostPorts(Exposure{Bind: "127.0.0.1", HostPort: p, HostPortMap: map[int]int{8091: p}}, pubs, true); err == nil {
		t.Fatal("duplicate host port must fail")
	}
	// an occupied host port is rejected
	l, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer l.Close()
	used := l.Addr().(*net.TCPAddr).Port
	if _, err := pinnedHostPorts(Exposure{Bind: "127.0.0.1", HostPort: used}, pubs, true); err == nil {
		t.Fatal("occupied host port must fail")
	}
	// a remote daemon's ports are not on this machine: no local check
	alloc, err = pinnedHostPorts(Exposure{Bind: "127.0.0.1", HostPort: used}, pubs, false)
	if err != nil || alloc[9999] != used {
		t.Fatalf("remote pin: %v %+v", err, alloc)
	}
}

func TestRunningCarriesAllHostBindings(t *testing.T) {
	fe := enginetest.New()
	name := contract.ContainerNamePrefix + "multi-vulnerable"
	fe.Containers[name] = &enginetest.Container{
		ID: "c1", Running: true, IP: "172.17.0.2",
		Spec: engine.ContainerSpec{Name: name, Labels: map[string]string{LabelManaged: "true"}, Ports: []engine.PortBinding{
			{HostIP: "127.0.0.1", HostPort: 40001, ContainerPort: 8091, Protocol: "tcp"},
			{HostIP: "127.0.0.1", HostPort: 40000, ContainerPort: 9999, Protocol: "tcp"},
		}},
	}
	rows, err := New(fe).Running(context.Background(), DefaultNetwork)
	if err != nil || len(rows) != 1 {
		t.Fatalf("rows: %v %+v", err, rows)
	}
	// every binding surfaces, sorted by container port; the legacy fields mirror
	// the lowest container port deterministically.
	if len(rows[0].Ports) != 2 || rows[0].Ports[0].ContainerPort != 8091 || rows[0].Ports[1].ContainerPort != 9999 {
		t.Fatalf("ports: %+v", rows[0].Ports)
	}
	if rows[0].HostPort != 40001 {
		t.Fatalf("legacy host port should mirror the first binding: %+v", rows[0])
	}
}

// Unpinned host ports are assigned by the daemon and read back from inspect; a
// daemon that reports none fails the run cleanly instead of handing out port 0.
func TestHostModeDaemonAssignedPorts(t *testing.T) {
	fe := enginetest.New()
	r := New(fe)
	r.Reach = func(string, int, time.Duration, bool) probes.Reach { return probes.Unreachable }
	c := load(t, "redis-unauthenticated-access")
	exp := Exposure{Mode: ModeHost, Bind: "127.0.0.1"}
	h, err := r.Run(context.Background(), c, "vulnerable", exp, Options{ReadyTimeout: time.Second, Build: builder.Options{Pull: true}})
	if err != nil {
		t.Fatal(err)
	}
	if spec := fe.Containers[h.Container].Spec; spec.Ports[0].HostPort != h.EndpointPort {
		t.Fatalf("handle %d does not match the daemon's binding %+v", h.EndpointPort, spec.Ports)
	}
	if h.EndpointPort == 0 || h.PublishedPorts[0].HostPort != h.EndpointPort {
		t.Fatalf("endpoint %d, published %+v", h.EndpointPort, h.PublishedPorts)
	}
	if _, err := r.StopAll(context.Background(), c.ID()); err != nil {
		t.Fatal(err)
	}

	fe.NoAssignPorts = true
	if _, err := r.Run(context.Background(), c, "vulnerable", exp, Options{ReadyTimeout: time.Second, Build: builder.Options{Pull: true}}); err == nil ||
		!strings.Contains(err.Error(), "no host port") {
		t.Fatalf("want a no-host-port error, got %v", err)
	}
	if len(fe.Containers) != 0 {
		t.Fatalf("a failed run must clean up: %v", fe.Containers)
	}
}

// #94 item 1: the published ports and schemes are recorded on the container at
// run time and read back by Running, so `targets` needs no template.
func TestRunRecordsPublishedPortsLabel(t *testing.T) {
	fe := enginetest.New()
	r := New(fe)
	r.Reach = func(string, int, time.Duration, bool) probes.Reach { return probes.Unreachable }
	c := &contract.Contract{
		APIVersion: contract.APIVersion,
		Kind:       "Target",
		Metadata:   contract.Metadata{ID: "label-test"},
		Base:       contract.Base{Kind: contract.BaseImage, Image: "example:latest"},
		Service: contract.Service{Ports: []contract.Port{
			{Container: 8443, Protocol: "https"},
			{Container: 5432, Publish: true},
			{Container: 1234}, // internal-only: not recorded
		}},
		States: map[string]*contract.State{"vulnerable": {Name: "vulnerable"}},
	}
	ctx := context.Background()
	h, err := r.Run(ctx, c, "vulnerable", Exposure{Mode: ModeInternal}, Options{ReadyTimeout: time.Second, Build: builder.Options{Pull: true}})
	if err != nil {
		t.Fatal(err)
	}
	if got := fe.Containers[h.Container].Spec.Labels[LabelPorts]; got != "8443/https,5432" {
		t.Fatalf("%s label = %q", LabelPorts, got)
	}
	rows, err := r.Running(ctx, DefaultNetwork)
	if err != nil {
		t.Fatal(err)
	}
	want := []PublishedPort{{ContainerPort: 8443, Scheme: "https"}, {ContainerPort: 5432}}
	if len(rows) != 1 || len(rows[0].Published) != 2 || rows[0].Published[0] != want[0] || rows[0].Published[1] != want[1] {
		t.Fatalf("Published: %+v", rows)
	}
}

func TestParsePortsLabel(t *testing.T) {
	got := ParsePortsLabel("3000/http, 22 ,bogus,0/http,70000,8443/https")
	want := []PublishedPort{{ContainerPort: 3000, Scheme: "http"}, {ContainerPort: 22}, {ContainerPort: 8443, Scheme: "https"}}
	if len(got) != len(want) {
		t.Fatalf("got %+v", got)
	}
	for i := range want {
		if got[i] != want[i] {
			t.Fatalf("got %+v", got)
		}
	}
	if got := ParsePortsLabel(""); got == nil || len(got) != 0 {
		t.Fatalf("empty label must be an empty, non-nil list: %#v", got)
	}
}
