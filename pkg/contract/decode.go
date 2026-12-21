package contract

import (
	"errors"
	"fmt"
	"path"
	"regexp"
	"sort"
	"strings"
	"time"

	"github.com/goccy/go-yaml"
	"github.com/goccy/go-yaml/ast"
	"github.com/goccy/go-yaml/parser"
)

// Command accepts either a YAML string or a list of strings.
type Command []string

// UnmarshalYAML implements yaml.InterfaceUnmarshaler.
func (c *Command) UnmarshalYAML(unmarshal func(interface{}) error) error {
	var s string
	if err := unmarshal(&s); err == nil {
		*c = Command{s}
		return nil
	}
	var list []string
	if err := unmarshal(&list); err != nil {
		return errors.New("command must be a string or a list of strings")
	}
	*c = Command(list)
	return nil
}

// rawContract mirrors Contract for strict decoding (the Command shim and the
// YAML-only fields live here).
type rawContract struct {
	APIVersion string               `yaml:"apiVersion"`
	Kind       string               `yaml:"kind"`
	Metadata   Metadata             `yaml:"metadata"`
	Base       Base                 `yaml:"base"`
	Service    rawService           `yaml:"service"`
	Requires   Requires             `yaml:"requires"`
	States     map[string]*rawState `yaml:"states"`
}

type rawService struct {
	Ports       []Port            `yaml:"ports"`
	Command     Command           `yaml:"command,omitempty"`
	Environment map[string]string `yaml:"environment,omitempty"`
	Healthcheck Healthcheck       `yaml:"healthcheck,omitempty"`
	Sidecars    []Sidecar         `yaml:"sidecars,omitempty"`
	User        string            `yaml:"user,omitempty"`
	CapAdd      []string          `yaml:"cap_add,omitempty"`
	CapDrop     []string          `yaml:"cap_drop,omitempty"`
	Devices     []string          `yaml:"devices,omitempty"`
	Sanitizer   *Sanitizer        `yaml:"sanitizer,omitempty"`
}

type rawState struct {
	Image       string                     `yaml:"image,omitempty"`
	Digest      string                     `yaml:"digest,omitempty"`
	Patch       string                     `yaml:"patch,omitempty"`
	Overlay     []OverlayFile              `yaml:"overlay,omitempty"`
	Environment map[string]string          `yaml:"environment,omitempty"`
	Command     Command                    `yaml:"command,omitempty"`
	Sidecars    map[string]SidecarOverride `yaml:"sidecars,omitempty"`
	Seed        []SeedStep                 `yaml:"seed,omitempty"`
	Verify      []Probe                    `yaml:"verify,omitempty"`
}

const (
	idMinLen = 3
	idMaxLen = 80
)

// SchemaError is a structural error in a contract document (the equivalent of
// a JSON-schema violation).
type SchemaError struct {
	Loc     string
	Message string
}

func (e *SchemaError) Error() string { return fmt.Sprintf("schema: %s: %s", e.Loc, e.Message) }

var (
	// idRe is a valid Docker repository path component (no leading, trailing
	// or doubled separators); idMinLen/idMaxLen bound it as the schema does.
	idRe = regexp.MustCompile(`^[a-z0-9]+([.-][a-z0-9]+)*$`)
	// vulnRefRe is a CVE id, a GHSA id, or a generic PREFIX-ID whose prefix
	// is 2-8 upper-case letters other than CVE and GHSA, so a malformed
	// CVE-21-41773 is rejected instead of passing as a generic ref (and then
	// not being treated as a CVE). The prefix alternatives spell out "not CVE,
	// not GHSA" without a lookahead, so the schema can use the same pattern.
	vulnRefRe = regexp.MustCompile(`^(CVE-\d{4}-\d{4,7}|GHSA-[a-z0-9-]+|` +
		`([A-Z]{2}|[A-BD-Z][A-Z]{2}|C[A-UW-Z][A-Z]|CV[A-DF-Z]|[A-FH-Z][A-Z]{3}|G[A-GI-Z][A-Z]{2}|GH[A-RT-Z][A-Z]|GHS[B-Z]|[A-Z]{5,8})` +
		`-[A-Z0-9-]+)$`)
	// refShapeRe is vulnRefRe case-insensitively, for recognising a ref-shaped
	// selector or filter value (CVE-, GHSA-, GO-, VS-... in any case).
	refShapeRe = regexp.MustCompile(`(?i)^(CVE-\d{4}-\d{4,7}|GHSA-[a-z0-9-]+|[A-Z]{2,8}-[A-Z0-9-]+)$`)
	cweRe      = regexp.MustCompile(`^CWE-\d+$`)
	// handleRe is the pattern for a group handle and a variant discriminator:
	// lower-case alphanumerics in dash-separated segments.
	handleRe  = regexp.MustCompile(`^[a-z0-9]+(-[a-z0-9]+)*$`)
	digestRe  = regexp.MustCompile(`^sha256:[0-9a-f]{64}$`)
	userRe    = regexp.MustCompile(`^[0-9]+(:[0-9]+)?$`)
	capRe     = regexp.MustCompile(`^[A-Z_]+$`)
	deviceRe  = regexp.MustCompile(`^/dev/[a-zA-Z0-9/_-]+$`)
	modeRe    = regexp.MustCompile(`^0[0-7]{3}$`)
	timeoutRe = regexp.MustCompile(`^\d+[smh]$`)
	cpuFlagRe = regexp.MustCompile(`^[a-z0-9_]+$`)
	// commitRe is a source base's commit: a commit id (full or abbreviated)
	// or a branch or tag name in a conservative subset of git's ref-name
	// rules: '/'-separated components of letters, digits and _ @ + - with
	// single dots inside them (no "..", no leading or trailing dot), and a
	// first character that is not '-' or '.', so git can never read it as an
	// option. Whitespace, control characters and the revision syntax
	// characters ~ ^ : ? * [ \ { are not allowed. The schema uses the same
	// pattern.
	commitRe = regexp.MustCompile(`^[A-Za-z0-9_@+][A-Za-z0-9_@+-]*(\.[A-Za-z0-9_@+-]+)*(/[A-Za-z0-9_@+-]+(\.[A-Za-z0-9_@+-]+)*)*$`)
	// repoRe is a source base's repo: no whitespace or control characters,
	// and not starting with '-' (the clone passes it after "--" as well).
	repoRe     = regexp.MustCompile(`^[^\x{0000}-\x{0020}\x{007f}-\x{009f}\x{2028}\x{2029}-][^\x{0000}-\x{0020}\x{007f}-\x{009f}\x{2028}\x{2029}]*$`)
	severities = map[string]bool{"info": true, "low": true, "medium": true, "high": true, "critical": true}
	protocols  = map[string]bool{"http": true, "https": true, "tcp": true, "ssh": true, "ftp": true,
		"smtp": true, "redis": true, "mysql": true, "postgres": true}
	detections = map[string]bool{"scanner": true, "custom-only": true}
	fidelities = map[string]bool{"real": true, "simulated": true}
	// platformRe is an os/arch[/variant] platform, as verified_on records it.
	platformRe    = regexp.MustCompile(`^[a-z0-9]+/[a-z0-9_]+(/[a-z0-9]+)?$`)
	verifications = map[string]bool{VerificationVerified: true, VerificationUnverified: true}
	classes       = map[string]bool{"vuln": true, "misconfig": true, "exposure": true, "default-login": true, "weak-crypto": true}
	hostOSes      = map[string]bool{"linux": true, "windows": true}
	arches        = map[string]bool{"amd64": true, "arm64": true, "386": true, "arm": true, "ppc64le": true, "s390x": true, "riscv64": true}
)

// Parse decodes and structurally validates a contract document. Semantic lint
// (is the template *wrong* rather than malformed?) lives in package validator.
func Parse(data []byte) (*Contract, error) {
	// Aliases and tags are checked before decoding: goccy expands aliases
	// (and merge keys) without a limit, so an alias bomb must be stopped
	// first, and it has crashed on tags with no value.
	file, perr := parser.ParseBytes(data, 0)
	var anchors map[string]ast.Node
	if perr == nil {
		var err error
		if anchors, err = checkAliases(file); err != nil {
			return nil, err
		}
	}
	var raw rawContract
	if err := decodeMerged(data, &raw, perr, yaml.Strict()); err != nil {
		return nil, err
	}
	if perr != nil { // the decoder reports syntax errors itself; a backstop
		return nil, fmt.Errorf("invalid YAML: %w", perr)
	}
	if err := checkDocument(file, anchors); err != nil {
		return nil, err
	}
	c := &Contract{
		APIVersion: raw.APIVersion,
		Kind:       raw.Kind,
		Metadata:   raw.Metadata,
		Base:       raw.Base,
		Requires:   raw.Requires,
		Service: Service{
			Ports:       raw.Service.Ports,
			Command:     []string(raw.Service.Command),
			Environment: raw.Service.Environment,
			Healthcheck: raw.Service.Healthcheck,
			Sidecars:    raw.Service.Sidecars,
			User:        raw.Service.User,
			CapAdd:      raw.Service.CapAdd,
			CapDrop:     raw.Service.CapDrop,
			Devices:     raw.Service.Devices,
			Sanitizer:   raw.Service.Sanitizer,
		},
		States: map[string]*State{},
	}
	for name, rs := range raw.States {
		if rs == nil {
			c.States[name] = nil
			continue
		}
		c.States[name] = &State{
			Name:        name,
			Image:       rs.Image,
			Digest:      rs.Digest,
			Patch:       rs.Patch,
			Overlay:     rs.Overlay,
			Environment: rs.Environment,
			Command:     []string(rs.Command),
			Sidecars:    rs.Sidecars,
			Seed:        rs.Seed,
			Verify:      rs.Verify,
		}
	}
	// Which base keys are present, even with an empty value: the schema
	// rejects `context: ""` on an image base like any other foreign key.
	// Likewise which keys each sidecar writes: `image: ""` or `digest: ""`
	// next to a build is a key the schema rejects there.
	// Which keys each state writes: on a source or build base the schema
	// rejects `image: ""` there like any other image.
	var keys struct {
		Base     map[string]any `yaml:"base"`
		Metadata map[string]any `yaml:"metadata"`
		Service  struct {
			Sidecars []map[string]any `yaml:"sidecars"`
		} `yaml:"service"`
		States map[string]map[string]any `yaml:"states"`
	}
	if err := decodeMerged(data, &keys, nil); err != nil {
		return nil, err
	}
	if err := c.checkStructure(keys.Base, keys.Service.Sidecars, keys.States); err != nil {
		return nil, err
	}
	if err := c.Metadata.checkWrittenEmpty(keys.Metadata); err != nil {
		return nil, err
	}
	return c, nil
}

// DecodeYAML decodes a contract document into v with the guards Parse applies
// to its own decode, for callers that read only part of a contract (the
// loader's peek): aliases, merge keys and tags are checked first, so an alias
// bomb or a tag with no value is an error rather than a hang or a crash, and
// a panic in the decoder is returned as an error. Merge keys are resolved as
// Parse resolves them, so a key overriding a merged one reads the same here.
// It does not validate the document; use Parse for that.
func DecodeYAML(data []byte, v any, opts ...yaml.DecodeOption) error {
	file, perr := parser.ParseBytes(data, 0)
	if perr == nil {
		if _, err := checkAliases(file); err != nil {
			return err
		}
	}
	if err := decodeMerged(data, v, perr, opts...); err != nil {
		return err
	}
	if perr != nil {
		return fmt.Errorf("invalid YAML: %w", perr)
	}
	return nil
}

// unmarshal runs goccy's decoder, returning its error formatted, and a panic
// in it (a decoder bug on input the checks before it did not foresee) as an
// error too: perr, the parser's error if any, or the panic value.
func unmarshal(data []byte, v any, perr error, opts ...yaml.DecodeOption) (err error) {
	defer func() {
		if r := recover(); r != nil {
			if perr != nil {
				err = fmt.Errorf("invalid YAML: %w", perr)
				return
			}
			err = fmt.Errorf("invalid YAML: the document could not be decoded (%v)", r)
		}
	}()
	if err := yaml.UnmarshalWithOptions(data, v, opts...); err != nil {
		return fmt.Errorf("invalid YAML: %s", strings.TrimSpace(yaml.FormatError(err, false, false)))
	}
	return nil
}

// checkWrittenEmpty rejects an enum key written with an empty or null value
// (`severity: ""`), which decodes like a key left out but which the schema
// rejects: only leaving the key out gives the default. present holds the
// metadata keys as written.
func (m Metadata) checkWrittenEmpty(present map[string]any) error {
	for _, f := range []struct {
		key, val string
	}{{"severity", m.Severity}, {"detection", m.Detection}, {"fidelity", m.Fidelity}, {"verification", m.Verification}} {
		if _, ok := present[f.key]; ok && f.val == "" {
			return se("metadata/"+f.key, "must not be empty; leave the key out for the default")
		}
	}
	var runs []any
	switch v := present["verified_on"].(type) {
	case map[string]any:
		runs = []any{v}
	case []any:
		runs = v
	}
	for i, r := range runs {
		run, ok := r.(map[string]any)
		if _, has := run["platform"]; !ok || !has || i >= len(m.VerifiedOn) || m.VerifiedOn[i].Platform != "" {
			continue
		}
		loc := "metadata/verified_on"
		if len(runs) > 1 {
			loc = fmt.Sprintf("%s/%d", loc, i)
		}
		return se(loc+"/platform", "must not be empty; leave it out for a native run")
	}
	return nil
}

// check enforces metadata.verified_on's schema rules: every run is well
// formed, and no two ran on the same host and platform (the later stamp
// replaces the earlier).
func (r VerifiedRuns) check() error {
	const loc = "metadata/verified_on"
	if r != nil && len(r) == 0 {
		return se(loc, "must record at least one run (or be left out)")
	}
	for i, v := range r {
		at := loc
		if len(r) > 1 {
			at = fmt.Sprintf("%s/%d", loc, i)
		}
		if err := v.check(at); err != nil {
			return err
		}
		for _, prev := range r[:i] {
			if prev.SameHost(v) {
				return se(at+"/host", "a run on %s is recorded more than once; keep one run per host and platform", v.RanOn())
			}
		}
	}
	return nil
}

// check enforces the schema rules of one verified_on run at loc.
func (v *VerifiedOn) check(loc string) error {
	if _, err := time.Parse(time.DateOnly, v.Date); err != nil || len(v.Date) != len(time.DateOnly) {
		return se(loc+"/date", "%q must be an ISO date (YYYY-MM-DD)", v.Date)
	}
	if strings.TrimSpace(v.Vulnsuite) == "" {
		return se(loc+"/vulnsuite", "is required")
	}
	if !platformRe.MatchString(v.Host) {
		return se(loc+"/host", "%q must be an os/arch platform such as linux/amd64", v.Host)
	}
	if v.Platform != "" && !platformRe.MatchString(v.Platform) {
		return se(loc+"/platform", "%q must be an os/arch platform such as linux/amd64", v.Platform)
	}
	seen := map[string]bool{}
	for i, f := range v.CPUFlags {
		if !cpuFlagRe.MatchString(f) {
			return se(fmt.Sprintf("%s/cpu_flags/%d", loc, i), "%q must match %s", f, cpuFlagRe)
		}
		if seen[f] {
			return se(fmt.Sprintf("%s/cpu_flags/%d", loc, i), "%q is listed more than once", f)
		}
		seen[f] = true
	}
	if len(v.States) == 0 {
		return se(loc+"/states", "must name at least one state")
	}
	seen = map[string]bool{}
	for i, st := range v.States {
		if st != StateVulnerable && st != StatePatched {
			return se(fmt.Sprintf("%s/states/%d", loc, i), "%q is not one of vulnerable, patched", st)
		}
		if seen[st] {
			return se(fmt.Sprintf("%s/states/%d", loc, i), "%q is listed more than once", st)
		}
		seen[st] = true
	}
	return nil
}

func se(loc, format string, args ...any) error {
	return &SchemaError{Loc: loc, Message: fmt.Sprintf(format, args...)}
}

// baseKeys are the keys each base kind allows, besides kind itself.
var baseKeys = map[string]map[string]bool{
	BaseImage:  {"image": true, "digest": true},
	BaseSource: {"repo": true, "commit": true, "dockerfile": true, "build_args": true},
	BaseBuild:  {"context": true, "dockerfile": true, "build_args": true},
}

// checkStructure enforces the same rules as schemas/contract.schema.json.
// present holds the keys written under base, empty values included,
// sidecarKeys those of each service sidecar, in order, and stateKeys those of
// each state.
func (c *Contract) checkStructure(present map[string]any, sidecarKeys []map[string]any, stateKeys map[string]map[string]any) error {
	if c.APIVersion != APIVersion {
		return se("apiVersion", "must be %q (got %q)", APIVersion, c.APIVersion)
	}
	if c.Kind != Kind {
		return se("kind", "must be %q", Kind)
	}
	m := c.Metadata
	if !idRe.MatchString(m.ID) || len(m.ID) < idMinLen || len(m.ID) > idMaxLen {
		return se("metadata/id", "%q must match %s and be %d-%d characters", m.ID, idRe, idMinLen, idMaxLen)
	}
	if strings.TrimSpace(m.Summary) == "" {
		return se("metadata/summary", "is required")
	}
	for i, r := range m.VulnRefs {
		if !vulnRefRe.MatchString(r) {
			return se(fmt.Sprintf("metadata/vuln_refs/%d", i), "%q must be a CVE-, GHSA- or PREFIX-ID reference", r)
		}
	}
	for i, r := range m.CWE {
		if !cweRe.MatchString(r) {
			return se(fmt.Sprintf("metadata/cwe/%d", i), "%q must look like CWE-22", r)
		}
	}
	if m.Severity != "" && !severities[m.Severity] {
		return se("metadata/severity", "%q is not one of info, low, medium, high, critical", m.Severity)
	}
	if m.Detection != "" && !detections[m.Detection] {
		return se("metadata/detection", "%q is not one of scanner, custom-only", m.Detection)
	}
	if m.Fidelity != "" && !fidelities[m.Fidelity] {
		return se("metadata/fidelity", "%q is not one of real, simulated", m.Fidelity)
	}
	if m.Verification != "" && !verifications[m.Verification] {
		return se("metadata/verification", "%q is not one of verified, unverified", m.Verification)
	}
	if err := m.VerifiedOn.check(); err != nil {
		return err
	}
	seenClass := map[string]bool{}
	for i, cl := range m.Class {
		if !classes[cl] {
			return se(fmt.Sprintf("metadata/class/%d", i), "%q is not one of vuln, misconfig, exposure, default-login, weak-crypto", cl)
		}
		if seenClass[cl] {
			return se(fmt.Sprintf("metadata/class/%d", i), "class %q is listed more than once", cl)
		}
		seenClass[cl] = true
	}
	if m.Disclosed != "" {
		if _, err := time.Parse(time.DateOnly, m.Disclosed); err != nil {
			return se("metadata/disclosed", "%q must be an ISO date (YYYY-MM-DD)", m.Disclosed)
		}
	}
	if m.Group != "" && !handleRe.MatchString(m.Group) {
		return se("metadata/group", "%q must match %s", m.Group, handleRe)
	}
	if m.Variant != "" && !handleRe.MatchString(m.Variant) {
		return se("metadata/variant", "%q must match %s", m.Variant, handleRe)
	}
	if m.Variant != "" && m.Group == "" {
		return se("metadata/variant", "a variant needs a group")
	}

	b := c.Base
	if allowed, ok := baseKeys[b.Kind]; ok {
		for _, k := range sortedKeys(present) {
			if k != "kind" && !allowed[k] {
				switch b.Kind {
				case BaseImage:
					return se("base", "kind: image allows only image and digest")
				case BaseSource:
					return se("base", "kind: source allows only repo, commit, dockerfile, build_args")
				default:
					return se("base", "kind: build allows only context, dockerfile, build_args")
				}
			}
		}
	}
	switch b.Kind {
	case BaseImage:
		if b.Image == "" {
			return se("base/image", "is required for kind: image")
		}
	case BaseSource:
		if b.Repo == "" || b.Commit == "" {
			return se("base", "kind: source requires repo and commit")
		}
		if !repoRe.MatchString(b.Repo) {
			return se("base/repo", "%q must not start with '-' or contain whitespace or control characters", b.Repo)
		}
		if !commitRe.MatchString(b.Commit) {
			return se("base/commit", "%q must be a commit id or a branch or tag name "+
				"(letters, digits, _ @ + - . /; not starting with '-' or '.', no '..')", b.Commit)
		}
	case BaseBuild:
		if b.Context == "" {
			return se("base/context", "is required for kind: build")
		}
		if err := checkLocalPath(b.Context); err != nil {
			return se("base/context", "%q %v", b.Context, err)
		}
	default:
		return se("base/kind", "%q is not one of image, source, build", b.Kind)
	}
	for _, k := range []string{"digest", "dockerfile"} {
		if v, ok := present[k]; ok && v == "" {
			return se("base/"+k, "must not be empty; leave the key out instead")
		}
	}
	if b.Digest != "" && !digestRe.MatchString(b.Digest) {
		return se("base/digest", "must look like sha256:<64 hex>")
	}
	if err := checkImageRef("base/image", b.Image); err != nil {
		return err
	}
	if b.Dockerfile != "" {
		if err := checkLocalPath(b.Dockerfile); err != nil {
			return se("base/dockerfile", "%q %v", b.Dockerfile, err)
		}
	}

	for i, o := range c.Requires.HostOS {
		if !hostOSes[o] {
			return se(fmt.Sprintf("requires/host_os/%d", i), "%q is not one of linux, windows", o)
		}
	}
	for i, a := range c.Requires.Arch {
		if !arches[a] {
			return se(fmt.Sprintf("requires/arch/%d", i), "%q is not a known GOARCH (amd64, arm64, ...)", a)
		}
	}
	seenFlag := map[string]bool{}
	for i, f := range c.Requires.CPUFlags {
		if !cpuFlagRe.MatchString(f) {
			return se(fmt.Sprintf("requires/cpu_flags/%d", i), "%q is not a /proc/cpuinfo flag name (lower-case letters, digits, _)", f)
		}
		if seenFlag[f] {
			return se(fmt.Sprintf("requires/cpu_flags/%d", i), "%q is listed more than once", f)
		}
		seenFlag[f] = true
	}
	if p := c.Requires.Probe; p != nil {
		if strings.TrimSpace(p.Run) == "" {
			return se("requires/probe/run", "must be a non-empty shell command")
		}
		if strings.TrimSpace(p.Reason) == "" {
			return se("requires/probe/reason", "must say what a host that fails the probe lacks")
		}
		if t := p.Timeout; t != "" {
			if !timeoutRe.MatchString(t) {
				return se("requires/probe/timeout", "must look like 30s or 2m")
			}
			if d, err := ParseDuration(t, 0); err != nil || d <= 0 || d > MaxRequiresProbeTimeout {
				return se("requires/probe/timeout", "%q must be greater than 0 and at most %s", t, fmtDuration(MaxRequiresProbeTimeout))
			}
		}
	}

	s := c.Service
	if len(s.Ports) == 0 {
		return se("service/ports", "at least one port is required")
	}
	seenPort := map[int]bool{}
	for i, p := range s.Ports {
		if p.Container < 1 || p.Container > 65535 {
			return se(fmt.Sprintf("service/ports/%d/container", i), "must be 1..65535")
		}
		if p.Protocol != "" && !protocols[p.Protocol] {
			return se(fmt.Sprintf("service/ports/%d/protocol", i), "%q is not a known protocol", p.Protocol)
		}
		if seenPort[p.Container] {
			return se(fmt.Sprintf("service/ports/%d/container", i), "port %d is declared more than once", p.Container)
		}
		seenPort[p.Container] = true
	}
	if err := checkCommand("service/command", s.Command); err != nil {
		return err
	}
	if err := checkEnvKeys("service/environment", s.Environment); err != nil {
		return err
	}
	if s.User != "" && !userRe.MatchString(s.User) {
		return se("service/user", "must be uid or uid:gid")
	}
	for _, cp := range append(append([]string{}, s.CapAdd...), s.CapDrop...) {
		if !capRe.MatchString(cp) {
			return se("service/cap_add|cap_drop", "%q must be an upper-case capability name", cp)
		}
	}
	for _, d := range s.Devices {
		if !deviceRe.MatchString(d) {
			return se("service/devices", "%q must be a /dev path", d)
		}
		if !allowedDevice(d) {
			return se("service/devices", "%q is not an allowed device (allowed: /dev/kvm, /dev/net/tun, /dev/fuse, /dev/vhost-net, /dev/vhost-vsock, /dev/dri/cardN, /dev/dri/renderDN); raw disk/memory and other host devices are never needed for a target", d)
		}
	}
	if s.Healthcheck.HTTP != nil && s.Healthcheck.TCP != nil {
		// #151: one check, one port. With both, the check from here used
		// http on the primary port while the check inside the target sent
		// HTTP to the tcp port.
		return se("service/healthcheck", "set http or tcp, not both")
	}
	if hc := s.Healthcheck.TCP; hc != nil {
		// 0 (or no port) checks the primary port.
		if err := checkProbeNums("service/healthcheck/tcp", hc.Port, 0); err != nil {
			return err
		}
	}
	if t := s.Healthcheck.Timeout; t != "" {
		if !timeoutRe.MatchString(t) {
			return se("service/healthcheck/timeout", "%q must look like 60s or 5m", t)
		}
		if d, err := ParseDuration(t, 0); err != nil || d <= 0 || d > MaxHealthcheckTimeout {
			return se("service/healthcheck/timeout", "%q must be greater than 0 and at most %s", t, fmtDuration(MaxHealthcheckTimeout))
		}
	}
	if san := s.Sanitizer; san != nil {
		if san.LogDir == "" {
			return se("service/sanitizer/log_dir", "is required")
		}
		if err := checkLogDir(san.LogDir); err != nil {
			return se("service/sanitizer/log_dir", "%q %v", san.LogDir, err)
		}
	}
	seenSidecar := map[string]bool{}
	for i, sc := range s.Sidecars {
		loc := fmt.Sprintf("service/sidecars/%d", i)
		if sc.Build != nil {
			if err := checkSidecarBuild(loc, sc, keysAt(sidecarKeys, i)); err != nil {
				return err
			}
		} else if sc.Name == "" || sc.Image == "" {
			return se(loc, "name and image are required")
		} else if !sidecarNameRe.MatchString(sc.Name) || len(sc.Name) > maxSidecarName {
			return se(loc+"/name", sidecarNameMsg, sc.Name, sidecarNameRe, maxSidecarName)
		}
		// Each sidecar's name is its alias on the sidecar network, and DNS
		// names ignore case (as TargetAliasFor does): db and DB collide.
		if seenSidecar[strings.ToLower(sc.Name)] {
			return se(loc+"/name", "sidecar %q is declared more than once (names are compared ignoring case)", sc.Name)
		}
		if a := c.TargetAliasFor(sc.Name); a != "" {
			return se(loc+"/name", sidecarAliasMsg, sc.Name, a)
		}
		seenSidecar[strings.ToLower(sc.Name)] = true
		if sc.Digest != "" && !digestRe.MatchString(sc.Digest) {
			return se(loc+"/digest", "must look like sha256:<64 hex>")
		}
		if err := checkImageRef(loc+"/image", sc.Image); err != nil {
			return err
		}
		if err := checkCommand(loc+"/command", sc.Command); err != nil {
			return err
		}
		if err := checkEnvKeys(loc+"/environment", sc.Environment); err != nil {
			return err
		}
	}

	if len(c.States) == 0 || !c.HasState(StateVulnerable) {
		return se("states/vulnerable", "is required")
	}
	// Check names before contents, and states in a fixed order, so a contract
	// with several errors always reports the same one (ranging over the map
	// would pick one at random).
	names := make([]string, 0, len(c.States))
	for name := range c.States {
		names = append(names, name)
	}
	sort.Strings(names)
	for _, name := range names {
		if !has(StateNames, name) {
			return se("states/"+name, "unknown state; only vulnerable and patched are allowed")
		}
	}
	for _, name := range StateNames {
		st, ok := c.States[name]
		if !ok {
			continue
		}
		if st == nil {
			return se("states/"+name, "must be a mapping")
		}
		loc := "states/" + name
		if st.Digest != "" && !digestRe.MatchString(st.Digest) {
			return se(loc+"/digest", "must look like sha256:<64 hex>")
		}
		if err := checkImageRef(loc+"/image", st.Image); err != nil {
			return err
		}
		// A source or build base builds every state from the same checkout or
		// context; nothing runs FROM a state image there, so one would be
		// silently ignored and "patched" would still be the vulnerable build.
		if b.Kind != BaseImage {
			if _, written := stateKeys[name]["image"]; written || st.Image != "" {
				return se(loc+"/image", "a per-state image applies only to kind: image; a %s base builds every state from its own source, so make the states differ with a patch or overlay", b.Kind)
			}
			if st.Digest != "" {
				return se(loc+"/digest", "pins a per-state image, which applies only to kind: image")
			}
		} else if st.Digest != "" && st.Image == "" {
			// EffectiveImage reads the digest only with the image it pins; on
			// its own it would be ignored and the state would run the base.
			return se(loc+"/digest", "pins a per-state image; set image too (the base is pinned by base.digest)")
		} else if _, written := stateKeys[name]["image"]; written && st.Image == "" {
			// The schema's pattern rejects it too; read as "no image" it
			// would quietly run the base.
			return se(loc+"/image", "must not be empty; leave the key out to run the base image")
		}
		if st.Patch != "" {
			if err := checkLocalPath(st.Patch); err != nil {
				return se(loc+"/patch", "%q %v", st.Patch, err)
			}
		}
		for i, o := range st.Overlay {
			if o.Src == "" || o.Dest == "" {
				return se(fmt.Sprintf("%s/overlay/%d", loc, i), "src and dest are required")
			}
			if err := checkLocalPath(o.Src); err != nil {
				return se(fmt.Sprintf("%s/overlay/%d/src", loc, i), "%q %v", o.Src, err)
			}
			if err := checkOverlayDest(o.Dest, b.Kind == BaseImage); err != nil {
				return se(fmt.Sprintf("%s/overlay/%d/dest", loc, i), "%q %v", o.Dest, err)
			}
			if o.Mode != "" && !modeRe.MatchString(o.Mode) {
				return se(fmt.Sprintf("%s/overlay/%d/mode", loc, i), "must be an octal mode like 0644")
			}
		}
		for _, k := range sortedKeys(st.Environment) {
			if err := CheckEnv(k, st.Environment[k]); err != nil {
				return se(loc+"/environment", "%v", err)
			}
		}
		if err := checkCommand(loc+"/command", st.Command); err != nil {
			return err
		}
		scNames := make([]string, 0, len(st.Sidecars))
		for scName := range st.Sidecars {
			scNames = append(scNames, scName)
		}
		sort.Strings(scNames)
		for _, scName := range scNames {
			ov := st.Sidecars[scName]
			if ov.Image == "" {
				return se(fmt.Sprintf("%s/sidecars/%s/image", loc, scName), "is required")
			}
			if ov.Digest != "" && !digestRe.MatchString(ov.Digest) {
				return se(fmt.Sprintf("%s/sidecars/%s/digest", loc, scName), "must look like sha256:<64 hex>")
			}
			if err := checkImageRef(fmt.Sprintf("%s/sidecars/%s/image", loc, scName), ov.Image); err != nil {
				return err
			}
			found := false
			for _, sc := range c.Service.Sidecars {
				if sc.Name == scName {
					found = true
					break
				}
			}
			if !found {
				return se(fmt.Sprintf("%s/sidecars/%s", loc, scName), "no service sidecar named %q to override", scName)
			}
		}
		for i, step := range st.Seed {
			if step.Run == "" {
				return se(fmt.Sprintf("%s/seed/%d/run", loc, i), "is required")
			}
		}
		for i, p := range st.Verify {
			ploc := fmt.Sprintf("%s/verify/%d", loc, i)
			n := 0
			if p.HTTP != nil {
				n++
				if err := checkProbeNums(ploc+"/http", p.HTTP.Port, p.HTTP.Timeout); err != nil {
					return err
				}
			}
			if p.Exec != nil {
				n++
				if p.Exec.Run == "" {
					return se(ploc+"/exec/run", "is required")
				}
				if err := checkProbeNums(ploc+"/exec", 0, p.Exec.Timeout); err != nil {
					return err
				}
			}
			if p.TCP != nil {
				n++
				if p.TCP.Port == 0 {
					return se(ploc+"/tcp/port", "is required")
				}
				if err := checkProbeNums(ploc+"/tcp", p.TCP.Port, p.TCP.Timeout); err != nil {
					return err
				}
			}
			if p.Net != nil {
				n++
				if len(p.Net.Steps) == 0 {
					return se(ploc+"/net/steps", "at least one step is required")
				}
				if err := checkProbeNums(ploc+"/net", p.Net.Port, p.Net.Timeout); err != nil {
					return err
				}
				if err := checkNetReads(ploc+"/net", p.Net.Steps); err != nil {
					return err
				}
			}
			if p.Sequence != nil {
				n++
				if err := checkSequence(ploc+"/sequence", p.Sequence); err != nil {
					return err
				}
			}
			if n != 1 {
				return se(ploc, "exactly one of http, exec, tcp, net, sequence must be set")
			}
		}
	}
	return nil
}

// sidecarNameRe is the name of a sidecar, which is its network alias and part
// of a built sidecar's image tag (sidecar-<name>-<hash>): a Docker tag's
// characters, at most maxSidecarName long.
var sidecarNameRe = regexp.MustCompile(`^[A-Za-z0-9][A-Za-z0-9_.-]*$`)

// maxSidecarName is the longest DNS label (RFC 1035): a sidecar resolves
// under its name, and a resolver refuses a longer label (#165). It also keeps
// a built sidecar's tag within Docker's 128 characters.
const maxSidecarName = 63

// sidecarNameMsg explains a bad sidecar name.
const sidecarNameMsg = "%q must match %s and be at most %d characters: a sidecar's name is its network alias (a DNS label), part of its container name and of a built sidecar's image tag"

// sidecarAliasMsg explains a sidecar named like one of the target's network
// aliases (#172).
const sidecarAliasMsg = "%q is the target's network alias %s on the sidecar network; Docker accepts the duplicate and DNS round-robins between target and sidecar, so rename the sidecar"

// keysAt returns the i-th sidecar's key set (nil when out of range).
func keysAt(keys []map[string]any, i int) map[string]any {
	if i < len(keys) {
		return keys[i]
	}
	return nil
}

// checkInlineDigest checks the digest written inline in an image reference
// (image@sha256:...): when there is one, it must be a full sha256 digest.
// `nginx@sha256:abc` would otherwise pass as an unpinned image (under
// -allow-unpinned) and fail only when it is pulled (#158).
func checkInlineDigest(loc, image string) error {
	if !strings.Contains(image, "@") {
		return nil
	}
	if d := InlineDigest(image); !digestRe.MatchString(d) {
		return se(loc, "%q: the digest after @ must look like sha256:<64 hex>", image)
	}
	return nil
}

// imageRefPattern is Docker's image reference grammar (distribution/reference:
// NameRegexp, then an optional TagRegexp tag), with the digest narrowed to the
// only form a contract accepts, @sha256:<64 hex>. schemas/contract.schema.json
// uses the same pattern for every image field, and TestImageRefPattern checks
// it against the distribution/reference module. A reference that does not
// match (whitespace, a newline, upper case in the repository) cannot be
// pulled, and a newline would add an instruction to a generated FROM line.
const imageRefPattern = `^(?:(?:(?:[a-zA-Z0-9]|[a-zA-Z0-9][a-zA-Z0-9-]*[a-zA-Z0-9])(?:\.(?:[a-zA-Z0-9]|[a-zA-Z0-9][a-zA-Z0-9-]*[a-zA-Z0-9]))*|\[(?:[a-fA-F0-9:]+)\])(?::[0-9]+)?/)?` +
	`[a-z0-9]+(?:(?:[._]|__|[-]+)[a-z0-9]+)*(?:/[a-z0-9]+(?:(?:[._]|__|[-]+)[a-z0-9]+)*)*` +
	`(?::[\w][\w.-]{0,127})?(?:@sha256:[0-9a-f]{64})?$`

var imageRefRe = regexp.MustCompile(imageRefPattern)

// checkImageRef checks an image reference: a full digest when one is written
// inline, and Docker's reference grammar. "" (an image left out) passes.
func checkImageRef(loc, image string) error {
	if image == "" {
		return nil
	}
	if err := checkInlineDigest(loc, image); err != nil {
		return err
	}
	if err := CheckImageRef(image); err != nil {
		return se(loc, "%v", err)
	}
	return nil
}

// CheckImageRef reports whether image is a valid Docker image reference
// (name[:tag][@sha256:<64 hex>], lower-case repository, no whitespace or
// control characters). The builder re-checks the reference it writes into a
// generated FROM line with it.
func CheckImageRef(image string) error {
	if !imageRefRe.MatchString(image) {
		return fmt.Errorf("%q is not a valid image reference (name[:tag][@sha256:<64 hex>]: a lower-case repository, no whitespace or control characters)", image)
	}
	return nil
}

// checkEnvKeys checks the names of an environment passed at run time
// (service and sidecar environment): `A=B: x` would set A, and an empty name
// is refused by Docker only when the container is created (#158). Values may
// hold newlines, as nothing bakes them into a Dockerfile.
func checkEnvKeys(loc string, env map[string]string) error {
	for _, k := range sortedKeys(env) {
		if err := CheckEnvKey(k); err != nil {
			return se(loc, "%v", err)
		}
	}
	return nil
}

// checkCommand rejects a command whose program (the string form, or the
// list's first element) is empty: it would replace the image's command, and
// in a state the service's too, with one that cannot be started.
func checkCommand(loc string, cmd []string) error {
	if len(cmd) > 0 && cmd[0] == "" {
		return se(loc, "the program (the string, or the list's first element) must not be empty; leave the key out for the image's command")
	}
	return nil
}

// checkSidecarBuild checks a sidecar with a build: no image or digest next to
// it (present holds the keys written, empty values included), a name that can
// be part of an image tag, and a context and Dockerfile under the base build
// path rules.
func checkSidecarBuild(loc string, sc Sidecar, present map[string]any) error {
	_, hasImage := present["image"]
	if hasImage || sc.Image != "" {
		return se(loc, "set either image or build, not both")
	}
	if _, hasDigest := present["digest"]; hasDigest || sc.Digest != "" {
		return se(loc+"/digest", "pins an image; a built sidecar is pinned by its content and takes no digest")
	}
	if sc.Name == "" {
		return se(loc+"/name", "is required")
	}
	if !sidecarNameRe.MatchString(sc.Name) || len(sc.Name) > maxSidecarName {
		return se(loc+"/name", sidecarNameMsg, sc.Name, sidecarNameRe, maxSidecarName)
	}
	b := sc.Build
	if b.Context == "" {
		return se(loc+"/build/context", "is required")
	}
	if err := checkLocalPath(b.Context); err != nil {
		return se(loc+"/build/context", "%q %v", b.Context, err)
	}
	_, hasDockerfile := present["build"].(map[string]any)["dockerfile"]
	if b.Dockerfile != "" || hasDockerfile {
		if err := checkLocalPath(b.Dockerfile); err != nil {
			return se(loc+"/build/dockerfile", "%q %v", b.Dockerfile, err)
		}
	}
	return nil
}

// sanitizerKindRe is an expect_sanitizer kind: a sanitizer's bug class as its
// report names it, e.g. heap-use-after-free.
var sanitizerKindRe = regexp.MustCompile(`^[a-z-]+$`)

// checkSequence enforces a sequence probe's shape. The cross-step rules
// (freeze/resume balance, what may run while frozen, sidecar names) are
// semantic and live in package validator.
func checkSequence(loc string, s *SequenceProbe) error {
	if s.Attempts < 0 || s.Attempts > MaxSequenceAttempts {
		return se(loc+"/attempts", "must be 1..%d", MaxSequenceAttempts)
	}
	if s.MinHits < 0 {
		return se(loc+"/min_hits", "must be at least 1")
	}
	if s.MinHitCount() > s.AttemptCount() {
		return se(loc+"/min_hits", "%d is more than attempts (%d)", s.MinHitCount(), s.AttemptCount())
	}
	if s.Timeout < 0 {
		return se(loc+"/timeout", "must be greater than 0")
	}
	if len(s.Steps) == 0 {
		return se(loc+"/steps", "at least one step is required")
	}
	for i, st := range s.Steps {
		sloc := fmt.Sprintf("%s/steps/%d", loc, i)
		if st.kinds() != 1 {
			return se(sloc, "exactly one of exec, freeze, resume, sleep, expect_sanitizer, expect_log, http, tcp, net must be set")
		}
		switch {
		case st.Exec != nil:
			if st.Exec.Run == "" {
				return se(sloc+"/exec/run", "is required")
			}
			if err := checkProbeNums(sloc+"/exec", 0, st.Exec.Timeout); err != nil {
				return err
			}
		case st.Sleep != nil:
			if st.Sleep.MS < 1 || st.Sleep.MS > MaxSleepMS {
				return se(sloc+"/sleep/ms", "must be 1..%d", MaxSleepMS)
			}
		case st.ExpectSanitizer != nil:
			if e := st.ExpectSanitizer; !e.None && !sanitizerKindRe.MatchString(e.Kind) {
				if e.Kind == "" {
					return se(sloc+"/expect_sanitizer/kind", "is required")
				}
				return se(sloc+"/expect_sanitizer/kind", "%q must match %s (the bug class, e.g. heap-use-after-free)", e.Kind, sanitizerKindRe)
			}
		case st.ExpectLog != nil:
			if *st.ExpectLog == "" {
				return se(sloc+"/expect_log", "must be a non-empty regexp")
			}
		case st.HTTP != nil:
			if err := checkProbeNums(sloc+"/http", st.HTTP.Port, st.HTTP.Timeout); err != nil {
				return err
			}
		case st.TCP != nil:
			if st.TCP.Port == 0 {
				return se(sloc+"/tcp/port", "is required")
			}
			if err := checkProbeNums(sloc+"/tcp", st.TCP.Port, st.TCP.Timeout); err != nil {
				return err
			}
		case st.Net != nil:
			if len(st.Net.Steps) == 0 {
				return se(sloc+"/net/steps", "at least one step is required")
			}
			if err := checkProbeNums(sloc+"/net", st.Net.Port, st.Net.Timeout); err != nil {
				return err
			}
			if err := checkNetReads(sloc+"/net", st.Net.Steps); err != nil {
				return err
			}
		}
	}
	return nil
}

// checkLogDir validates service.sanitizer.log_dir: an absolute, canonical
// directory in the target, written with overlay dest's characters.
func checkLogDir(dir string) error {
	if !destCharRe.MatchString(dir) {
		return errors.New("must be a plain path (letters, digits and . _ @ % + = : , / -; no whitespace, quotes, $ or control characters)")
	}
	if !strings.HasPrefix(dir, "/") {
		return errors.New("must be an absolute path in the target")
	}
	for _, seg := range strings.Split(dir, "/") {
		if seg == ".." {
			return errors.New("must not contain .. segments")
		}
	}
	if dir == "/" {
		return errors.New("must name a directory, not the root")
	}
	if path.Clean(dir) != dir {
		return errors.New("must be canonical: no trailing /, no // and no . segments")
	}
	return nil
}

// checkProbeNums enforces a probe's port range (0 = the default, primary port)
// and a non-negative timeout (0 = the default).
func checkProbeNums(loc string, port int, timeout float64) error {
	if port < 0 || port > 65535 {
		return se(loc+"/port", "must be 1..65535")
	}
	if timeout < 0 {
		return se(loc+"/timeout", "must be greater than 0")
	}
	return nil
}

// checkNetReads bounds each net step's read: (0 = the default 4096; an
// explicit 0 or negative value is rejected by checkNodeType).
func checkNetReads(loc string, steps []NetStep) error {
	for i, st := range steps {
		if st.Read < 0 || st.Read > MaxNetRead {
			return se(fmt.Sprintf("%s/steps/%d/read", loc, i), "must be 1..%d", MaxNetRead)
		}
	}
	return nil
}

// fmtDuration prints d in the contract's short form (24h, 90m, 30s).
func fmtDuration(d time.Duration) string {
	switch {
	case d%time.Hour == 0:
		return fmt.Sprintf("%dh", d/time.Hour)
	case d%time.Minute == 0:
		return fmt.Sprintf("%dm", d/time.Minute)
	}
	return fmt.Sprintf("%ds", d/time.Second)
}

// allowedDevices are the host devices a template may pass through (still
// consent-gated at run time by -allow-host-access). Everything else is
// rejected at parse time: a denylist of raw disk/memory devices cannot be made
// complete (LVM /dev/<vg>/<lv>, zvols, nbd, rbd, /dev/root, by-id links, …), and
// none of those is ever needed to stand up a vulnerable service.
var allowedDevices = []*regexp.Regexp{
	regexp.MustCompile(`^/dev/kvm$`),         // KVM/QEMU targets
	regexp.MustCompile(`^/dev/net/tun$`),     // VPN / tunnelling services
	regexp.MustCompile(`^/dev/fuse$`),        // FUSE file systems
	regexp.MustCompile(`^/dev/vhost-net$`),   // virtio networking for QEMU
	regexp.MustCompile(`^/dev/vhost-vsock$`), // virtio vsock for QEMU
	regexp.MustCompile(`^/dev/dri/(card|renderD)[0-9]+$`),
}

// allowedDevice reports whether d is an exact, canonical path on the device
// allowlist. Non-canonical spellings (/dev//kvm) are refused rather than
// cleaned: the daemon resolves them, so the string that is checked must be
// the string that is passed through.
func allowedDevice(d string) bool {
	if path.Clean(d) != d {
		return false
	}
	for _, re := range allowedDevices {
		if re.MatchString(d) {
			return true
		}
	}
	return false
}

func sortedKeys[V any](m map[string]V) []string {
	keys := make([]string, 0, len(m))
	for k := range m {
		keys = append(keys, k)
	}
	sort.Strings(keys)
	return keys
}
