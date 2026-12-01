// Package contract defines the vulnerable-target contract: a portable,
// reproducible description of a vulnerable system and its patched
// counterpart.
//
// Design goals (a template describes how to stand up a vulnerable system and
// its patched twin; community-maintainable, one portable folder per target):
//
//   - One folder per target. The contract is a single YAML file plus any patch
//     and overlay files it references, all relative to the folder, so a
//     template is self-contained and runs on any device with Docker.
//   - Nix-inspired reproducibility: the base is pinned (an image digest, or an
//     upstream source at a pinned commit), and a state is reached from that
//     base by a patch and/or config overlay. Templates that share a base reuse
//     one built image, keyed by content.
//   - The scanner is NOT part of this. A target is something you build, stand
//     up and scan with your own probe.
package contract

import (
	"crypto/sha256"
	"encoding/binary"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io/fs"
	"math"
	"os"
	"path/filepath"
	"regexp"
	"slices"
	"sort"
	"strconv"
	"strings"
	"time"
)

// APIVersion is the contract version this build of vulnsuite speaks.
const APIVersion = "vulnsuite/v1"

// Kind is the only document kind.
const Kind = "Target"

// State names.
const (
	StateVulnerable = "vulnerable"
	StatePatched    = "patched"
)

// StateNames lists the states a contract may declare, in canonical order.
var StateNames = []string{StateVulnerable, StatePatched}

// Fidelity values.
const (
	FidelityReal      = "real"      // runs the genuine affected software
	FidelitySimulated = "simulated" // a stand-in that reproduces the behaviour
)

// Fidelities lists the allowed fidelity values.
var Fidelities = []string{FidelityReal, FidelitySimulated}

// Verification values: whether a target's states have been proven on a host
// that can run them.
const (
	VerificationVerified   = "verified"   // someone ran every state and verify passed (the default)
	VerificationUnverified = "unverified" // statically valid, but nobody has run it yet
)

// Verifications lists the allowed verification values.
var Verifications = []string{VerificationVerified, VerificationUnverified}

// Finding-class values. A target may carry one or more (taxonomy v2): the class
// is the *kind* of finding, orthogonal to the product surface it lives on (the
// top directory level).
const (
	ClassVuln         = "vuln"          // a tracked software vulnerability (usually a CVE)
	ClassMisconfig    = "misconfig"     // an insecure configuration of otherwise-sound software
	ClassExposure     = "exposure"      // sensitive data or an interface reachable that should not be
	ClassDefaultLogin = "default-login" // ships with, or accepts, default/weak credentials
	ClassWeakCrypto   = "weak-crypto"   // weak or broken cryptography
)

// Classes lists the allowed finding-class values, in canonical order.
var Classes = []string{ClassVuln, ClassMisconfig, ClassExposure, ClassDefaultLogin, ClassWeakCrypto}

// cveIDRe matches a bare CVE id (and captures its year), for CVE/KEV/year
// derivation from vuln_refs.
var cveIDRe = regexp.MustCompile(`^CVE-(\d{4})-\d{4,7}$`)

// ImageRepoPrefix is the local repository prefix for images vulnsuite builds.
const ImageRepoPrefix = "vulnsuite"

var durationRe = regexp.MustCompile(`^(\d+)([smh])$`)

// ParseDuration parses the contract's short duration form ("60s", "5m", "1h").
// An empty string returns def. A value too large for a time.Duration (about
// 290 years) is an error, not a silently wrapped or truncated duration.
func ParseDuration(text string, def time.Duration) (time.Duration, error) {
	text = strings.TrimSpace(text)
	if text == "" {
		return def, nil
	}
	m := durationRe.FindStringSubmatch(text)
	if m == nil {
		return 0, fmt.Errorf("bad duration %q (want e.g. 60s, 5m)", text)
	}
	unit := time.Second
	switch m[2] {
	case "m":
		unit = time.Minute
	case "h":
		unit = time.Hour
	}
	n, err := strconv.ParseInt(m[1], 10, 64)
	if err != nil || n > int64(math.MaxInt64/unit) {
		return 0, fmt.Errorf("duration %q is out of range", text)
	}
	return time.Duration(n) * unit, nil
}

// MaxHealthcheckTimeout bounds service.healthcheck.timeout.
const MaxHealthcheckTimeout = 24 * time.Hour

// Port is a port the target listens on inside the container.
type Port struct {
	Container int    `yaml:"container" json:"container"`
	Protocol  string `yaml:"protocol,omitempty" json:"protocol,omitempty"`
	// Publish also publishes this port on the host (host mode) and includes it
	// in scanner target lists. The primary port is always published; this opts a
	// secondary port in. Ignored on the primary port, which is always published.
	Publish bool `yaml:"publish,omitempty" json:"publish,omitempty"`
}

// IsHTTP reports whether the port speaks HTTP(S).
func (p Port) IsHTTP() bool { return p.Protocol == "http" || p.Protocol == "https" }

// Scheme is the URL scheme a scanner should use for this port ("" for raw TCP).
func (p Port) Scheme() string {
	if p.IsHTTP() {
		return p.Protocol
	}
	return ""
}

// HTTPProbe is a raw HTTP request plus assertions on the response.
type HTTPProbe struct {
	Method        string            `yaml:"method,omitempty" json:"method,omitempty"`
	Port          int               `yaml:"port,omitempty" json:"port,omitempty"` // target a non-primary port (default: the primary port)
	Path          string            `yaml:"path,omitempty" json:"path,omitempty"`
	RawPath       string            `yaml:"raw_path,omitempty" json:"raw_path,omitempty"`
	Headers       map[string]string `yaml:"headers,omitempty" json:"headers,omitempty"`
	Body          string            `yaml:"body,omitempty" json:"body,omitempty"`
	Status        *int              `yaml:"status,omitempty" json:"status,omitempty"`
	StatusIn      []int             `yaml:"status_in,omitempty" json:"status_in,omitempty"`
	BodyMatches   string            `yaml:"body_matches,omitempty" json:"body_matches,omitempty"`
	BodyAbsent    string            `yaml:"body_absent,omitempty" json:"body_absent,omitempty"`
	HeaderMatches map[string]string `yaml:"header_matches,omitempty" json:"header_matches,omitempty"`
	HeaderAbsent  []string          `yaml:"header_absent,omitempty" json:"header_absent,omitempty"`
	Timeout       float64           `yaml:"timeout,omitempty" json:"timeout,omitempty"`
}

// Asserts reports whether the probe asserts anything at all.
func (h HTTPProbe) Asserts() bool {
	return h.Status != nil || len(h.StatusIn) > 0 || h.Strong()
}

// Strong reports whether the probe asserts on the body or a response header
// (a much stronger claim than a status code alone).
func (h HTTPProbe) Strong() bool {
	return h.BodyMatches != "" || h.BodyAbsent != "" || len(h.HeaderMatches) > 0 || len(h.HeaderAbsent) > 0
}

// ExecProbe runs a command inside the target container. StdoutMatches is
// matched against the command's stdout and stderr together: the engines
// return the exec's two streams combined.
type ExecProbe struct {
	Run           string  `yaml:"run" json:"run"`
	ExpectExit    *int    `yaml:"expect_exit,omitempty" json:"expect_exit,omitempty"`
	StdoutMatches string  `yaml:"stdout_matches,omitempty" json:"stdout_matches,omitempty"`
	Timeout       float64 `yaml:"timeout,omitempty" json:"timeout,omitempty"`
}

// TCPProbe opens a raw TCP connection, optionally sends bytes, and matches the banner.
type TCPProbe struct {
	Port          int     `yaml:"port" json:"port"`
	Send          string  `yaml:"send,omitempty" json:"send,omitempty"`
	BannerMatches string  `yaml:"banner_matches,omitempty" json:"banner_matches,omitempty"`
	Closed        bool    `yaml:"closed,omitempty" json:"closed,omitempty"` // assert the port is NOT open (connection refused/unreachable)
	Timeout       float64 `yaml:"timeout,omitempty" json:"timeout,omitempty"`
}

// NetStep is one step of a scripted TCP dialogue: optionally send bytes, then
// read the response and assert on it. The first step usually only reads (a
// server banner).
type NetStep struct {
	Send         string `yaml:"send,omitempty" json:"send,omitempty"`
	Expect       string `yaml:"expect,omitempty" json:"expect,omitempty"`               // regex the response must match
	ExpectAbsent string `yaml:"expect_absent,omitempty" json:"expect_absent,omitempty"` // regex the response must NOT match
	Read         int    `yaml:"read,omitempty" json:"read,omitempty"`                   // bytes to read after this step, 1..MaxNetRead (default 4096; unset = the default)
	NoRead       bool   `yaml:"no_read,omitempty" json:"no_read,omitempty"`             // send without reading a response
}

// NetProbe runs an ordered send/expect dialogue over one TCP connection, for
// multi-step protocols (FTP SITE commands, SMTP, line protocols) that a
// single-shot tcp probe cannot express.
type NetProbe struct {
	Port    int       `yaml:"port,omitempty" json:"port,omitempty"`
	TLS     bool      `yaml:"tls,omitempty" json:"tls,omitempty"`
	Steps   []NetStep `yaml:"steps" json:"steps"`
	Timeout float64   `yaml:"timeout,omitempty" json:"timeout,omitempty"`
}

// Probe proves a target is genuinely in its declared state. Exactly one of the
// kinds is set.
type Probe struct {
	HTTP     *HTTPProbe     `yaml:"http,omitempty" json:"http,omitempty"`
	Exec     *ExecProbe     `yaml:"exec,omitempty" json:"exec,omitempty"`
	TCP      *TCPProbe      `yaml:"tcp,omitempty" json:"tcp,omitempty"`
	Net      *NetProbe      `yaml:"net,omitempty" json:"net,omitempty"`
	Sequence *SequenceProbe `yaml:"sequence,omitempty" json:"sequence,omitempty"`
}

// Kind returns "http", "exec", "tcp", "net", "sequence" or "" when nothing is set.
func (p Probe) Kind() string {
	switch {
	case p.HTTP != nil:
		return "http"
	case p.Exec != nil:
		return "exec"
	case p.TCP != nil:
		return "tcp"
	case p.Net != nil:
		return "net"
	case p.Sequence != nil:
		return "sequence"
	}
	return ""
}

// Sequence limits and defaults.
const (
	DefaultSequenceAttempts = 1
	MaxSequenceAttempts     = 10
	DefaultSequenceMinHits  = 1
	DefaultSequenceTimeout  = 60 * time.Second
	MaxSleepMS              = 10000
)

// SequenceProbe is an ordered list of steps run as one attempt, repeated up to
// Attempts times, for targets whose flaw is a race: the core freezes and
// resumes the target between steps and reads sanitizer reports and logs
// written during the attempt. Zero values mean the defaults.
type SequenceProbe struct {
	Attempts int            `yaml:"attempts,omitempty" json:"attempts,omitempty"` // 1..10, default 1
	MinHits  int            `yaml:"min_hits,omitempty" json:"min_hits,omitempty"` // 1..attempts, default 1
	Timeout  float64        `yaml:"timeout,omitempty" json:"timeout,omitempty"`   // seconds per attempt, default 60
	Steps    []SequenceStep `yaml:"steps" json:"steps"`
}

// AttemptCount is Attempts, defaulted.
func (s SequenceProbe) AttemptCount() int {
	if s.Attempts <= 0 {
		return DefaultSequenceAttempts
	}
	return s.Attempts
}

// MinHitCount is MinHits, defaulted.
func (s SequenceProbe) MinHitCount() int {
	if s.MinHits <= 0 {
		return DefaultSequenceMinHits
	}
	return s.MinHits
}

// TimeoutDuration is the bound on one attempt, defaulted.
func (s SequenceProbe) TimeoutDuration() time.Duration {
	if s.Timeout <= 0 {
		return DefaultSequenceTimeout
	}
	if s.Timeout >= float64(math.MaxInt64)/float64(time.Second) {
		// A huge value would overflow to a negative duration, which ends
		// every attempt at once: treat it as unbounded instead.
		return time.Duration(math.MaxInt64)
	}
	return time.Duration(s.Timeout * float64(time.Second))
}

// HasNetworkStep reports whether a step reaches the target over the network
// (http, tcp or net), which needs a path from this host to it.
func (s *SequenceProbe) HasNetworkStep() bool {
	if s == nil {
		return false
	}
	for _, st := range s.Steps {
		if st.HTTP != nil || st.TCP != nil || st.Net != nil {
			return true
		}
	}
	return false
}

// SequenceStep is one step of a sequence. Exactly one of the kinds is set.
type SequenceStep struct {
	Exec            *SequenceExec    `yaml:"exec,omitempty" json:"exec,omitempty"`
	Freeze          *FreezeStep      `yaml:"freeze,omitempty" json:"freeze,omitempty"`
	Resume          *ResumeStep      `yaml:"resume,omitempty" json:"resume,omitempty"`
	Sleep           *SleepStep       `yaml:"sleep,omitempty" json:"sleep,omitempty"`
	ExpectSanitizer *ExpectSanitizer `yaml:"expect_sanitizer,omitempty" json:"expect_sanitizer,omitempty"`
	ExpectLog       *string          `yaml:"expect_log,omitempty" json:"expect_log,omitempty"` // Go regexp
	HTTP            *HTTPProbe       `yaml:"http,omitempty" json:"http,omitempty"`
	TCP             *TCPProbe        `yaml:"tcp,omitempty" json:"tcp,omitempty"`
	Net             *NetProbe        `yaml:"net,omitempty" json:"net,omitempty"`
}

// Kind returns the step's kind ("exec", "freeze", "resume", "sleep",
// "expect_sanitizer", "expect_log", "http", "tcp", "net"), or "" when nothing
// is set.
func (s SequenceStep) Kind() string {
	switch {
	case s.Exec != nil:
		return "exec"
	case s.Freeze != nil:
		return "freeze"
	case s.Resume != nil:
		return "resume"
	case s.Sleep != nil:
		return "sleep"
	case s.ExpectSanitizer != nil:
		return "expect_sanitizer"
	case s.ExpectLog != nil:
		return "expect_log"
	case s.HTTP != nil:
		return "http"
	case s.TCP != nil:
		return "tcp"
	case s.Net != nil:
		return "net"
	}
	return ""
}

// kinds counts the kinds set on the step (exactly one is valid).
func (s SequenceStep) kinds() int {
	n := 0
	for _, set := range []bool{s.Exec != nil, s.Freeze != nil, s.Resume != nil, s.Sleep != nil,
		s.ExpectSanitizer != nil, s.ExpectLog != nil, s.HTTP != nil, s.TCP != nil, s.Net != nil} {
		if set {
			n++
		}
	}
	return n
}

// IsNetwork reports whether the step reaches the target over the network.
func (s SequenceStep) IsNetwork() bool { return s.HTTP != nil || s.TCP != nil || s.Net != nil }

// SequenceExec is an exec step: an exec probe, run in the target or, with
// Container, in the named sidecar.
type SequenceExec struct {
	ExecProbe `yaml:",inline"`
	Container string `yaml:"container,omitempty" json:"container,omitempty"` // a sidecar name; empty = the target
}

// InTarget reports whether the command runs in the target container.
func (e SequenceExec) InTarget() bool { return e.Container == "" }

// Asserts reports whether the step states an expectation of its own (an exit
// code or an stdout match), as opposed to only driving the target.
func (e SequenceExec) Asserts() bool { return e.ExpectExit != nil || e.StdoutMatches != "" }

// FreezeStep pauses the target container (never a sidecar). No options in v1.
type FreezeStep struct{}

// ResumeStep unpauses the target container. No options in v1.
type ResumeStep struct{}

// SleepStep waits a fixed time.
type SleepStep struct {
	MS int `yaml:"ms" json:"ms"` // 1..MaxSleepMS
}

// SanitizerNone is the scalar form of expect_sanitizer: no report expected.
const SanitizerNone = "none"

// ExpectSanitizer asserts on the sanitizer reports written during an attempt:
// either none at all (None, written `expect_sanitizer: none`), or one of class
// Kind whose first stack has a frame matching the Go regexp Frame.
type ExpectSanitizer struct {
	None  bool   `yaml:"-" json:"-"`
	Kind  string `yaml:"kind" json:"kind"`
	Frame string `yaml:"frame,omitempty" json:"frame,omitempty"`
}

// Positive reports whether the step expects a report (a hit), not its absence.
func (e ExpectSanitizer) Positive() bool { return !e.None }

// rawExpectSanitizer is the mapping form of expect_sanitizer.
type rawExpectSanitizer struct {
	Kind  string `yaml:"kind"`
	Frame string `yaml:"frame,omitempty"`
}

// UnmarshalYAML accepts the scalar none or a {kind, frame} mapping.
func (e *ExpectSanitizer) UnmarshalYAML(unmarshal func(interface{}) error) error {
	var s string
	if err := unmarshal(&s); err == nil {
		if s != SanitizerNone {
			return fmt.Errorf("expect_sanitizer must be %q or a mapping { kind, frame }, got %q", SanitizerNone, s)
		}
		*e = ExpectSanitizer{None: true}
		return nil
	}
	var m map[string]any
	if err := unmarshal(&m); err != nil {
		return fmt.Errorf("expect_sanitizer must be %q or a mapping { kind, frame }", SanitizerNone)
	}
	var raw rawExpectSanitizer
	if err := unmarshal(&raw); err != nil {
		return fmt.Errorf("expect_sanitizer: %w", err) // e.g. an unknown key
	}
	*e = ExpectSanitizer{Kind: raw.Kind, Frame: raw.Frame}
	return nil
}

// MarshalYAML writes the scalar none or the mapping.
func (e ExpectSanitizer) MarshalYAML() (interface{}, error) {
	if e.None {
		return SanitizerNone, nil
	}
	return rawExpectSanitizer{Kind: e.Kind, Frame: e.Frame}, nil
}

// MarshalJSON writes "none" or {"kind", "frame"}.
func (e ExpectSanitizer) MarshalJSON() ([]byte, error) {
	if e.None {
		return json.Marshal(SanitizerNone)
	}
	return json.Marshal(struct {
		Kind  string `json:"kind"`
		Frame string `json:"frame,omitempty"`
	}{e.Kind, e.Frame})
}

// Sanitizer is service.sanitizer: where the target's sanitizer runtime writes
// its reports, which a sequence's expect_sanitizer steps read.
type Sanitizer struct {
	// LogDir is an absolute, canonical directory in the target. The template
	// points log_path (e.g. ASAN_OPTIONS=log_path=<LogDir>/asan) into it.
	LogDir string `yaml:"log_dir" json:"log_dir"`
}

// OverlayFile is a file from the template folder written into the image.
type OverlayFile struct {
	Src  string `yaml:"src" json:"src"`
	Dest string `yaml:"dest" json:"dest"`
	Mode string `yaml:"mode,omitempty" json:"mode,omitempty"`
}

// SeedStep is a command run inside the container once it is up.
type SeedStep struct {
	Run string `yaml:"run" json:"run"`
}

// Base is the reusable, content-addressed foundation of a target.
type Base struct {
	Kind       string            `yaml:"kind" json:"kind"` // image | source | build
	Image      string            `yaml:"image,omitempty" json:"image,omitempty"`
	Digest     string            `yaml:"digest,omitempty" json:"digest,omitempty"`
	Repo       string            `yaml:"repo,omitempty" json:"repo,omitempty"`
	Commit     string            `yaml:"commit,omitempty" json:"commit,omitempty"`
	Dockerfile string            `yaml:"dockerfile,omitempty" json:"dockerfile,omitempty"`
	Context    string            `yaml:"context,omitempty" json:"context,omitempty"`
	BuildArgs  map[string]string `yaml:"build_args,omitempty" json:"build_args,omitempty"`
}

// Base kinds.
const (
	BaseImage  = "image"
	BaseSource = "source"
	BaseBuild  = "build"
)

// Pinned reports whether the base is reproducible on another device. For a
// source base this only checks that a commit is set; the validator also checks
// that it is a full commit id rather than a branch or tag.
func (b Base) Pinned() bool {
	switch b.Kind {
	case BaseImage:
		return RefPinned(b.Image, b.Digest)
	case BaseSource:
		return b.Commit != ""
	}
	return true // a local build context is self-contained
}

// RefPinned reports whether an image reference is pinned to a digest, either
// by a separate digest field or inline (image@sha256:...). Either must be a
// full sha256 digest (sha256: and 64 lower-case hex digits): `httpd@sha256:`
// or `@sha256:zzz` pins nothing.
func RefPinned(image, digest string) bool {
	return digestRe.MatchString(digest) || digestRe.MatchString(InlineDigest(image))
}

// InlineDigest returns the digest written inline in an image reference
// (what follows "@" in image@sha256:...), or "" when there is none.
func InlineDigest(image string) string {
	_, d, _ := strings.Cut(image, "@")
	return d
}

// DigestConflict reports whether an image reference carries an inline digest
// that differs from its digest field. The digest field wins (pinRef replaces
// the inline one), so the inline digest written next to it is never used.
func DigestConflict(image, digest string) bool {
	inline := InlineDigest(image)
	return digest != "" && inline != "" && inline != digest
}

// DockerfilePath is the Dockerfile's path inside a source or build context:
// Dockerfile when none is set, and slash-separated (see SlashPath).
func (b Base) DockerfilePath() string { return dockerfilePath(b.Dockerfile) }

// SlashPath turns a template path into the slash-separated form Docker
// expects. A contract path may be written with backslashes: checkLocalPath
// and ConfinedPath treat "\" as a separator on every OS, so the path that was
// checked (and found on disk) is the slash form, and that is what is sent to
// the daemon, whose Linux side would otherwise look for a file literally
// named "docker\Dockerfile" (#165).
func SlashPath(p string) string { return strings.ReplaceAll(p, `\`, "/") }

func dockerfilePath(df string) string {
	if df == "" {
		return "Dockerfile"
	}
	return SlashPath(df)
}

// ImageRef is the fully pinned image reference of an image base.
func (b Base) ImageRef() string {
	if b.Kind != BaseImage || b.Image == "" {
		return ""
	}
	return pinRef(b.Image, b.Digest)
}

// ContentKey is the stable identity of the base, for image reuse.
func (b Base) ContentKey() string {
	df := b.DockerfilePath()
	switch b.Kind {
	case BaseImage:
		return "image:" + b.ImageRef()
	case BaseSource:
		return fmt.Sprintf("source:%s@%s:%s", b.Repo, b.Commit, df)
	}
	return fmt.Sprintf("build:%s:%s", b.Context, df)
}

func pinRef(image, digest string) string {
	if digest == "" {
		return image
	}
	if i := strings.Index(image, "@"); i >= 0 {
		image = image[:i]
	}
	return image + "@" + digest
}

// State describes how one state (vulnerable or patched) is reached from the base.
type State struct {
	Name        string                     `yaml:"-" json:"name"`
	Image       string                     `yaml:"image,omitempty" json:"image,omitempty"`
	Digest      string                     `yaml:"digest,omitempty" json:"digest,omitempty"`
	Patch       string                     `yaml:"patch,omitempty" json:"patch,omitempty"`
	Overlay     []OverlayFile              `yaml:"overlay,omitempty" json:"overlay,omitempty"`
	Environment map[string]string          `yaml:"environment,omitempty" json:"environment,omitempty"`
	Command     []string                   `yaml:"command,omitempty" json:"command,omitempty"`
	Sidecars    map[string]SidecarOverride `yaml:"sidecars,omitempty" json:"sidecars,omitempty"`
	Seed        []SeedStep                 `yaml:"seed,omitempty" json:"seed,omitempty"`
	Verify      []Probe                    `yaml:"verify,omitempty" json:"verify,omitempty"`
}

// SidecarRef is the image ref to run for sc in this state: a per-state override
// if present, otherwise the sidecar's own image. A built sidecar has no image
// of its own, so without an override this is ""; Contract.SidecarImage also
// knows the built image's tag.
func (s State) SidecarRef(sc Sidecar) string {
	if ov, ok := s.Sidecars[sc.Name]; ok && ov.Image != "" {
		return pinRef(ov.Image, ov.Digest)
	}
	return sc.Ref()
}

// BuildsSidecar reports whether this state runs sc from the image built from
// its build context: sc has a build and the state does not swap it for an
// image.
func (s State) BuildsSidecar(sc Sidecar) bool {
	if sc.Build == nil {
		return false
	}
	ov, ok := s.Sidecars[sc.Name]
	return !ok || ov.Image == ""
}

// EffectiveImage is the image ref for this state if it is image-based (a
// per-state override wins over the base). Empty for source/local builds.
func (s State) EffectiveImage(base Base) string {
	if s.Image != "" {
		return pinRef(s.Image, s.Digest)
	}
	if base.Kind == BaseImage {
		return base.ImageRef()
	}
	return ""
}

// Healthcheck tells the runner when the target is ready.
type Healthcheck struct {
	HTTP    *HTTPHealth `yaml:"http,omitempty" json:"http,omitempty"`
	TCP     *TCPHealth  `yaml:"tcp,omitempty" json:"tcp,omitempty"`
	Timeout string      `yaml:"timeout,omitempty" json:"timeout,omitempty"`
}

// HTTPHealth is an HTTP readiness check.
type HTTPHealth struct {
	Path   string `yaml:"path,omitempty" json:"path,omitempty"`
	Status int    `yaml:"status,omitempty" json:"status,omitempty"`
}

// TCPHealth is a TCP readiness check.
type TCPHealth struct {
	Port int `yaml:"port,omitempty" json:"port,omitempty"`
}

// Empty reports whether no healthcheck is declared.
func (h Healthcheck) Empty() bool { return h.HTTP == nil && h.TCP == nil && h.Timeout == "" }

// Sidecar is a helper container started next to the target. It runs either a
// prebuilt image (Image, pinned with Digest) or an image built from a context
// in the template (Build); exactly one of the two is set.
type Sidecar struct {
	Name   string `yaml:"name" json:"name"`
	Image  string `yaml:"image" json:"image,omitempty"`
	Digest string `yaml:"digest,omitempty" json:"digest,omitempty"`
	// Build builds the sidecar's image from a context in the template, like a
	// kind: build base. The image is tagged by content (SidecarTag), so it is
	// pinned by construction.
	Build       *SidecarBuild     `yaml:"build,omitempty" json:"build,omitempty"`
	Command     []string          `yaml:"command,omitempty" json:"command,omitempty"`
	Environment map[string]string `yaml:"environment,omitempty" json:"environment,omitempty"`
}

// Ref is the sidecar's pinned image reference ("" for a built sidecar).
func (s Sidecar) Ref() string { return pinRef(s.Image, s.Digest) }

// SidecarBuild is a sidecar's build: a Dockerfile and its context, inside the
// template folder, under the same path rules as a kind: build base.
type SidecarBuild struct {
	// Context is the build context, relative to the template folder.
	Context string `yaml:"context" json:"context"`
	// Dockerfile is the Dockerfile's path inside the context (default
	// Dockerfile).
	Dockerfile string            `yaml:"dockerfile,omitempty" json:"dockerfile,omitempty"`
	BuildArgs  map[string]string `yaml:"build_args,omitempty" json:"build_args,omitempty"`
}

// DockerfilePath is Dockerfile, defaulted and slash-separated (see SlashPath).
func (b SidecarBuild) DockerfilePath() string { return dockerfilePath(b.Dockerfile) }

// SidecarOverride lets a state swap a sidecar's image (e.g. the patched state
// of a multi-node target running the fixed version on every node).
type SidecarOverride struct {
	Image  string `yaml:"image" json:"image"`
	Digest string `yaml:"digest,omitempty" json:"digest,omitempty"`
}

// Service is how the target is run.
type Service struct {
	Ports       []Port            `yaml:"ports" json:"ports"`
	Command     []string          `yaml:"command,omitempty" json:"command,omitempty"`
	Environment map[string]string `yaml:"environment,omitempty" json:"environment,omitempty"`
	Healthcheck Healthcheck       `yaml:"healthcheck,omitempty" json:"healthcheck,omitempty"`
	Sidecars    []Sidecar         `yaml:"sidecars,omitempty" json:"sidecars,omitempty"`
	User        string            `yaml:"user,omitempty" json:"user,omitempty"`
	CapAdd      []string          `yaml:"cap_add,omitempty" json:"cap_add,omitempty"`
	CapDrop     []string          `yaml:"cap_drop,omitempty" json:"cap_drop,omitempty"`
	Devices     []string          `yaml:"devices,omitempty" json:"devices,omitempty"`
	// Sanitizer, when set, names the directory a sanitizer-instrumented
	// target writes its reports to (for sequence expect_sanitizer steps). It
	// is read at run time and is not part of any image's content hash.
	Sanitizer *Sanitizer `yaml:"sanitizer,omitempty" json:"sanitizer,omitempty"`
}

// PrimaryPort is the port a scanner should be pointed at: the first HTTP port,
// else the first declared port.
func (s Service) PrimaryPort() Port {
	for _, p := range s.Ports {
		if p.IsHTTP() {
			return p
		}
	}
	if len(s.Ports) > 0 {
		return s.Ports[0]
	}
	return Port{}
}

// HostPublishPorts returns the ports made reachable to a scanner: the primary
// port (always, first), then every additional port marked publish: true, in
// declared order. Deduplicated by container port. This is the same set in every
// exposure mode -- published on the host in host mode, reached at the container
// (or macvlan) IP otherwise.
func (s Service) HostPublishPorts() []Port {
	primary := s.PrimaryPort()
	seen := map[int]bool{}
	var out []Port
	if primary.Container != 0 {
		out = append(out, primary)
		seen[primary.Container] = true
	}
	for _, p := range s.Ports {
		if p.Publish && !seen[p.Container] {
			out = append(out, p)
			seen[p.Container] = true
		}
	}
	return out
}

// Metadata identifies and documents the target.
type Metadata struct {
	ID       string   `yaml:"id" json:"id"`
	Summary  string   `yaml:"summary" json:"summary"`
	VulnRefs []string `yaml:"vuln_refs,omitempty" json:"vuln_refs,omitempty"`
	CWE      []string `yaml:"cwe,omitempty" json:"cwe,omitempty"`
	Severity string   `yaml:"severity,omitempty" json:"severity,omitempty"`
	// Class is the finding class(es) this target carries (taxonomy v2):
	// vuln, misconfig, exposure, default-login, weak-crypto. Orthogonal to the
	// product surface (the top directory level); `list --class` filters on it.
	Class []string `yaml:"class,omitempty" json:"class,omitempty"`
	// Group is the variant-family handle this target belongs to. Targets that
	// share a group are variants of one vulnerability: `-t <group>` resolves to
	// the group's primary, and `-variants` expands to every member. A lone
	// target that sets a group is simply a nickname for its id. Pattern:
	// ^[a-z0-9]+(-[a-z0-9]+)*$.
	Group string `yaml:"group,omitempty" json:"group,omitempty"`
	// Primary marks the canonical member of a group. Exactly one member of a
	// multi-member group must set it; in a single-member group the lone member
	// is the primary implicitly.
	Primary bool `yaml:"primary,omitempty" json:"primary,omitempty"`
	// Variant discriminates this member within its group (e.g. waf-evasion),
	// and must be unique within the group. Pattern: ^[a-z0-9]+(-[a-z0-9]+)*$.
	Variant string `yaml:"variant,omitempty" json:"variant,omitempty"`
	// Disclosed is the optional public-disclosure date (YYYY-MM-DD); it drives
	// the year/since filters and a timeline view, falling back to the CVE-id
	// year when unset.
	Disclosed  string   `yaml:"disclosed,omitempty" json:"disclosed,omitempty"`
	Tags       []string `yaml:"tags,omitempty" json:"tags,omitempty"`
	References []string `yaml:"references,omitempty" json:"references,omitempty"`
	Maintainer string   `yaml:"maintainer,omitempty" json:"maintainer,omitempty"`
	Added      string   `yaml:"added,omitempty" json:"added,omitempty"`
	Updated    string   `yaml:"updated,omitempty" json:"updated,omitempty"`
	// Fidelity says whether the target runs the genuine affected software
	// (real) or a hand-written stand-in that reproduces its behaviour
	// (simulated). Real is the default and strongly preferred; simulated is
	// only honest when no public image or buildable upstream source
	// reproduces the flaw (bare-OS/device/protocol sims).
	Fidelity string `yaml:"fidelity,omitempty" json:"fidelity,omitempty"`
	// Detection says whether a stock scanner can find this target:
	//   scanner      the target reproduces a real scanner template's fingerprint
	//   custom-only  no public template exists; validate with your own probes
	Detection  string   `yaml:"detection,omitempty" json:"detection,omitempty"`
	DetectedBy []string `yaml:"detected_by,omitempty" json:"detected_by,omitempty"`
	// Verification says whether the target's states have been proven on a
	// host that can run them: verified (the default) or unverified, for a
	// contract that is statically sound but that nobody has run yet (it
	// needs hardware no maintainer has, say). validate warns on unverified.
	Verification string `yaml:"verification,omitempty" json:"verification,omitempty"`
	// VerifiedOn is the evidence of the last run that verified every state,
	// one per host and platform it was run on. `vulnsuite stamp` writes it;
	// it is not meant to be edited by hand.
	VerifiedOn VerifiedRuns `yaml:"verified_on,omitempty" json:"verified_on,omitempty"`
}

// VerifiedRuns is metadata.verified_on: the last fully verifying run on each
// host and platform. A contract writes a single run as a mapping (the form
// vulnsuite v0.5.0 reads) and several as a list of them; both decode here,
// and both encode back in the same form.
type VerifiedRuns []VerifiedOn

// UnmarshalYAML accepts one run as a mapping or several as a list.
func (r *VerifiedRuns) UnmarshalYAML(unmarshal func(interface{}) error) error {
	var shape any
	if err := unmarshal(&shape); err != nil {
		return err
	}
	switch shape.(type) {
	case nil:
		*r = nil
	case []any:
		list := []VerifiedOn{}
		if err := unmarshal(&list); err != nil {
			return err
		}
		*r = list
	case map[string]any:
		var one VerifiedOn
		if err := unmarshal(&one); err != nil {
			return err
		}
		*r = VerifiedRuns{one}
	default:
		return errors.New("verified_on must be a mapping (one run) or a list of them (one per host)")
	}
	return nil
}

// MarshalYAML writes one run as a mapping and several as a list.
func (r VerifiedRuns) MarshalYAML() (interface{}, error) {
	if len(r) == 1 {
		return r[0], nil
	}
	return []VerifiedOn(r), nil
}

// MarshalJSON mirrors the contract: one run is an object, several an array.
func (r VerifiedRuns) MarshalJSON() ([]byte, error) {
	switch len(r) {
	case 0:
		return []byte("null"), nil
	case 1:
		return json.Marshal(r[0])
	}
	return json.Marshal([]VerifiedOn(r))
}

// List returns the runs as a plain slice, never nil: an empty one when none
// is recorded.
func (r VerifiedRuns) List() []VerifiedOn {
	if r == nil {
		return []VerifiedOn{}
	}
	return []VerifiedOn(r)
}

// Latest returns the most recent run (the later entry on the same day), or
// nil when none is recorded.
func (r VerifiedRuns) Latest() *VerifiedOn {
	var latest *VerifiedOn
	for i := range r {
		if latest == nil || r[i].Date >= latest.Date {
			latest = &r[i]
		}
	}
	return latest
}

// With returns the runs with vo recorded: it replaces the run on the same
// host and platform in place, or else is appended. r is not modified.
func (r VerifiedRuns) With(vo VerifiedOn) VerifiedRuns {
	out := slices.Clone(r)
	for i := range out {
		if out[i].SameHost(vo) {
			out[i] = vo
			return out
		}
	}
	return append(out, vo)
}

// SameHost reports whether v and o ran on the same host and image platform,
// so that the later one supersedes the earlier.
func (v VerifiedOn) SameHost(o VerifiedOn) bool {
	return v.Host == o.Host && v.Platform == o.Platform
}

// RanOn describes where the run happened: the host, and the image platform
// when it ran under emulation.
func (v VerifiedOn) RanOn() string {
	if v.Platform != "" {
		return v.Host + " running " + v.Platform
	}
	return v.Host
}

// VerifiedOn records when, with which vulnsuite and on what host every state
// of a target last verified ok: metadata.verified_on.
type VerifiedOn struct {
	// Date is the day of the run (YYYY-MM-DD).
	Date string `yaml:"date" json:"date"`
	// Vulnsuite is the version of the vulnsuite that ran it.
	Vulnsuite string `yaml:"vulnsuite" json:"vulnsuite"`
	// Host is the daemon's os/arch, e.g. linux/amd64.
	Host string `yaml:"host" json:"host"`
	// Platform is the image platform when it differed from Host (the target
	// ran under emulation).
	Platform string `yaml:"platform,omitempty" json:"platform,omitempty"`
	// CPUFlags are the requires.cpu_flags the host was checked to have.
	CPUFlags []string `yaml:"cpu_flags,omitempty" json:"cpu_flags,omitempty"`
	// States are the states that verified ok, in canonical order.
	States []string `yaml:"states" json:"states"`
}

// Requires declares what the container host must provide for a target to run.
// The tooling preflights it against the detected host and skips, or runs under
// emulation, with a precise reason instead of hanging.
type Requires struct {
	// HostOS is the container-host OS(es) the target supports (default [linux]).
	HostOS []string `yaml:"host_os,omitempty" json:"host_os,omitempty"`
	// Arch is the host CPU arch(es) the target runs on natively (empty = any).
	Arch []string `yaml:"arch,omitempty" json:"arch,omitempty"`
	// Emulation permits running under qemu when the host arch is not in Arch
	// (default true). Set false for timing-sensitive or virt-backed targets.
	Emulation *bool `yaml:"emulation,omitempty" json:"emulation,omitempty"`
	// KVM marks a target that needs /dev/kvm + nested virtualization (e.g. a
	// Windows guest via dockur/windows); only a linux/amd64 host provides it.
	KVM bool `yaml:"kvm,omitempty" json:"kvm,omitempty"`
	// CPUFlags are CPU feature flags the daemon's machine must have, as Linux
	// names them in /proc/cpuinfo (e.g. avx512vbmi, bmi2; "Features" on
	// arm64). They rule out emulation: qemu does not provide them.
	CPUFlags []string `yaml:"cpu_flags,omitempty" json:"cpu_flags,omitempty"`
	// Probe is a host check for what no dedicated field covers (a kernel
	// version, cgroup v2, a sysctl, a device): a shell command run in the
	// target's image before anything starts. A non-zero exit skips the target
	// with Reason.
	Probe *RequiresProbe `yaml:"probe,omitempty" json:"probe,omitempty"`
}

// DefaultRequiresProbeTimeout bounds a requires.probe without a timeout.
const DefaultRequiresProbeTimeout = 30 * time.Second

// MaxRequiresProbeTimeout bounds requires.probe.timeout, as
// MaxHealthcheckTimeout bounds the healthcheck's.
const MaxRequiresProbeTimeout = 24 * time.Hour

// RequiresProbe is requires.probe.
type RequiresProbe struct {
	// Run is a /bin/sh -c command; exit 0 means the host can run the target.
	Run string `yaml:"run" json:"run"`
	// Reason is the skip reason shown when Run exits non-zero.
	Reason string `yaml:"reason" json:"reason"`
	// Timeout bounds Run (<n>s|m|h, greater than 0 and at most 24h, default
	// 30s); running out fails the target.
	Timeout string `yaml:"timeout,omitempty" json:"timeout,omitempty"`
}

// TimeoutDuration is Timeout parsed (DefaultRequiresProbeTimeout when unset).
func (p RequiresProbe) TimeoutDuration() time.Duration {
	d, err := ParseDuration(p.Timeout, DefaultRequiresProbeTimeout)
	if err != nil || d <= 0 {
		return DefaultRequiresProbeTimeout
	}
	return d
}

// EmulationAllowed reports whether qemu emulation is permitted (default true;
// never with CPUFlags, which emulation cannot provide).
func (r Requires) EmulationAllowed() bool {
	return len(r.CPUFlags) == 0 && (r.Emulation == nil || *r.Emulation)
}

// Empty reports whether no requirements are declared.
func (r Requires) Empty() bool {
	return len(r.HostOS) == 0 && len(r.Arch) == 0 && r.Emulation == nil && !r.KVM && len(r.CPUFlags) == 0 && r.Probe == nil
}

// Contract is a fully loaded target template.
type Contract struct {
	APIVersion string            `yaml:"apiVersion" json:"apiVersion"`
	Kind       string            `yaml:"kind" json:"kind"`
	Metadata   Metadata          `yaml:"metadata" json:"metadata"`
	Base       Base              `yaml:"base" json:"base"`
	Service    Service           `yaml:"service" json:"service"`
	Requires   Requires          `yaml:"requires,omitempty" json:"requires,omitempty"`
	States     map[string]*State `yaml:"states" json:"states"`

	// Folder is the template directory; SourcePath the contract file. Both
	// absolute, both set by the loader.
	Folder     string `yaml:"-" json:"folder"`
	SourcePath string `yaml:"-" json:"source_path"`
	// SourceData is the contract file as the loader read it, so that
	// StampSource can tell whether the file changed since.
	SourceData []byte `yaml:"-" json:"-"`
}

// ID is a shortcut for Metadata.ID.
func (c *Contract) ID() string { return c.Metadata.ID }

// Updated returns the last-updated date, defaulting to Added when unset.
func (c *Contract) Updated() string {
	if c.Metadata.Updated == "" {
		return c.Metadata.Added
	}
	return c.Metadata.Updated
}

// Fidelity returns the declared fidelity, defaulting to real when unset.
func (c *Contract) Fidelity() string {
	if c.Metadata.Fidelity == "" {
		return FidelityReal
	}
	return c.Metadata.Fidelity
}

// Verification returns the declared verification, defaulting to verified.
func (c *Contract) Verification() string {
	if c.Metadata.Verification == "" {
		return VerificationVerified
	}
	return c.Metadata.Verification
}

// IsUnverified reports whether the target is marked as never run.
func (c *Contract) IsUnverified() bool { return c.Verification() == VerificationUnverified }

// IsSimulated reports whether the target is a stand-in rather than the real software.
func (c *Contract) IsSimulated() bool { return c.Fidelity() == FidelitySimulated }

// Classes returns the declared finding classes (taxonomy v2).
func (c *Contract) Classes() []string { return c.Metadata.Class }

// HasClass reports whether the target carries the given finding class.
func (c *Contract) HasClass(class string) bool { return has(c.Metadata.Class, class) }

// Group returns the variant-family handle this target belongs to ("" when the
// target is not part of a group).
func (c *Contract) Group() string { return c.Metadata.Group }

// Variant returns the target's discriminator within its group ("" when unset).
func (c *Contract) Variant() string { return c.Metadata.Variant }

// IsPrimary reports whether the target is explicitly marked the canonical
// member of its group. A single-member group's lone member is primary
// implicitly, which this does not report; resolution handles that case.
func (c *Contract) IsPrimary() bool { return c.Metadata.Primary }

// IsVulnRef reports whether s is shaped like a vuln_refs id (CVE-, GHSA-, GO-,
// or a PREFIX-ID such as VS-...), case-insensitively. Callers use it to treat a
// ref-shaped selector as a reference lookup.
func IsVulnRef(s string) bool { return refShapeRe.MatchString(strings.TrimSpace(s)) }

// HasRef reports whether any vuln_ref equals ref, case-insensitively.
func (c *Contract) HasRef(ref string) bool {
	for _, r := range c.Metadata.VulnRefs {
		if strings.EqualFold(r, ref) {
			return true
		}
	}
	return false
}

// CVEs returns the CVE ids among vuln_refs, in declared order.
func (c *Contract) CVEs() []string {
	var out []string
	for _, r := range c.Metadata.VulnRefs {
		if cveIDRe.MatchString(r) {
			out = append(out, r)
		}
	}
	return out
}

// IsCVETracked reports whether any vuln_ref is a CVE id.
func (c *Contract) IsCVETracked() bool { return len(c.CVEs()) > 0 }

// Year returns the four-digit disclosure year: metadata.disclosed's year when
// set, otherwise the earliest CVE-id year, otherwise "".
func (c *Contract) Year() string {
	if len(c.Metadata.Disclosed) >= 4 {
		return c.Metadata.Disclosed[:4]
	}
	earliest := ""
	for _, r := range c.CVEs() {
		if m := cveIDRe.FindStringSubmatch(r); m != nil {
			if earliest == "" || m[1] < earliest {
				earliest = m[1]
			}
		}
	}
	return earliest
}

// DisclosedDate returns the effective ISO date used by the since filter:
// metadata.disclosed when set, otherwise Jan 1 of the derived CVE-id year,
// otherwise "". ISO dates sort lexicographically, so callers compare strings.
func (c *Contract) DisclosedDate() string {
	if c.Metadata.Disclosed != "" {
		return c.Metadata.Disclosed
	}
	if y := c.Year(); y != "" {
		return y + "-01-01"
	}
	return ""
}

// has reports membership in a string slice.
func has(list []string, v string) bool {
	for _, x := range list {
		if x == v {
			return true
		}
	}
	return false
}

// HasState reports whether the contract declares the named state.
func (c *Contract) HasState(name string) bool {
	st, ok := c.States[name]
	return ok && st != nil
}

// HasPatched reports whether a patched state exists.
func (c *Contract) HasPatched() bool { return c.HasState(StatePatched) }

// State returns the named state or an error.
func (c *Contract) State(name string) (*State, error) {
	st, ok := c.States[name]
	if !ok || st == nil {
		return nil, fmt.Errorf("template %s has no %q state", c.ID(), name)
	}
	return st, nil
}

// DeclaredStates returns the declared state names in canonical order.
func (c *Contract) DeclaredStates() []string {
	var out []string
	for _, n := range StateNames {
		if c.HasState(n) {
			out = append(out, n)
		}
	}
	return out
}

// Build kinds, cheapest first.
const (
	BuildKindImage   = "image"   // a prebuilt image, run as-is
	BuildKindOverlay = "overlay" // a prebuilt image with config files baked in
	BuildKindSource  = "source"  // cloned from a repo at a pinned commit (+ patch)
	BuildKindBuild   = "build"   // compiled from a Dockerfile in the template
)

// BuildKind reports how a state's image is produced.
func (c *Contract) BuildKind(stateName string) string {
	st, err := c.State(stateName)
	if err != nil {
		return ""
	}
	switch {
	case c.Base.Kind == BaseBuild:
		return BuildKindBuild
	case c.Base.Kind == BaseSource || st.Patch != "":
		return BuildKindSource
	case len(st.Overlay) > 0:
		return BuildKindOverlay
	}
	return BuildKindImage
}

// NeedsBuild reports whether the state produces a locally built image.
func (c *Contract) NeedsBuild(stateName string) bool {
	return c.BuildKind(stateName) != BuildKindImage
}

// ContentHash is the content-addressed tag of a built image of this state:
// identical inputs produce an identical tag, so a build is skipped and the
// existing image reused. Nix-inspired.
func (c *Contract) ContentHash(stateName string) string {
	st, err := c.State(stateName)
	if err != nil {
		return ""
	}
	// The state name is deliberately not part of the hash: the hash is the
	// identity of the *inputs*, so two states built from identical inputs are
	// recognised as identical (the validator warns about that).
	//
	// Parts that were added after the first release (a state's image override,
	// an overlay's mode) are appended only when set, so the tag of a template
	// that does not use them is unchanged and no image is rebuilt needlessly.
	parts := []string{c.Base.ContentKey()}
	if st.Image != "" {
		// An overlay build runs FROM the state's image, not the base's.
		parts = append(parts, "state-image:"+st.EffectiveImage(c.Base))
	}
	if c.Base.Kind == BaseBuild && c.Base.Context != "" {
		parts = append(parts, "context/v2:"+hashTree(c.hashPath(c.Base.Context)))
	}
	if st.Patch != "" {
		parts = append(parts, fmt.Sprintf("patch:%s:%s", st.Patch, hashFile(c.hashPath(st.Patch))))
	}
	for _, o := range st.Overlay {
		part := fmt.Sprintf("overlay:%s:%s", o.Dest, hashFile(c.hashPath(o.Src)))
		if o.Mode != "" {
			part += ":mode=" + o.Mode
		}
		parts = append(parts, part)
	}
	if len(st.Environment) > 0 {
		b, _ := json.Marshal(sortedMap(st.Environment))
		parts = append(parts, "env:"+string(b))
	}
	if len(c.Base.BuildArgs) > 0 {
		b, _ := json.Marshal(sortedMap(c.Base.BuildArgs))
		parts = append(parts, "args:"+string(b))
	}
	sum := sha256.Sum256([]byte(strings.Join(parts, "|")))
	return hex.EncodeToString(sum[:])[:12]
}

// ImageTag is the local tag a built image of this state gets.
func (c *Contract) ImageTag(stateName string) string {
	return fmt.Sprintf("%s/%s:%s-%s", ImageRepoPrefix, c.ID(), stateName, c.ContentHash(stateName))
}

// SidecarTagPrefix starts the tag of every built sidecar image.
const SidecarTagPrefix = "sidecar-"

// SidecarHash is the content-addressed hash of a built sidecar's image: its
// Dockerfile path, its context (hashed as a base build context is) and its
// build args. Its command and environment are applied when it runs and are
// not part of it. "" for an image sidecar.
func (c *Contract) SidecarHash(sc Sidecar) string {
	if sc.Build == nil {
		return ""
	}
	parts := []string{
		"sidecar-build:" + sc.Build.DockerfilePath(),
		"context/v2:" + hashTree(c.hashPath(sc.Build.Context)),
	}
	if len(sc.Build.BuildArgs) > 0 {
		b, _ := json.Marshal(sortedMap(sc.Build.BuildArgs))
		parts = append(parts, "args:"+string(b))
	}
	sum := sha256.Sum256([]byte(strings.Join(parts, "|")))
	return hex.EncodeToString(sum[:])[:12]
}

// SidecarTag is the local tag of a built sidecar's image,
// vulnsuite/<id>:sidecar-<name>-<hash>. It is the same for every state that
// runs the sidecar from its build. "" for an image sidecar.
func (c *Contract) SidecarTag(sc Sidecar) string {
	if sc.Build == nil {
		return ""
	}
	return fmt.Sprintf("%s/%s:%s%s-%s", ImageRepoPrefix, c.ID(), SidecarTagPrefix, sc.Name, c.SidecarHash(sc))
}

// SidecarImage is the image the named state runs sc from: the state's image
// override when it has one, else the built tag of a built sidecar, else the
// sidecar's own pinned image.
func (c *Contract) SidecarImage(stateName string, sc Sidecar) string {
	st := c.States[stateName]
	if st == nil {
		st = &State{}
	}
	if st.BuildsSidecar(sc) {
		return c.SidecarTag(sc)
	}
	return st.SidecarRef(sc)
}

// ImageRef is the image a state runs: the built tag when a build happens,
// otherwise the (pinned) prebuilt image.
func (c *Contract) ImageRef(stateName string) string {
	if c.NeedsBuild(stateName) {
		return c.ImageTag(stateName)
	}
	st, _ := c.State(stateName)
	return st.EffectiveImage(c.Base)
}

// ContainerName is the deterministic name of a running target.
func (c *Contract) ContainerName(stateName string) string {
	return ContainerName(c.ID(), stateName)
}

// TargetAlias is the network alias of a target in one state, e.g.
// "exposed-dotenv-file-vulnerable". It is unique per state, so with both
// states of a template running each alias resolves to exactly one container.
func TargetAlias(id, state string) string {
	return strings.ReplaceAll(id, "/", "-") + "-" + state
}

// TargetAliases are the network aliases a run gives the target on the sidecar
// network: the bare id (how sidecars reach it) and <id>-<state> for every
// state name, declared or not, so a sidecar name stays clear of a state added
// later.
func TargetAliases(id string) []string {
	out := []string{id}
	for _, s := range StateNames {
		out = append(out, TargetAlias(id, s))
	}
	return out
}

// TargetAliasFor returns the target alias a sidecar named name would collide
// with, or "" if none. DNS names compare case-insensitively, so "Demo" is
// "demo" (#172).
func (c *Contract) TargetAliasFor(name string) string {
	for _, a := range TargetAliases(c.ID()) {
		if strings.EqualFold(name, a) {
			return a
		}
	}
	return ""
}

// MaxDNSLabel is the longest label of a DNS name (RFC 1035). A network alias
// with a longer label (between dots) cannot be resolved.
const MaxDNSLabel = 63

// LongDNSLabel returns the first label of name longer than MaxDNSLabel, or "".
func LongDNSLabel(name string) string {
	for _, l := range strings.Split(name, ".") {
		if len(l) > MaxDNSLabel {
			return l
		}
	}
	return ""
}

// ContainerNamePrefix prefixes every container vulnsuite manages.
const ContainerNamePrefix = "vulnsuite-"

// ContainerName builds the container name for an id + state.
func ContainerName(id, stateName string) string {
	n := ContainerNamePrefix + strings.ReplaceAll(id, "/", "-") + "-" + stateName
	if len(n) > 120 {
		n = n[:120]
	}
	return n
}

// ParseContainerName splits a vulnsuite container name back into id + state.
func ParseContainerName(name string) (id, state string, ok bool) {
	if !strings.HasPrefix(name, ContainerNamePrefix) {
		return "", "", false
	}
	rest := strings.TrimPrefix(name, ContainerNamePrefix)
	for _, s := range StateNames {
		if strings.HasSuffix(rest, "-"+s) {
			return strings.TrimSuffix(rest, "-"+s), s, true
		}
	}
	return "", "", false
}

func sortedMap(m map[string]string) map[string]string {
	// json.Marshal already sorts map keys; this exists to make intent explicit.
	return m
}

// hashPath resolves a template path for hashing; a path that escapes the
// template folder hashes as missing rather than reading a host file.
func (c *Contract) hashPath(rel string) string {
	p, err := c.TemplatePath(rel)
	if err != nil && p == "" {
		return ""
	}
	return p
}

func hashFile(path string) string {
	if path == "" {
		return "missing"
	}
	b, err := os.ReadFile(path)
	if err != nil {
		return "missing"
	}
	sum := sha256.Sum256(b)
	return hex.EncodeToString(sum[:])[:16]
}

// hashTree hashes a build context the way it travels to the daemon: every
// directory, regular file (with whether it is executable) and symlink (by its
// link text: it is never followed, and may point outside the folder), as an
// unambiguous sequence of records. .git is skipped, as the build context
// leaves it out. Only the executable bit is hashed, the one mode bit git
// records: the rest follow the umask of whoever checked the template out, and
// must not give one template different tags on different machines.
//
// Format v2. v1 hashed paths and contents only, run together with no
// separator, so a chmod did not change the tag (a stale image was reused)
// and {a: "bc"} hashed like {ab: "c"}. The version is part of the
// ContentHash part, so a future format change is explicit.
func hashTree(root string) string {
	if root == "" {
		return "missing"
	}
	info, err := os.Stat(root)
	if err != nil || !info.IsDir() {
		return "missing"
	}
	type entry struct {
		rel  string
		path string
		info fs.FileInfo
	}
	var entries []entry
	filepath.WalkDir(root, func(p string, d fs.DirEntry, err error) error {
		if err != nil || p == root {
			return nil
		}
		if d.IsDir() && d.Name() == ".git" {
			return filepath.SkipDir
		}
		info, err := d.Info()
		if err != nil {
			return nil
		}
		t := info.Mode().Type()
		if t != 0 && t != fs.ModeDir && t != fs.ModeSymlink {
			return nil // devices, sockets, pipes are not carried
		}
		rel, _ := filepath.Rel(root, p)
		entries = append(entries, entry{filepath.ToSlash(rel), p, info})
		return nil
	})
	sort.Slice(entries, func(i, j int) bool { return entries[i].rel < entries[j].rel })
	h := sha256.New()
	// field writes a length-prefixed field, so no two record sequences can
	// produce the same byte stream.
	field := func(b []byte) {
		var n [8]byte
		binary.BigEndian.PutUint64(n[:], uint64(len(b)))
		h.Write(n[:])
		h.Write(b)
	}
	for _, e := range entries {
		mode := e.info.Mode()
		switch {
		case mode.IsDir():
			field([]byte("dir"))
			field([]byte(e.rel))
		case mode&fs.ModeSymlink != 0:
			target, err := os.Readlink(e.path)
			if err != nil {
				continue
			}
			field([]byte("symlink"))
			field([]byte(e.rel))
			field([]byte(filepath.ToSlash(target)))
		default:
			b, err := os.ReadFile(e.path)
			if err != nil {
				continue
			}
			kind := "file"
			if mode.Perm()&0o111 != 0 {
				kind = "exec"
			}
			field([]byte(kind))
			field([]byte(e.rel))
			field(b)
		}
	}
	return hex.EncodeToString(h.Sum(nil))[:16]
}
