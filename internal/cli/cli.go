// Package cli implements the vulnsuite command line.
package cli

import (
	"context"
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"io"
	"os"
	"runtime/debug"
	"sort"
	"strings"
	"text/tabwriter"
	"time"
	"unicode/utf8"

	"github.com/ruzfi/vulnsuite/pkg/engine"
	"github.com/ruzfi/vulnsuite/pkg/engine/engines"
	"github.com/ruzfi/vulnsuite/pkg/loader"
	"github.com/ruzfi/vulnsuite/pkg/templates"
)

// Exit codes.
const (
	ExitOK    = 0
	ExitFail  = 1
	ExitUsage = 2
)

// Build information, set with -ldflags at release time.
var (
	Version = "dev"
	Commit  = ""
	Date    = ""
)

// usageError marks a command-line mistake (exit 2).
type usageError struct{ msg string }

func (e usageError) Error() string { return e.msg }

// isUsage reports whether err is (or wraps) a usage error. A command that
// fails with one prints nothing on stdout, -json included (#173): the
// deferred -json emits check it.
func isUsage(err error) bool {
	var ue usageError
	return errors.As(err, &ue)
}

// Command is one subcommand.
type Command struct {
	Name    string
	Aliases []string
	Short   string
	Usage   string // one-line synopsis after the command name
	Long    string
	Flags   func(fs *flag.FlagSet)
	// NoArgs commands take flags only: a stray positional is a usage error,
	// never silently ignored (`images -rm grafana` must not remove every
	// image).
	NoArgs bool
	Run    func(ctx context.Context, g *Global, fs *flag.FlagSet, args []string) error
}

// Global holds the flags every command accepts.
type Global struct {
	TemplatesDir string
	DockerHost   string
	EngineKind   string
	JSON         bool
	Quiet        bool
	Stdout       io.Writer
	Stderr       io.Writer

	engine engine.Engine
}

func (g *Global) addFlags(fs *flag.FlagSet) {
	// Defaults are the current values so globals parsed before the command
	// name survive being re-registered on the command's flag set.
	fs.StringVar(&g.TemplatesDir, "templates", g.TemplatesDir, "templates directory (default: $VULNSUITE_TEMPLATES, the current repo, or ~/vulnsuite-templates)")
	fs.StringVar(&g.TemplatesDir, "T", g.TemplatesDir, "alias for -templates")
	fs.StringVar(&g.DockerHost, "docker-host", g.DockerHost, "container engine address (default: $DOCKER_HOST or the local socket)")
	fs.StringVar(&g.EngineKind, "engine", g.EngineKind, "container engine client: sdk (the official Moby SDK) or api (built-in, dependency-free); default $VULNSUITE_ENGINE or sdk")
	fs.BoolVar(&g.JSON, "json", g.JSON, "machine-readable JSON output")
	fs.BoolVar(&g.Quiet, "q", g.Quiet, "less output")
}

// pingTimeout bounds the first contact with the container engine (a var for
// tests).
var pingTimeout = 30 * time.Second

// Store resolves the templates directory into a loader.Store.
func (g *Global) Store() (*loader.Store, error) {
	dir, err := templates.Resolve(g.TemplatesDir)
	if err != nil {
		return nil, err
	}
	if _, err := os.Stat(dir); err != nil {
		return nil, fmt.Errorf("templates directory %s does not exist; run `vulnsuite update-templates` to fetch %s, or pass -templates <dir>", dir, templates.DefaultRepo)
	}
	return loader.New(dir), nil
}

// Engine connects to the container engine (lazily, once).
func (g *Global) Engine(ctx context.Context) (engine.Engine, error) {
	if g.engine != nil {
		return g.engine, nil
	}
	// $VULNSUITE_ENGINE is checked here, when an engine is actually needed,
	// so a bad value does not break -version, help or offline commands
	// (#159). A bad -engine flag was already refused at parse time.
	if _, err := engines.Resolve(g.EngineKind); err != nil {
		return nil, usageError{err.Error()}
	}
	e, err := engines.New(g.EngineKind, g.DockerHost)
	if err != nil {
		return nil, err
	}
	// A listener that accepts connections but never answers would otherwise
	// hang every command: the first contact has a deadline, on either engine.
	pctx, cancel := context.WithTimeout(ctx, pingTimeout)
	defer cancel()
	if _, err := e.Ping(pctx); err != nil {
		if errors.Is(err, context.DeadlineExceeded) && ctx.Err() == nil {
			return nil, fmt.Errorf("container engine did not answer within %s: %w", pingTimeout, err)
		}
		return nil, err
	}
	g.engine = e
	return e, nil
}

// SetEngine injects an engine (tests, embedding).
func (g *Global) SetEngine(e engine.Engine) { g.engine = e }

// printf writes human progress; with -json it goes to stderr so stdout stays
// machine-readable.
func (g *Global) printf(format string, args ...any) {
	if g.Quiet {
		return
	}
	if g.JSON {
		fmt.Fprintf(g.Stderr, format, args...)
		return
	}
	fmt.Fprintf(g.Stdout, format, args...)
}

// progress is where printf writes (nil under -q), for code that takes a writer.
func (g *Global) progress() io.Writer {
	switch {
	case g.Quiet:
		return nil
	case g.JSON:
		return g.Stderr
	}
	return g.Stdout
}

func (g *Global) errorf(format string, args ...any) {
	fmt.Fprintf(g.Stderr, format, args...)
}

func (g *Global) emitJSON(v any) error {
	enc := json.NewEncoder(g.Stdout)
	enc.SetIndent("", "  ")
	return enc.Encode(v)
}

// Commands in display order.
func Commands() []*Command {
	return []*Command{
		cmdList(), cmdInfo(), cmdValidate(), cmdBuild(), cmdRun(), cmdStamp(), cmdStop(), cmdPS(), cmdTargets(),
		cmdImages(), cmdHost(), cmdUpdateTemplates(), cmdVersion(),
	}
}

// Main runs the CLI and returns an exit code.
func Main(ctx context.Context, args []string, stdout, stderr io.Writer) int {
	return mainWithEngine(ctx, nil, args, stdout, stderr)
}

// mainWithEngine is Main with an injected engine (nil = connect to Docker).
func mainWithEngine(ctx context.Context, eng engine.Engine, args []string, stdout, stderr io.Writer) int {
	g := &Global{Stdout: stdout, Stderr: stderr}
	if eng != nil {
		g.engine = eng
	}
	root := flag.NewFlagSet("vulnsuite", flag.ContinueOnError)
	root.SetOutput(io.Discard)
	g.addFlags(root)
	var showVersion bool
	root.BoolVar(&showVersion, "version", false, "print the version")
	if err := root.Parse(args); err != nil {
		if errors.Is(err, flag.ErrHelp) {
			printRootHelp(stdout)
			return ExitOK
		}
		fmt.Fprintln(stderr, "vulnsuite:", err)
		return ExitUsage
	}
	if err := checkEngineFlag(g.EngineKind); err != nil {
		fmt.Fprintln(stderr, "vulnsuite:", err)
		return ExitUsage
	}
	if showVersion {
		if extra := root.Args(); len(extra) > 0 {
			fmt.Fprintf(stderr, "vulnsuite: -version takes no arguments, got %q\n", extra)
			return ExitUsage
		}
		if g.JSON {
			// As `vulnsuite -json version`.
			if err := cmdVersion().Run(ctx, g, root, nil); err != nil {
				fmt.Fprintln(stderr, "vulnsuite:", err)
				return ExitFail
			}
			return ExitOK
		}
		fmt.Fprintln(stdout, versionString())
		return ExitOK
	}
	rest := root.Args()
	if len(rest) == 0 {
		// No command is a usage error (exit 2): the help goes to stderr so a
		// script's stdout never carries text it did not ask for.
		if !g.JSON {
			printBanner(stderr)
			fmt.Fprintln(stderr)
		}
		printRootHelp(stderr)
		return ExitUsage
	}
	name := rest[0]
	if name == "help" {
		if len(rest) > 1 {
			c := find(rest[1])
			if c == nil {
				fmt.Fprintf(stderr, "vulnsuite help: unknown command %q\n\n", rest[1])
				printRootHelp(stderr)
				return ExitUsage
			}
			printCommandHelp(stdout, c)
			return ExitOK
		}
		printRootHelp(stdout)
		return ExitOK
	}
	cmd := find(name)
	if cmd == nil {
		fmt.Fprintf(stderr, "vulnsuite: unknown command %q\n\n", name)
		printRootHelp(stderr)
		return ExitUsage
	}
	fs := flag.NewFlagSet(cmd.Name, flag.ContinueOnError)
	fs.SetOutput(io.Discard)
	g.addFlags(fs) // globals may also follow the command
	if cmd.Flags != nil {
		cmd.Flags(fs)
	}
	argv, err := parseInterleaved(fs, rest[1:])
	if err != nil {
		if errors.Is(err, flag.ErrHelp) {
			printCommandHelp(stdout, cmd)
			return ExitOK
		}
		fmt.Fprintf(stderr, "vulnsuite %s: %v\n", cmd.Name, err)
		return ExitUsage
	}
	if err := checkEngineFlag(g.EngineKind); err != nil {
		fmt.Fprintf(stderr, "vulnsuite %s: %v\n", cmd.Name, err)
		return ExitUsage
	}
	if cmd.NoArgs && len(argv) > 0 {
		fmt.Fprintf(stderr, "vulnsuite %s: unexpected argument(s) %q; it takes flags only\n", cmd.Name, argv)
		fmt.Fprintf(stderr, "usage: vulnsuite %s %s\n", cmd.Name, cmd.Usage)
		return ExitUsage
	}
	if err := cmd.Run(ctx, g, fs, argv); err != nil {
		var ue usageError
		if errors.As(err, &ue) {
			fmt.Fprintf(stderr, "vulnsuite %s: %s\n", cmd.Name, ue.msg)
			fmt.Fprintf(stderr, "usage: vulnsuite %s %s\n", cmd.Name, cmd.Usage)
			return ExitUsage
		}
		if errors.Is(err, context.Canceled) {
			return ExitFail
		}
		fmt.Fprintf(stderr, "vulnsuite %s: %v\n", cmd.Name, err)
		return ExitFail
	}
	return ExitOK
}

// checkEngineFlag refuses an unknown -engine value for every command. An
// unset flag ("") falls back to $VULNSUITE_ENGINE, which is only checked when
// a command connects to an engine (Global.Engine).
func checkEngineFlag(kind string) error {
	if kind == "" {
		return nil
	}
	_, err := engines.Resolve(kind)
	return err
}

// parseInterleaved parses a command's flags wherever they appear among its
// positionals (`run grafana patched -detach`, `build patched -t x`), returning
// the positionals in order. The stdlib parser stops at the first positional;
// this resumes after each run of positionals. A "--" ends flag parsing: what
// follows is positional, verbatim.
func parseInterleaved(fs *flag.FlagSet, args []string) ([]string, error) {
	positional, flagArgs := splitLeadingPositionals(args)
	for len(flagArgs) > 0 {
		if err := fs.Parse(flagArgs); err != nil {
			return nil, err
		}
		left := fs.Args()
		if consumed := len(flagArgs) - len(left); consumed > 0 && flagArgs[consumed-1] == "--" {
			return append(positional, left...), nil
		}
		var pos []string
		pos, flagArgs = splitLeadingPositionals(left)
		if len(pos) == 0 { // no progress; cannot happen, but never spin
			return append(positional, flagArgs...), nil
		}
		positional = append(positional, pos...)
	}
	return positional, nil
}

// splitLeadingPositionals splits off the positionals before the first flag.
// A lone "-" is a positional, as it is to the flag package.
func splitLeadingPositionals(args []string) (pos, rest []string) {
	for i, a := range args {
		if len(a) > 1 && a[0] == '-' {
			return args[:i], args[i:]
		}
	}
	return args, nil
}

func find(name string) *Command {
	for _, c := range Commands() {
		if c.Name == name {
			return c
		}
		for _, a := range c.Aliases {
			if a == name {
				return c
			}
		}
	}
	return nil
}

// banner is the ASCII-art splash shown on a bare `vulnsuite` invocation.
const banner = `             _                 _ _
__   ___   _| |_ __  ___ _   _(_) |_ ___
\ \ / / | | | | '_ \/ __| | | | | __/ _ \
 \ V /| |_| | | | | \__ \ |_| | | ||  __/
  \_/  \__,_|_|_| |_|___/\__,_|_|\__\___|`

const bannerTagline = "build \u00b7 run \u00b7 verify"

// printBanner writes the splash, tagline and version-only line, the lower two
// centered under the art. Callers gate this behind !g.JSON.
func printBanner(w io.Writer) {
	width := 0
	for _, l := range strings.Split(banner, "\n") {
		if n := utf8.RuneCountInString(l); n > width {
			width = n
		}
	}
	center := func(str string) string {
		n := utf8.RuneCountInString(str)
		if n >= width {
			return str
		}
		return strings.Repeat(" ", (width-n)/2) + str
	}
	fmt.Fprintln(w, banner)
	fmt.Fprintln(w, center(bannerTagline))
	fmt.Fprintln(w, center(versionTag()))
}

// resolvedVersion is the version the binary reports: the -ldflags Version, or,
// when built without them (e.g. `go install ...@latest`) and Version is the
// "dev" default, the module version Go embeds in the binary.
func resolvedVersion() string {
	v := Version
	if v == "dev" || v == "" {
		if bi, ok := debug.ReadBuildInfo(); ok {
			if mv := bi.Main.Version; mv != "" && mv != "(devel)" {
				v = mv
			}
		}
	}
	if v == "" {
		v = "dev"
	}
	return v
}

// versionTag is the short display version for the banner: "vX.Y.Z" (or "dev").
func versionTag() string {
	v := resolvedVersion()
	if v == "dev" {
		return "dev"
	}
	if !strings.HasPrefix(v, "v") {
		v = "v" + v
	}
	return v
}

func versionString() string {
	s := "vulnsuite " + resolvedVersion()
	if Commit != "" {
		s += " (" + Commit
		if Date != "" {
			s += ", " + Date
		}
		s += ")"
	}
	return s
}

func printRootHelp(w io.Writer) {
	fmt.Fprintln(w, "vulnsuite — build and run reproducible vulnerable targets from templates, in a verified state")
	fmt.Fprintln(w)
	fmt.Fprintln(w, "usage: vulnsuite [-templates DIR] [-json] <command> [flags]")
	fmt.Fprintln(w)
	fmt.Fprintln(w, "commands:")
	tw := tabwriter.NewWriter(w, 2, 4, 2, ' ', 0)
	for _, c := range Commands() {
		name := c.Name
		if len(c.Aliases) > 0 {
			name += " (" + strings.Join(c.Aliases, ", ") + ")"
		}
		fmt.Fprintf(tw, "  %s\t%s\n", name, c.Short)
	}
	tw.Flush()
	fmt.Fprintln(w)
	fmt.Fprintln(w, "global flags:")
	fmt.Fprintln(w, "  -templates, -T DIR  templates directory (default: $VULNSUITE_TEMPLATES, the current repo, or ~/vulnsuite-templates)")
	fmt.Fprintln(w, "  -docker-host ADDR   container engine (default: $DOCKER_HOST or the local socket)")
	fmt.Fprintln(w, "  -engine sdk|api     Moby SDK client (default) or the built-in API client")
	fmt.Fprintln(w, "  -json               machine-readable output")
	fmt.Fprintln(w, "  -q                  less output")
	fmt.Fprintln(w)
	fmt.Fprintln(w, "run `vulnsuite help <command>` for details.")
}

func printCommandHelp(w io.Writer, c *Command) {
	fmt.Fprintf(w, "usage: vulnsuite %s %s\n\n%s\n", c.Name, c.Usage, c.Short)
	if c.Long != "" {
		fmt.Fprintln(w)
		fmt.Fprintln(w, strings.TrimSpace(c.Long))
	}
	fs := flag.NewFlagSet(c.Name, flag.ContinueOnError)
	if c.Flags != nil {
		c.Flags(fs)
	}
	var lines []string
	fs.VisitAll(func(f *flag.Flag) {
		def := ""
		if f.DefValue != "" && f.DefValue != "false" && f.DefValue != "0" {
			def = " (default " + f.DefValue + ")"
		}
		lines = append(lines, fmt.Sprintf("  -%s\t%s%s", f.Name, f.Usage, def))
	})
	if len(lines) > 0 {
		sort.Strings(lines)
		fmt.Fprintln(w)
		fmt.Fprintln(w, "flags:")
		tw := tabwriter.NewWriter(w, 2, 4, 2, ' ', 0)
		for _, l := range lines {
			fmt.Fprintln(tw, l)
		}
		tw.Flush()
	}
}

// multiFlag collects a repeatable string flag.
type multiFlag []string

func (m *multiFlag) String() string     { return strings.Join(*m, ",") }
func (m *multiFlag) Set(v string) error { *m = append(*m, v); return nil }
