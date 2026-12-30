package cli

import (
	"flag"
	"fmt"
	"io"
	"strconv"
	"strings"
	"sync"

	"github.com/Ganron007/AD-IOE/internal/core/model"
)

// GlobalFlags is the shared output/diagnostics contract advertised by every
// ADIOE binary. Individual commands may bind these fields to their existing
// flags instead of registering duplicate flags.
type GlobalFlags struct {
	Workspace   string
	Format      string
	Output      string
	FailOn      string
	JSON        bool
	Debug       bool
	Quiet       bool
	NoColor     bool
	SaveSecrets bool
}

// Register adds the documented global flags to fs.
func (g *GlobalFlags) Register(fs *flag.FlagSet) {
	stringAlias(fs, "w", "workspace directory", &g.Workspace)
	stringAlias(fs, "workspace", "workspace directory", &g.Workspace)
	stringAlias(fs, "format", "output format: json, yaml, md, html, csv", &g.Format)
	stringAlias(fs, "o", "output file", &g.Output)
	stringAlias(fs, "output", "output file", &g.Output)
	stringAlias(fs, "fail-on", "exit 10 for findings at/above severity", &g.FailOn)
	boolAlias(fs, "json", "output JSON", &g.JSON)
	boolAlias(fs, "debug", "enable diagnostics", &g.Debug)
	boolAlias(fs, "quiet", "suppress non-error status output", &g.Quiet)
	boolAlias(fs, "no-color", "disable ANSI color", &g.NoColor)
	boolAlias(fs, "save-secrets", "persist explicitly exported secrets in the encrypted workspace vault", &g.SaveSecrets)
}

// Validate checks global option values without performing I/O.
func (g *GlobalFlags) Validate() error {
	if g.FailOn != "" {
		if _, err := model.ParseSeverity(g.FailOn); err != nil {
			return fmt.Errorf("--fail-on: %w", err)
		}
	}
	switch strings.ToLower(strings.TrimSpace(g.Format)) {
	case "", "json", "yaml", "yml", "md", "markdown", "html", "csv":
		return nil
	default:
		return fmt.Errorf("invalid --format %q", g.Format)
	}
}

// EffectiveFormat resolves --json and --format with --json taking precedence.
func (g *GlobalFlags) EffectiveFormat() string {
	if g.JSON {
		return "json"
	}
	f := strings.ToLower(strings.TrimSpace(g.Format))
	if f == "yml" {
		return "yaml"
	}
	if f == "markdown" {
		return "md"
	}
	return f
}

// FindingsThreshold reports whether findings contain a finding at or above the
// configured --fail-on severity. It returns false when no threshold is set.
func (g *GlobalFlags) FindingsThreshold(findings []model.Finding) (bool, error) {
	if strings.TrimSpace(g.FailOn) == "" {
		return false, nil
	}
	threshold, err := model.ParseSeverity(g.FailOn)
	if err != nil {
		return false, err
	}
	for _, f := range findings {
		if f.Severity.Rank() >= threshold.Rank() {
			return true, nil
		}
	}
	return false, nil
}

var (
	activeGlobalMu sync.RWMutex
	activeGlobal   GlobalFlags
)

// SetActiveGlobal records the process-wide global flags parsed by a binary's
// Run entry point. ADIOE binaries execute one command per process; the lock
// keeps concurrent callback reads safe.
func SetActiveGlobal(g GlobalFlags) {
	activeGlobalMu.Lock()
	activeGlobal = g
	activeGlobalMu.Unlock()
}

// ActiveGlobal returns the global flags for the current invocation.
func ActiveGlobal() GlobalFlags {
	activeGlobalMu.RLock()
	defer activeGlobalMu.RUnlock()
	return activeGlobal
}

// ExtractGlobalFlags removes the global diagnostic/secrets/findings flags
// (--debug, --quiet, --no-color, --save-secrets, --fail-on) from args wherever
// they appear and returns the remaining command arguments. It lets every
// binary honor the shared cli.GlobalFlags contract without colliding with
// command-local flags such as kerbops --format hashcat|john. A literal "--"
// ends global extraction.
func ExtractGlobalFlags(args []string) (GlobalFlags, []string, error) {
	g := GlobalFlags{}
	rest := make([]string, 0, len(args))
	for i := 0; i < len(args); i++ {
		arg := args[i]
		if arg == "--" {
			rest = append(rest, args[i:]...)
			break
		}
		if len(arg) < 2 || arg[0] != '-' {
			rest = append(rest, arg)
			continue
		}
		trimmed := strings.TrimPrefix(arg, "-")
		trimmed = strings.TrimPrefix(trimmed, "-")
		name, value, hasValue := strings.Cut(trimmed, "=")
		var target *bool
		switch name {
		case "debug":
			target = &g.Debug
		case "quiet":
			target = &g.Quiet
		case "no-color":
			target = &g.NoColor
		case "save-secrets":
			target = &g.SaveSecrets
		case "fail-on":
			if !hasValue {
				if i+1 >= len(args) {
					return GlobalFlags{}, nil, fmt.Errorf("--fail-on requires a severity value")
				}
				i++
				value = args[i]
			}
			g.FailOn = strings.TrimSpace(value)
			continue
		default:
			rest = append(rest, arg)
			continue
		}
		if hasValue {
			parsed, err := strconv.ParseBool(value)
			if err != nil {
				return GlobalFlags{}, nil, fmt.Errorf("--%s: invalid boolean %q", name, value)
			}
			*target = parsed
		} else {
			*target = true
		}
	}
	if err := g.Validate(); err != nil {
		return GlobalFlags{}, nil, err
	}
	return g, rest, nil
}

// PrepareGlobalArgs extracts global flags for a binary's Run entry point,
// stores them as the active global flags, and returns the remaining command
// arguments. On error it writes a concise message to stderr and returns false.
func PrepareGlobalArgs(args []string, stderr io.Writer) ([]string, bool) {
	g, rest, err := ExtractGlobalFlags(args)
	if err != nil {
		if stderr != nil {
			fmt.Fprintf(stderr, "error: %v\n", err)
		}
		return nil, false
	}
	SetActiveGlobal(g)
	if g.Debug && stderr != nil {
		fmt.Fprintf(stderr, "debug: globals debug=%t quiet=%t no-color=%t save-secrets=%t fail-on=%q\n", g.Debug, g.Quiet, g.NoColor, g.SaveSecrets, g.FailOn)
	}
	return rest, true
}

// Quiet reports whether non-error status output is suppressed.
func Quiet() bool { return ActiveGlobal().Quiet }

// Debug reports whether diagnostic output is enabled.
func Debug() bool { return ActiveGlobal().Debug }

// Statusf writes a non-error status line unless --quiet is active.
func Statusf(w io.Writer, format string, args ...any) {
	if Quiet() || w == nil {
		return
	}
	fmt.Fprintf(w, format, args...)
}

// Debugf writes a diagnostic line when --debug is active.
func Debugf(w io.Writer, format string, args ...any) {
	if !Debug() || w == nil {
		return
	}
	fmt.Fprintf(w, "debug: "+format+"\n", args...)
}

// FindingsExitCode returns ExitFindingsThreshold when the active --fail-on
// threshold matches findings, otherwise ExitOK.
func FindingsExitCode(findings []model.Finding) int {
	g := ActiveGlobal()
	hit, err := g.FindingsThreshold(findings)
	if err != nil || !hit {
		return ExitOK
	}
	return ExitFindingsThreshold
}

// ParseInterspersed parses flags before or after positional arguments. The Go
// standard flag package stops at the first positional argument; ADIOE's
// documented command forms intentionally allow both orders. A literal "--"
// still ends flag parsing.
func ParseInterspersed(fs *flag.FlagSet, args []string) error {
	var flags, positionals []string
	for i := 0; i < len(args); i++ {
		arg := args[i]
		if arg == "--" {
			positionals = append(positionals, args[i+1:]...)
			break
		}
		if arg == "-" || !strings.HasPrefix(arg, "-") {
			positionals = append(positionals, arg)
			continue
		}
		flags = append(flags, arg)
		name := strings.TrimLeft(arg, "-")
		if eq := strings.IndexByte(name, '='); eq >= 0 {
			continue
		}
		f := fs.Lookup(name)
		if f == nil {
			// Leave malformed/unknown flags for flag.Parse to report.
			continue
		}
		if bf, ok := f.Value.(interface{ IsBoolFlag() bool }); ok && bf.IsBoolFlag() {
			continue
		}
		if i+1 < len(args) {
			i++
			flags = append(flags, args[i])
		}
	}
	ordered := make([]string, 0, len(flags)+1+len(positionals))
	ordered = append(ordered, flags...)
	if len(positionals) > 0 {
		ordered = append(ordered, "--")
		ordered = append(ordered, positionals...)
	}
	return fs.Parse(ordered)
}
