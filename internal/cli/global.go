package cli

import (
	"flag"
	"fmt"
	"strings"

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
