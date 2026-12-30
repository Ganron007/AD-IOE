// Package workspacecmd implements the adioe-workspace CLI: workspace init,
// info, verify and the Phase 0 report stub. It is the first utility binary and
// uses only internal/core packages (no Manticore imports).
package workspacecmd

import (
	"flag"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"strings"
	"time"

	"github.com/Ganron007/AD-IOE/internal/cli"
	"github.com/Ganron007/AD-IOE/internal/core/policy"
	"github.com/Ganron007/AD-IOE/internal/core/report"
	corews "github.com/Ganron007/AD-IOE/internal/core/workspace"
)

// Run executes the adioe-workspace command line and returns the process exit
// code. Flags must precede the positional workspace directory argument.
func Run(args []string, stdout, stderr io.Writer) int {
	rest, ok := cli.PrepareGlobalArgs(args, stderr)
	if !ok {
		return cli.ExitUsage
	}
	args = rest
	if len(args) == 0 {
		usage(stderr)
		return cli.ExitUsage
	}
	switch args[0] {
	case "init":
		return runInit(args[1:], stdout, stderr)
	case "info":
		return runInfo(args[1:], stdout, stderr)
	case "verify":
		return runVerify(args[1:], stdout, stderr)
	case "report":
		return runReport(args[1:], stdout, stderr)
	case "version", "--version", "-v":
		fmt.Fprintf(stdout, "adioe-workspace %s\n", cli.Version)
		return cli.ExitOK
	case "help", "-h", "--help":
		usage(stdout)
		return cli.ExitOK
	default:
		fmt.Fprintf(stderr, "unknown command %q\n\n", args[0])
		usage(stderr)
		return cli.ExitUsage
	}
}

func usage(w io.Writer) {
	fmt.Fprint(w, `adioe-workspace — ADIOE workspace manager

Usage:
  adioe-workspace init [flags] <dir>     Create a new workspace (<dir>.adioe)
  adioe-workspace info [--json] <dir>    Show workspace metadata and counts
  adioe-workspace verify [--json] <dir>  Verify manifest hashes, audit chain and store
  adioe-workspace report [flags] <dir>   Render a workspace report (md, html, json, yaml, csv)
  adioe-workspace version                Print version

init flags:
  --kind case|engagement       Workspace kind (default: case)
  --profile investigate|operate|lab   Policy profile (default: investigate)
  --name <name>                Workspace display name (default: directory base)
  --created-by <actor>         Creator name
  --authorized-by <actor>      Required for kind=engagement
  --reference <ref>            Engagement authorization reference
  --valid-from <RFC3339>       Engagement authorization start
  --valid-until <RFC3339>      Engagement authorization end
  --scope-domain <domain>      Allowed domain (repeatable)
  --scope-host <host|CIDR|*.suffix>  Allowed host pattern (repeatable)
  --exclude-host <pattern>     Excluded host pattern (repeatable)
  --port <port>                Allowed port (repeatable)
  --label <key=value>          Workspace label (repeatable)

Flags must be placed before the positional <dir> argument.

Exit codes: 0 ok, 1 error, 2 usage, 3 policy denied, 4 verification failed.
`)
}

func newFlagSet(name, usageLine string, stderr io.Writer) *flag.FlagSet {
	fs := flag.NewFlagSet(name, flag.ContinueOnError)
	fs.SetOutput(stderr)
	fs.Usage = func() {
		fmt.Fprintln(stderr, usageLine)
	}
	return fs
}

func defaultUser() string {
	for _, key := range []string{"USERNAME", "USER"} {
		if v := strings.TrimSpace(os.Getenv(key)); v != "" {
			return v
		}
	}
	return "unknown"
}

func parseTimeFlag(name, value string) (*time.Time, error) {
	value = strings.TrimSpace(value)
	if value == "" {
		return nil, nil
	}
	if t, err := time.Parse(time.RFC3339, value); err == nil {
		return &t, nil
	}
	if t, err := time.Parse(time.RFC3339Nano, value); err == nil {
		return &t, nil
	}
	if t, err := time.Parse("2006-01-02", value); err == nil {
		utc := time.Date(t.Year(), t.Month(), t.Day(), 0, 0, 0, 0, time.UTC)
		return &utc, nil
	}
	return nil, fmt.Errorf("invalid %s time %q (use RFC3339 or YYYY-MM-DD)", name, value)
}

func runInit(args []string, stdout, stderr io.Writer) int {
	fs := newFlagSet("init", "usage: adioe-workspace init [flags] <dir>", stderr)
	kindStr := fs.String("kind", string(corews.KindCase), "workspace kind: case or engagement")
	profileStr := fs.String("profile", string(policy.ProfileInvestigate), "policy profile: investigate, operate or lab")
	name := fs.String("name", "", "workspace display name")
	createdBy := fs.String("created-by", defaultUser(), "creator name")
	authorizedBy := fs.String("authorized-by", "", "engagement authorization: authorized by")
	reference := fs.String("reference", "", "engagement authorization reference")
	validFromStr := fs.String("valid-from", "", "engagement authorization valid_from")
	validUntilStr := fs.String("valid-until", "", "engagement authorization valid_until")

	var domains, hosts, excludeHosts, ports, labels cli.StringList
	fs.Var(&domains, "scope-domain", "allowed domain (repeatable)")
	fs.Var(&hosts, "scope-host", "allowed host, CIDR or *.suffix pattern (repeatable)")
	fs.Var(&excludeHosts, "exclude-host", "excluded host pattern (repeatable)")
	fs.Var(&ports, "port", "allowed port (repeatable)")
	fs.Var(&labels, "label", "label key=value (repeatable)")

	if err := cli.ParseInterspersed(fs, args); err != nil {
		return cli.ExitUsage
	}
	if fs.NArg() != 1 {
		fmt.Fprintln(stderr, "error: exactly one workspace directory argument is required")
		return cli.ExitUsage
	}

	kind := corews.Kind(strings.ToLower(strings.TrimSpace(*kindStr)))
	if !kind.Valid() {
		fmt.Fprintf(stderr, "error: invalid kind %q (valid: case, engagement)\n", *kindStr)
		return cli.ExitUsage
	}
	profile, err := policy.ParseProfile(*profileStr)
	if err != nil {
		fmt.Fprintf(stderr, "error: %v\n", err)
		return cli.ExitUsage
	}
	scope := corews.Scope{
		Domains:      []string(domains),
		Hosts:        []string(hosts),
		ExcludeHosts: []string(excludeHosts),
		Ports:        []string(ports),
	}
	if err := policy.ValidateScope(scope); err != nil {
		fmt.Fprintf(stderr, "error: %v\n", err)
		return cli.ExitUsage
	}
	validFrom, err := parseTimeFlag("valid-from", *validFromStr)
	if err != nil {
		fmt.Fprintf(stderr, "error: %v\n", err)
		return cli.ExitUsage
	}
	validUntil, err := parseTimeFlag("valid-until", *validUntilStr)
	if err != nil {
		fmt.Fprintf(stderr, "error: %v\n", err)
		return cli.ExitUsage
	}
	labelMap := map[string]string(nil)
	for _, kv := range labels {
		eq := strings.IndexByte(kv, '=')
		if eq <= 0 {
			fmt.Fprintf(stderr, "error: invalid label %q (expected key=value)\n", kv)
			return cli.ExitUsage
		}
		if labelMap == nil {
			labelMap = map[string]string{}
		}
		labelMap[kv[:eq]] = kv[eq+1:]
	}
	var auth *corews.Authorization
	if *authorizedBy != "" || *reference != "" || validFrom != nil || validUntil != nil {
		auth = &corews.Authorization{
			AuthorizedBy: *authorizedBy,
			Reference:    *reference,
			ValidFrom:    validFrom,
			ValidUntil:   validUntil,
		}
	}

	if kind == corews.KindEngagement {
		if strings.TrimSpace(*authorizedBy) == "" || strings.TrimSpace(*reference) == "" || validFrom == nil || validUntil == nil {
			fmt.Fprintln(stderr, "error: engagement workspaces require --authorized-by, --reference, --valid-from and --valid-until")
			return cli.ExitUsage
		}
	}

	dir := filepath.Clean(fs.Arg(0))
	if !strings.HasSuffix(strings.ToLower(dir), corews.DirSuffix) {
		dir += corews.DirSuffix
	}
	w, err := corews.Init(dir, corews.InitOptions{
		Name:          *name,
		Kind:          kind,
		Profile:       string(profile),
		CreatedBy:     *createdBy,
		ToolVersion:   cli.Version,
		Scope:         scope,
		Authorization: auth,
		Labels:        labelMap,
	})
	if err != nil {
		fmt.Fprintf(stderr, "error: %v\n", err)
		return cli.ExitError
	}
	fmt.Fprintf(stdout, "Workspace created: %s\n", dir)
	fmt.Fprintf(stdout, "  id      : %s\n", w.WorkspaceID)
	fmt.Fprintf(stdout, "  name    : %s\n", w.Name)
	fmt.Fprintf(stdout, "  kind    : %s\n", w.Kind)
	fmt.Fprintf(stdout, "  profile : %s\n", w.Profile)
	return cli.ExitOK
}

type workspaceInfo struct {
	Path               string                `json:"path"`
	WorkspaceID        string                `json:"workspace_id"`
	Name               string                `json:"name"`
	Kind               string                `json:"kind"`
	Profile            string                `json:"profile"`
	CreatedAt          time.Time             `json:"created_at"`
	CreatedBy          string                `json:"created_by,omitempty"`
	ToolVersion        string                `json:"tool_version,omitempty"`
	Scope              corews.Scope          `json:"scope"`
	Authorization      *corews.Authorization `json:"authorization,omitempty"`
	ManifestEntries    int                   `json:"manifest_entries"`
	AuditEntries       int                   `json:"audit_entries"`
	StoreSchemaVersion int                   `json:"store_schema_version"`
	Counts             corews.Counts         `json:"counts"`
}

func collectInfo(w *corews.Workspace) (*workspaceInfo, error) {
	manifest, err := w.ManifestEntries()
	if err != nil {
		return nil, err
	}
	audit, err := w.AuditEntries()
	if err != nil {
		return nil, err
	}
	store, err := corews.OpenStore(w.DBPath())
	if err != nil {
		return nil, err
	}
	defer store.Close()
	version, err := store.SchemaVersion()
	if err != nil {
		return nil, err
	}
	counts, err := store.Counts()
	if err != nil {
		return nil, err
	}
	return &workspaceInfo{
		Path:               w.Path(),
		WorkspaceID:        w.WorkspaceID,
		Name:               w.Name,
		Kind:               string(w.Kind),
		Profile:            w.Profile,
		CreatedAt:          w.CreatedAt,
		CreatedBy:          w.CreatedBy,
		ToolVersion:        w.ToolVersion,
		Scope:              w.Scope,
		Authorization:      w.Authorization,
		ManifestEntries:    len(manifest),
		AuditEntries:       len(audit),
		StoreSchemaVersion: version,
		Counts:             counts,
	}, nil
}

func runInfo(args []string, stdout, stderr io.Writer) int {
	fs := newFlagSet("info", "usage: adioe-workspace info [--json] <dir>", stderr)
	asJSON := fs.Bool("json", false, "output JSON")
	if err := cli.ParseInterspersed(fs, args); err != nil {
		return cli.ExitUsage
	}
	if fs.NArg() != 1 {
		fmt.Fprintln(stderr, "error: exactly one workspace directory argument is required")
		return cli.ExitUsage
	}
	w, err := corews.Open(fs.Arg(0))
	if err != nil {
		fmt.Fprintf(stderr, "error: %v\n", err)
		return cli.ExitError
	}
	info, err := collectInfo(w)
	if err != nil {
		fmt.Fprintf(stderr, "error: %v\n", err)
		return cli.ExitError
	}
	if *asJSON {
		if err := cli.WriteJSON(stdout, info); err != nil {
			fmt.Fprintf(stderr, "error: %v\n", err)
			return cli.ExitError
		}
		return cli.ExitOK
	}
	fmt.Fprintf(stdout, "Workspace: %s (%s, %s)\n", info.Name, info.Kind, info.Profile)
	fmt.Fprintf(stdout, "  id      : %s\n", info.WorkspaceID)
	fmt.Fprintf(stdout, "  path    : %s\n", info.Path)
	fmt.Fprintf(stdout, "  created : %s by %s (tool %s)\n", info.CreatedAt.Format(time.RFC3339), info.CreatedBy, info.ToolVersion)
	fmt.Fprintf(stdout, "  domains : %s\n", strings.Join(info.Scope.Domains, ", "))
	fmt.Fprintf(stdout, "  hosts   : %s\n", strings.Join(info.Scope.Hosts, ", "))
	fmt.Fprintf(stdout, "  excludes: %s\n", strings.Join(info.Scope.ExcludeHosts, ", "))
	fmt.Fprintf(stdout, "  ports   : %s\n", strings.Join(info.Scope.Ports, ", "))
	if info.Authorization != nil {
		fmt.Fprintf(stdout, "  authorization: %s (ref %s)\n", info.Authorization.AuthorizedBy, info.Authorization.Reference)
	}
	fmt.Fprintf(stdout, "  manifest entries: %d\n", info.ManifestEntries)
	fmt.Fprintf(stdout, "  audit entries   : %d\n", info.AuditEntries)
	fmt.Fprintf(stdout, "  store schema    : v%d\n", info.StoreSchemaVersion)
	fmt.Fprintf(stdout, "  counts          : entities=%d relations=%d snapshots=%d findings=%d actions=%d timeline=%d\n",
		info.Counts.Entities, info.Counts.Relations, info.Counts.Snapshots, info.Counts.Findings, info.Counts.Actions, info.Counts.TimelineEvents)
	return cli.ExitOK
}

func runVerify(args []string, stdout, stderr io.Writer) int {
	fs := newFlagSet("verify", "usage: adioe-workspace verify [--json] <dir>", stderr)
	asJSON := fs.Bool("json", false, "output JSON")
	if err := cli.ParseInterspersed(fs, args); err != nil {
		return cli.ExitUsage
	}
	if fs.NArg() != 1 {
		fmt.Fprintln(stderr, "error: exactly one workspace directory argument is required")
		return cli.ExitUsage
	}
	w, err := corews.Open(fs.Arg(0))
	if err != nil {
		fail := &corews.VerifyResult{OK: false, Problems: []string{err.Error()}}
		if *asJSON {
			_ = cli.WriteJSON(stdout, fail)
		} else {
			fmt.Fprintf(stdout, "FAIL: %v\n", err)
		}
		return cli.ExitVerificationFailed
	}
	res, err := w.Verify()
	if err != nil {
		fmt.Fprintf(stderr, "error: %v\n", err)
		return cli.ExitError
	}
	if *asJSON {
		if err := cli.WriteJSON(stdout, res); err != nil {
			fmt.Fprintf(stderr, "error: %v\n", err)
			return cli.ExitError
		}
	} else if res.OK {
		fmt.Fprintf(stdout, "OK: workspace %s verified (%d manifest entries, %d audit entries)\n", w.Name, res.ManifestEntries, res.AuditEntries)
	} else {
		fmt.Fprintf(stdout, "FAIL: workspace %s failed verification:\n", w.Name)
		for _, p := range res.Problems {
			fmt.Fprintf(stdout, "  - %s\n", p)
		}
	}
	if !res.OK {
		return cli.ExitVerificationFailed
	}
	return cli.ExitOK
}

func runReport(args []string, stdout, stderr io.Writer) int {
	fs := newFlagSet("report", "usage: adioe-workspace report [--format md|html|json|yaml|csv] [--output <file>] <dir>", stderr)
	format := fs.String("format", "md", "output format: md, html, json, yaml or csv")
	output := fs.String("output", "", "write report to file instead of stdout")
	fs.StringVar(output, "o", "", "write report to file (alias of --output)")
	if err := cli.ParseInterspersed(fs, args); err != nil {
		return cli.ExitUsage
	}
	if fs.NArg() != 1 {
		fmt.Fprintln(stderr, "error: exactly one workspace directory argument is required")
		return cli.ExitUsage
	}
	normalizedFormat := strings.ToLower(strings.TrimSpace(*format))
	active := cli.ActiveGlobal()
	if f := active.EffectiveFormat(); f != "" {
		normalizedFormat = f
	}
	if normalizedFormat == "yml" {
		normalizedFormat = "yaml"
	}
	if normalizedFormat == "markdown" {
		normalizedFormat = "md"
	}
	switch normalizedFormat {
	case "json", "md", "html", "yaml", "csv":
	default:
		fmt.Fprintf(stderr, "error: invalid format %q (valid: md, html, json, yaml, csv)\n", *format)
		return cli.ExitUsage
	}
	w, err := corews.Open(fs.Arg(0))
	if err != nil {
		fmt.Fprintf(stderr, "error: %v\n", err)
		return cli.ExitError
	}
	data, err := report.Build(w)
	if err != nil {
		fmt.Fprintf(stderr, "error: %v\n", err)
		return cli.ExitError
	}
	rendered, err := report.Render(normalizedFormat, data)
	if err != nil {
		fmt.Fprintf(stderr, "error: %v\n", err)
		return cli.ExitError
	}
	if *output != "" {
		if err := os.WriteFile(*output, rendered, 0o644); err != nil {
			fmt.Fprintf(stderr, "error: write report: %v\n", err)
			return cli.ExitError
		}
		cli.Statusf(stdout, "report written to %s\n", *output)
		return cli.FindingsExitCode(data.Findings)
	}
	_, _ = stdout.Write(rendered)
	return cli.FindingsExitCode(data.Findings)
}
