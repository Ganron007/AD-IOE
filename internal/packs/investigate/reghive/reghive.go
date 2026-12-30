// Package reghive implements the adioe-reghive CLI: a read-first registry hive
// and .reg workbench (browse, search, triage, recovery, timeline, diff,
// .reg decode and transaction-log replay).
package reghive

import (
	"encoding/json"
	"flag"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"sort"
	"strings"
	"time"

	"github.com/Ganron007/AD-IOE/internal/adapters/offline"
	"github.com/Ganron007/AD-IOE/internal/cli"
	"github.com/Ganron007/AD-IOE/internal/core/model"
	"github.com/Ganron007/AD-IOE/internal/core/report"
	"github.com/Ganron007/AD-IOE/internal/core/rules"
	corews "github.com/Ganron007/AD-IOE/internal/core/workspace"
)

// Run executes the adioe-reghive CLI.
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
	case "triage":
		return runTriage(args[1:], stdout, stderr)
	case "ls":
		return runLs(args[1:], stdout, stderr)
	case "get":
		return runGet(args[1:], stdout, stderr)
	case "dump":
		return runDump(args[1:], stdout, stderr)
	case "search":
		return runSearch(args[1:], stdout, stderr)
	case "recover":
		return runRecover(args[1:], stdout, stderr)
	case "timeline":
		return runTimeline(args[1:], stdout, stderr)
	case "diff":
		return runDiff(args[1:], stdout, stderr)
	case "from-reg":
		return runFromReg(args[1:], stdout, stderr)
	case "to-reg":
		return runToReg(args[1:], stdout, stderr)
	case "edit":
		return runEdit(args[1:], stdout, stderr)
	case "logs":
		return runLogs(args[1:], stdout, stderr)
	case "version", "--version", "-v":
		fmt.Fprintf(stdout, "adioe-reghive %s\n", cli.Version)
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
	fmt.Fprint(w, `adioe-reghive — registry hive and .reg workbench (read-only by default)

Usage:
  adioe-reghive triage [flags] <hive>...      Run registry persistence rules
  adioe-reghive ls [flags] <hive> [key]       List subkeys and values of a key
  adioe-reghive get [flags] <hive> <key> [value]  Show values under a key
  adioe-reghive dump [flags] <hive>           Dump key/value entities as JSON
  adioe-reghive search [flags] <hive> <query> Search key/value names and strings
  adioe-reghive recover [flags] <hive>        List recovered deleted keys/values
  adioe-reghive timeline [flags] <hive>       List key last-write timestamps
  adioe-reghive diff [flags] <hiveA> <hiveB>  Compare two hives
  adioe-reghive from-reg [flags] <file.reg>   Parse a .reg export
  adioe-reghive to-reg [flags] <hive> [key]   Render a key subtree as .reg
  adioe-reghive edit set|delete|create [flags] <hive> <key> [value] --out <copy>
  adioe-reghive logs --log <file> [--out <hive>] <hive>  Replay transaction logs

Common flags: --log <file> (repeatable), --json, -o/--output <file>.
triage flags: -w/--workspace <dir>, --format md|html|json|yaml|csv.

Exit codes: 0 ok, 1 error, 2 usage, 4 verification failed.
`)
}

func newFlagSet(name, usageLine string, stderr io.Writer) *flag.FlagSet {
	fs := flag.NewFlagSet(name, flag.ContinueOnError)
	fs.SetOutput(stderr)
	fs.Usage = func() { fmt.Fprintln(stderr, usageLine) }
	return fs
}

func hiveLabel(hivePath string) string {
	base := filepath.Base(hivePath)
	if base == "" || base == "." {
		return "HIVE"
	}
	return base
}

func localArtifactID(hivePath string) string {
	sha, _, err := corews.ComputeSHA256(hivePath)
	if err != nil || len(sha) < 16 {
		return "file:" + hiveLabel(hivePath)
	}
	return "file:" + sha[:16]
}

func runTriage(args []string, stdout, stderr io.Writer) int {
	fs := newFlagSet("triage", "usage: adioe-reghive triage [--log <file>]... [-w <workspace>] [--format md|html|json|yaml|csv] [-o <file>] <hive>...", stderr)
	var logs cli.StringList
	fs.Var(&logs, "log", "transaction log file (repeatable)")
	workspaceDir := fs.String("workspace", "", "workspace directory")
	fs.StringVar(workspaceDir, "w", "", "workspace directory (alias)")
	format := fs.String("format", "md", "report format: md, html, json, yaml, csv")
	output := fs.String("output", "", "write report to file")
	fs.StringVar(output, "o", "", "write report to file (alias)")
	if err := cli.ParseInterspersed(fs, args); err != nil {
		return cli.ExitUsage
	}
	if fs.NArg() == 0 {
		fmt.Fprintln(stderr, "error: at least one hive path is required")
		return cli.ExitUsage
	}
	formatLower := strings.ToLower(strings.TrimSpace(*format))
	switch formatLower {
	case "md", "markdown", "html", "json", "yaml", "yml", "csv":
	default:
		fmt.Fprintf(stderr, "error: invalid format %q (valid: md, html, json, yaml, csv)\n", *format)
		return cli.ExitUsage
	}

	var ws *corews.Workspace
	if *workspaceDir != "" {
		w, err := corews.Open(*workspaceDir)
		if err != nil {
			fmt.Fprintf(stderr, "error: %v\n", err)
			return cli.ExitError
		}
		ws = w
	}

	var allEntities []model.Entity
	var artifactIDs []string
	for _, hive := range fs.Args() {
		label := hiveLabel(hive)
		opts := offline.WalkOptions{Label: label, LogPaths: []string(logs)}
		artifactID := localArtifactID(hive)
		if ws != nil {
			art, err := ws.IngestFile(hive, "registry_hive", map[string]string{"label": label})
			if err != nil {
				fmt.Fprintf(stderr, "error: ingest %s: %v\n", hive, err)
				return cli.ExitError
			}
			artifactID = art.ArtifactID
			artifactIDs = append(artifactIDs, art.ArtifactID)
		}
		opts.ArtifactID = artifactID
		opts.IncludeDeleted = true
		entities, err := offline.RegistryEntities(hive, opts)
		if err != nil {
			fmt.Fprintf(stderr, "error: %v\n", err)
			return cli.ExitError
		}
		allEntities = append(allEntities, entities...)
	}

	now := time.Now().UTC()
	findings := rules.DefaultRegistry().Evaluate(rules.Context{Entities: allEntities, Now: now})

	if ws != nil {
		store, err := corews.OpenStore(ws.DBPath())
		if err != nil {
			fmt.Fprintf(stderr, "error: %v\n", err)
			return cli.ExitError
		}
		snapID := fmt.Sprintf("reghive-%d", now.UnixNano())
		if err := store.SaveSnapshot(model.Snapshot{ID: snapID, Kind: "registry", TakenAt: now, Meta: map[string]string{"source": "reghive triage"}}, allEntities, findings); err != nil {
			_ = store.Close()
			fmt.Fprintf(stderr, "error: store snapshot: %v\n", err)
			return cli.ExitError
		}
		_ = store.Close()
		if _, err := ws.AppendAudit(corews.AuditRecord{CapabilityID: "investigate.reghive.triage", Mutation: string(model.MutationRead), Profile: ws.Profile, ArgsRedacted: cli.RedactArgs(args), Result: "ok", Artifacts: artifactIDs}); err != nil {
			fmt.Fprintf(stderr, "error: audit: %v\n", err)
			return cli.ExitError
		}
		data, err := report.Build(ws)
		if err != nil {
			fmt.Fprintf(stderr, "error: %v\n", err)
			return cli.ExitError
		}
		rendered, err := report.Render(formatLower, data)
		if err != nil {
			fmt.Fprintf(stderr, "error: %v\n", err)
			return cli.ExitError
		}
		if *output != "" {
			if err := os.WriteFile(*output, rendered, 0o644); err != nil {
				fmt.Fprintf(stderr, "error: write output: %v\n", err)
				return cli.ExitError
			}
			cli.Statusf(stdout, "report written to %s (%d findings)\n", *output, len(findings))
			return cli.FindingsExitCode(findings)
		}
		_, _ = stdout.Write(rendered)
		return cli.FindingsExitCode(findings)
	}

	data := report.Data{
		GeneratedAt: time.Now().UTC(),
		Workspace:   report.WorkspaceSummary{Name: "offline-registry-triage"},
		Findings:    findings,
		Counts:      corews.Counts{Findings: len(findings)},
	}
	rendered, err := report.Render(formatLower, data)
	if err != nil {
		fmt.Fprintf(stderr, "error: %v\n", err)
		return cli.ExitError
	}
	if *output != "" {
		if err := os.WriteFile(*output, rendered, 0o644); err != nil {
			fmt.Fprintf(stderr, "error: write output: %v\n", err)
			return cli.ExitError
		}
		cli.Statusf(stdout, "report written to %s (%d findings)\n", *output, len(findings))
		return cli.FindingsExitCode(findings)
	}
	_, _ = stdout.Write(rendered)
	return cli.FindingsExitCode(findings)
}

func loadEntities(hive string, logs []string) ([]model.Entity, string, error) {
	label := hiveLabel(hive)
	entities, err := offline.RegistryEntities(hive, offline.WalkOptions{Label: label, LogPaths: logs, ArtifactID: localArtifactID(hive)})
	return entities, label, err
}

func fullKeyPath(label, key string) string {
	key = strings.Trim(key, `\`)
	if key == "" {
		return label
	}
	return label + `\` + key
}

func runLs(args []string, stdout, stderr io.Writer) int {
	fs := newFlagSet("ls", "usage: adioe-reghive ls [--log <file>]... [--json] <hive> [key]", stderr)
	var logs cli.StringList
	fs.Var(&logs, "log", "transaction log file (repeatable)")
	asJSON := fs.Bool("json", false, "output JSON")
	if err := cli.ParseInterspersed(fs, args); err != nil {
		return cli.ExitUsage
	}
	if fs.NArg() < 1 || fs.NArg() > 2 {
		fmt.Fprintln(stderr, "error: usage: ls [flags] <hive> [key]")
		return cli.ExitUsage
	}
	entities, label, err := loadEntities(fs.Arg(0), logs)
	if err != nil {
		fmt.Fprintf(stderr, "error: %v\n", err)
		return cli.ExitError
	}
	target := fullKeyPath(label, func() string {
		if fs.NArg() == 2 {
			return fs.Arg(1)
		}
		return ""
	}())
	prefix := target + `\`
	var subkeys []string
	var values []model.Entity
	for _, e := range entities {
		switch e.Type {
		case "registry_key":
			if strings.HasPrefix(e.Key, prefix) {
				rest := strings.TrimPrefix(e.Key, prefix)
				if !strings.Contains(rest, `\`) {
					subkeys = append(subkeys, rest)
				}
			}
		case "registry_value":
			if str(e, "key_path") == target {
				values = append(values, e)
			}
		}
	}
	sort.Strings(subkeys)
	if *asJSON {
		out := struct {
			Key     string         `json:"key"`
			Subkeys []string       `json:"subkeys"`
			Values  []model.Entity `json:"values"`
		}{Key: target, Subkeys: subkeys, Values: values}
		_ = cli.WriteJSON(stdout, out)
		return cli.ExitOK
	}
	fmt.Fprintf(stdout, "Key: %s\n", target)
	for _, sk := range subkeys {
		fmt.Fprintf(stdout, "  <KEY>  %s\n", sk)
	}
	for _, v := range values {
		fmt.Fprintf(stdout, "  %-24s %-12s %s\n", displayValueName(str(v, "value_name")), str(v, "type_name"), describeValue(v))
	}
	return cli.ExitOK
}

func runGet(args []string, stdout, stderr io.Writer) int {
	fs := newFlagSet("get", "usage: adioe-reghive get [--log <file>]... [--json] <hive> <key> [value]", stderr)
	var logs cli.StringList
	fs.Var(&logs, "log", "transaction log file (repeatable)")
	asJSON := fs.Bool("json", false, "output JSON")
	if err := cli.ParseInterspersed(fs, args); err != nil {
		return cli.ExitUsage
	}
	if fs.NArg() < 2 || fs.NArg() > 3 {
		fmt.Fprintln(stderr, "error: usage: get [flags] <hive> <key> [value]")
		return cli.ExitUsage
	}
	entities, label, err := loadEntities(fs.Arg(0), logs)
	if err != nil {
		fmt.Fprintf(stderr, "error: %v\n", err)
		return cli.ExitError
	}
	target := fullKeyPath(label, fs.Arg(1))
	valueFilter := ""
	hasFilter := fs.NArg() == 3
	if hasFilter {
		valueFilter = fs.Arg(2)
		if valueFilter == "(default)" {
			valueFilter = ""
		}
	}
	var values []model.Entity
	for _, e := range entities {
		if e.Type != "registry_value" || str(e, "key_path") != target {
			continue
		}
		if hasFilter && str(e, "value_name") != valueFilter {
			continue
		}
		values = append(values, e)
	}
	if *asJSON {
		_ = cli.WriteJSON(stdout, values)
		return cli.ExitOK
	}
	if len(values) == 0 {
		fmt.Fprintf(stdout, "no values found under %s\n", target)
		return cli.ExitOK
	}
	for _, v := range values {
		fmt.Fprintf(stdout, "%s (%s) = %s\n", displayValueName(str(v, "value_name")), str(v, "type_name"), describeValue(v))
	}
	return cli.ExitOK
}

func runDump(args []string, stdout, stderr io.Writer) int {
	fs := newFlagSet("dump", "usage: adioe-reghive dump [--log <file>]... <hive>", stderr)
	var logs cli.StringList
	fs.Var(&logs, "log", "transaction log file (repeatable)")
	if err := cli.ParseInterspersed(fs, args); err != nil {
		return cli.ExitUsage
	}
	if fs.NArg() != 1 {
		fmt.Fprintln(stderr, "error: exactly one hive argument is required")
		return cli.ExitUsage
	}
	entities, _, err := loadEntities(fs.Arg(0), logs)
	if err != nil {
		fmt.Fprintf(stderr, "error: %v\n", err)
		return cli.ExitError
	}
	if err := cli.WriteJSON(stdout, entities); err != nil {
		fmt.Fprintf(stderr, "error: %v\n", err)
		return cli.ExitError
	}
	return cli.ExitOK
}

func runSearch(args []string, stdout, stderr io.Writer) int {
	fs := newFlagSet("search", "usage: adioe-reghive search [--log <file>]... [--json] <hive> <query>", stderr)
	var logs cli.StringList
	fs.Var(&logs, "log", "transaction log file (repeatable)")
	asJSON := fs.Bool("json", false, "output JSON")
	if err := cli.ParseInterspersed(fs, args); err != nil {
		return cli.ExitUsage
	}
	if fs.NArg() != 2 {
		fmt.Fprintln(stderr, "error: usage: search [flags] <hive> <query>")
		return cli.ExitUsage
	}
	entities, _, err := loadEntities(fs.Arg(0), logs)
	if err != nil {
		fmt.Fprintf(stderr, "error: %v\n", err)
		return cli.ExitError
	}
	q := strings.ToLower(fs.Arg(1))
	var matches []model.Entity
	for _, e := range entities {
		hay := strings.ToLower(e.Key + " " + e.Name + " " + str(e, "key_path") + " " + str(e, "value_name") + " " + str(e, "value_string") + " " + strings.Join(stringsField(e, "value_multi"), " "))
		if strings.Contains(hay, q) {
			matches = append(matches, e)
		}
	}
	if *asJSON {
		_ = cli.WriteJSON(stdout, matches)
		return cli.ExitOK
	}
	for _, e := range matches {
		if e.Type == "registry_key" {
			fmt.Fprintf(stdout, "<KEY>  %s\n", e.Key)
		} else {
			fmt.Fprintf(stdout, "VALUE  %s :: %s (%s) = %s\n", str(e, "key_path"), displayValueName(str(e, "value_name")), str(e, "type_name"), describeValue(e))
		}
	}
	if len(matches) == 0 {
		fmt.Fprintln(stdout, "no matches")
	}
	return cli.ExitOK
}

func runRecover(args []string, stdout, stderr io.Writer) int {
	fs := newFlagSet("recover", "usage: adioe-reghive recover [--log <file>]... [--json] <hive>", stderr)
	var logs cli.StringList
	fs.Var(&logs, "log", "transaction log file (repeatable)")
	asJSON := fs.Bool("json", false, "output JSON")
	if err := cli.ParseInterspersed(fs, args); err != nil {
		return cli.ExitUsage
	}
	if fs.NArg() != 1 {
		fmt.Fprintln(stderr, "error: exactly one hive argument is required")
		return cli.ExitUsage
	}
	label := hiveLabel(fs.Arg(0))
	entities, err := offline.RegistryEntities(fs.Arg(0), offline.WalkOptions{Label: label, LogPaths: []string(logs), ArtifactID: localArtifactID(fs.Arg(0)), IncludeDeleted: true})
	if err != nil {
		fmt.Fprintf(stderr, "error: %v\n", err)
		return cli.ExitError
	}
	var deleted []model.Entity
	for _, e := range entities {
		if v, ok := e.Data["deleted"].(bool); ok && v {
			deleted = append(deleted, e)
		}
	}
	if *asJSON {
		_ = cli.WriteJSON(stdout, deleted)
		return cli.ExitOK
	}
	for _, e := range deleted {
		fmt.Fprintf(stdout, "RECOVERED %-14s %s\n", e.Type, e.Name)
	}
	if len(deleted) == 0 {
		fmt.Fprintln(stdout, "no deleted keys or values recovered")
	}
	return cli.ExitOK
}

func runTimeline(args []string, stdout, stderr io.Writer) int {
	fs := newFlagSet("timeline", "usage: adioe-reghive timeline [--log <file>]... [--json] <hive>", stderr)
	var logs cli.StringList
	fs.Var(&logs, "log", "transaction log file (repeatable)")
	asJSON := fs.Bool("json", false, "output JSON")
	if err := cli.ParseInterspersed(fs, args); err != nil {
		return cli.ExitUsage
	}
	if fs.NArg() != 1 {
		fmt.Fprintln(stderr, "error: exactly one hive argument is required")
		return cli.ExitUsage
	}
	entities, _, err := loadEntities(fs.Arg(0), logs)
	if err != nil {
		fmt.Fprintf(stderr, "error: %v\n", err)
		return cli.ExitError
	}
	type entry struct {
		Time string `json:"time"`
		Key  string `json:"key"`
	}
	var entries []entry
	for _, e := range entities {
		if e.Type == "registry_key" {
			if ts := str(e, "last_written"); ts != "" {
				entries = append(entries, entry{Time: ts, Key: e.Key})
			}
		}
	}
	sort.Slice(entries, func(i, j int) bool { return entries[i].Time > entries[j].Time })
	if *asJSON {
		_ = cli.WriteJSON(stdout, entries)
		return cli.ExitOK
	}
	for _, en := range entries {
		fmt.Fprintf(stdout, "%s  %s\n", en.Time, en.Key)
	}
	return cli.ExitOK
}

func runDiff(args []string, stdout, stderr io.Writer) int {
	fs := newFlagSet("diff", "usage: adioe-reghive diff [--log <file>]... [--json] <hiveA> <hiveB>", stderr)
	var logs cli.StringList
	fs.Var(&logs, "log", "transaction log file (repeatable)")
	asJSON := fs.Bool("json", false, "output JSON")
	if err := cli.ParseInterspersed(fs, args); err != nil {
		return cli.ExitUsage
	}
	if fs.NArg() != 2 {
		fmt.Fprintln(stderr, "error: usage: diff [flags] <hiveA> <hiveB>")
		return cli.ExitUsage
	}
	ea, la, err := loadEntities(fs.Arg(0), logs)
	if err != nil {
		fmt.Fprintf(stderr, "error: %v\n", err)
		return cli.ExitError
	}
	eb, lb, err := loadEntities(fs.Arg(1), logs)
	if err != nil {
		fmt.Fprintf(stderr, "error: %v\n", err)
		return cli.ExitError
	}
	ma := indexEntities(ea, la)
	mb := indexEntities(eb, lb)
	var added, removed, changed []string
	for k, vb := range mb {
		va, ok := ma[k]
		if !ok {
			added = append(added, k)
		} else if va != vb {
			changed = append(changed, k)
		}
	}
	for k := range ma {
		if _, ok := mb[k]; !ok {
			removed = append(removed, k)
		}
	}
	sort.Strings(added)
	sort.Strings(removed)
	sort.Strings(changed)
	out := struct {
		Added   []string `json:"added"`
		Removed []string `json:"removed"`
		Changed []string `json:"changed"`
	}{Added: added, Removed: removed, Changed: changed}
	if *asJSON {
		_ = cli.WriteJSON(stdout, out)
		return cli.ExitOK
	}
	for _, k := range added {
		fmt.Fprintf(stdout, "+ %s\n", k)
	}
	for _, k := range removed {
		fmt.Fprintf(stdout, "- %s\n", k)
	}
	for _, k := range changed {
		fmt.Fprintf(stdout, "~ %s\n", k)
	}
	if len(added)+len(removed)+len(changed) == 0 {
		fmt.Fprintln(stdout, "no differences")
	}
	return cli.ExitOK
}

func indexEntities(entities []model.Entity, label string) map[string]string {
	out := map[string]string{}
	for _, e := range entities {
		key := strings.TrimPrefix(e.Key, label)
		if e.Type == "registry_key" {
			out["key:"+key] = ""
			continue
		}
		out["value:"+key] = valueSignature(e)
	}
	return out
}

func valueSignature(e model.Entity) string {
	parts := []any{str(e, "type_name"), e.Data["value_string"], e.Data["value_dword"], e.Data["value_qword"], e.Data["value_multi"]}
	b, _ := json.Marshal(parts)
	return string(b)
}

func runFromReg(args []string, stdout, stderr io.Writer) int {
	fs := newFlagSet("from-reg", "usage: adioe-reghive from-reg [--json] <file.reg>", stderr)
	asJSON := fs.Bool("json", false, "output JSON")
	if err := cli.ParseInterspersed(fs, args); err != nil {
		return cli.ExitUsage
	}
	if fs.NArg() != 1 {
		fmt.Fprintln(stderr, "error: exactly one .reg file argument is required")
		return cli.ExitUsage
	}
	blocks, err := offline.ParseRegFile(fs.Arg(0))
	if err != nil {
		fmt.Fprintf(stderr, "error: %v\n", err)
		return cli.ExitError
	}
	if *asJSON {
		_ = cli.WriteJSON(stdout, blocks)
		return cli.ExitOK
	}
	for _, b := range blocks {
		action := "KEY"
		if b.Delete {
			action = "DELETE"
		}
		fmt.Fprintf(stdout, "%s %s\n", action, b.Path)
		for _, v := range b.Values {
			name := displayValueName(v.Name)
			fmt.Fprintf(stdout, "  %s (%s) (%d bytes)\n", name, v.TypeName, len(v.Data))
		}
	}
	return cli.ExitOK
}

func runLogs(args []string, stdout, stderr io.Writer) int {
	fs := newFlagSet("logs", "usage: adioe-reghive logs --log <file> [--out <hive>] <hive>", stderr)
	var logs cli.StringList
	fs.Var(&logs, "log", "transaction log file (repeatable)")
	out := fs.String("out", "", "save the recovered hive to this new file")
	if err := cli.ParseInterspersed(fs, args); err != nil {
		return cli.ExitUsage
	}
	if fs.NArg() != 1 || len(logs) == 0 {
		fmt.Fprintln(stderr, "error: hive path and at least one --log are required")
		return cli.ExitUsage
	}
	if err := offline.ApplyHiveLogs(fs.Arg(0), logs, *out); err != nil {
		fmt.Fprintf(stderr, "error: %v\n", err)
		return cli.ExitError
	}
	if *out != "" {
		fmt.Fprintf(stdout, "recovered hive saved to %s\n", *out)
	} else {
		fmt.Fprintln(stdout, "transaction logs applied successfully")
	}
	return cli.ExitOK
}

func str(e model.Entity, key string) string {
	if e.Data == nil {
		return ""
	}
	if v, ok := e.Data[key].(string); ok {
		return v
	}
	return ""
}

func stringsField(e model.Entity, key string) []string {
	if e.Data == nil {
		return nil
	}
	switch v := e.Data[key].(type) {
	case []string:
		return v
	case []any:
		out := make([]string, 0, len(v))
		for _, x := range v {
			if s, ok := x.(string); ok {
				out = append(out, s)
			}
		}
		return out
	}
	return nil
}

func displayValueName(name string) string {
	if name == "" {
		return "(default)"
	}
	return name
}

func describeValue(e model.Entity) string {
	if v, ok := e.Data["value_string"]; ok {
		return fmt.Sprintf("%q", v)
	}
	if v, ok := e.Data["value_dword"]; ok {
		return fmt.Sprint(v)
	}
	if v, ok := e.Data["value_qword"]; ok {
		return fmt.Sprint(v)
	}
	if items := stringsField(e, "value_multi"); len(items) > 0 {
		return fmt.Sprintf("%q", items)
	}
	if sz, ok := e.Data["size"]; ok {
		return fmt.Sprintf("<%v bytes>", sz)
	}
	return ""
}
