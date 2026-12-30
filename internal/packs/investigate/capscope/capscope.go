// Package capscope implements the adioe-capscope CLI: offline PCAP/PCAPNG
// ingestion, sessionization, protocol event extraction and activity rules.
package capscope

import (
	"flag"
	"fmt"
	"io"
	"os"
	"sort"
	"strings"
	"time"

	"github.com/Ganron007/AD-IOE/internal/adapters/capture"
	"github.com/Ganron007/AD-IOE/internal/cli"
	"github.com/Ganron007/AD-IOE/internal/core/model"
	"github.com/Ganron007/AD-IOE/internal/core/report"
	"github.com/Ganron007/AD-IOE/internal/core/rules"
	corews "github.com/Ganron007/AD-IOE/internal/core/workspace"
)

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
	case "pcap":
		if len(args) < 2 || args[1] != "ingest" {
			fmt.Fprintln(stderr, "error: usage: adioe-capscope pcap ingest <file> -w <workspace>")
			return cli.ExitUsage
		}
		return runIngest(args[2:], stdout, stderr)
	case "sessions", "events", "timeline":
		return runList(args[0], args[1:], stdout, stderr)
	case "find":
		return runFind(args[1:], stdout, stderr)
	case "report":
		return runReport(args[1:], stdout, stderr)
	case "version", "--version", "-v":
		fmt.Fprintf(stdout, "adioe-capscope %s\n", cli.Version)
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
	fmt.Fprint(w, `adioe-capscope — capture analysis (investigate; offline, read-only)

Usage:
  adioe-capscope pcap ingest <file> -w <workspace> [--json]
  adioe-capscope sessions  -w <workspace> [--json]
  adioe-capscope events    -w <workspace> [--json]
  adioe-capscope timeline  -w <workspace> [--json]
  adioe-capscope find      -w <workspace> [--protocol <p>] [--type <t>] [--contains <text>] [--json]
  adioe-capscope report    -w <workspace> [--format md|html|json|yaml|csv] [-o <file>]
  adioe-capscope version

Exit codes: 0 ok, 1 error, 2 usage, 4 verification failed.
`)
}

func newFlagSet(name, usageLine string, stderr io.Writer) *flag.FlagSet {
	fs := flag.NewFlagSet(name, flag.ContinueOnError)
	fs.SetOutput(stderr)
	fs.Usage = func() { fmt.Fprintln(stderr, usageLine) }
	return fs
}

func workspaceFlag(fs *flag.FlagSet, dst *string) {
	fs.StringVar(dst, "workspace", "", "workspace directory")
	fs.StringVar(dst, "w", "", "workspace directory (alias)")
}

func runIngest(args []string, stdout, stderr io.Writer) int {
	fs := newFlagSet("pcap ingest", "usage: adioe-capscope pcap ingest <file> -w <workspace> [--json]", stderr)
	var wsDir string
	workspaceFlag(fs, &wsDir)
	asJSON := fs.Bool("json", false, "output JSON summary")
	if err := cli.ParseInterspersed(fs, args); err != nil {
		return cli.ExitUsage
	}
	if fs.NArg() != 1 || strings.TrimSpace(wsDir) == "" {
		fmt.Fprintln(stderr, "error: one capture file and -w/--workspace are required")
		return cli.ExitUsage
	}
	w, err := corews.Open(wsDir)
	if err != nil {
		fmt.Fprintf(stderr, "error: %v\n", err)
		return cli.ExitError
	}
	streams, events, err := capture.AnalyzeFile(fs.Arg(0))
	if err != nil {
		fmt.Fprintf(stderr, "error: %v\n", err)
		return cli.ExitError
	}
	artifact, err := w.IngestFile(fs.Arg(0), "pcap", nil)
	if err != nil {
		fmt.Fprintf(stderr, "error: ingest capture: %v\n", err)
		return cli.ExitError
	}
	now := time.Now().UTC()
	snapID := fmt.Sprintf("pcap-%d", now.UnixNano())
	entities := make([]model.Entity, 0, len(streams)+len(events))
	for i, s := range streams {
		entities = append(entities, model.Entity{
			Type: "network_stream", Key: fmt.Sprintf("stream:%d:%s", i, s.Key), Name: s.Key,
			Data:         map[string]any{"client": s.Client.String(), "server": s.Server.String(), "client_to_server_bytes": len(s.ClientToServer), "server_to_client_bytes": len(s.ServerToClient), "gaps": s.Gaps, "first_seen": s.FirstSeen, "last_seen": s.LastSeen},
			EvidenceRefs: []model.EvidenceRef{{ArtifactID: artifact.ArtifactID, Locator: "pcap:stream:" + s.Key}},
		})
	}
	for i, e := range events {
		data := map[string]any{}
		for k, v := range e.Data {
			data[k] = v
		}
		data["protocol"] = e.Protocol
		data["type"] = e.Type
		data["source"] = e.Source
		data["dest"] = e.Dest
		data["summary"] = e.Summary
		data["timestamp"] = e.Timestamp
		entities = append(entities, model.Entity{
			Type: "activity_event", Key: fmt.Sprintf("event:%d", i), Name: e.Summary, Data: data,
			EvidenceRefs: []model.EvidenceRef{{ArtifactID: artifact.ArtifactID, Locator: fmt.Sprintf("pcap:event:%d", i)}},
		})
	}
	findings, err := saveSnapshot(w, snapID, entities, now)
	if err != nil {
		fmt.Fprintf(stderr, "error: save snapshot: %v\n", err)
		return cli.ExitError
	}
	if _, err := w.AppendAudit(corews.AuditRecord{CapabilityID: "investigate.capscope.pcap.ingest", Mutation: string(model.MutationRead), Profile: w.Profile, ArgsRedacted: cli.RedactArgs(args), Result: "ok", Artifacts: []string{artifact.ArtifactID}}); err != nil {
		fmt.Fprintf(stderr, "error: audit: %v\n", err)
		return cli.ExitError
	}
	summary := struct {
		SnapshotID string `json:"snapshot_id"`
		Streams    int    `json:"streams"`
		Events     int    `json:"events"`
		Findings   int    `json:"findings"`
	}{snapID, len(streams), len(events), len(findings)}
	if *asJSON {
		_ = cli.WriteJSON(stdout, summary)
	} else {
		fmt.Fprintf(stdout, "ingested %s: %d streams, %d events, %d findings\n", fs.Arg(0), len(streams), len(events), len(findings))
	}
	return cli.FindingsExitCode(findings)
}

func saveSnapshot(w *corews.Workspace, snapID string, entities []model.Entity, now time.Time) ([]model.Finding, error) {
	for i := range entities {
		entities[i].SnapshotID = snapID
		entities[i].FirstSeen = now
		entities[i].LastSeen = now
	}
	findings := rules.DefaultRegistry().Evaluate(rules.Context{Entities: entities, Now: now})
	for i := range findings {
		findings[i].SnapshotID = snapID
	}
	store, err := corews.OpenStore(w.DBPath())
	if err != nil {
		return nil, err
	}
	defer store.Close()
	return findings, store.SaveSnapshot(model.Snapshot{ID: snapID, Kind: "pcap", TakenAt: now}, entities, findings)
}

func loadLatest(dir string) ([]model.Entity, error) {
	w, err := corews.Open(dir)
	if err != nil {
		return nil, err
	}
	store, err := corews.OpenStore(w.DBPath())
	if err != nil {
		return nil, err
	}
	defer store.Close()
	sn, ok, err := store.LatestSnapshotOfKind("pcap")
	if err != nil || !ok {
		return nil, fmt.Errorf("workspace has no snapshots")
	}
	return store.EntitiesBySnapshot(sn.ID)
}

func runList(kind string, args []string, stdout, stderr io.Writer) int {
	fs := newFlagSet(kind, "usage: adioe-capscope "+kind+" -w <workspace> [--json]", stderr)
	var wsDir string
	workspaceFlag(fs, &wsDir)
	asJSON := fs.Bool("json", false, "output JSON")
	if err := cli.ParseInterspersed(fs, args); err != nil {
		return cli.ExitUsage
	}
	if fs.NArg() != 0 || strings.TrimSpace(wsDir) == "" {
		fmt.Fprintln(stderr, "error: -w/--workspace is required")
		return cli.ExitUsage
	}
	entities, err := loadLatest(wsDir)
	if err != nil {
		fmt.Fprintf(stderr, "error: %v\n", err)
		return cli.ExitError
	}
	want := "activity_event"
	if kind == "sessions" {
		want = "network_stream"
	}
	var out []model.Entity
	for _, e := range entities {
		if e.Type == want {
			out = append(out, e)
		}
	}
	if kind == "timeline" {
		sort.Slice(out, func(i, j int) bool { return entityTime(out[i]).Before(entityTime(out[j])) })
	}
	if *asJSON {
		_ = cli.WriteJSON(stdout, out)
		return cli.ExitOK
	}
	for _, e := range out {
		if kind == "sessions" {
			fmt.Fprintf(stdout, "%s %s -> %s\n", e.Key, e.Data["client"], e.Data["server"])
		} else {
			fmt.Fprintf(stdout, "%s %s %s %s\n", entityTime(e).Format(time.RFC3339), e.Data["protocol"], e.Data["type"], e.Data["summary"])
		}
	}
	return cli.ExitOK
}

func runFind(args []string, stdout, stderr io.Writer) int {
	fs := newFlagSet("find", "usage: adioe-capscope find -w <workspace> [--protocol <p>] [--type <t>] [--contains <text>] [--json]", stderr)
	var wsDir string
	workspaceFlag(fs, &wsDir)
	protocol := fs.String("protocol", "", "protocol filter")
	typ := fs.String("type", "", "event type filter")
	contains := fs.String("contains", "", "summary substring")
	asJSON := fs.Bool("json", false, "output JSON")
	if err := cli.ParseInterspersed(fs, args); err != nil {
		return cli.ExitUsage
	}
	if fs.NArg() != 0 || strings.TrimSpace(wsDir) == "" {
		fmt.Fprintln(stderr, "error: -w/--workspace is required")
		return cli.ExitUsage
	}
	entities, err := loadLatest(wsDir)
	if err != nil {
		fmt.Fprintf(stderr, "error: %v\n", err)
		return cli.ExitError
	}
	var out []model.Entity
	for _, e := range entities {
		if e.Type != "activity_event" {
			continue
		}
		if *protocol != "" && !strings.EqualFold(fmt.Sprint(e.Data["protocol"]), *protocol) {
			continue
		}
		if *typ != "" && !strings.EqualFold(fmt.Sprint(e.Data["type"]), *typ) {
			continue
		}
		if *contains != "" && !strings.Contains(strings.ToLower(fmt.Sprint(e.Data["summary"])), strings.ToLower(*contains)) {
			continue
		}
		out = append(out, e)
	}
	if *asJSON {
		_ = cli.WriteJSON(stdout, out)
	} else {
		for _, e := range out {
			fmt.Fprintf(stdout, "%s %s %s\n", e.Data["protocol"], e.Data["type"], e.Data["summary"])
		}
	}
	return cli.ExitOK
}

func runReport(args []string, stdout, stderr io.Writer) int {
	fs := newFlagSet("report", "usage: adioe-capscope report -w <workspace> [--format md|html|json|yaml|csv] [-o <file>]", stderr)
	var wsDir string
	workspaceFlag(fs, &wsDir)
	format := fs.String("format", "md", "report format")
	output := fs.String("output", "", "output file")
	fs.StringVar(output, "o", "", "output file (alias)")
	if err := cli.ParseInterspersed(fs, args); err != nil {
		return cli.ExitUsage
	}
	if fs.NArg() != 0 || strings.TrimSpace(wsDir) == "" {
		fmt.Fprintln(stderr, "error: -w/--workspace is required")
		return cli.ExitUsage
	}
	w, err := corews.Open(wsDir)
	if err != nil {
		fmt.Fprintf(stderr, "error: %v\n", err)
		return cli.ExitError
	}
	data, err := report.Build(w)
	if err != nil {
		fmt.Fprintf(stderr, "error: %v\n", err)
		return cli.ExitError
	}
	normalized := strings.ToLower(strings.TrimSpace(*format))
	if normalized == "yml" {
		normalized = "yaml"
	}
	if normalized == "markdown" {
		normalized = "md"
	}
	switch normalized {
	case "md", "html", "json", "yaml", "csv":
	default:
		fmt.Fprintf(stderr, "error: invalid format %q (valid: md, html, json, yaml, csv)\n", *format)
		return cli.ExitUsage
	}
	rendered, err := report.Render(normalized, data)
	if err != nil {
		fmt.Fprintf(stderr, "error: %v\n", err)
		return cli.ExitError
	}
	if *output != "" {
		if err := os.WriteFile(*output, rendered, 0o644); err != nil {
			fmt.Fprintf(stderr, "error: %v\n", err)
			return cli.ExitError
		}
		return cli.FindingsExitCode(data.Findings)
	}
	_, _ = stdout.Write(rendered)
	return cli.FindingsExitCode(data.Findings)
}

func entityTime(e model.Entity) time.Time {
	if t, ok := e.Data["timestamp"].(time.Time); ok {
		return t
	}
	return e.FirstSeen
}
