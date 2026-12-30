// Package report renders ADIOE workspace findings into Markdown, HTML, JSON,
// YAML and CSV. Secrets are never placed in findings, so reports remain safe
// to share by default.
package report

import (
	"bytes"
	"encoding/csv"
	"encoding/json"
	"fmt"
	"html"
	"strings"
	"time"

	"gopkg.in/yaml.v3"

	"github.com/Ganron007/AD-IOE/internal/core/model"
	"github.com/Ganron007/AD-IOE/internal/core/workspace"
)

// WorkspaceSummary is the serializable workspace metadata included in reports.
type WorkspaceSummary struct {
	WorkspaceID string          `json:"workspace_id" yaml:"workspace_id"`
	Name        string          `json:"name" yaml:"name"`
	Kind        string          `json:"kind" yaml:"kind"`
	Profile     string          `json:"profile" yaml:"profile"`
	CreatedAt   time.Time       `json:"created_at" yaml:"created_at"`
	CreatedBy   string          `json:"created_by,omitempty" yaml:"created_by,omitempty"`
	ToolVersion string          `json:"tool_version,omitempty" yaml:"tool_version,omitempty"`
	Scope       workspace.Scope `json:"scope" yaml:"scope"`
}

// Data is the complete report input.
type Data struct {
	GeneratedAt     time.Time        `json:"generated_at" yaml:"generated_at"`
	Workspace       WorkspaceSummary `json:"workspace" yaml:"workspace"`
	ManifestEntries int              `json:"manifest_entries" yaml:"manifest_entries"`
	AuditEntries    int              `json:"audit_entries" yaml:"audit_entries"`
	Counts          workspace.Counts `json:"counts" yaml:"counts"`
	Findings        []model.Finding  `json:"findings" yaml:"findings"`
	Note            string           `json:"note,omitempty" yaml:"note,omitempty"`
}

// Build collects workspace metadata, counts and findings from the store.
func Build(w *workspace.Workspace) (Data, error) {
	if w == nil {
		return Data{}, fmt.Errorf("report: nil workspace")
	}
	verified, err := w.Verify()
	if err != nil {
		return Data{}, err
	}
	if verified == nil || !verified.OK {
		if verified != nil && len(verified.Problems) > 0 {
			return Data{}, fmt.Errorf("report: workspace verification failed: %s", strings.Join(verified.Problems, "; "))
		}
		return Data{}, fmt.Errorf("report: workspace verification failed")
	}
	manifest, err := w.ManifestEntries()
	if err != nil {
		return Data{}, err
	}
	audit, err := w.AuditEntries()
	if err != nil {
		return Data{}, err
	}
	store, err := workspace.OpenStore(w.DBPath())
	if err != nil {
		return Data{}, err
	}
	defer store.Close()
	counts, err := store.Counts()
	if err != nil {
		return Data{}, err
	}
	findings, err := store.Findings()
	if err != nil {
		return Data{}, err
	}
	if findings == nil {
		findings = []model.Finding{}
	}
	return Data{
		GeneratedAt: time.Now().UTC(),
		Workspace: WorkspaceSummary{
			WorkspaceID: w.WorkspaceID,
			Name:        w.Name,
			Kind:        string(w.Kind),
			Profile:     w.Profile,
			CreatedAt:   w.CreatedAt,
			CreatedBy:   w.CreatedBy,
			ToolVersion: w.ToolVersion,
			Scope:       w.Scope,
		},
		ManifestEntries: len(manifest),
		AuditEntries:    len(audit),
		Counts:          counts,
		Findings:        findings,
	}, nil
}

// Render renders d in the requested format: md|markdown, html, json, yaml|yml
// or csv.
func Render(format string, d Data) ([]byte, error) {
	if d.Findings == nil {
		d.Findings = []model.Finding{}
	}
	switch strings.ToLower(strings.TrimSpace(format)) {
	case "md", "markdown":
		return []byte(renderMarkdown(d)), nil
	case "html":
		return []byte(renderHTML(d)), nil
	case "json":
		b, err := json.MarshalIndent(d, "", "  ")
		if err != nil {
			return nil, fmt.Errorf("report: encode json: %w", err)
		}
		return append(b, '\n'), nil
	case "yaml", "yml":
		b, err := yaml.Marshal(d)
		if err != nil {
			return nil, fmt.Errorf("report: encode yaml: %w", err)
		}
		return b, nil
	case "csv":
		return renderCSV(d)
	default:
		return nil, fmt.Errorf("report: invalid format %q (valid: md, html, json, yaml, csv)", format)
	}
}

func renderMarkdown(d Data) string {
	var b strings.Builder
	ws := d.Workspace
	fmt.Fprintf(&b, "# ADIOE Workspace Report — %s\n\n", escapeMD(ws.Name))
	fmt.Fprintf(&b, "Generated: %s\n\n", d.GeneratedAt.Format(time.RFC3339))
	if d.Note != "" {
		fmt.Fprintf(&b, "> %s\n\n", escapeMD(d.Note))
	}
	b.WriteString("## Workspace\n\n")
	b.WriteString("| Field | Value |\n|---|---|\n")
	fmt.Fprintf(&b, "| Workspace ID | %s |\n", escapeMD(ws.WorkspaceID))
	fmt.Fprintf(&b, "| Kind | %s |\n", escapeMD(ws.Kind))
	fmt.Fprintf(&b, "| Profile | %s |\n", escapeMD(ws.Profile))
	fmt.Fprintf(&b, "| Created | %s |\n", ws.CreatedAt.Format(time.RFC3339))
	if ws.CreatedBy != "" {
		fmt.Fprintf(&b, "| Created by | %s |\n", escapeMD(ws.CreatedBy))
	}
	fmt.Fprintf(&b, "| Scope domains | %s |\n", escapeMD(strings.Join(ws.Scope.Domains, ", ")))
	fmt.Fprintf(&b, "| Scope hosts | %s |\n", escapeMD(strings.Join(ws.Scope.Hosts, ", ")))
	fmt.Fprintf(&b, "| Manifest entries | %d |\n", d.ManifestEntries)
	fmt.Fprintf(&b, "| Audit entries | %d |\n", d.AuditEntries)
	fmt.Fprintf(&b, "| Entities | %d |\n", d.Counts.Entities)
	fmt.Fprintf(&b, "| Findings | %d |\n\n", len(d.Findings))

	b.WriteString("## Findings\n\n")
	if len(d.Findings) == 0 {
		b.WriteString("No findings recorded.\n")
		return b.String()
	}
	b.WriteString("| Severity | Rule | Title | ATT&CK | Entities |\n|---|---|---|---|---|\n")
	for _, f := range d.Findings {
		fmt.Fprintf(&b, "| %s | %s | %s | %s | %s |\n",
			escapeMD(string(f.Severity)), escapeMD(f.RuleID), escapeMD(f.Title), escapeMD(f.AttackTechnique), escapeMD(entitiesText(f.Entities)))
	}
	b.WriteString("\n## Finding Details\n\n")
	for _, f := range d.Findings {
		fmt.Fprintf(&b, "### %s — %s (%s)\n\n", escapeMD(f.RuleID), escapeMD(f.Title), escapeMD(string(f.Severity)))
		if len(f.Entities) > 0 {
			fmt.Fprintf(&b, "- Entities: %s\n", escapeMD(entitiesText(f.Entities)))
		}
		if f.Remediation != "" {
			fmt.Fprintf(&b, "- Remediation: %s\n", escapeMD(f.Remediation))
		}
		fmt.Fprintf(&b, "- Evidence: %s\n", escapeMD(evidenceText(f.EvidenceRefs)))
		if len(f.Details) > 0 {
			if details, err := json.Marshal(f.Details); err == nil {
				fence := markdownFence(string(details))
				fmt.Fprintf(&b, "- Details:\n\n%sjson\n%s\n%s\n\n", fence, details, fence)
			}
		}
		b.WriteString("\n")
	}
	return b.String()
}

func renderHTML(d Data) string {
	var b strings.Builder
	ws := d.Workspace
	b.WriteString("<!DOCTYPE html>\n<html lang=\"en\"><head><meta charset=\"utf-8\">\n")
	fmt.Fprintf(&b, "<title>ADIOE Report — %s</title>\n", html.EscapeString(ws.Name))
	b.WriteString("<style>body{font-family:system-ui,sans-serif;margin:2rem;color:#1b1f24}table{border-collapse:collapse;margin:1rem 0}td,th{border:1px solid #d0d7de;padding:.35rem .6rem;text-align:left;vertical-align:top}th{background:#f6f8fa}code{background:#f6f8fa;padding:.1rem .3rem}pre{white-space:pre-wrap}</style>\n")
	b.WriteString("</head><body>\n")
	fmt.Fprintf(&b, "<h1>ADIOE Workspace Report — %s</h1>\n", html.EscapeString(ws.Name))
	fmt.Fprintf(&b, "<p>Generated: %s</p>\n", html.EscapeString(d.GeneratedAt.Format(time.RFC3339)))
	if d.Note != "" {
		fmt.Fprintf(&b, "<blockquote>%s</blockquote>\n", html.EscapeString(d.Note))
	}
	b.WriteString("<h2>Workspace</h2><table>\n")
	row := func(k, v string) {
		fmt.Fprintf(&b, "<tr><th>%s</th><td>%s</td></tr>\n", html.EscapeString(k), html.EscapeString(v))
	}
	row("Workspace ID", ws.WorkspaceID)
	row("Kind", ws.Kind)
	row("Profile", ws.Profile)
	row("Created", ws.CreatedAt.Format(time.RFC3339))
	row("Created by", ws.CreatedBy)
	row("Scope domains", strings.Join(ws.Scope.Domains, ", "))
	row("Scope hosts", strings.Join(ws.Scope.Hosts, ", "))
	row("Manifest entries", fmt.Sprint(d.ManifestEntries))
	row("Audit entries", fmt.Sprint(d.AuditEntries))
	row("Entities", fmt.Sprint(d.Counts.Entities))
	row("Findings", fmt.Sprint(len(d.Findings)))
	b.WriteString("</table>\n<h2>Findings</h2>\n")
	if len(d.Findings) == 0 {
		b.WriteString("<p>No findings recorded.</p>\n")
	} else {
		b.WriteString("<table><tr><th>Severity</th><th>Rule</th><th>Title</th><th>ATT&amp;CK</th><th>Entities</th><th>Evidence</th><th>Details</th><th>Remediation</th></tr>\n")
		for _, f := range d.Findings {
			details := ""
			if len(f.Details) > 0 {
				if raw, err := json.MarshalIndent(f.Details, "", "  "); err == nil {
					details = string(raw)
				}
			}
			fmt.Fprintf(&b, "<tr><td>%s</td><td>%s</td><td>%s</td><td>%s</td><td>%s</td><td>%s</td><td><pre><code>%s</code></pre></td><td>%s</td></tr>\n",
				html.EscapeString(string(f.Severity)), html.EscapeString(f.RuleID), html.EscapeString(f.Title),
				html.EscapeString(f.AttackTechnique), html.EscapeString(entitiesText(f.Entities)),
				html.EscapeString(evidenceText(f.EvidenceRefs)), html.EscapeString(details), html.EscapeString(f.Remediation))
		}
		b.WriteString("</table>\n")
	}
	b.WriteString("</body></html>\n")
	return b.String()
}

func renderCSV(d Data) ([]byte, error) {
	var buf bytes.Buffer
	w := csv.NewWriter(&buf)
	if err := w.Write([]string{"rule_id", "title", "severity", "confidence", "attack_technique", "entity_type", "entity_key", "evidence_count", "remediation", "entities", "evidence", "details"}); err != nil {
		return nil, err
	}
	for _, f := range d.Findings {
		et, ek := "", ""
		if len(f.Entities) > 0 {
			et, ek = f.Entities[0].Type, f.Entities[0].Key
		}
		details := ""
		if len(f.Details) > 0 {
			if raw, err := json.Marshal(f.Details); err == nil {
				details = string(raw)
			}
		}
		row := []string{
			f.RuleID, f.Title, string(f.Severity), string(f.Confidence), f.AttackTechnique,
			et, ek, fmt.Sprint(len(f.EvidenceRefs)), f.Remediation,
			entitiesText(f.Entities), evidenceText(f.EvidenceRefs), details,
		}
		for i := range row {
			row[i] = csvSafe(row[i])
		}
		if err := w.Write(row); err != nil {
			return nil, err
		}
	}
	w.Flush()
	if err := w.Error(); err != nil {
		return nil, err
	}
	return buf.Bytes(), nil
}

func entitiesText(entities []model.EntityRef) string {
	parts := make([]string, 0, len(entities))
	for _, e := range entities {
		parts = append(parts, e.Type+":"+e.Key)
	}
	return strings.Join(parts, "; ")
}

func evidenceText(refs []model.EvidenceRef) string {
	parts := make([]string, 0, len(refs))
	for _, ref := range refs {
		parts = append(parts, ref.ArtifactID+"#"+ref.Locator)
	}
	return strings.Join(parts, "; ")
}

func csvSafe(s string) string {
	if s == "" {
		return s
	}
	rawFirst := s[0]
	trimmed := strings.TrimLeft(s, " ")
	trimFirst := byte(0)
	if trimmed != "" {
		trimFirst = trimmed[0]
	}
	danger := func(c byte) bool {
		return c == '=' || c == '+' || c == '-' || c == '@' || c == '\t' || c == '\r'
	}
	if danger(rawFirst) || danger(trimFirst) {
		return "'" + s
	}
	return s
}

func markdownFence(s string) string {
	maxRun, run := 0, 0
	for i := 0; i < len(s); i++ {
		if s[i] == '`' {
			run++
			if run > maxRun {
				maxRun = run
			}
		} else {
			run = 0
		}
	}
	n := maxRun + 1
	if n < 3 {
		n = 3
	}
	return strings.Repeat("`", n)
}

func escapeMD(s string) string {
	s = strings.ReplaceAll(s, "\r\n", " ")
	s = strings.ReplaceAll(s, "\n", " ")
	s = strings.ReplaceAll(s, "\r", " ")
	s = strings.ReplaceAll(s, "|", `\|`)
	s = strings.ReplaceAll(s, "`", "\\`")
	s = strings.ReplaceAll(s, "<", "&lt;")
	s = strings.ReplaceAll(s, ">", "&gt;")
	return s
}
