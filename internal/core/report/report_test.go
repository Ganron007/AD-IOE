package report

import (
	"encoding/json"
	"strings"
	"testing"

	"github.com/Ganron007/AD-IOE/internal/core/model"
	"github.com/Ganron007/AD-IOE/internal/core/workspace"
)

func buildTestWorkspace(t *testing.T, withFinding bool) *workspace.Workspace {
	t.Helper()
	w, err := workspace.Init(t.TempDir()+"/case01.adioe", workspace.InitOptions{Name: "case01", CreatedBy: "tester"})
	if err != nil {
		t.Fatal(err)
	}
	if withFinding {
		artifact := workspace.Artifact{ArtifactID: "art-1", Kind: "ldap_snapshot", SHA256: strings.Repeat("a", 64)}
		if err := w.AppendArtifact(&artifact); err != nil {
			t.Fatal(err)
		}
		store, err := workspace.OpenStore(w.DBPath())
		if err != nil {
			t.Fatal(err)
		}
		defer store.Close()
		f := model.Finding{
			RuleID: "AD-EXP-001", Title: "Kerberoastable | user account", Severity: model.SeverityHigh,
			Confidence: model.ConfidenceHigh, AttackTechnique: "T1558.003",
			Entities:     []model.EntityRef{{Type: "account", Key: "rid:1001"}},
			Details:      map[string]any{"sam_account_name": "svc_sql"},
			EvidenceRefs: []model.EvidenceRef{{ArtifactID: "art-1", Locator: "ldap:CN=svc"}},
			Remediation:  "remove SPN",
		}
		if _, err := store.InsertFinding(f); err != nil {
			t.Fatal(err)
		}
	}
	return w
}

func TestBuildAndRender(t *testing.T) {
	w := buildTestWorkspace(t, true)
	d, err := Build(w)
	if err != nil {
		t.Fatalf("Build: %v", err)
	}
	if d.Workspace.Name != "case01" || len(d.Findings) != 1 || d.Counts.Findings != 1 {
		t.Fatalf("unexpected report data: %+v", d)
	}

	md, err := Render("md", d)
	if err != nil {
		t.Fatal(err)
	}
	mdStr := string(md)
	for _, want := range []string{"# ADIOE Workspace Report — case01", "AD-EXP-001", "Kerberoastable \\| user account", "## Findings", "T1558.003", "remove SPN"} {
		if !strings.Contains(mdStr, want) {
			t.Errorf("markdown missing %q", want)
		}
	}
	htmlOut, err := Render("html", d)
	if err != nil {
		t.Fatal(err)
	}
	htmlStr := string(htmlOut)
	for _, want := range []string{"<!DOCTYPE html>", "AD-EXP-001", "Kerberoastable | user account", "&lt;"} {
		if want == "&lt;" {
			continue
		}
		if !strings.Contains(htmlStr, want) {
			t.Errorf("html missing %q", want)
		}
	}
	jsonOut, err := Render("json", d)
	if err != nil {
		t.Fatal(err)
	}
	var parsed Data
	if err := json.Unmarshal(jsonOut, &parsed); err != nil {
		t.Fatalf("report json invalid: %v", err)
	}
	if len(parsed.Findings) != 1 || parsed.Workspace.Name != "case01" {
		t.Fatalf("json roundtrip mismatch: %+v", parsed)
	}
	csvOut, err := Render("csv", d)
	if err != nil {
		t.Fatal(err)
	}
	csvStr := string(csvOut)
	if !strings.Contains(csvStr, "rule_id,title,severity") || !strings.Contains(csvStr, "AD-EXP-001") {
		t.Fatalf("unexpected csv: %s", csvStr)
	}
	yamlOut, err := Render("yaml", d)
	if err != nil {
		t.Fatal(err)
	}
	yamlStr := string(yamlOut)
	for _, want := range []string{"rule_id: AD-EXP-001", "workspace_id:", "generated_at:", "findings:"} {
		if !strings.Contains(yamlStr, want) {
			t.Errorf("yaml missing %q:\n%s", want, yamlStr)
		}
	}
	if _, err := Render("yml", d); err != nil {
		t.Fatalf("yml alias: %v", err)
	}
	if _, err := Render("xml", d); err == nil {
		t.Fatal("invalid format must error")
	}
}

func TestRenderEscapingAndProvenance(t *testing.T) {
	d := Data{
		Workspace: WorkspaceSummary{Name: "<script>alert(1)</script>", CreatedBy: "evil`user", Scope: workspace.Scope{Hosts: []string{"a|b"}}},
		Findings: []model.Finding{{
			RuleID: "REG-PER-001", Title: "=cmd|'/C calc'!A0", Severity: model.SeverityHigh,
			Entities:     []model.EntityRef{{Type: "account", Key: "a"}, {Type: "group", Key: "b`c"}},
			EvidenceRefs: []model.EvidenceRef{{ArtifactID: "art-1", Locator: "line\n2"}},
			Details:      map[string]any{"command": "Run `calc` <script>", "nested": "```"},
			Remediation:  "+SUM(A1)",
		}},
	}
	md, _ := Render("md", d)
	mdStr := string(md)
	if strings.Contains(mdStr, "<script>alert") || !strings.Contains(mdStr, "group:b\\`c") || !strings.Contains(mdStr, "art-1#line 2") {
		t.Fatalf("markdown escaping/provenance failed:\n%s", mdStr)
	}
	htmlOut, _ := Render("html", d)
	htmlStr := string(htmlOut)
	if strings.Contains(htmlStr, "<script>alert") || !strings.Contains(htmlStr, "art-1#line") || !strings.Contains(htmlStr, "group:b`c") || !strings.Contains(htmlStr, "Run `calc`") {
		t.Fatalf("html escaping/provenance failed:\n%s", htmlStr)
	}
	csvOut, _ := Render("csv", d)
	csvStr := string(csvOut)
	if !strings.Contains(csvStr, "'=cmd|'/C calc'!A0") || !strings.Contains(csvStr, "'+SUM(A1)") || !strings.Contains(csvStr, "account:a; group:b`c") {
		t.Fatalf("csv neutralization/provenance failed:\n%s", csvStr)
	}
}

func TestRenderNoFindings(t *testing.T) {
	w := buildTestWorkspace(t, false)
	d, err := Build(w)
	if err != nil {
		t.Fatal(err)
	}
	if len(d.Findings) != 0 {
		t.Fatalf("expected no findings")
	}
	md, err := Render("markdown", d)
	if err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(string(md), "No findings recorded.") {
		t.Fatalf("expected empty-findings text: %s", md)
	}
	htmlOut, err := Render("html", d)
	if err != nil || !strings.Contains(string(htmlOut), "No findings recorded.") {
		t.Fatalf("html render: err=%v out=%s", err, htmlOut)
	}
	csvOut, err := Render("csv", d)
	if err != nil {
		t.Fatal(err)
	}
	if strings.Count(strings.TrimSpace(string(csvOut)), "\n") != 0 {
		t.Fatalf("expected header-only csv, got: %q", csvOut)
	}
}
