package workspacecmd

import (
	"bytes"
	"encoding/json"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/Ganron007/AD-IOE/internal/cli"
	"github.com/Ganron007/AD-IOE/internal/core/model"
	"github.com/Ganron007/AD-IOE/internal/core/report"
	corews "github.com/Ganron007/AD-IOE/internal/core/workspace"
)

func run(t *testing.T, args ...string) (int, string, string) {
	t.Helper()
	var out, errOut bytes.Buffer
	code := Run(args, &out, &errOut)
	return code, out.String(), errOut.String()
}

func TestInterspersedFlagsAfterPositionals(t *testing.T) {
	base := filepath.Join(t.TempDir(), "lab")
	code, out, errOut := run(t, "init", base, "--kind", "engagement", "--profile", "lab", "--authorized-by", "CISO", "--reference", "ENG-1", "--valid-from", "2026-12-01T00:00:00Z", "--valid-until", "2026-12-31T00:00:00Z", "--scope-host", "127.0.0.1")
	if code != cli.ExitOK {
		t.Fatalf("init with trailing flags exit=%d out=%q err=%q", code, out, errOut)
	}
	dir := base + corews.DirSuffix
	code, out, errOut = run(t, "info", dir, "--json")
	if code != cli.ExitOK || !strings.Contains(out, `"kind": "engagement"`) {
		t.Fatalf("info with trailing flags exit=%d out=%q err=%q", code, out, errOut)
	}
}

func TestEngagementInitRequiresBoundedAuthorization(t *testing.T) {
	base := filepath.Join(t.TempDir(), "eng")
	code, _, errOut := run(t, "init", base, "--kind", "engagement", "--scope-host", "127.0.0.1",
		"--authorized-by", "CISO", "--reference", "ENG-1")
	if code != cli.ExitUsage || !strings.Contains(errOut, "valid-from") {
		t.Fatalf("unbounded engagement init exit=%d err=%q", code, errOut)
	}
}

func TestInitInfoVerifyReportFlow(t *testing.T) {
	tmp := t.TempDir()
	base := filepath.Join(tmp, "case01")
	dir := base + corews.DirSuffix

	code, out, errOut := run(t, "init", "--created-by", "tester", "--scope-host", "dc01.lab.local", base)
	if code != cli.ExitOK {
		t.Fatalf("init exit=%d out=%q err=%q", code, out, errOut)
	}
	if !strings.Contains(out, "Workspace created") {
		t.Fatalf("unexpected init output: %q", out)
	}
	if _, err := os.Stat(filepath.Join(dir, "workspace.json")); err != nil {
		t.Fatalf("workspace not created at %s: %v", dir, err)
	}

	// info --json
	code, out, errOut = run(t, "info", "--json", dir)
	if code != cli.ExitOK {
		t.Fatalf("info exit=%d err=%q", code, errOut)
	}
	var info workspaceInfo
	if err := json.Unmarshal([]byte(out), &info); err != nil {
		t.Fatalf("info JSON invalid: %v\n%s", err, out)
	}
	if info.Name != "case01" || info.Kind != "case" || info.Profile != "investigate" || info.CreatedBy != "tester" {
		t.Fatalf("unexpected info: %+v", info)
	}
	if len(info.Scope.Hosts) != 1 || info.Scope.Hosts[0] != "dc01.lab.local" {
		t.Fatalf("scope not reported: %+v", info.Scope)
	}

	// info text
	code, out, _ = run(t, "info", dir)
	if code != cli.ExitOK || !strings.Contains(out, "Workspace: case01 (case, investigate)") {
		t.Fatalf("info text exit=%d out=%q", code, out)
	}

	// verify OK
	code, out, _ = run(t, "verify", dir)
	if code != cli.ExitOK || !strings.Contains(out, "OK: workspace case01 verified") {
		t.Fatalf("verify exit=%d out=%q", code, out)
	}
	code, out, _ = run(t, "verify", "--json", dir)
	if code != cli.ExitOK {
		t.Fatalf("verify json exit=%d", code)
	}
	var vr corews.VerifyResult
	if err := json.Unmarshal([]byte(out), &vr); err != nil || !vr.OK {
		t.Fatalf("verify json: err=%v res=%+v", err, vr)
	}

	// report md to stdout
	code, out, _ = run(t, "report", dir)
	if code != cli.ExitOK || !strings.Contains(out, "# ADIOE Workspace Report — case01") || !strings.Contains(out, "No findings recorded") {
		t.Fatalf("report md exit=%d out=%q", code, out)
	}

	// report json to file
	reportPath := filepath.Join(tmp, "report.json")
	code, out, errOut = run(t, "report", "--format", "json", "--output", reportPath, dir)
	if code != cli.ExitOK {
		t.Fatalf("report json exit=%d out=%q err=%q", code, out, errOut)
	}
	data, err := os.ReadFile(reportPath)
	if err != nil {
		t.Fatal(err)
	}
	var summary report.Data
	if err := json.Unmarshal(data, &summary); err != nil || summary.Workspace.Name != "case01" {
		t.Fatalf("bad report JSON: err=%v data=%s", err, data)
	}

	// existing .adioe suffix must not be doubled
	explicit := filepath.Join(tmp, "already.adioe")
	code, _, errOut = run(t, "init", explicit)
	if code != cli.ExitOK {
		t.Fatalf("init explicit exit=%d err=%q", code, errOut)
	}
	if _, err := os.Stat(filepath.Join(explicit, "workspace.json")); err != nil {
		t.Fatalf("explicit .adioe dir not created: %v", err)
	}
	if _, err := os.Stat(explicit + corews.DirSuffix); err == nil {
		t.Fatal("suffix must not be appended twice")
	}
}

func TestInitEngagementViaCLI(t *testing.T) {
	tmp := t.TempDir()
	base := filepath.Join(tmp, "eng01")
	// Missing authorization: must fail.
	code, _, _ := run(t, "init", "--kind", "engagement", "--profile", "operate", "--scope-domain", "lab.local", base)
	if code == cli.ExitOK {
		t.Fatal("engagement init without --authorized-by must fail")
	}
	from := time.Now().Add(-time.Hour).UTC().Format(time.RFC3339)
	until := time.Now().Add(24 * time.Hour).UTC().Format(time.RFC3339)
	code, out, errOut := run(t, "init", "--kind", "engagement", "--profile", "operate",
		"--authorized-by", "CISO", "--reference", "ENG-42",
		"--valid-from", from, "--valid-until", until,
		"--scope-domain", "lab.local", "--scope-host", "10.0.0.0/24",
		"--exclude-host", "10.0.0.99", "--port", "445",
		"--label", "engagement=test", base)
	if code != cli.ExitOK {
		t.Fatalf("engagement init exit=%d out=%q err=%q", code, out, errOut)
	}
	dir := base + corews.DirSuffix
	code, out, errOut = run(t, "info", "--json", dir)
	if code != cli.ExitOK {
		t.Fatalf("info exit=%d err=%q", code, errOut)
	}
	var info workspaceInfo
	if err := json.Unmarshal([]byte(out), &info); err != nil {
		t.Fatalf("info JSON: %v\n%s", err, out)
	}
	if info.Kind != "engagement" || info.Profile != "operate" || info.Authorization == nil || info.Authorization.AuthorizedBy != "CISO" {
		t.Fatalf("unexpected engagement info: %+v", info)
	}
	if len(info.Scope.Ports) != 1 || info.Scope.Ports[0] != "445" {
		t.Fatalf("ports not preserved: %+v", info.Scope)
	}
}

func TestVerifyExitCodeOnTamper(t *testing.T) {
	tmp := t.TempDir()
	base := filepath.Join(tmp, "tamper")
	if code, _, errOut := run(t, "init", base); code != cli.ExitOK {
		t.Fatalf("init failed: %d %s", code, errOut)
	}
	dir := base + corews.DirSuffix

	// Corrupt manifest.jsonl.
	if err := os.WriteFile(filepath.Join(dir, "manifest.jsonl"), []byte("not json\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	code, out, _ := run(t, "verify", dir)
	if code != cli.ExitVerificationFailed {
		t.Fatalf("verify exit=%d, want %d (out=%q)", code, cli.ExitVerificationFailed, out)
	}
	if !strings.Contains(out, "FAIL") {
		t.Fatalf("expected FAIL output, got %q", out)
	}

	// verify --json also reports ok=false and exit 4.
	code, out, _ = run(t, "verify", "--json", dir)
	if code != cli.ExitVerificationFailed {
		t.Fatalf("verify --json exit=%d, want 4", code)
	}
	var vr corews.VerifyResult
	if err := json.Unmarshal([]byte(out), &vr); err != nil {
		t.Fatalf("verify json invalid: %v", err)
	}
	if vr.OK || len(vr.Problems) == 0 {
		t.Fatalf("expected problems, got %+v", vr)
	}
}

func TestVerifyAuditChainTamperViaCLI(t *testing.T) {
	tmp := t.TempDir()
	base := filepath.Join(tmp, "audit")
	if code, _, errOut := run(t, "init", base); code != cli.ExitOK {
		t.Fatalf("init failed: %d %s", code, errOut)
	}
	dir := base + corews.DirSuffix
	w, err := corews.Open(dir)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := w.AppendAudit(corews.AuditRecord{CapabilityID: "investigate.adforensics.triage", Mutation: "read", Result: "ok"}); err != nil {
		t.Fatal(err)
	}
	code, out, _ := run(t, "verify", dir)
	if code != cli.ExitOK {
		t.Fatalf("valid audit chain failed verify: %d %q", code, out)
	}
	// Tamper result field without updating hash.
	raw, err := os.ReadFile(w.AuditPath())
	if err != nil {
		t.Fatal(err)
	}
	tampered := strings.Replace(string(raw), `"result":"ok"`, `"result":"tampered"`, 1)
	if err := os.WriteFile(w.AuditPath(), []byte(tampered), 0o644); err != nil {
		t.Fatal(err)
	}
	code, out, _ = run(t, "verify", dir)
	if code != cli.ExitVerificationFailed || !strings.Contains(out, "hash mismatch") {
		t.Fatalf("tampered audit: exit=%d out=%q", code, out)
	}
}

func TestReportYAMLAndFailOnThreshold(t *testing.T) {
	tmp := t.TempDir()
	base := filepath.Join(tmp, "reporting")
	if code, _, errOut := run(t, "init", base); code != cli.ExitOK {
		t.Fatalf("init failed: %d %s", code, errOut)
	}
	dir := base + corews.DirSuffix
	w, err := corews.Open(dir)
	if err != nil {
		t.Fatal(err)
	}
	artifact := corews.Artifact{ArtifactID: "art-1", Kind: "test", SHA256: strings.Repeat("a", 64)}
	if err := w.AppendArtifact(&artifact); err != nil {
		t.Fatal(err)
	}
	store, err := corews.OpenStore(w.DBPath())
	if err != nil {
		t.Fatal(err)
	}
	_, err = store.InsertFinding(model.Finding{
		RuleID: "AD-EXP-001", Title: "Kerberoastable account", Severity: model.SeverityHigh,
		Confidence:   model.ConfidenceHigh,
		Entities:     []model.EntityRef{{Type: "account", Key: "rid:1001"}},
		EvidenceRefs: []model.EvidenceRef{{ArtifactID: "art-1", Locator: "ldap:CN=svc"}},
	})
	_ = store.Close()
	if err != nil {
		t.Fatal(err)
	}
	code, out, errOut := run(t, "report", "--format", "yaml", dir)
	if code != cli.ExitOK || !strings.Contains(out, "rule_id: AD-EXP-001") || !strings.Contains(out, "findings:") {
		t.Fatalf("yaml report exit=%d out=%q err=%q", code, out, errOut)
	}
	code, out, errOut = run(t, "report", "--format", "yaml", "--fail-on", "high", dir)
	if code != cli.ExitFindingsThreshold {
		t.Fatalf("fail-on high exit=%d want %d (out=%q err=%q)", code, cli.ExitFindingsThreshold, out, errOut)
	}
	code, _, _ = run(t, "report", "--format", "yaml", "--fail-on", "critical", dir)
	if code != cli.ExitOK {
		t.Fatalf("fail-on critical exit=%d want 0", code)
	}
	if code, _, _ := run(t, "report", "--fail-on", "invalid", dir); code != cli.ExitUsage {
		t.Fatalf("invalid fail-on exit=%d want 2", code)
	}
	// Global diagnostics flags are accepted without affecting output.
	code, out, _ = run(t, "report", "--debug", "--quiet", "--no-color", dir)
	if code != cli.ExitOK || !strings.Contains(out, "AD-EXP-001") {
		t.Fatalf("global flags report exit=%d out=%q", code, out)
	}
}

func TestUsageErrors(t *testing.T) {
	if code, _, _ := run(t); code != cli.ExitUsage {
		t.Fatalf("no args exit=%d", code)
	}
	if code, _, _ := run(t, "bogus"); code != cli.ExitUsage {
		t.Fatalf("unknown command exit=%d", code)
	}
	if code, _, _ := run(t, "init"); code != cli.ExitUsage {
		t.Fatalf("init without dir exit=%d", code)
	}
	if code, _, _ := run(t, "init", "--kind", "weird", filepath.Join(t.TempDir(), "x")); code != cli.ExitUsage {
		t.Fatalf("invalid kind exit=%d", code)
	}
	if code, _, _ := run(t, "init", "--profile", "root", filepath.Join(t.TempDir(), "x")); code != cli.ExitUsage {
		t.Fatalf("invalid profile exit=%d", code)
	}
	if code, _, _ := run(t, "init", "--scope-host", "10.0.0.0/99", filepath.Join(t.TempDir(), "x")); code != cli.ExitUsage {
		t.Fatalf("invalid scope exit=%d", code)
	}
	if code, _, _ := run(t, "report", "--format", "xml", filepath.Join(t.TempDir(), "x")); code != cli.ExitUsage {
		t.Fatalf("invalid format exit=%d", code)
	}
	// verify on a missing workspace is a verification failure (exit 4).
	if code, _, _ := run(t, "verify", filepath.Join(t.TempDir(), "missing.adioe")); code != cli.ExitVerificationFailed {
		t.Fatalf("verify missing exit=%d", code)
	}
	// info on missing workspace is an error (exit 1).
	if code, _, _ := run(t, "info", filepath.Join(t.TempDir(), "missing.adioe")); code != cli.ExitError {
		t.Fatalf("info missing exit=%d", code)
	}
	// version/help are successful.
	if code, out, _ := run(t, "version"); code != cli.ExitOK || !strings.Contains(out, cli.Version) {
		t.Fatalf("version exit=%d out=%q", code, out)
	}
	if code, _, _ := run(t, "help"); code != cli.ExitOK {
		t.Fatalf("help exit=%d", code)
	}
}
