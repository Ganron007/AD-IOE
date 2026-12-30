package reghive

import (
	"bytes"
	"encoding/json"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/Ganron007/AD-IOE/internal/cli"
	"github.com/Ganron007/AD-IOE/internal/core/report"
	corews "github.com/Ganron007/AD-IOE/internal/core/workspace"
	"github.com/Ganron007/AD-IOE/internal/testutil"
)

func writeHive(t *testing.T, name string, root testutil.HiveKey) string {
	t.Helper()
	p := filepath.Join(t.TempDir(), name)
	if err := os.WriteFile(p, testutil.BuildHive(root), 0o644); err != nil {
		t.Fatal(err)
	}
	return p
}

func run(t *testing.T, args ...string) (int, string, string) {
	t.Helper()
	var out, errOut bytes.Buffer
	code := Run(args, &out, &errOut)
	return code, out.String(), errOut.String()
}

func runKeyHive() testutil.HiveKey {
	return testutil.HiveKey{
		Name: "NTUSER.DAT",
		Subkeys: []testutil.HiveKey{{Name: "Software", Subkeys: []testutil.HiveKey{{Name: "Microsoft", Subkeys: []testutil.HiveKey{{Name: "Windows", Subkeys: []testutil.HiveKey{{Name: "CurrentVersion", Subkeys: []testutil.HiveKey{{
			Name:   "Run",
			Values: []testutil.HiveValue{{Name: "Updater", Type: testutil.RegSz, Data: testutil.Sz(`C:\Users\alice\app.exe`)}},
		}}}}}}}}}},
	}
}

func TestTriageJSONOffline(t *testing.T) {
	hive := writeHive(t, "ntuser.hive", runKeyHive())
	code, out, errOut := run(t, "triage", "--format", "json", hive)
	if code != cli.ExitOK {
		t.Fatalf("triage exit=%d out=%q err=%q", code, out, errOut)
	}
	var data report.Data
	if err := json.Unmarshal([]byte(out), &data); err != nil {
		t.Fatalf("triage JSON invalid: %v\n%s", err, out)
	}
	if len(data.Findings) != 1 || data.Findings[0].RuleID != "REG-PER-001" {
		t.Fatalf("expected REG-PER-001 finding, got %+v", data.Findings)
	}
	if data.Findings[0].Severity != "medium" || len(data.Findings[0].EvidenceRefs) == 0 {
		t.Fatalf("bad finding: %+v", data.Findings[0])
	}
}

func TestTriageWithWorkspace(t *testing.T) {
	hive := writeHive(t, "ntuser.hive", runKeyHive())
	wsDir := filepath.Join(t.TempDir(), "case01.adioe")
	if _, err := corews.Init(wsDir, corews.InitOptions{Name: "case01"}); err != nil {
		t.Fatal(err)
	}
	code, out, errOut := run(t, "triage", "--format", "md", "-w", wsDir, hive)
	if code != cli.ExitOK {
		t.Fatalf("triage workspace exit=%d out=%q err=%q", code, out, errOut)
	}
	if !strings.Contains(out, "REG-PER-001") || !strings.Contains(out, "ADIOE Workspace Report") {
		t.Fatalf("unexpected report output: %q", out)
	}
	w, err := corews.Open(wsDir)
	if err != nil {
		t.Fatal(err)
	}
	res, err := w.Verify()
	if err != nil || !res.OK {
		t.Fatalf("workspace verify failed after triage: err=%v problems=%v", err, res)
	}
	if res.ManifestEntries != 1 {
		t.Fatalf("manifest entries = %d, want 1", res.ManifestEntries)
	}
	audit, err := w.AuditEntries()
	if err != nil || len(audit) != 1 || audit[0].CapabilityID != "investigate.reghive.triage" {
		t.Fatalf("audit=%+v err=%v", audit, err)
	}
	store, err := corews.OpenStore(w.DBPath())
	if err != nil {
		t.Fatal(err)
	}
	defer store.Close()
	sn, ok, err := store.LatestSnapshotOfKind("registry")
	if err != nil || !ok || sn.Kind != "registry" {
		t.Fatalf("registry snapshot missing: ok=%v err=%v", ok, err)
	}
	findings, err := store.Findings()
	if err != nil || len(findings) != 1 || findings[0].RuleID != "REG-PER-001" {
		t.Fatalf("stored findings: %+v err=%v", findings, err)
	}
	// Report via adioe-workspace is exercised by its own package; report.Build works here too.
	data, err := report.Build(w)
	if err != nil || len(data.Findings) != 1 {
		t.Fatalf("report.Build: %+v err=%v", data, err)
	}
}

func TestLsGetSearchDiffFromReg(t *testing.T) {
	hive := writeHive(t, "ntuser.hive", runKeyHive())
	keyPath := `Software\Microsoft\Windows\CurrentVersion\Run`

	code, out, errOut := run(t, "ls", hive, keyPath)
	if code != cli.ExitOK || !strings.Contains(out, "Updater") || !strings.Contains(out, "REG_SZ") {
		t.Fatalf("ls exit=%d out=%q err=%q", code, out, errOut)
	}
	code, out, _ = run(t, "ls", hive)
	if code != cli.ExitOK || !strings.Contains(out, "Software") {
		t.Fatalf("ls root exit=%d out=%q", code, out)
	}
	code, out, _ = run(t, "get", hive, keyPath, "Updater")
	if code != cli.ExitOK || !strings.Contains(out, `"C:\\Users\\alice\\app.exe"`) {
		t.Fatalf("get exit=%d out=%q", code, out)
	}
	code, out, _ = run(t, "search", "--json", hive, "updater")
	if code != cli.ExitOK || !strings.Contains(out, "Updater") {
		t.Fatalf("search exit=%d out=%q", code, out)
	}
	code, _, errOut = run(t, "timeline", hive)
	if code != cli.ExitOK {
		t.Fatalf("timeline exit=%d err=%q", code, errOut)
	}

	// Diff: second hive adds a value under Run.
	root2 := runKeyHive()
	root2.Subkeys[0].Subkeys[0].Subkeys[0].Subkeys[0].Subkeys[0].Values = append(root2.Subkeys[0].Subkeys[0].Subkeys[0].Subkeys[0].Subkeys[0].Values,
		testutil.HiveValue{Name: "Second", Type: testutil.RegSz, Data: testutil.Sz("x.exe")})
	hive2 := writeHive(t, "ntuser2.hive", root2)
	code, out, _ = run(t, "diff", "--json", hive, hive2)
	if code != cli.ExitOK {
		t.Fatalf("diff exit=%d", code)
	}
	if !strings.Contains(out, "changed") || !strings.Contains(out, "Second") {
		t.Fatalf("unexpected diff output: %q", out)
	}

	regPath := filepath.Join(t.TempDir(), "sample.reg")
	regContent := "Windows Registry Editor Version 5.00\r\n\r\n[HKEY_CURRENT_USER\\Software\\Test]\r\n\"Foo\"=\"bar\"\r\n"
	if err := os.WriteFile(regPath, []byte(regContent), 0o644); err != nil {
		t.Fatal(err)
	}
	code, out, errOut = run(t, "from-reg", "--json", regPath)
	if code != cli.ExitOK || !strings.Contains(out, "Foo") || !strings.Contains(out, "HKEY_CURRENT_USER") {
		t.Fatalf("from-reg exit=%d out=%q err=%q", code, out, errOut)
	}
}

func TestTriageYAMLAndFailOn(t *testing.T) {
	hive := writeHive(t, "ntuser.hive", runKeyHive())
	code, out, errOut := run(t, "triage", "--format", "yaml", hive)
	if code != cli.ExitOK || !strings.Contains(out, "rule_id: REG-PER-001") {
		t.Fatalf("yaml triage exit=%d out=%q err=%q", code, out, errOut)
	}
	code, _, errOut = run(t, "triage", "--format", "json", "--fail-on", "medium", hive)
	if code != cli.ExitFindingsThreshold {
		t.Fatalf("fail-on medium exit=%d want %d err=%q", code, cli.ExitFindingsThreshold, errOut)
	}
	code, _, _ = run(t, "triage", "--fail-on", "critical", hive)
	if code != cli.ExitOK {
		t.Fatalf("fail-on critical exit=%d want 0", code)
	}
}

func TestUsageErrors(t *testing.T) {
	if code, _, _ := run(t); code != cli.ExitUsage {
		t.Fatalf("no args exit=%d", code)
	}
	if code, _, _ := run(t, "nope"); code != cli.ExitUsage {
		t.Fatalf("unknown cmd exit=%d", code)
	}
	if code, _, _ := run(t, "triage"); code != cli.ExitUsage {
		t.Fatalf("triage no hive exit=%d", code)
	}
	if code, _, _ := run(t, "triage", "--format", "xml", "missing.hive"); code != cli.ExitUsage {
		t.Fatalf("bad format exit=%d", code)
	}
	if code, _, _ := run(t, "ls", filepath.Join(t.TempDir(), "missing.hive")); code != cli.ExitError {
		t.Fatalf("missing hive exit=%d", code)
	}
}
