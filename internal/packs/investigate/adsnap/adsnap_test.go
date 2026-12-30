package adsnap

import (
	"bytes"
	"encoding/json"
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

func testWS(t *testing.T, name string, scope corews.Scope) *corews.Workspace {
	t.Helper()
	w, err := corews.Init(filepath.Join(t.TempDir(), name+".adioe"), corews.InitOptions{Name: name, Scope: scope})
	if err != nil {
		t.Fatal(err)
	}
	return w
}

func accountEntity(key, sam string, spns []string, enabled bool) model.Entity {
	return model.Entity{
		Type: "account", Key: key, Name: sam,
		Data:         map[string]any{"sam_account_name": sam, "enabled": enabled, "account_type": "user", "spns": spns},
		EvidenceRefs: []model.EvidenceRef{{ArtifactID: "art-test", Locator: "ldap:CN=" + sam}},
	}
}

func TestSaveSnapshotAuditAndDiff(t *testing.T) {
	now := time.Date(2026, 12, 20, 10, 0, 0, 0, time.UTC)
	wa := testWS(t, "day0", corews.Scope{Hosts: []string{"dc01.lab.local"}})
	ea := []model.Entity{accountEntity("S-1-5-21-1-2-3-1001", "svc_sql", []string{"MSSQLSvc/sql.lab.local:1433"}, true)}
	findings, err := SaveSnapshot(wa, "snap-a", "ldap_snapshot", "dc01.lab.local", ea, now)
	if err != nil {
		t.Fatalf("SaveSnapshot: %v", err)
	}
	if len(findings) != 1 || findings[0].RuleID != "AD-EXP-001" {
		t.Fatalf("expected AD-EXP-001 finding, got %+v", findings)
	}
	// Audit re-run via CLI.
	code, out, errOut := run(t, "audit", "-w", wa.Path(), "--format", "json")
	if code != cli.ExitOK {
		t.Fatalf("audit exit=%d err=%q", code, errOut)
	}
	var data report.Data
	if err := json.Unmarshal([]byte(out), &data); err != nil {
		t.Fatalf("audit JSON: %v\n%s", err, out)
	}
	if len(data.Findings) != 1 || data.Findings[0].RuleID != "AD-EXP-001" {
		t.Fatalf("unexpected audit findings: %+v", data.Findings)
	}

	// Day 1 snapshot: svc_sql SPNs removed, new user bob added.
	wb := testWS(t, "day1", corews.Scope{Hosts: []string{"dc01.lab.local"}})
	eb := []model.Entity{
		accountEntity("S-1-5-21-1-2-3-1001", "svc_sql", nil, true),
		accountEntity("S-1-5-21-1-2-3-1002", "bob", nil, true),
	}
	if _, err := SaveSnapshot(wb, "snap-b", "ldap_snapshot", "dc01.lab.local", eb, now.Add(24*time.Hour)); err != nil {
		t.Fatalf("SaveSnapshot b: %v", err)
	}
	code, out, errOut = run(t, "diff", "--json", wa.Path(), wb.Path())
	if code != cli.ExitOK {
		t.Fatalf("diff exit=%d err=%q", code, errOut)
	}
	var res DetailedDiff
	if err := json.Unmarshal([]byte(out), &res); err != nil {
		t.Fatalf("diff JSON: %v\n%s", err, out)
	}
	if len(res.Added) != 1 || !strings.Contains(res.Added[0].Key, "1002") {
		t.Fatalf("unexpected added: %+v", res.Added)
	}
	if len(res.Changed) != 1 || !strings.Contains(res.Changed[0].Key, "1001") {
		t.Fatalf("unexpected changed: %+v", res.Changed)
	}
	if len(res.Removed) != 0 {
		t.Fatalf("unexpected removed: %+v", res)
	}
}

func TestAuditYAMLAndFailOnThreshold(t *testing.T) {
	now := time.Date(2026, 12, 20, 10, 0, 0, 0, time.UTC)
	w := testWS(t, "failon", corews.Scope{Hosts: []string{"dc01.lab.local"}})
	artifact := corews.Artifact{ArtifactID: "art-test", Kind: "ldap_snapshot", SHA256: strings.Repeat("a", 64)}
	if err := w.AppendArtifact(&artifact); err != nil {
		t.Fatal(err)
	}
	entities := []model.Entity{accountEntity("S-1-5-21-1-2-3-1001", "svc_sql", []string{"MSSQLSvc/sql.lab.local:1433"}, true)}
	if _, err := SaveSnapshot(w, "snap-a", "ldap_snapshot", "dc01.lab.local", entities, now); err != nil {
		t.Fatal(err)
	}
	code, out, errOut := run(t, "audit", "-w", w.Path(), "--format", "yaml", "--fail-on", "high")
	if code != cli.ExitFindingsThreshold || !strings.Contains(out, "rule_id: AD-EXP-001") {
		t.Fatalf("yaml fail-on audit exit=%d out=%q err=%q", code, out, errOut)
	}
	code, out, errOut = run(t, "report", "-w", w.Path(), "--format", "yaml")
	if code != cli.ExitOK || !strings.Contains(out, "rule_id: AD-EXP-001") {
		t.Fatalf("yaml report exit=%d out=%q err=%q", code, out, errOut)
	}
}

func TestSnapshotGateAndUsage(t *testing.T) {
	scopeWS := testWS(t, "scoped", corews.Scope{Hosts: []string{"dc01.lab.local"}})
	// Out of scope target → policy denied (exit 3) before any network I/O.
	code, _, errOut := run(t, "snapshot", "--dc", "dc99.evil.local", "-w", scopeWS.Path(), "-u", "alice", "-p", "pw")
	if code != cli.ExitPolicyDenied {
		t.Fatalf("out-of-scope exit=%d want %d err=%q", code, cli.ExitPolicyDenied, errOut)
	}
	// Workspace without scope → policy denied.
	noScope := testWS(t, "noscope", corews.Scope{})
	code, _, _ = run(t, "snapshot", "--dc", "dc01.lab.local", "-w", noScope.Path(), "-u", "alice", "-p", "pw")
	if code != cli.ExitPolicyDenied {
		t.Fatalf("empty scope exit=%d want %d", code, cli.ExitPolicyDenied)
	}
	// In scope but unreachable LDAP port → runtime error exit 1.
	inScope := testWS(t, "in-scope", corews.Scope{Hosts: []string{"127.0.0.1"}})
	code, _, _ = run(t, "snapshot", "--dc", "127.0.0.1", "--port", "1", "-w", inScope.Path(), "-u", "alice", "-p", "pw")
	if code != cli.ExitError {
		t.Fatalf("unreachable exit=%d want %d", code, cli.ExitError)
	}

	if code, _, _ := run(t); code != cli.ExitUsage {
		t.Fatalf("no args exit=%d", code)
	}
	if code, _, _ := run(t, "snapshot"); code != cli.ExitUsage {
		t.Fatalf("snapshot no flags exit=%d", code)
	}
	if code, _, _ := run(t, "audit"); code != cli.ExitUsage {
		t.Fatalf("audit no workspace exit=%d", code)
	}
	if code, _, _ := run(t, "diff", "only-one"); code != cli.ExitUsage {
		t.Fatalf("diff wrong args exit=%d", code)
	}
	if code, _, _ := run(t, "version"); code != cli.ExitOK {
		t.Fatalf("version exit=%d", code)
	}
	if code, _, _ := run(t, "help"); code != cli.ExitOK {
		t.Fatalf("help exit=%d", code)
	}
}
