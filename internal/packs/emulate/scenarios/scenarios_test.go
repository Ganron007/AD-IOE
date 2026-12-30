package scenarios

import (
	"bytes"
	"encoding/json"
	"io"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/Ganron007/AD-IOE/internal/cli"
	corews "github.com/Ganron007/AD-IOE/internal/core/workspace"
	"github.com/Ganron007/AD-IOE/internal/testutil"
)

func run(t *testing.T, args ...string) (int, string, string) {
	t.Helper()
	var out, errOut bytes.Buffer
	code := Run(args, &out, &errOut)
	return code, out.String(), errOut.String()
}

func engagementWS(t *testing.T) *corews.Workspace {
	t.Helper()
	w, err := corews.Init(filepath.Join(t.TempDir(), "eng.adioe"), corews.InitOptions{
		Name: "eng", Kind: corews.KindEngagement, Profile: "operate",
		Authorization: testutil.ValidAuthorization("ENG-SCEN"),
		Scope:         corews.Scope{Hosts: []string{"dc01.lab.local"}},
	})
	if err != nil {
		t.Fatal(err)
	}
	return w
}

func TestScenarioListAndDryRun(t *testing.T) {
	lib := filepath.Join("..", "..", "..", "..", "scenario-lib")
	code, out, errOut := run(t, "list", "--dir", lib, "--json")
	if code != cli.ExitOK || !strings.Contains(out, "kerberoast-lab") {
		t.Fatalf("list exit=%d out=%q err=%q", code, out, errOut)
	}
	var scenarios []Scenario
	if err := json.Unmarshal([]byte(out), &scenarios); err != nil || len(scenarios) < 3 {
		t.Fatalf("scenario JSON err=%v count=%d", err, len(scenarios))
	}
	ws := engagementWS(t)
	code, out, errOut = run(t, "run", "-w", ws.Path(), "--authorized", "--dry-run", filepath.Join(lib, "kerberoast.yaml"))
	if code != cli.ExitOK || !strings.Contains(out, "dry-run") {
		t.Fatalf("dry-run exit=%d out=%q err=%q", code, out, errOut)
	}
	w, _ := corews.Open(ws.Path())
	audit, err := w.AuditEntries()
	if err != nil || len(audit) != 1 || audit[0].Result != "dry-run" {
		t.Fatalf("audit=%+v err=%v", audit, err)
	}
}

func TestScenarioFailureRecordsTimeline(t *testing.T) {
	dir := t.TempDir()
	path := filepath.Join(dir, "bad-step.yaml")
	data := []byte("name: bad-step\nsteps:\n  - name: missing-dc\n    capability: kerbops.gettgt\n    args:\n      dc: 127.0.0.1\n      ccache: old.ccache\n")
	if err := os.WriteFile(path, data, 0o600); err != nil {
		t.Fatal(err)
	}
	ws, err := corews.Init(filepath.Join(t.TempDir(), "eng-live.adioe"), corews.InitOptions{
		Name: "eng-live", Kind: corews.KindEngagement, Profile: "operate",
		Authorization: testutil.ValidAuthorization("ENG-SCEN"),
		Scope:         corews.Scope{Hosts: []string{"127.0.0.1"}},
	})
	if err != nil {
		t.Fatal(err)
	}
	code, _, _ := run(t, "run", "-w", ws.Path(), "--authorized", path)
	if code != cli.ExitError {
		t.Fatalf("scenario failure exit=%d want 1", code)
	}
	code, out, errOut := run(t, "report", "-w", ws.Path(), "--json")
	if code != cli.ExitOK || !strings.Contains(out, "missing-dc") {
		t.Fatalf("report exit=%d out=%q err=%q", code, out, errOut)
	}
	w, _ := corews.Open(ws.Path())
	if res, err := w.Verify(); err != nil || !res.OK {
		t.Fatalf("verify: res=%+v err=%v", res, err)
	}
}

func TestScenarioCleanupRunsOnlyCleanupSteps(t *testing.T) {
	old := invokeStep
	t.Cleanup(func() { invokeStep = old })
	counts := map[string]int{}
	invokeStep = func(step Step, wsDir string, cliConfirmed bool, stderr io.Writer) (int, string, string) {
		counts[step.Name]++
		if step.Name == "failing-step" {
			return cli.ExitError, "failed", ""
		}
		return cli.ExitOK, "", ""
	}
	dir := t.TempDir()
	path := filepath.Join(dir, "cleanup.yaml")
	data := []byte(`name: cleanup-test
steps:
  - name: first-step
    capability: kerbops.gettgt
    args:
      dc: 127.0.0.1
    cleanup:
      - name: first-cleanup
        capability: winops.service.delete
        args:
          target: 127.0.0.1
          name: test
  - name: failing-step
    capability: kerbops.gettgt
    args:
      dc: 127.0.0.1
    cleanup:
      - name: failing-cleanup
        capability: winops.service.delete
        args:
          target: 127.0.0.1
          name: test
`)
	if err := os.WriteFile(path, data, 0o600); err != nil {
		t.Fatal(err)
	}
	ws, err := corews.Init(filepath.Join(t.TempDir(), "eng.adioe"), corews.InitOptions{
		Name: "eng", Kind: corews.KindEngagement, Profile: "operate",
		Authorization: testutil.ValidAuthorization("ENG-SCEN"),
		Scope:         corews.Scope{Hosts: []string{"127.0.0.1"}},
	})
	if err != nil {
		t.Fatal(err)
	}
	if code, _, errOut := run(t, "run", "-w", ws.Path(), "--authorized", path); code != cli.ExitError {
		t.Fatalf("scenario exit=%d err=%q", code, errOut)
	}
	if counts["first-step"] != 1 || counts["failing-step"] != 1 || counts["first-cleanup"] != 1 || counts["failing-cleanup"] != 1 {
		t.Fatalf("invocation counts = %+v", counts)
	}
}

func TestScenarioCleanupRunsWhenRecordingFails(t *testing.T) {
	old := invokeStep
	t.Cleanup(func() { invokeStep = old })
	counts := map[string]int{}
	invokeStep = func(step Step, wsDir string, cliConfirmed bool, stderr io.Writer) (int, string, string) {
		counts[step.Name]++
		return cli.ExitOK, "", ""
	}
	ws, err := corews.Init(filepath.Join(t.TempDir(), "eng.adioe"), corews.InitOptions{
		Name: "eng", Kind: corews.KindEngagement, Profile: "operate",
		Authorization: testutil.ValidAuthorization("ENG-SCEN-AUDIT"),
		Scope:         corews.Scope{Hosts: []string{"127.0.0.1"}},
	})
	if err != nil {
		t.Fatal(err)
	}
	if err := os.Remove(ws.AuditPath()); err != nil {
		t.Fatal(err)
	}
	if err := os.Mkdir(ws.AuditPath(), 0o700); err != nil {
		t.Fatal(err)
	}
	path := filepath.Join(t.TempDir(), "audit-failure.yaml")
	data := []byte(`name: audit-failure
steps:
  - name: mutate
    capability: kerbops.gettgt
    args:
      dc: 127.0.0.1
    cleanup:
      - name: cleanup
        capability: winops.service.delete
        args:
          target: 127.0.0.1
          name: test
`)
	if err := os.WriteFile(path, data, 0o600); err != nil {
		t.Fatal(err)
	}
	if code, _, _ := run(t, "run", "-w", ws.Path(), "--authorized", path); code != cli.ExitError {
		t.Fatalf("scenario exit=%d, want recording failure", code)
	}
	if counts["cleanup"] != 1 {
		t.Fatalf("cleanup count=%d, want 1 after recording failure", counts["cleanup"])
	}
}

func TestScenarioConfirmAndReservedKeyValidation(t *testing.T) {
	ws := engagementWS(t)
	dir := t.TempDir()
	confirmPath := filepath.Join(dir, "confirm.yaml")
	if err := os.WriteFile(confirmPath, []byte(`name: confirm-test
steps:
  - name: delete
    capability: winops.service.delete
    confirm: true
    args:
      target: dc01.lab.local
      name: x
`), 0o600); err != nil {
		t.Fatal(err)
	}
	if code, _, _ := run(t, "run", "-w", ws.Path(), "--authorized", "--dry-run", confirmPath); code != cli.ExitPolicyDenied {
		t.Fatalf("confirm without CLI --confirm exit=%d want 3", code)
	}
	reservedPath := filepath.Join(dir, "reserved.yaml")
	if err := os.WriteFile(reservedPath, []byte(`name: reserved-test
steps:
  - name: bad
    capability: kerbops.gettgt
    args:
      workspace: /tmp/other
      dc: dc01.lab.local
`), 0o600); err != nil {
		t.Fatal(err)
	}
	if code, _, _ := run(t, "run", "-w", ws.Path(), "--authorized", "--dry-run", reservedPath); code != cli.ExitUsage {
		t.Fatalf("reserved key exit=%d want 2", code)
	}
}

func TestScenarioUsage(t *testing.T) {
	for _, args := range [][]string{{}, {"bad"}, {"list", "extra"}, {"run"}, {"report"}} {
		if code, _, _ := run(t, args...); code != cli.ExitUsage {
			t.Errorf("%v exit=%d want 2", args, code)
		}
	}
}
