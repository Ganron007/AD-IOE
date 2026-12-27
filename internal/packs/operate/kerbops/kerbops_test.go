package kerbops

import (
	"bytes"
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

func engagementWS(t *testing.T, hosts ...string) *corews.Workspace {
	t.Helper()
	w, err := corews.Init(filepath.Join(t.TempDir(), "eng.adioe"), corews.InitOptions{
		Name: "eng", Kind: corews.KindEngagement, Profile: "operate",
		Authorization: testutil.ValidAuthorization("ENG-1"),
		Scope:         corews.Scope{Hosts: hosts},
	})
	if err != nil {
		t.Fatal(err)
	}
	return w
}

func TestOperatePolicyAndDryRun(t *testing.T) {
	ws := engagementWS(t, "dc01.lab.local")
	base := []string{"-w", ws.Path(), "--authorized", "--dry-run", "--dc", "dc01.lab.local", "-u", "alice", "-p", "pw", "-d", "lab.local"}

	code, out, errOut := run(t, append([]string{"gettgt"}, base...)...)
	if code != cli.ExitOK {
		t.Fatalf("gettgt dry-run exit=%d out=%q err=%q", code, out, errOut)
	}
	if !strings.Contains(out, "dry-run: policy allowed operate.kerbops.gettgt") {
		t.Fatalf("unexpected dry-run output: %q", out)
	}
	// Missing --authorized is denied.
	noAuth := []string{"-w", ws.Path(), "--dry-run", "--dc", "dc01.lab.local", "-u", "alice", "-p", "pw", "-d", "lab.local"}
	if code, _, _ := run(t, append([]string{"gettgt"}, noAuth...)...); code != cli.ExitPolicyDenied {
		t.Fatalf("missing --authorized exit=%d want 3", code)
	}
	// Out of scope target is denied.
	outScope := []string{"-w", ws.Path(), "--authorized", "--dry-run", "--dc", "dc99.evil.local", "-u", "alice", "-p", "pw", "-d", "lab.local"}
	if code, _, _ := run(t, append([]string{"gettgt"}, outScope...)...); code != cli.ExitPolicyDenied {
		t.Fatalf("out-of-scope exit=%d want 3", code)
	}

	// getst dry-run (needs spn).
	code, _, errOut = run(t, append([]string{"getst", "--spn", "cifs/dc01.lab.local"}, base...)...)
	if code != cli.ExitOK {
		t.Fatalf("getst dry-run exit=%d err=%q", code, errOut)
	}
	if code, _, _ := run(t, append([]string{"getst"}, base...)...); code != cli.ExitUsage {
		t.Fatalf("getst missing spn exit=%d", code)
	}

	// asreproast dry-run.
	code, _, errOut = run(t, append([]string{"asreproast"}, base...)...)
	if code != cli.ExitOK {
		t.Fatalf("asreproast dry-run exit=%d err=%q", code, errOut)
	}
	// kerberoast dry-run.
	code, _, errOut = run(t, append([]string{"kerberoast", "--spn", "MSSQLSvc/sql.lab.local:1433"}, base...)...)
	if code != cli.ExitOK {
		t.Fatalf("kerberoast dry-run exit=%d err=%q", code, errOut)
	}

	// Audit chain contains all dry-run records and verifies.
	w, err := corews.Open(ws.Path())
	if err != nil {
		t.Fatal(err)
	}
	audit, err := w.AuditEntries()
	if err != nil {
		t.Fatal(err)
	}
	if len(audit) != 4 {
		t.Fatalf("audit entries = %d, want 4", len(audit))
	}
	for _, a := range audit {
		if a.Result != "dry-run" || a.AuthorizationRef != "ENG-1" {
			t.Fatalf("unexpected audit record: %+v", a)
		}
	}
	res, err := w.Verify()
	if err != nil || !res.OK {
		t.Fatalf("workspace verify after dry-runs: err=%v res=%+v", err, res)
	}
}

func TestCaseWorkspaceDeniedAndUsage(t *testing.T) {
	caseWS, err := corews.Init(filepath.Join(t.TempDir(), "case.adioe"), corews.InitOptions{Scope: corews.Scope{Hosts: []string{"dc01.lab.local"}}})
	if err != nil {
		t.Fatal(err)
	}
	code, _, _ := run(t, "gettgt", "-w", caseWS.Path(), "--authorized", "--dry-run", "--dc", "dc01.lab.local", "-u", "alice", "-p", "pw", "-d", "lab.local")
	if code != cli.ExitPolicyDenied {
		t.Fatalf("case workspace exit=%d want 3", code)
	}
	if code, _, _ := run(t); code != cli.ExitUsage {
		t.Fatalf("no args exit=%d", code)
	}
	if code, _, _ := run(t, "bogus"); code != cli.ExitUsage {
		t.Fatalf("unknown cmd exit=%d", code)
	}
	if code, _, _ := run(t, "gettgt", "-w", caseWS.Path()); code != cli.ExitUsage {
		t.Fatalf("missing dc exit=%d", code)
	}
	if code, _, _ := run(t, "version"); code != cli.ExitOK {
		t.Fatalf("version exit=%d", code)
	}
	if code, _, _ := run(t, "help"); code != cli.ExitOK {
		t.Fatalf("help exit=%d", code)
	}
}
