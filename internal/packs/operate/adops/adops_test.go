package adops

import (
	"bytes"
	"path/filepath"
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
		Authorization: testutil.ValidAuthorization("ENG-7"),
		Scope:         corews.Scope{Hosts: hosts},
	})
	if err != nil {
		t.Fatal(err)
	}
	return w
}

func TestAdopsPolicyAndDryRun(t *testing.T) {
	ws := engagementWS(t, "dc01.lab.local")
	common := []string{"-w", ws.Path(), "--authorized", "--dry-run", "--dc", "dc01.lab.local", "-u", "alice", "-p", "pw", "-d", "LAB"}

	// DCSync dry-run with --account.
	args := append([]string{"dcsync", "--account", `LAB\alice`}, common...)
	if code, out, errOut := run(t, args...); code != cli.ExitOK {
		t.Fatalf("dcsync dry-run exit=%d out=%q err=%q", code, out, errOut)
	}
	// Missing selector → usage.
	if code, _, _ := run(t, append([]string{"dcsync"}, common...)...); code != cli.ExitUsage {
		t.Fatalf("dcsync missing selector exit=%d", code)
	}
	// Multiple selectors → usage.
	if code, _, _ := run(t, append([]string{"dcsync", "--dn", "CN=x", "--upn", "a@b"}, common...)...); code != cli.ExitUsage {
		t.Fatalf("dcsync multiple selectors exit=%d", code)
	}
	// --all requires --nc.
	if code, _, _ := run(t, append([]string{"dcsync", "--all"}, common...)...); code != cli.ExitUsage {
		t.Fatalf("dcsync all without nc exit=%d", code)
	}
	if code, _, _ := run(t, append([]string{"dcsync", "--all", "--nc", "DC=lab,DC=local"}, common...)...); code != cli.ExitOK {
		t.Fatalf("dcsync all dry-run exit=%d", code)
	}

	// RBCD dry-runs.
	if code, _, _ := run(t, append([]string{"rbcd", "read", "--target", "CN=SQL01,DC=lab,DC=local"}, common...)...); code != cli.ExitOK {
		t.Fatalf("rbcd read dry-run exit=%d", code)
	}
	if code, _, _ := run(t, append([]string{"rbcd", "write", "--target", "CN=SQL01,DC=lab,DC=local"}, common...)...); code != cli.ExitUsage {
		t.Fatalf("rbcd write without sid exit=%d", code)
	}
	if code, _, _ := run(t, append([]string{"rbcd", "write", "--target", "CN=SQL01,DC=lab,DC=local", "--sid", "S-1-5-21-1-2-3-1001"}, common...)...); code != cli.ExitOK {
		t.Fatalf("rbcd write dry-run exit=%d", code)
	}
	if code, _, _ := run(t, append([]string{"rbcd", "clear", "--target", "CN=SQL01,DC=lab,DC=local"}, common...)...); code != cli.ExitPolicyDenied {
		t.Fatalf("rbcd clear without confirm exit=%d", code)
	}
	if code, _, _ := run(t, append([]string{"rbcd", "clear", "--confirm", "--target", "CN=SQL01,DC=lab,DC=local"}, common...)...); code != cli.ExitOK {
		t.Fatalf("rbcd clear confirmed dry-run exit=%d", code)
	}

	// gMSA dry-run.
	if code, _, _ := run(t, append([]string{"gmsa", "--target", "CN=svc_sql,DC=lab,DC=local"}, common...)...); code != cli.ExitOK {
		t.Fatalf("gmsa dry-run exit=%d", code)
	}
	if code, _, _ := run(t, append([]string{"gmsa"}, common...)...); code != cli.ExitUsage {
		t.Fatalf("gmsa missing target exit=%d", code)
	}

	// Missing --authorized denied.
	noAuth := []string{"-w", ws.Path(), "--dry-run", "--dc", "dc01.lab.local", "-u", "alice", "-p", "pw", "-d", "LAB"}
	if code, _, _ := run(t, append([]string{"dcsync", "--account", `LAB\alice`}, noAuth...)...); code != cli.ExitPolicyDenied {
		t.Fatalf("missing authorized exit=%d want 3", code)
	}
	// Out of scope denied.
	outScope := []string{"-w", ws.Path(), "--authorized", "--dry-run", "--dc", "dc99.evil.local", "-u", "alice", "-p", "pw", "-d", "LAB"}
	if code, _, _ := run(t, append([]string{"dcsync", "--account", `LAB\alice`}, outScope...)...); code != cli.ExitPolicyDenied {
		t.Fatalf("out-of-scope exit=%d want 3", code)
	}
	// Audit chain + verify.
	w, err := corews.Open(ws.Path())
	if err != nil {
		t.Fatal(err)
	}
	audit, err := w.AuditEntries()
	if err != nil {
		t.Fatal(err)
	}
	if len(audit) != 6 {
		t.Fatalf("audit entries = %d, want 6", len(audit))
	}
	for _, a := range audit {
		if a.AuthorizationRef != "ENG-7" || a.Result != "dry-run" {
			t.Fatalf("unexpected audit: %+v", a)
		}
	}
	res, err := w.Verify()
	if err != nil || !res.OK {
		t.Fatalf("verify after dry-runs: err=%v res=%+v", err, res)
	}
}

func TestAdopsCaseWorkspaceAndUsage(t *testing.T) {
	caseWS, err := corews.Init(filepath.Join(t.TempDir(), "case.adioe"), corews.InitOptions{Scope: corews.Scope{Hosts: []string{"dc01.lab.local"}}})
	if err != nil {
		t.Fatal(err)
	}
	code, _, _ := run(t, "dcsync", "--account", `LAB\alice`, "-w", caseWS.Path(), "--authorized", "--dry-run", "--dc", "dc01.lab.local", "-u", "alice", "-p", "pw", "-d", "LAB")
	if code != cli.ExitPolicyDenied {
		t.Fatalf("case workspace exit=%d want 3", code)
	}
	if code, _, _ := run(t); code != cli.ExitUsage {
		t.Fatalf("no args exit=%d", code)
	}
	if code, _, _ := run(t, "bogus"); code != cli.ExitUsage {
		t.Fatalf("unknown cmd exit=%d", code)
	}
	if code, _, _ := run(t, "rbcd"); code != cli.ExitUsage {
		t.Fatalf("rbcd no action exit=%d", code)
	}
	if code, _, _ := run(t, "rbcd", "bogus", "--dc", "dc01.lab.local"); code != cli.ExitUsage {
		t.Fatalf("rbcd bad action exit=%d", code)
	}
	if code, _, _ := run(t, "version"); code != cli.ExitOK {
		t.Fatalf("version exit=%d", code)
	}
	if code, _, _ := run(t, "help"); code != cli.ExitOK {
		t.Fatalf("help exit=%d", code)
	}
}
