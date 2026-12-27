package adcsops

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

func engWS(t *testing.T, hosts ...string) *corews.Workspace {
	t.Helper()
	w, err := corews.Init(filepath.Join(t.TempDir(), "eng.adioe"), corews.InitOptions{
		Name: "eng", Kind: corews.KindEngagement, Profile: "operate",
		Authorization: testutil.ValidAuthorization("ENG-ADCS"),
		Scope:         corews.Scope{Hosts: hosts},
	})
	if err != nil {
		t.Fatal(err)
	}
	return w
}

func TestADCSOpsDryRunAndPolicy(t *testing.T) {
	ws := engWS(t, "dc01.lab.local")
	base := []string{"-w", ws.Path(), "--authorized", "--dry-run", "--dc", "dc01.lab.local", "-u", "alice", "-p", "pw", "-d", "lab.local"}

	if code, _, errOut := run(t, append([]string{"enum"}, base...)...); code != cli.ExitOK {
		t.Fatalf("enum dry-run exit=%d err=%q", code, errOut)
	}
	if code, _, errOut := run(t, append([]string{"posture", "--weak-cert-binding", "--no-icpr-encryption"}, base...)...); code != cli.ExitOK {
		t.Fatalf("posture dry-run exit=%d err=%q", code, errOut)
	}
	req := append([]string{"request", "--ca", "LAB-CA", "--template", "User", "--cert-out", "c.pem", "--key-out", "k.pem"}, base...)
	if code, _, errOut := run(t, req...); code != cli.ExitOK {
		t.Fatalf("request dry-run exit=%d err=%q", code, errOut)
	}
	pk := append([]string{"pkinit", "--cert", "c.pem", "--key", "k.pem"}, base...)
	if code, _, errOut := run(t, pk...); code != cli.ExitOK {
		t.Fatalf("pkinit dry-run exit=%d err=%q", code, errOut)
	}
	if code, _, errOut := run(t, append([]string{"pkinit", "--pfx", "bundle.pfx", "--pfx-password", "pw"}, base...)...); code != cli.ExitOK {
		t.Fatalf("pkinit pfx dry-run exit=%d err=%q", code, errOut)
	}
	chain := append([]string{"chain", "--ca", "LAB-CA", "--template", "User", "--cert-out", "c.pem", "--key-out", "k.pem"}, base...)
	if code, out, errOut := run(t, chain...); code != cli.ExitOK || !strings.Contains(out, "dry-run") {
		t.Fatalf("chain dry-run exit=%d out=%q err=%q", code, out, errOut)
	}

	// Denials.
	noAuth := []string{"-w", ws.Path(), "--dry-run", "--dc", "dc01.lab.local"}
	if code, _, _ := run(t, append([]string{"enum"}, noAuth...)...); code != cli.ExitPolicyDenied {
		t.Fatalf("missing authorized exit=%d", code)
	}
	outScope := []string{"-w", ws.Path(), "--authorized", "--dry-run", "--dc", "dc99.evil.local"}
	if code, _, _ := run(t, append([]string{"enum"}, outScope...)...); code != cli.ExitPolicyDenied {
		t.Fatalf("out-of-scope exit=%d", code)
	}
	caseWS, _ := corews.Init(filepath.Join(t.TempDir(), "case.adioe"), corews.InitOptions{Scope: corews.Scope{Hosts: []string{"dc01.lab.local"}}})
	if code, _, _ := run(t, "enum", "-w", caseWS.Path(), "--authorized", "--dry-run", "--dc", "dc01.lab.local"); code != cli.ExitPolicyDenied {
		t.Fatalf("case workspace exit=%d", code)
	}

	// Usage errors & audit verification.
	if code, _, _ := run(t); code != cli.ExitUsage {
		t.Fatalf("no args exit=%d", code)
	}
	if code, _, _ := run(t, "bogus"); code != cli.ExitUsage {
		t.Fatalf("unknown cmd exit=%d", code)
	}
	if code, _, _ := run(t, "request", "--dc", "dc01.lab.local"); code != cli.ExitUsage {
		t.Fatalf("request missing flags exit=%d", code)
	}
	if code, _, _ := run(t, "pkinit", "--dc", "dc01.lab.local", "-u", "a", "-d", "lab"); code != cli.ExitUsage {
		t.Fatalf("pkinit missing cert exit=%d", code)
	}
	if code, _, _ := run(t, "version"); code != cli.ExitOK {
		t.Fatalf("version exit=%d", code)
	}
	w, _ := corews.Open(ws.Path())
	audit, err := w.AuditEntries()
	if err != nil || len(audit) != 6 {
		t.Fatalf("audit entries=%d err=%v", len(audit), err)
	}
	res, err := w.Verify()
	if err != nil || !res.OK {
		t.Fatalf("verify: err=%v res=%+v", err, res)
	}
}
