package winops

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

func TestWinopsExecDryRunAndPolicy(t *testing.T) {
	ws, err := corews.Init(filepath.Join(t.TempDir(), "eng.adioe"), corews.InitOptions{
		Name: "eng", Kind: corews.KindEngagement, Profile: "operate",
		Authorization: testutil.ValidAuthorization("ENG-WIN"),
		Scope:         corews.Scope{Hosts: []string{"10.0.0.5"}},
	})
	if err != nil {
		t.Fatal(err)
	}
	base := []string{"-w", ws.Path(), "--authorized", "--dry-run", "--target", "10.0.0.5", "--name", "AdioeSvc", "--command", "cmd.exe /c whoami", "-u", "admin", "-p", "pw", "-d", "LAB"}
	if code, _, errOut := run(t, append([]string{"exec"}, base...)...); code != cli.ExitOK {
		t.Fatalf("scmr dry-run exit=%d err=%q", code, errOut)
	}
	if code, _, errOut := run(t, append([]string{"exec", "--method", "tsch"}, base...)...); code != cli.ExitOK {
		t.Fatalf("tsch dry-run exit=%d err=%q", code, errOut)
	}
	noAuth := []string{"-w", ws.Path(), "--dry-run", "--target", "10.0.0.5", "--name", "s", "--command", "c"}
	if code, _, _ := run(t, append([]string{"exec"}, noAuth...)...); code != cli.ExitPolicyDenied {
		t.Fatalf("missing authorized exit=%d", code)
	}
	outScope := []string{"-w", ws.Path(), "--authorized", "--dry-run", "--target", "10.0.0.99", "--name", "s", "--command", "c"}
	if code, _, _ := run(t, append([]string{"exec"}, outScope...)...); code != cli.ExitPolicyDenied {
		t.Fatalf("out-of-scope exit=%d", code)
	}
	if code, _, _ := run(t); code != cli.ExitUsage {
		t.Fatalf("no args exit=%d", code)
	}
	if code, _, _ := run(t, "bogus"); code != cli.ExitUsage {
		t.Fatalf("unknown cmd exit=%d", code)
	}
	if code, _, _ := run(t, "exec", "--target", "10.0.0.5"); code != cli.ExitUsage {
		t.Fatalf("missing flags exit=%d", code)
	}
	if code, _, _ := run(t, "exec", "--method", "wmi", "--target", "10.0.0.5", "--name", "s", "--command", "c"); code != cli.ExitUsage {
		t.Fatalf("bad method exit=%d", code)
	}
	if code, _, _ := run(t, "version"); code != cli.ExitOK {
		t.Fatalf("version exit=%d", code)
	}
	w, _ := corews.Open(ws.Path())
	audit, err := w.AuditEntries()
	if err != nil || len(audit) != 2 {
		t.Fatalf("audit entries=%d err=%v", len(audit), err)
	}
	res, err := w.Verify()
	if err != nil || !res.OK {
		t.Fatalf("verify: err=%v res=%+v", err, res)
	}
}
