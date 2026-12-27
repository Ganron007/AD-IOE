package winops

import (
	"path/filepath"
	"testing"

	"github.com/Ganron007/AD-IOE/internal/cli"
	corews "github.com/Ganron007/AD-IOE/internal/core/workspace"
	"github.com/Ganron007/AD-IOE/internal/testutil"
)

func TestWinopsServiceTaskDryRun(t *testing.T) {
	ws, err := corews.Init(filepath.Join(t.TempDir(), "eng.adioe"), corews.InitOptions{
		Name: "eng", Kind: corews.KindEngagement, Profile: "operate",
		Authorization: testutil.ValidAuthorization("ENG-WIN2"),
		Scope:         corews.Scope{Hosts: []string{"10.0.0.5"}},
	})
	if err != nil {
		t.Fatal(err)
	}
	base := []string{"-w", ws.Path(), "--authorized", "--dry-run", "--target", "10.0.0.5", "-u", "admin", "-p", "pw", "-d", "LAB"}
	if code, _, errOut := run(t, append([]string{"service", "create", "--name", "AdioeSvc", "--binpath", `C:\x.exe`}, base...)...); code != cli.ExitOK {
		t.Fatalf("service create dry-run exit=%d err=%q", code, errOut)
	}
	if code, _, _ := run(t, append([]string{"service", "delete", "--name", "AdioeSvc"}, base...)...); code != cli.ExitPolicyDenied {
		t.Fatalf("service delete without confirm exit=%d want 3", code)
	}
	if code, _, errOut := run(t, append([]string{"service", "delete", "--confirm", "--name", "AdioeSvc"}, base...)...); code != cli.ExitOK {
		t.Fatalf("service delete dry-run exit=%d err=%q", code, errOut)
	}
	if code, _, errOut := run(t, append([]string{"task", "register", "--name", `\AdioeTask`, "--command", "cmd.exe /c whoami"}, base...)...); code != cli.ExitOK {
		t.Fatalf("task register dry-run exit=%d err=%q", code, errOut)
	}
	if code, _, _ := run(t, append([]string{"task", "delete", "--name", `\AdioeTask`}, base...)...); code != cli.ExitPolicyDenied {
		t.Fatalf("task delete without confirm exit=%d want 3", code)
	}
	if code, _, errOut := run(t, append([]string{"task", "delete", "--confirm", "--name", `\AdioeTask`}, base...)...); code != cli.ExitOK {
		t.Fatalf("task delete dry-run exit=%d err=%q", code, errOut)
	}
	if code, _, _ := run(t, "service", "bogus"); code != cli.ExitUsage {
		t.Fatalf("bad service action exit=%d", code)
	}
	w, _ := corews.Open(ws.Path())
	audit, err := w.AuditEntries()
	if err != nil || len(audit) != 4 {
		t.Fatalf("audit entries=%d err=%v", len(audit), err)
	}
	res, err := w.Verify()
	if err != nil || !res.OK {
		t.Fatalf("verify: err=%v res=%+v", err, res)
	}
}
