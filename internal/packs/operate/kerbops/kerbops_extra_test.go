package kerbops

import (
	"testing"

	"github.com/Ganron007/AD-IOE/internal/cli"
	corews "github.com/Ganron007/AD-IOE/internal/core/workspace"
)

func TestRenewValidateDryRun(t *testing.T) {
	ws := engagementWS(t, "dc01.lab.local")
	base := []string{"-w", ws.Path(), "--authorized", "--dry-run", "--dc", "dc01.lab.local", "-u", "alice", "-p", "pw", "-d", "lab.local"}
	if code, _, errOut := run(t, append([]string{"renew"}, base...)...); code != cli.ExitOK {
		t.Fatalf("renew dry-run exit=%d err=%q", code, errOut)
	}
	if code, _, errOut := run(t, append([]string{"validate"}, base...)...); code != cli.ExitOK {
		t.Fatalf("validate dry-run exit=%d err=%q", code, errOut)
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
