package kerbops

import (
	"testing"

	"github.com/Ganron007/AD-IOE/internal/cli"
	corews "github.com/Ganron007/AD-IOE/internal/core/workspace"
)

func TestS4UAndForgeDryRun(t *testing.T) {
	ws := engagementWS(t, "dc01.lab.local")
	base := []string{"-w", ws.Path(), "--authorized", "--dry-run", "--dc", "dc01.lab.local", "-u", "svc_sql", "-p", "pw", "-d", "lab.local"}
	if code, _, errOut := run(t, append([]string{"s4u2self", "--impersonate", "Administrator"}, base...)...); code != cli.ExitOK {
		t.Fatalf("s4u2self dry-run exit=%d err=%q", code, errOut)
	}
	if code, _, errOut := run(t, append([]string{"s4u2proxy", "--impersonate", "Administrator", "--spn", "cifs/dc01.lab.local"}, base...)...); code != cli.ExitOK {
		t.Fatalf("s4u2proxy dry-run exit=%d err=%q", code, errOut)
	}
	if code, _, _ := run(t, append([]string{"s4u2proxy", "--impersonate", "Administrator"}, base...)...); code != cli.ExitUsage {
		t.Fatalf("s4u2proxy missing spn exit=%d", code)
	}
	forgeBase := []string{"-w", ws.Path(), "--authorized", "--dry-run", "--dc", "dc01.lab.local", "-u", "Administrator", "-d", "lab.local", "--realm", "LAB.LOCAL", "--domain-sid", "S-1-5-21-1-2-3", "--key", "00112233445566778899aabbccddeeff", "--out", "t.kirbi"}
	if code, _, errOut := run(t, append([]string{"forge", "golden"}, forgeBase...)...); code != cli.ExitOK {
		t.Fatalf("forge golden dry-run exit=%d err=%q", code, errOut)
	}
	if code, _, _ := run(t, append([]string{"forge", "silver"}, forgeBase...)...); code != cli.ExitUsage {
		t.Fatalf("forge silver missing spn exit=%d", code)
	}
	if code, _, errOut := run(t, append([]string{"forge", "silver", "--spn", "cifs/dc01.lab.local"}, forgeBase...)...); code != cli.ExitOK {
		t.Fatalf("forge silver dry-run exit=%d err=%q", code, errOut)
	}
	if code, _, _ := run(t, "forge"); code != cli.ExitUsage {
		t.Fatalf("forge no kind exit=%d", code)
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
