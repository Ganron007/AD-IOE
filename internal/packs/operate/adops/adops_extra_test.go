package adops

import (
	"testing"

	"github.com/Ganron007/AD-IOE/internal/cli"
	corews "github.com/Ganron007/AD-IOE/internal/core/workspace"
)

func TestTargetedKerberoastAndShadowCred(t *testing.T) {
	ws := engagementWS(t, "dc01.lab.local")
	base := []string{"-w", ws.Path(), "--authorized", "--dry-run", "--dc", "dc01.lab.local", "-u", "alice", "-p", "pw", "-d", "LAB"}

	// targeted-kerberoast dry-run (SPN is registered by AuthFlags).
	if code, _, errOut := run(t, append([]string{"targeted-kerberoast", "--target", "CN=SQL01,DC=lab,DC=local", "--spn", "MSSQLSvc/sql.lab.local:1433"}, base...)...); code != cli.ExitOK {
		t.Fatalf("targeted-kerberoast dry-run exit=%d err=%q", code, errOut)
	}
	if code, _, _ := run(t, append([]string{"targeted-kerberoast", "--target", "CN=SQL01,DC=lab,DC=local"}, base...)...); code != cli.ExitUsage {
		t.Fatalf("targeted-kerberoast missing spn exit=%d", code)
	}
	// shadowcred list dry-run.
	if code, _, errOut := run(t, append([]string{"shadowcred", "list", "--target", "CN=SQL01,DC=lab,DC=local"}, base...)...); code != cli.ExitOK {
		t.Fatalf("shadowcred list dry-run exit=%d err=%q", code, errOut)
	}
	// shadowcred remove must name a specific credential (or explicit --all)
	// and requires --confirm (destructive).
	if code, _, _ := run(t, append([]string{"shadowcred", "remove", "--target", "CN=SQL01,DC=lab,DC=local"}, base...)...); code != cli.ExitUsage {
		t.Fatalf("shadowcred remove without identifier exit=%d", code)
	}
	if code, _, _ := run(t, append([]string{"shadowcred", "remove", "--identifier", "kid-1", "--target", "CN=SQL01,DC=lab,DC=local"}, base...)...); code != cli.ExitPolicyDenied {
		t.Fatalf("shadowcred remove without confirm exit=%d", code)
	}
	if code, _, errOut := run(t, append([]string{"shadowcred", "remove", "--identifier", "kid-1", "--confirm", "--target", "CN=SQL01,DC=lab,DC=local"}, base...)...); code != cli.ExitOK {
		t.Fatalf("shadowcred remove dry-run exit=%d err=%q", code, errOut)
	}
	if code, _, _ := run(t, "shadowcred", "bogus"); code != cli.ExitUsage {
		t.Fatalf("shadowcred bad action exit=%d", code)
	}
	w, _ := corews.Open(ws.Path())
	audit, err := w.AuditEntries()
	if err != nil || len(audit) != 3 {
		t.Fatalf("audit entries=%d err=%v", len(audit), err)
	}
	if audit[2].Mutation != "destructive" {
		t.Fatalf("expected destructive audit record, got %+v", audit[2])
	}
	res, err := w.Verify()
	if err != nil || !res.OK {
		t.Fatalf("verify: err=%v res=%+v", err, res)
	}
}
