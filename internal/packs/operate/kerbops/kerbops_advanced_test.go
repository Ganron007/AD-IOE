package kerbops

import (
	"testing"

	"github.com/Ganron007/AD-IOE/internal/cli"
	corews "github.com/Ganron007/AD-IOE/internal/core/workspace"
)

func TestAdvancedKerbopsDryRunAndUsage(t *testing.T) {
	ws := engagementWS(t, "dc01.lab.local")
	base := []string{"-w", ws.Path(), "--authorized", "--dry-run", "--dc", "dc01.lab.local", "-u", "alice", "-p", "pw", "-d", "lab.local"}
	cases := [][]string{
		{"u2u", "--target-user", "bob", "--target-tgt", "bob.kirbi", "--out", "u2u.kirbi"},
		{"forward", "--address", "192.0.2.10", "--out", "forward.kirbi"},
		{"proxy", "--spn", "cifs/files.lab.local", "--out", "proxy.kirbi"},
		{"unpac"},
		{"forge", "golden", "--domain-sid", "S-1-5-21-1-2-3", "--key", "0123456789abcdef0123456789abcdef", "--out", "golden.kirbi"},
		{"forge", "silver", "--domain-sid", "S-1-5-21-1-2-3", "--spn", "MSSQLSvc/sql.lab.local:1433", "--key", "0123456789abcdef0123456789abcdef", "--out", "silver.kirbi"},
		{"forge", "diamond", "--key", "0123456789abcdef0123456789abcdef", "--group-rid", "512", "--out", "diamond.kirbi"},
		{"forge", "sapphire", "--impersonate", "administrator", "--key", "0123456789abcdef0123456789abcdef", "--out", "sapphire.kirbi"},
		{"gettgt", "--fast", "--postdate", "2030-01-01T00:00:00Z"},
		{"getst", "--spn", "cifs/dc01.lab.local", "--no-pac"},
	}
	for _, args := range cases {
		full := append(append([]string(nil), args...), base...)
		if code, out, errOut := run(t, full...); code != cli.ExitOK {
			t.Fatalf("%v dry-run exit=%d out=%q err=%q", args, code, out, errOut)
		}
	}
	if code, _, _ := run(t, append([]string{"gettgt", "--ccache", "old.ccache"}, base...)...); code != cli.ExitUsage {
		t.Fatalf("gettgt --ccache exit=%d want 2", code)
	}
	if code, _, _ := run(t, append([]string{"gettgt", "--no-pac"}, base...)...); code != cli.ExitUsage {
		t.Fatalf("gettgt --no-pac exit=%d want 2", code)
	}
	for _, args := range [][]string{
		{"u2u"}, {"forward"}, {"proxy"}, {"forge"}, {"forge", "bad"},
		{"forge", "diamond", "--key", "aa", "--out", "x"},
		{"forge", "sapphire", "--key", "aa", "--out", "x"},
	} {
		full := append(append([]string(nil), args...), base...)
		if code, _, _ := run(t, full...); code != cli.ExitUsage {
			t.Errorf("%v exit=%d want 2", args, code)
		}
	}
	w, _ := corews.Open(ws.Path())
	audit, err := w.AuditEntries()
	if err != nil || len(audit) != len(cases) {
		t.Fatalf("audit entries=%d want=%d err=%v", len(audit), len(cases), err)
	}
	if res, err := w.Verify(); err != nil || !res.OK {
		t.Fatalf("verify: res=%+v err=%v", res, err)
	}
}
