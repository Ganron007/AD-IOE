package netenum

import (
	"strings"
	"testing"

	"github.com/Ganron007/AD-IOE/internal/cli"
	corews "github.com/Ganron007/AD-IOE/internal/core/workspace"
)

func TestRPCCommandsGateUsageAndFailureAudit(t *testing.T) {
	ws := scopedWS(t, "127.0.0.1")
	if code, out, errOut := run(t, "rpc", "catalog", "svcctl"); code != cli.ExitOK || !strings.Contains(out, "svcctl") {
		t.Fatalf("catalog exit=%d out=%q err=%q", code, out, errOut)
	}
	if code, _, _ := run(t, "rpc", "rpcdump", "-w", ws.Path(), "10.9.9.9"); code != cli.ExitPolicyDenied {
		t.Fatalf("rpcdump out-of-scope exit=%d", code)
	}
	if code, _, _ := run(t, "rpc", "rpcdump", "-w", ws.Path(), "--port", "1", "--timeout", "100ms", "127.0.0.1"); code != cli.ExitError {
		t.Fatalf("rpcdump unreachable exit=%d", code)
	}
	for _, args := range [][]string{
		{"rpc"}, {"rpc", "bad"}, {"rpc", "rpcdump"}, {"rpc", "service"},
		{"rpc", "registry"}, {"rpc", "registry", "bad"},
		{"rpc", "registry", "export", "-w", ws.Path(), "127.0.0.1", "HKLM"},
		{"rpc", "eventlog"}, {"rpc", "eventlog", "bad"}, {"rpc", "lsa"}, {"rpc", "lsa", "bad"},
		{"smb", "sessions"}, {"smb", "stat", "-w", ws.Path(), "127.0.0.1", "C$"},
	} {
		if code, _, _ := run(t, args...); code != cli.ExitUsage {
			t.Errorf("%v exit=%d want 2", args, code)
		}
	}
	w, err := corews.Open(ws.Path())
	if err != nil {
		t.Fatal(err)
	}
	audit, err := w.AuditEntries()
	if err != nil || len(audit) != 1 {
		t.Fatalf("audit entries=%d err=%v", len(audit), err)
	}
	if audit[0].Result != "error" || !strings.Contains(audit[0].CapabilityID, "rpcdump") {
		t.Fatalf("unexpected failure audit: %+v", audit[0])
	}
	if res, err := w.Verify(); err != nil || !res.OK {
		t.Fatalf("verify: res=%+v err=%v", res, err)
	}
}
