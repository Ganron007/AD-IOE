package adops

import (
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"testing"

	"github.com/Ganron007/AD-IOE/internal/cli"
	corews "github.com/Ganron007/AD-IOE/internal/core/workspace"
)

func TestExtendedAdopsDryRunAndDenials(t *testing.T) {
	ws := engagementWS(t, "dc01.lab.local")
	base := []string{"-w", ws.Path(), "--authorized", "--dry-run", "--dc", "dc01.lab.local", "-u", "alice", "-p", "pw", "-d", "LAB"}
	cases := [][]string{
		{"rbcd", "exploit", "--target", "CN=SQL01,DC=lab,DC=local", "--sid", "S-1-5-21-1-2-3-1105", "--spn", "MSSQLSvc/sql.lab.local:1433", "--impersonate", "administrator"},
		{"shadowcred", "add", "--target", "CN=SQL01,DC=lab,DC=local"},
		{"shadowcred", "auth", "--target", "CN=SQL01,DC=lab,DC=local", "--cert", "cert.pem", "--key", "key.pem"},
		{"acl", "grant", "--target", "CN=SQL01,DC=lab,DC=local", "--sid", "S-1-5-21-1-2-3-1105", "--right", "GenericAll"},
		{"acl", "exploit", "--target", "CN=SQL01,DC=lab,DC=local", "--sid", "S-1-5-21-1-2-3-1105", "--right", "WriteDACL"},
		{"backupkey"},
		{"account", "local-admins"},
	}
	for _, args := range cases {
		full := append(append([]string(nil), args...), base...)
		if code, out, errOut := run(t, full...); code != cli.ExitOK {
			t.Fatalf("%v dry-run exit=%d out=%q err=%q", args, code, out, errOut)
		}
	}
	// Destructive ACL removal requires --confirm even in dry-run.
	removeArgs := append([]string{"acl", "remove", "--target", "CN=SQL01,DC=lab,DC=local", "--sid", "S-1-5-21-1-2-3-1105"}, base...)
	if code, _, _ := run(t, removeArgs...); code != cli.ExitPolicyDenied {
		t.Fatalf("acl remove without confirm exit=%d want 3", code)
	}
	if code, _, _ := run(t, append([]string{"acl", "remove", "--confirm", "--target", "CN=SQL01,DC=lab,DC=local", "--sid", "S-1-5-21-1-2-3-1105"}, base...)...); code != cli.ExitOK {
		t.Fatalf("acl remove confirmed dry-run exit=%d", code)
	}
	// Missing authorization is denied.
	noAuth := []string{"-w", ws.Path(), "--dry-run", "--dc", "dc01.lab.local", "-u", "alice", "-p", "pw", "-d", "LAB"}
	if code, _, _ := run(t, append([]string{"backupkey"}, noAuth...)...); code != cli.ExitPolicyDenied {
		t.Fatalf("backupkey missing authorized exit=%d want 3", code)
	}
	w, _ := corews.Open(ws.Path())
	audit, err := w.AuditEntries()
	if err != nil || len(audit) != 8 {
		t.Fatalf("audit entries=%d err=%v", len(audit), err)
	}
	if audit[7].Mutation != "destructive" || audit[7].Result != "dry-run" {
		t.Fatalf("unexpected destructive audit: %+v", audit[7])
	}
	if res, err := w.Verify(); err != nil || !res.OK {
		t.Fatalf("verify: res=%+v err=%v", res, err)
	}
}

func TestExportSecretsLocalAndAudited(t *testing.T) {
	ws := engagementWS(t, "dc01.lab.local")
	input := filepath.Join(t.TempDir(), "secrets.txt")
	if err := os.WriteFile(input, []byte("alice:1001:aa:bb:::\r\nbob:1002:cc:dd:::\r\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	output := filepath.Join(t.TempDir(), "export", "secrets.txt")
	code, out, errOut := run(t, "export-secrets", "-w", ws.Path(), "--authorized", "--input", input, "--out", output)
	if code != cli.ExitOK {
		t.Fatalf("export-secrets exit=%d out=%q err=%q", code, out, errOut)
	}
	data, err := os.ReadFile(output)
	if err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(string(data), "alice:1001") || strings.Contains(string(data), "\r") {
		t.Fatalf("unexpected export: %q", data)
	}
	if runtime.GOOS != "windows" {
		info, _ := os.Stat(output)
		if info.Mode().Perm() != 0o600 {
			t.Fatalf("export mode = %o, want 600", info.Mode().Perm())
		}
	}
	w, _ := corews.Open(ws.Path())
	audit, err := w.AuditEntries()
	if err != nil || len(audit) != 2 {
		t.Fatalf("audit entries=%d err=%v", len(audit), err)
	}
	if audit[0].Result != "started" || audit[1].Result != "2 secret record(s) exported" {
		t.Fatalf("unexpected audit results: %q %q", audit[0].Result, audit[1].Result)
	}
	joined := audit[0].Result + audit[1].Result + strings.Join(audit[0].ArgsRedacted, " ") + strings.Join(audit[1].ArgsRedacted, " ")
	if strings.Contains(joined, "aad3b435") || strings.Contains(joined, "alice:1001") || strings.Contains(joined, "bb:::") {
		t.Fatalf("secret leaked into audit: %+v", audit[0])
	}
	if res, err := w.Verify(); err != nil || !res.OK {
		t.Fatalf("verify: res=%+v err=%v", res, err)
	}
}

func TestExportSecretsRejectsGarbageAndDryRunDoesNotWrite(t *testing.T) {
	ws := engagementWS(t, "dc01.lab.local")
	input := filepath.Join(t.TempDir(), "garbage.txt")
	if err := os.WriteFile(input, []byte("not a secretsdump record\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	output := filepath.Join(t.TempDir(), "out.txt")
	if code, _, _ := run(t, "export-secrets", "-w", ws.Path(), "--authorized", "--input", input, "--out", output); code != cli.ExitError {
		t.Fatalf("garbage export exit=%d want 1", code)
	}
	if _, err := os.Stat(output); !os.IsNotExist(err) {
		t.Fatalf("failed export created output: %v", err)
	}
	valid := filepath.Join(t.TempDir(), "valid.txt")
	_ = os.WriteFile(valid, []byte("alice:1001:aa:bb:::\n"), 0o600)
	if code, _, _ := run(t, "export-secrets", "-w", ws.Path(), "--authorized", "--dry-run", "--input", valid, "--out", output); code != cli.ExitOK {
		t.Fatalf("dry-run export exit=%d", code)
	}
	if _, err := os.Stat(output); !os.IsNotExist(err) {
		t.Fatalf("dry-run export wrote output: %v", err)
	}
	w, _ := corews.Open(ws.Path())
	audit, _ := w.AuditEntries()
	if len(audit) != 3 || audit[0].Result != "started" || audit[1].Result != "error" || audit[2].Result != "dry-run" {
		t.Fatalf("unexpected audit records: %+v", audit)
	}
}

func TestExtendedAdopsUsage(t *testing.T) {
	for _, args := range [][]string{
		{"shadowcred"}, {"shadowcred", "add"}, {"shadowcred", "auth"},
		{"acl"}, {"acl", "bad"}, {"acl", "grant"}, {"acl", "remove"},
		{"backupkey"}, {"account"}, {"account", "bad"}, {"export-secrets"},
	} {
		if code, _, _ := run(t, args...); code != cli.ExitUsage {
			t.Errorf("%v exit=%d want 2", args, code)
		}
	}
}
