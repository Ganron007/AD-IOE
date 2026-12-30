package ticketkit

import (
	"bytes"
	"strings"
	"testing"

	"github.com/Ganron007/AD-IOE/internal/cli"
)

func run(t *testing.T, args ...string) (int, string, string) {
	t.Helper()
	var out, errOut bytes.Buffer
	code := Run(args, &out, &errOut)
	return code, out.String(), errOut.String()
}

func TestDecodeSPNAndGUID(t *testing.T) {
	code, out, errOut := run(t, "decode", "spn", "--json", "MSSQLSvc/sql.lab.local:1433")
	if code != cli.ExitOK || !strings.Contains(out, "MSSQLSvc") || !strings.Contains(out, "1433") {
		t.Fatalf("spn exit=%d out=%q err=%q", code, out, errOut)
	}
	code, out, errOut = run(t, "decode", "guid", "12345678-1234-abcd-ef00-0123456789ab")
	if code != cli.ExitOK || strings.TrimSpace(out) != "12345678-1234-abcd-ef00-0123456789ab" {
		t.Fatalf("guid exit=%d out=%q err=%q", code, out, errOut)
	}
	if code, _, _ := run(t, "decode", "spn", "bad"); code != cli.ExitUsage {
		t.Fatalf("bad spn exit=%d", code)
	}
	if code, _, _ := run(t, "decode", "guid", "bad"); code != cli.ExitUsage {
		t.Fatalf("bad guid exit=%d", code)
	}
}

func TestHashCommand(t *testing.T) {
	oldStdin := secretStdin
	defer func() { secretStdin = oldStdin }()
	secretStdin = strings.NewReader("password\n")
	code, out, errOut := run(t, "hash", "--stdin")
	if code != cli.ExitOK || strings.TrimSpace(out) != "8846f7eaee8fb117ad06bdd830b7586c" {
		t.Fatalf("hash nt exit=%d out=%q err=%q", code, out, errOut)
	}
	secretStdin = strings.NewReader("password\n")
	code, out, _ = run(t, "hash", "--type", "lm", "--stdin")
	if code != cli.ExitOK || strings.TrimSpace(out) != "e52cac67419a9a224a3b108f3fa6cb6d" {
		t.Fatalf("hash lm exit=%d out=%q", code, out)
	}
	secretStdin = strings.NewReader("Password123!\n")
	code, out, _ = run(t, "hash", "--type", "dcc2", "--user", "alice", "--stdin")
	if code != cli.ExitOK || !strings.HasPrefix(strings.TrimSpace(out), "$DCC2$10240#alice#") {
		t.Fatalf("hash dcc2 exit=%d out=%q", code, out)
	}
	secretStdin = strings.NewReader("Password123!\n")
	code, out, _ = run(t, "hash", "--type", "dcc", "--user", "alice", "--stdin")
	if code != cli.ExitOK || len(strings.TrimSpace(out)) != 32 {
		t.Fatalf("hash dcc exit=%d out=%q", code, out)
	}
	if code, _, _ := run(t, "hash", "--type", "dcc2", "--stdin"); code != cli.ExitUsage {
		t.Fatalf("dcc2 without user exit=%d", code)
	}
	if code, _, _ := run(t, "hash", "--type", "md5", "--stdin"); code != cli.ExitUsage {
		t.Fatalf("bad type exit=%d", code)
	}
	if code, _, _ := run(t, "hash", "password"); code != cli.ExitUsage {
		t.Fatalf("positional password exit=%d", code)
	}
}

func TestGPPCommand(t *testing.T) {
	oldStdin := secretStdin
	defer func() { secretStdin = oldStdin }()
	secretStdin = strings.NewReader("bdajdgpjZqolVYI3h2O2mp+JpxDuZd0xoi2M86z7JuI=\n")
	code, out, errOut := run(t, "gpp", "decrypt", "--stdin")
	if code != cli.ExitOK || strings.TrimSpace(out) != "Podalirius" {
		t.Fatalf("gpp exit=%d out=%q err=%q", code, out, errOut)
	}
	secretStdin = strings.NewReader("!!!not-base64!!!\n")
	if code, _, _ := run(t, "gpp", "decrypt", "--stdin"); code != cli.ExitError {
		t.Fatalf("bad cpassword exit=%d", code)
	}
	if code, _, _ := run(t, "gpp", "decrypt", "bdajdgpjZqolVYI3h2O2mp+JpxDuZd0xoi2M86z7JuI="); code != cli.ExitUsage {
		t.Fatalf("positional cpassword exit=%d", code)
	}
	if code, _, _ := run(t, "gpp"); code != cli.ExitUsage {
		t.Fatalf("gpp no args exit=%d", code)
	}
}

func TestSaveSecretsRequiresWorkspace(t *testing.T) {
	code, _, errOut := run(t, "hash", "--type", "nt", "--stdin", "--save-secrets")
	if code != cli.ExitUsage || !strings.Contains(errOut, "--save-secrets requires") {
		t.Fatalf("hash --save-secrets no workspace exit=%d err=%q", code, errOut)
	}
}

func TestSecretInputRequiresStdinOrTerminal(t *testing.T) {
	oldTerminal := isSecretTerminal
	isSecretTerminal = func() bool { return false }
	defer func() { isSecretTerminal = oldTerminal }()
	if code, _, _ := run(t, "hash"); code != cli.ExitUsage {
		t.Fatalf("non-terminal hash without stdin exit=%d", code)
	}
}

func TestSecretInputUsesHiddenTerminalPrompt(t *testing.T) {
	oldTerminal, oldRead := isSecretTerminal, readSecretTerminal
	isSecretTerminal = func() bool { return true }
	readSecretTerminal = func() ([]byte, error) { return []byte("password"), nil }
	defer func() { isSecretTerminal, readSecretTerminal = oldTerminal, oldRead }()
	code, out, errOut := run(t, "hash")
	if code != cli.ExitOK || strings.TrimSpace(out) != "8846f7eaee8fb117ad06bdd830b7586c" {
		t.Fatalf("terminal hash exit=%d out=%q err=%q", code, out, errOut)
	}
	if strings.Contains(errOut, "password") {
		t.Fatalf("terminal prompt leaked the secret: %q", errOut)
	}
}

func TestDecodeCommand(t *testing.T) {
	code, out, errOut := run(t, "decode", "--table", "ntstatus", "0xC0000022")
	if code != cli.ExitOK || !strings.Contains(out, "NT_STATUS_ACCESS_DENIED") {
		t.Fatalf("decode ntstatus exit=%d out=%q err=%q", code, out, errOut)
	}
	code, out, _ = run(t, "decode", "--table", "win32", "5")
	if code != cli.ExitOK || !strings.Contains(out, "ERROR_ACCESS_DENIED") {
		t.Fatalf("decode win32 exit=%d out=%q", code, out)
	}
	code, out, _ = run(t, "decode", "--json", "--table", "ntstatus", "0xC0000022")
	if code != cli.ExitOK || !strings.Contains(out, `"table": "ntstatus"`) || !strings.Contains(out, "NT_STATUS_ACCESS_DENIED") {
		t.Fatalf("decode json exit=%d out=%q", code, out)
	}
	if code, _, _ := run(t, "decode", "not-a-code"); code != cli.ExitUsage {
		t.Fatalf("bad code exit=%d", code)
	}
	if code, _, _ := run(t, "decode", "--table", "bogus", "5"); code != cli.ExitUsage {
		t.Fatalf("bad table exit=%d", code)
	}
}

func TestInspectErrorsAndUsage(t *testing.T) {
	if code, _, _ := run(t); code != cli.ExitUsage {
		t.Fatalf("no args exit=%d", code)
	}
	if code, _, _ := run(t, "nope"); code != cli.ExitUsage {
		t.Fatalf("unknown command exit=%d", code)
	}
	if code, _, _ := run(t, "inspect", "missing.bin"); code != cli.ExitError {
		t.Fatalf("inspect unknown ext exit=%d", code)
	}
	if code, _, _ := run(t, "convert", "--out", "out.ccache", "in.kirbi"); code != cli.ExitError {
		t.Fatalf("convert missing input exit=%d", code)
	}
	if code, _, _ := run(t, "convert", "--out", "out.kirbi", "in.txt"); code != cli.ExitUsage {
		t.Fatalf("convert bad extension exit=%d", code)
	}
	if code, _, _ := run(t, "version"); code != cli.ExitOK {
		t.Fatalf("version exit=%d", code)
	}
	if code, _, _ := run(t, "help"); code != cli.ExitOK {
		t.Fatalf("help exit=%d", code)
	}
}
