package adforensics

import (
	"encoding/json"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/Ganron007/AD-IOE/internal/adapters/keycred/compose"
	"github.com/Ganron007/AD-IOE/internal/cli"
	"github.com/Ganron007/AD-IOE/internal/core/model"
	corews "github.com/Ganron007/AD-IOE/internal/core/workspace"
)

func TestKeyCredListTextAndSnapshot(t *testing.T) {
	_, blob, err := compose.NewCNGRSAKey(2048)
	if err != nil {
		t.Fatal(err)
	}
	value, err := compose.ComposeForComputer("CN=WS01,CN=Computers,DC=lab,DC=local", blob)
	if err != nil {
		t.Fatal(err)
	}
	path := filepath.Join(t.TempDir(), "keycred.txt")
	if err := os.WriteFile(path, []byte(value+"\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	code, out, errOut := run(t, "keycred", "list", "--json", path)
	if code != cli.ExitOK || !strings.Contains(out, "identifier") {
		t.Fatalf("keycred text exit=%d out=%q err=%q", code, out, errOut)
	}
	snapshot := filepath.Join(t.TempDir(), "snapshot.json")
	data, _ := json.Marshal(map[string]any{"entities": []model.Entity{{Type: "key_credential", Key: "keycred:1", Data: map[string]any{"identifier": "id-1", "usage": "AdminKey", "anomalous": true}}}})
	if err := os.WriteFile(snapshot, data, 0o600); err != nil {
		t.Fatal(err)
	}
	code, out, errOut = run(t, "keycred", "list", "--json", snapshot)
	if code != cli.ExitOK || !strings.Contains(out, "id-1") || !strings.Contains(out, "AdminKey") {
		t.Fatalf("keycred snapshot exit=%d out=%q err=%q", code, out, errOut)
	}
}

func TestDPAPIDecryptUsageAndFailureAudit(t *testing.T) {
	for _, args := range [][]string{
		{"dpapi"}, {"dpapi", "bad"}, {"dpapi", "decrypt"},
		{"dpapi", "decrypt", "blob.bin"},
		{"dpapi", "decrypt", "blob.bin", "--masterkey", "mk.bin"},
		{"dpapi", "decrypt", "blob.bin", "--masterkey", "mk.bin", "--password", "pw"},
		{"dpapi", "decrypt", "blob.bin", "--masterkey", "mk.bin", "--password", "pw", "--sid", "S-1-5-21-1-2-3-1001", "--backup-key", "key.pem"},
	} {
		if code, _, _ := run(t, args...); code != cli.ExitUsage {
			t.Errorf("%v exit=%d want 2", args, code)
		}
	}
	dir := t.TempDir()
	blob := filepath.Join(dir, "blob.bin")
	master := filepath.Join(dir, "master.bin")
	_ = os.WriteFile(blob, []byte("not-a-blob"), 0o600)
	_ = os.WriteFile(master, []byte("not-a-master"), 0o600)
	ws, err := corews.Init(filepath.Join(dir, "case.adioe"), corews.InitOptions{Name: "case"})
	if err != nil {
		t.Fatal(err)
	}
	code, _, _ := run(t, "dpapi", "decrypt", "--masterkey", master, "--password", "pw", "--sid", "S-1-5-21-1-2-3-1001", "-w", ws.Path(), blob)
	if code != cli.ExitError {
		t.Fatalf("invalid DPAPI exit=%d want 1", code)
	}
	w, _ := corews.Open(ws.Path())
	audit, err := w.AuditEntries()
	if err != nil || len(audit) != 1 || audit[0].Result != "error" {
		t.Fatalf("audit=%+v err=%v", audit, err)
	}
	if strings.Contains(audit[0].Result, "pw") {
		t.Fatalf("password leaked into audit: %+v", audit[0])
	}
}
