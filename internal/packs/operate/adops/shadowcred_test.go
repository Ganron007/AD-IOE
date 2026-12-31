package adops

import (
	"crypto/rand"
	"crypto/rsa"
	"encoding/json"
	"encoding/pem"
	"io"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/Ganron007/AD-IOE/internal/adapters/kerberos"
	"github.com/Ganron007/AD-IOE/internal/cli"
	"github.com/Ganron007/AD-IOE/internal/core/vault"
	corews "github.com/Ganron007/AD-IOE/internal/core/workspace"
	"github.com/Ganron007/AD-IOE/internal/testutil"
)

func TestShadowCredAuthDryRunAllowsKDCOnlyPortScope(t *testing.T) {
	ws, err := corews.Init(filepath.Join(t.TempDir(), "eng.adioe"), corews.InitOptions{
		Name: "eng", Kind: corews.KindEngagement, Profile: "operate",
		Authorization: testutil.ValidAuthorization("ENG-SC"),
		Scope:         corews.Scope{Hosts: []string{"dc01.lab.test"}, Ports: []string{"88"}},
	})
	if err != nil {
		t.Fatal(err)
	}
	code, _, errOut := run(t, "shadowcred", "auth",
		"--target", "CN=SQL01,DC=lab,DC=local", "--cert", "c.pem", "--key", "k.pem",
		"-w", ws.Path(), "--authorized", "--dry-run",
		"--dc", "dc01.lab.test", "-u", "alice", "-p", "pw", "-d", "LAB")
	if code != cli.ExitOK {
		t.Fatalf("shadowcred auth dry-run with only port 88 exit=%d want %d err=%q", code, cli.ExitOK, errOut)
	}
}

func TestShadowCredAuthBatchesVaultSaveOnce(t *testing.T) {
	oldPKINIT, oldSave := pkinitGetTGT, saveVaultSecrets
	t.Cleanup(func() {
		pkinitGetTGT, saveVaultSecrets = oldPKINIT, oldSave
		cli.SetActiveGlobal(cli.GlobalFlags{})
	})
	ws, err := corews.Init(filepath.Join(t.TempDir(), "eng.adioe"), corews.InitOptions{
		Name: "eng", Kind: corews.KindEngagement, Profile: "operate",
		Authorization: testutil.ValidAuthorization("ENG-SC"),
		Scope:         corews.Scope{Hosts: []string{"127.0.0.1"}, Ports: []string{"88"}},
	})
	if err != nil {
		t.Fatal(err)
	}
	key, err := rsa.GenerateKey(rand.Reader, 2048)
	if err != nil {
		t.Fatal(err)
	}
	certDER, keyPEM, err := kerberos.SelfSignedCertificate(key, `LAB\SQL01`, "lab.local")
	if err != nil {
		t.Fatal(err)
	}
	dir := t.TempDir()
	certPath := filepath.Join(dir, "client.pem")
	keyPath := filepath.Join(dir, "client.key")
	ccachePath := filepath.Join(dir, "tgt.ccache")
	if err := os.WriteFile(certPath, pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: certDER}), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(keyPath, keyPEM, 0o600); err != nil {
		t.Fatal(err)
	}
	pkinitGetTGT = func(opts kerberos.PKINITOptions) (string, error) {
		if strings.TrimSpace(opts.OutCCache) != "" {
			if err := os.WriteFile(opts.OutCCache, []byte("CCACHE"), 0o600); err != nil {
				return "", err
			}
		}
		return "aabbccddeeff0011", nil
	}
	calls := 0
	saveVaultSecrets = func(w *corews.Workspace, entries map[string][]byte, _ io.Writer) (string, error) {
		calls++
		payload := struct {
			Version int               `json:"version"`
			Secrets map[string][]byte `json:"secrets"`
		}{Version: 1, Secrets: entries}
		raw, err := json.Marshal(payload)
		if err != nil {
			return "", err
		}
		path := filepath.Join(w.Path(), "vault.bin")
		if err := vault.WriteFile(path, raw, "test-passphrase"); err != nil {
			return "", err
		}
		return path, nil
	}
	code, out, errOut := run(t, "shadowcred", "auth",
		"--target", "CN=SQL01,DC=lab,DC=local",
		"--cert", certPath, "--key", keyPath, "--ccache", ccachePath,
		"-w", ws.Path(), "--authorized", "--save-secrets",
		"--dc", "127.0.0.1", "-u", "alice", "-p", "pw", "-d", "LAB")
	if code != cli.ExitOK {
		t.Fatalf("shadowcred auth exit=%d out=%q err=%q", code, out, errOut)
	}
	if calls != 1 {
		t.Fatalf("vault save/passphrase invocation count = %d, want 1", calls)
	}
	if !strings.Contains(out, "nt_hash: aabbccddeeff0011") {
		t.Fatalf("unexpected stdout: %q", out)
	}
	vaultPath := filepath.Join(ws.Path(), "vault.bin")
	stored, err := cli.LoadVaultSecrets(vaultPath, "test-passphrase")
	if err != nil {
		t.Fatalf("LoadVaultSecrets: %v", err)
	}
	if string(stored["adops/shadowcred.nt_hash"]) != "aabbccddeeff0011\n" {
		t.Fatalf("stored nt_hash = %q", stored["adops/shadowcred.nt_hash"])
	}
	if string(stored["adops/shadowcred.ccache"]) != "CCACHE" {
		t.Fatalf("stored ccache = %q", stored["adops/shadowcred.ccache"])
	}
	// Vault path must appear once in final audit artifacts alongside the ccache.
	w, err := corews.Open(ws.Path())
	if err != nil {
		t.Fatal(err)
	}
	audit, err := w.AuditEntries()
	if err != nil || len(audit) < 2 {
		t.Fatalf("audit entries=%d err=%v", len(audit), err)
	}
	final := audit[len(audit)-1]
	vaultCount, ccacheCount := 0, 0
	for _, artifact := range final.Artifacts {
		if artifact == vaultPath {
			vaultCount++
		}
		if artifact == ccachePath {
			ccacheCount++
		}
	}
	if vaultCount != 1 || ccacheCount != 1 {
		t.Fatalf("final artifacts = %v, want vault once and ccache once", final.Artifacts)
	}
	// Without a ccache only the nt_hash entry is collected.
	entries, err := shadowCredAuthSecretEntries("deadbeef", "")
	if err != nil || len(entries) != 1 || string(entries["adops/shadowcred.nt_hash"]) != "deadbeef\n" {
		t.Fatalf("nt_hash-only entries = %+v err=%v", entries, err)
	}
}
