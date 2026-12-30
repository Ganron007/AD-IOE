package cli

import (
	"errors"
	"io"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/Ganron007/AD-IOE/internal/core/vault"
)

func TestSaveVaultSecretsDirPromptAndMerge(t *testing.T) {
	oldTerminal, oldRead, oldOutput := authIsTerminal, authReadPassword, authPromptOutput
	t.Cleanup(func() {
		authIsTerminal, authReadPassword, authPromptOutput = oldTerminal, oldRead, oldOutput
	})
	authIsTerminal = func() bool { return true }
	authReadPassword = func() ([]byte, error) { return []byte("vault-pass"), nil }
	authPromptOutput = io.Discard

	dir := t.TempDir()
	path, err := SaveVaultSecretsDir(dir, map[string][]byte{"one": []byte("alpha")}, io.Discard)
	if err != nil {
		t.Fatalf("SaveVaultSecretsDir: %v", err)
	}
	if path != filepath.Join(dir, "vault.bin") {
		t.Fatalf("vault path = %q", path)
	}
	raw, err := os.ReadFile(path)
	if err != nil || !strings.HasPrefix(string(raw), "ADIOEV2\n") {
		t.Fatalf("vault file prefix/err = %q/%v", string(raw), err)
	}
	if _, err := SaveVaultSecretsDir(dir, map[string][]byte{"two": []byte("beta")}, io.Discard); err != nil {
		t.Fatalf("SaveVaultSecretsDir merge: %v", err)
	}
	entries, err := LoadVaultSecrets(path, "vault-pass")
	if err != nil {
		t.Fatalf("LoadVaultSecrets: %v", err)
	}
	if string(entries["one"]) != "alpha" || string(entries["two"]) != "beta" {
		t.Fatalf("vault entries = %+v", entries)
	}
	if _, err := LoadVaultSecrets(path, "wrong"); !errors.Is(err, vault.ErrDecrypt) {
		t.Fatalf("wrong passphrase error = %v, want ErrDecrypt", err)
	}
}
