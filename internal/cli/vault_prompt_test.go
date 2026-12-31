package cli

import (
	"io"
	"testing"
)

func TestSaveVaultSecretsDirPromptsOnce(t *testing.T) {
	oldTerminal, oldRead, oldOutput := authIsTerminal, authReadPassword, authPromptOutput
	t.Cleanup(func() {
		authIsTerminal, authReadPassword, authPromptOutput = oldTerminal, oldRead, oldOutput
	})
	prompts := 0
	authIsTerminal = func() bool { return true }
	authReadPassword = func() ([]byte, error) {
		prompts++
		return []byte("vault-pass"), nil
	}
	authPromptOutput = io.Discard
	if _, err := SaveVaultSecretsDir(t.TempDir(), map[string][]byte{
		"one": []byte("alpha"),
		"two": []byte("beta"),
	}, io.Discard); err != nil {
		t.Fatalf("SaveVaultSecretsDir: %v", err)
	}
	if prompts != 1 {
		t.Fatalf("vault passphrase prompts = %d, want 1", prompts)
	}
}
