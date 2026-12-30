package cli

import (
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"strings"

	"github.com/Ganron007/AD-IOE/internal/core/vault"
	corews "github.com/Ganron007/AD-IOE/internal/core/workspace"
)

type vaultPayload struct {
	Version int               `json:"version"`
	Secrets map[string][]byte `json:"secrets"`
}

// SaveVaultSecrets merges entries into <workspace>/vault.bin. The passphrase
// is read from an interactive terminal with x/term.ReadPassword via
// ReadHiddenPassword and is never logged or stored.
func SaveVaultSecrets(w *corews.Workspace, entries map[string][]byte, stderr io.Writer) (string, error) {
	if w == nil {
		return "", fmt.Errorf("vault: workspace is required for --save-secrets")
	}
	return SaveVaultSecretsDir(w.Path(), entries, stderr)
}

// SaveVaultSecretsDir merges entries into dir/vault.bin using an interactive
// hidden passphrase prompt.
func SaveVaultSecretsDir(dir string, entries map[string][]byte, stderr io.Writer) (string, error) {
	if strings.TrimSpace(dir) == "" {
		return "", fmt.Errorf("vault: workspace directory is required for --save-secrets")
	}
	if len(entries) == 0 {
		return "", fmt.Errorf("vault: no secret entries to save")
	}
	passphrase, err := ReadHiddenPassword("Vault passphrase: ", stderr)
	if err != nil {
		return "", err
	}
	if passphrase == "" {
		return "", vault.ErrEmptyPassphrase
	}
	path := filepath.Join(dir, "vault.bin")
	payload := vaultPayload{Version: 1, Secrets: map[string][]byte{}}
	if existing, err := os.ReadFile(path); err == nil {
		plain, derr := vault.Decrypt(existing, passphrase)
		if derr != nil {
			return "", derr
		}
		if len(plain) > 0 {
			if jerr := json.Unmarshal(plain, &payload); jerr != nil {
				return "", fmt.Errorf("vault: decode existing payload: %w", jerr)
			}
			if payload.Secrets == nil {
				payload.Secrets = map[string][]byte{}
			}
			payload.Version = 1
		}
	} else if !errors.Is(err, os.ErrNotExist) {
		return "", fmt.Errorf("vault: read existing vault: %w", err)
	}
	for key, value := range entries {
		if key == "" {
			return "", fmt.Errorf("vault: entry key is required")
		}
		payload.Secrets[key] = append([]byte(nil), value...)
	}
	encoded, err := json.Marshal(payload)
	if err != nil {
		return "", fmt.Errorf("vault: encode payload: %w", err)
	}
	if err := vault.WriteFile(path, encoded, passphrase); err != nil {
		return "", err
	}
	return path, nil
}

// LoadVaultSecrets decrypts vault.bin at path and returns its secret entries.
func LoadVaultSecrets(path, passphrase string) (map[string][]byte, error) {
	plain, err := vault.ReadFile(path, passphrase)
	if err != nil {
		return nil, err
	}
	var payload vaultPayload
	if err := json.Unmarshal(plain, &payload); err != nil {
		return nil, fmt.Errorf("vault: decode payload: %w", err)
	}
	if payload.Secrets == nil {
		payload.Secrets = map[string][]byte{}
	}
	return payload.Secrets, nil
}
