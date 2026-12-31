package adcsops

import (
	"encoding/json"
	"io"
	"os"
	"path/filepath"
	"reflect"
	"sort"
	"testing"

	"github.com/Ganron007/AD-IOE/internal/cli"
	"github.com/Ganron007/AD-IOE/internal/core/vault"
	corews "github.com/Ganron007/AD-IOE/internal/core/workspace"
)

func TestADCSVaultSecretBatchesPromptAndStoreAllKeysOnce(t *testing.T) {
	oldSave := saveVaultSecrets
	t.Cleanup(func() { saveVaultSecrets = oldSave })
	ws, err := corews.Init(filepath.Join(t.TempDir(), "eng.adioe"), corews.InitOptions{Name: "eng"})
	if err != nil {
		t.Fatal(err)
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
	dir := t.TempDir()
	certPath := filepath.Join(dir, "cert.pem")
	keyPath := filepath.Join(dir, "key.pem")
	ccachePath := filepath.Join(dir, "tgt.ccache")
	for path, data := range map[string]string{
		certPath: "CERT", keyPath: "KEY", ccachePath: "CCACHE",
	} {
		if err := os.WriteFile(path, []byte(data), 0o600); err != nil {
			t.Fatal(err)
		}
	}
	cases := []struct {
		name string
		run  func() (map[string][]byte, error)
		keys []string
	}{
		{
			name: "request",
			run:  func() (map[string][]byte, error) { return requestSecretEntries(certPath, keyPath) },
			keys: []string{"adcsops/request.cert", "adcsops/request.key"},
		},
		{
			name: "pkinit",
			run:  func() (map[string][]byte, error) { return pkinitSecretEntries("aabbcc", ccachePath) },
			keys: []string{"adcsops/pkinit.ccache", "adcsops/pkinit.nt_hash"},
		},
		{
			name: "chain",
			run: func() (map[string][]byte, error) {
				return chainSecretEntries(certPath, keyPath, "ddeeff", ccachePath)
			},
			keys: []string{
				"adcsops/chain.ccache", "adcsops/chain.cert", "adcsops/chain.key", "adcsops/chain.nt_hash",
			},
		},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			calls = 0
			entries, err := tc.run()
			if err != nil {
				t.Fatalf("collect entries: %v", err)
			}
			artifacts, err := saveADCSVaultSecrets(ws, entries, io.Discard)
			if err != nil {
				t.Fatalf("saveADCSVaultSecrets: %v", err)
			}
			if calls != 1 {
				t.Fatalf("vault save/passphrase invocation count = %d, want 1", calls)
			}
			if len(artifacts) != 1 || artifacts[0] != filepath.Join(ws.Path(), "vault.bin") {
				t.Fatalf("vault artifacts = %+v, want single vault.bin", artifacts)
			}
			stored, err := cli.LoadVaultSecrets(artifacts[0], "test-passphrase")
			if err != nil {
				t.Fatalf("LoadVaultSecrets: %v", err)
			}
			gotKeys := make([]string, 0, len(stored))
			for key := range stored {
				gotKeys = append(gotKeys, key)
			}
			sort.Strings(gotKeys)
			wantKeys := append([]string(nil), tc.keys...)
			sort.Strings(wantKeys)
			if !reflect.DeepEqual(gotKeys, wantKeys) {
				t.Fatalf("vault keys = %v, want %v", gotKeys, wantKeys)
			}
		})
	}
}
