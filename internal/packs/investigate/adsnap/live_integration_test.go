package adsnap

import (
	"os"
	"testing"
	"time"

	directory "github.com/Ganron007/AD-IOE/internal/adapters/directory/read"
	corews "github.com/Ganron007/AD-IOE/internal/core/workspace"
)

// TestLiveADIntegration is env-gated; it runs only against an authorized lab DC.
// Required env: ADIOE_INTEGRATION_DC, ADIOE_INTEGRATION_DOMAIN, ADIOE_INTEGRATION_USER,
// ADIOE_INTEGRATION_PASS (optional: ADIOE_INTEGRATION_HASHES).
func TestLiveADIntegration(t *testing.T) {
	dc := os.Getenv("ADIOE_INTEGRATION_DC")
	if dc == "" {
		t.Skip("ADIOE_INTEGRATION_DC not set; skipping live AD integration test")
	}
	client, err := directory.Connect(directory.ConnectOptions{
		Host: dc, Domain: os.Getenv("ADIOE_INTEGRATION_DOMAIN"), User: os.Getenv("ADIOE_INTEGRATION_USER"),
		Password: os.Getenv("ADIOE_INTEGRATION_PASS"), Hashes: os.Getenv("ADIOE_INTEGRATION_HASHES"),
	})
	if err != nil {
		t.Fatalf("directory.Connect: %v", err)
	}
	defer client.Close()
	entities, err := client.Snapshot(directory.SnapshotOptions{ArtifactID: "live-test"})
	if err != nil {
		t.Fatalf("Snapshot: %v", err)
	}
	if len(entities) == 0 {
		t.Fatal("live snapshot returned no entities")
	}
	// Save into a temp workspace and verify it.
	wsDir := t.TempDir() + "/live.adioe"
	w, err := corews.Init(wsDir, corews.InitOptions{Name: "live", Scope: corews.Scope{Hosts: []string{dc}}})
	if err != nil {
		t.Fatalf("workspace init: %v", err)
	}
	if _, err := SaveSnapshot(w, "snap-live", "ldap_snapshot", dc, entities, time.Now().UTC()); err != nil {
		t.Fatalf("SaveSnapshot: %v", err)
	}
	res, err := w.Verify()
	if err != nil || !res.OK {
		t.Fatalf("workspace verify: err=%v res=%+v", err, res)
	}
	if _, err := client.CertificateTemplates("live-test"); err != nil {
		t.Logf("CertificateTemplates (optional): %v", err)
	}
}
