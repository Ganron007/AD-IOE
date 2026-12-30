package kerberos

import (
	"crypto/rand"
	"crypto/rsa"
	"encoding/pem"
	"os"
	"path/filepath"
	"strings"
	"testing"

	mkerberos "github.com/TheManticoreProject/Manticore/network/kerberos/v5"
)

func TestConfigurePKINITTrustRequiresExplicitPolicy(t *testing.T) {
	kc := mkerberos.NewClient("alice", "LAB.LOCAL", "dc.lab.local")
	if err := configurePKINITTrust(kc, PKINITOptions{}); err == nil || !strings.Contains(err.Error(), "requires") {
		t.Fatalf("missing trust policy error = %v", err)
	}
}

func TestConfigurePKINITTrustInsecureAndConflict(t *testing.T) {
	kc := mkerberos.NewClient("alice", "LAB.LOCAL", "dc.lab.local")
	if err := configurePKINITTrust(kc, PKINITOptions{InsecureSkipKDCVerification: true}); err != nil {
		t.Fatalf("explicit insecure policy: %v", err)
	}
	kc = mkerberos.NewClient("alice", "LAB.LOCAL", "dc.lab.local")
	if err := configurePKINITTrust(kc, PKINITOptions{InsecureSkipKDCVerification: true, KDCAnchorPaths: []string{"ca.pem"}}); err == nil {
		t.Fatal("insecure policy combined with a trust anchor must be rejected")
	}
}

func TestConfigurePKINITTrustAnchorAndPin(t *testing.T) {
	key, err := rsa.GenerateKey(rand.Reader, 2048)
	if err != nil {
		t.Fatal(err)
	}
	certDER, _, err := SelfSignedCertificate(key, "kdc", "lab.local")
	if err != nil {
		t.Fatal(err)
	}
	path := filepath.Join(t.TempDir(), "kdc.pem")
	data := pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: certDER})
	if err := os.WriteFile(path, data, 0o600); err != nil {
		t.Fatal(err)
	}
	for _, opts := range []PKINITOptions{{KDCCertPath: path}, {KDCAnchorPaths: []string{path}}} {
		kc := mkerberos.NewClient("alice", "LAB.LOCAL", "dc.lab.local")
		if err := configurePKINITTrust(kc, opts); err != nil {
			t.Fatalf("trust policy %+v: %v", opts, err)
		}
	}
}
