package kerberos

import (
	"crypto/rand"
	"crypto/rsa"
	"encoding/pem"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func TestBuildClientRejectsConflictingCredentials(t *testing.T) {
	base := ClientOptions{Username: "alice", Realm: "LAB.LOCAL", KDC: "dc01.lab.local"}
	conflicts := []ClientOptions{
		{Password: "pw", NTHashHex: strings.Repeat("a", 32)},
		{Password: "pw", AESKeyHex: strings.Repeat("b", 32)},
		{Password: "pw", KeytabPath: "user.keytab"},
		{Password: "pw", CCachePath: "user.ccache"},
		{CCachePath: "user.ccache", KirbiPath: "user.kirbi"},
	}
	for i, c := range conflicts {
		opts := base
		opts.Password, opts.NTHashHex, opts.AESKeyHex = c.Password, c.NTHashHex, c.AESKeyHex
		opts.KeytabPath, opts.CCachePath, opts.KirbiPath = c.KeytabPath, c.CCachePath, c.KirbiPath
		if _, err := buildClient(opts); err == nil || !strings.Contains(err.Error(), "conflicting credential") {
			t.Errorf("case %d: expected conflicting credential error, got %v", i, err)
		}
	}
	// PKINIT certificate and key must be supplied together.
	pk := base
	pk.PKINITCertPath = "client.pem"
	if _, err := buildClient(pk); err == nil || !strings.Contains(err.Error(), "both a certificate and a private key") {
		t.Fatalf("PKINIT key-pair validation = %v", err)
	}
}

func TestBuildClientKRB5CCNAMEFallback(t *testing.T) {
	t.Setenv("KRB5CCNAME", "")
	if _, err := buildClient(ClientOptions{Username: "alice", Realm: "LAB.LOCAL", KDC: "dc01"}); err == nil {
		t.Fatal("buildClient without credentials or KRB5CCNAME must fail")
	}
	missing := filepath.Join(t.TempDir(), "missing.ccache")
	t.Setenv("KRB5CCNAME", "FILE:"+missing)
	// Username/realm are intentionally omitted: ticket import supplies them.
	_, err := buildClient(ClientOptions{KDC: "dc01"})
	if err == nil || !strings.Contains(err.Error(), "KRB5CCNAME") {
		t.Fatalf("expected KRB5CCNAME fallback attempt, got %v", err)
	}
}

func TestPinnedKDCResolver(t *testing.T) {
	resolve := PinnedKDCResolver("lab.local", "dc01.lab.local", map[string]string{"other.local": "dc02.other.local"})
	if got, err := resolve("LAB.LOCAL"); err != nil || got != "dc01.lab.local" {
		t.Fatalf("home realm = %q, %v", got, err)
	}
	if got, err := resolve("OTHER.LOCAL"); err != nil || got != "dc02.other.local" {
		t.Fatalf("mapped realm = %q, %v", got, err)
	}
	if _, err := resolve("UNKNOWN.LOCAL"); err == nil || !strings.Contains(err.Error(), "no pinned KDC") {
		t.Fatalf("unknown realm should fail closed, got %v", err)
	}
	opts := ClientOptions{Username: "alice", Realm: "LAB.LOCAL", KDC: "dc01.lab.local", Password: "pw", RealmKDCs: map[string]string{"": "dc"}}
	if _, err := buildClient(opts); err == nil || !strings.Contains(err.Error(), "invalid realm KDC") {
		t.Fatalf("invalid realm mapping = %v", err)
	}
	opts = ClientOptions{Username: "alice", Realm: "LAB.LOCAL", KDC: "dc01.lab.local", Password: "pw",
		RealmKDCs: map[string]string{"OTHER.LOCAL": "dc02.other.local"}, KDCResolver: resolve}
	if kc, err := buildClient(opts); err != nil || kc == nil {
		t.Fatalf("realm map/resolver wiring failed: %v", err)
	}
}

func TestBuildClientPKINITTrustWiring(t *testing.T) {
	key, err := rsa.GenerateKey(rand.Reader, 2048)
	if err != nil {
		t.Fatal(err)
	}
	certDER, keyPEM, err := SelfSignedCertificate(key, `LAB\alice`, "lab.local")
	if err != nil {
		t.Fatal(err)
	}
	dir := t.TempDir()
	certPath := filepath.Join(dir, "client.pem")
	keyPath := filepath.Join(dir, "client.key")
	if err := os.WriteFile(certPath, pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: certDER}), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(keyPath, keyPEM, 0o600); err != nil {
		t.Fatal(err)
	}
	base := ClientOptions{Username: "alice", Realm: "LAB.LOCAL", KDC: "dc01.lab.local", PKINITCertPath: certPath, PKINITKeyPath: keyPath}
	if _, err := buildClient(base); err == nil || !strings.Contains(err.Error(), "requires --pkinit-kdc-cert") {
		t.Fatalf("PKINIT without trust policy should fail closed, got %v", err)
	}
	base.PKINITInsecure = true
	if kc, err := buildClient(base); err != nil || kc == nil {
		t.Fatalf("PKINIT with explicit insecure policy failed: %v", err)
	}
	base.PKINITInsecure = false
	base.PKINITKDCCertPath = certPath
	if kc, err := buildClient(base); err != nil || kc == nil {
		t.Fatalf("PKINIT with pinned KDC cert failed: %v", err)
	}
}
