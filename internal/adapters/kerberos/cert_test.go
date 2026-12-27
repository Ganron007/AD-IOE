package kerberos

import (
	"crypto/rand"
	"crypto/rsa"
	"crypto/x509"
	"encoding/asn1"
	"encoding/pem"
	"strings"
	"testing"
)

func TestSelfSignedCertificateUPNAndKey(t *testing.T) {
	key, err := rsa.GenerateKey(rand.Reader, 2048)
	if err != nil {
		t.Fatal(err)
	}
	certDER, keyPEM, err := SelfSignedCertificate(key, `LAB\alice`, "lab.local")
	if err != nil {
		t.Fatalf("SelfSignedCertificate: %v", err)
	}
	cert, err := x509.ParseCertificate(certDER)
	if err != nil {
		t.Fatal(err)
	}
	if cert.Subject.CommonName != "alice" {
		t.Fatalf("CN = %q", cert.Subject.CommonName)
	}
	if err := cert.CheckSignature(cert.SignatureAlgorithm, cert.RawTBSCertificate, cert.Signature); err != nil {
		t.Fatalf("self signature: %v", err)
	}
	upnOID := asn1.ObjectIdentifier{1, 3, 6, 1, 4, 1, 311, 20, 2, 2}
	found := false
	for _, ext := range cert.Extensions {
		if ext.Id.Equal(upnOID) {
			found = true
			if !strings.Contains(string(ext.Value), "alice@LAB.LOCAL") {
				t.Fatalf("UPN SAN missing expected principal: %x", ext.Value)
			}
		}
	}
	if !found {
		t.Fatal("UPN subjectAltName extension missing")
	}
	block, _ := pem.Decode(keyPEM)
	if block == nil || block.Type != "RSA PRIVATE KEY" {
		t.Fatalf("unexpected key PEM: %+v", block)
	}
	parsed, err := x509.ParsePKCS1PrivateKey(block.Bytes)
	if err != nil {
		t.Fatal(err)
	}
	if parsed.N.Cmp(key.N) != 0 || parsed.E != key.E {
		t.Fatal("PEM private key does not match input key")
	}
}
