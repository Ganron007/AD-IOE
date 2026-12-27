package kerberos

import (
	"crypto/rand"
	"crypto/rsa"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/asn1"
	"encoding/pem"
	"fmt"
	"math/big"
	"os"
	"strings"
	"time"

	"github.com/Ganron007/AD-IOE/internal/core/fsutil"
	"software.sslmate.com/src/go-pkcs12"
)

// SelfSignedCertificate creates a client-auth certificate with a Microsoft UPN
// subject alternative name and returns the DER certificate plus a PEM-encoded
// PKCS#1 private key. This is the certificate/key pair used by the
// shadow-credential PKINIT workflow.
func SelfSignedCertificate(priv *rsa.PrivateKey, username, realm string) ([]byte, []byte, error) {
	if priv == nil {
		return nil, nil, fmt.Errorf("kerberos: private key is required")
	}
	username = strings.TrimSpace(username)
	realm = strings.ToUpper(strings.TrimSpace(realm))
	if username == "" || realm == "" {
		return nil, nil, fmt.Errorf("kerberos: username and realm are required")
	}
	// Keep DOMAIN\user form out of the UPN; the realm supplies the domain.
	if i := strings.LastIndex(username, "\\"); i >= 0 {
		username = username[i+1:]
	}
	upn := username + "@" + realm
	now := time.Now().UTC()
	tmpl := &x509.Certificate{
		SerialNumber:          big.NewInt(1),
		Subject:               pkix.Name{CommonName: username},
		NotBefore:             now.Add(-time.Hour),
		NotAfter:              now.AddDate(1, 0, 0),
		KeyUsage:              x509.KeyUsageDigitalSignature,
		ExtKeyUsage:           []x509.ExtKeyUsage{x509.ExtKeyUsageClientAuth},
		BasicConstraintsValid: true,
		ExtraExtensions: []pkix.Extension{{
			Id:    asn1.ObjectIdentifier{1, 3, 6, 1, 4, 1, 311, 20, 2, 2}, // UPN OtherName
			Value: upnOtherNameSAN(upn),
		}},
	}
	der, err := x509.CreateCertificate(rand.Reader, tmpl, tmpl, &priv.PublicKey, priv)
	if err != nil {
		return nil, nil, fmt.Errorf("kerberos: create self-signed certificate: %w", err)
	}
	keyPEM := pem.EncodeToMemory(&pem.Block{Type: "RSA PRIVATE KEY", Bytes: x509.MarshalPKCS1PrivateKey(priv)})
	return der, keyPEM, nil
}

// LoadPFX decodes a PKCS#12/PFX file into a DER certificate and RSA private
// key. The password is used only in memory and never logged.
func LoadPFX(path, password string) ([]byte, *rsa.PrivateKey, error) {
	data, err := os.ReadFile(path)
	if err != nil {
		return nil, nil, fmt.Errorf("kerberos: read PFX: %w", err)
	}
	priv, cert, _, err := pkcs12.DecodeChain(data, password)
	if err != nil {
		return nil, nil, fmt.Errorf("kerberos: decode PFX: %w", err)
	}
	key, ok := priv.(*rsa.PrivateKey)
	if !ok {
		return nil, nil, fmt.Errorf("kerberos: PFX private key is not RSA")
	}
	return cert.Raw, key, nil
}

// WriteCertificateFiles writes certDER as PEM and keyPEM to the requested paths.
// Both files are created with 0600 permissions because the key is secret.
func WriteCertificateFiles(certPath, keyPath string, certDER, keyPEM []byte) error {
	if strings.TrimSpace(certPath) == "" || strings.TrimSpace(keyPath) == "" {
		return fmt.Errorf("kerberos: certificate and key output paths are required")
	}
	certOut := pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: certDER})
	if err := fsutil.WriteFileAtomic0600(certPath, certOut); err != nil {
		return fmt.Errorf("kerberos: write certificate: %w", err)
	}
	if err := fsutil.WriteFileAtomic0600(keyPath, keyPEM); err != nil {
		return fmt.Errorf("kerberos: write private key: %w", err)
	}
	return nil
}

// upnOtherNameSAN builds the DER value of a subjectAltName extension containing
// one UPN OtherName (OID 1.3.6.1.4.1.311.20.2.2).
func upnOtherNameSAN(upn string) []byte {
	oid, _ := asn1.Marshal(asn1.ObjectIdentifier{1, 3, 6, 1, 4, 1, 311, 20, 2, 2})
	utf8, _ := asn1.Marshal(upn)
	explicit := derWrap(0xa0, utf8)
	otherName := derWrap(0x30, append(oid, explicit...))
	return derWrap(0x30, otherName)
}

func derWrap(tag byte, value []byte) []byte {
	out := []byte{tag}
	n := len(value)
	if n < 128 {
		out = append(out, byte(n))
	} else if n < 256 {
		out = append(out, 0x81, byte(n))
	} else {
		out = append(out, 0x82, byte(n>>8), byte(n))
	}
	return append(out, value...)
}
