package compose

import (
	"crypto/rand"
	"crypto/rsa"
	"crypto/x509"
	"fmt"

	"github.com/TheManticoreProject/Manticore/windows/keycredentiallink"
)

// ComposeForComputer builds a DNWithBinary msDS-KeyCredentialLink value for
// obj from a CNG key blob.
func ComposeForComputer(obj string, keyBlob []byte) (string, error) {
	dnb, err := keycredentiallink.ComposeKeyCredentialLinkForComputer(obj, keyBlob)
	if err != nil {
		return "", fmt.Errorf("keycred: compose KeyCredentialLink: %w", err)
	}
	return dnb.String(), nil
}

// NewRSAKeyMaterial generates an RSA key and returns both the private key and
// a PKCS#1 DER encoding suitable for PKINIT certificate/key files. For
// KeyCredentialLink composition use NewCNGRSAKey, which returns the CNG
// public blob expected by ComposeForComputer.
func NewRSAKeyMaterial(bits int) (*rsa.PrivateKey, []byte, error) {
	if bits == 0 {
		bits = 2048
	}
	key, err := rsa.GenerateKey(rand.Reader, bits)
	if err != nil {
		return nil, nil, fmt.Errorf("keycred: generate RSA key: %w", err)
	}
	return key, x509.MarshalPKCS1PrivateKey(key), nil
}
