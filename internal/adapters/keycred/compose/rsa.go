package compose

import (
	"crypto/rand"
	"crypto/rsa"
	"fmt"

	"github.com/TheManticoreProject/Manticore/windows/cng/bcrypt/keys"
)

// NewCNGRSAKey generates an RSA key and returns both the private key and the
// CNG BCRYPT_RSA_PUBLIC_KEY blob ("RSA1") used inside a KeyCredentialLink entry
// and accepted by ComposeForComputer.
func NewCNGRSAKey(bits int) (*rsa.PrivateKey, []byte, error) {
	if bits == 0 {
		bits = 2048
	}
	if bits < 2048 {
		return nil, nil, fmt.Errorf("keycred: RSA key must be at least 2048 bits")
	}
	key, err := rsa.GenerateKey(rand.Reader, bits)
	if err != nil {
		return nil, nil, fmt.Errorf("keycred: generate RSA key: %w", err)
	}
	blob, err := keys.NewBCRYPT_RSA_PUBLIC_KEY(&key.PublicKey).Marshal()
	if err != nil {
		return nil, nil, fmt.Errorf("keycred: marshal CNG RSA public blob: %w", err)
	}
	return key, blob, nil
}
