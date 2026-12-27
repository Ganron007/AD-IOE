// Package vault implements authenticated encryption for optional secret
// storage (vault.bin). Secrets are never persisted by default; callers opt in
// and supply a passphrase, from which a key is derived with Argon2id and used
// with AES-256-GCM.
package vault

import (
	"crypto/aes"
	"crypto/cipher"
	"crypto/rand"
	"errors"
	"fmt"
	"os"

	"golang.org/x/crypto/argon2"
)

const (
	envelopeMagic   = "ADIOEV1\n"
	saltSize        = 16
	nonceSize       = 12
	keySize         = 32
	argonTime       = uint32(1)
	argonMemoryKiB  = uint32(64 * 1024) // 64 MiB
	argonThreads    = uint8(4)
	minEnvelopeSize = len(envelopeMagic) + saltSize + nonceSize + 16
)

var (
	// ErrInvalidEnvelope is returned when input is not a vault envelope.
	ErrInvalidEnvelope = errors.New("vault: invalid envelope")
	// ErrEmptyPassphrase is returned when an empty passphrase is supplied.
	ErrEmptyPassphrase = errors.New("vault: passphrase must not be empty")
	// ErrDecrypt is returned when authentication fails (wrong passphrase or
	// modified ciphertext).
	ErrDecrypt = errors.New("vault: decryption failed (wrong passphrase or tampered data)")
)

// Encrypt derives a key from passphrase with Argon2id and returns an envelope:
//
//	magic "ADIOEV1\n" || salt(16) || nonce(12) || AES-256-GCM ciphertext
//
// The magic and salt are authenticated as additional data.
func Encrypt(plaintext []byte, passphrase string) ([]byte, error) {
	if passphrase == "" {
		return nil, ErrEmptyPassphrase
	}
	salt := make([]byte, saltSize)
	if _, err := rand.Read(salt); err != nil {
		return nil, fmt.Errorf("vault: generate salt: %w", err)
	}
	nonce := make([]byte, nonceSize)
	if _, err := rand.Read(nonce); err != nil {
		return nil, fmt.Errorf("vault: generate nonce: %w", err)
	}
	key := argon2.IDKey([]byte(passphrase), salt, argonTime, argonMemoryKiB, argonThreads, keySize)
	block, err := aes.NewCipher(key)
	if err != nil {
		return nil, fmt.Errorf("vault: cipher: %w", err)
	}
	gcm, err := cipher.NewGCM(block)
	if err != nil {
		return nil, fmt.Errorf("vault: gcm: %w", err)
	}
	aad := make([]byte, 0, len(envelopeMagic)+saltSize)
	aad = append(aad, envelopeMagic...)
	aad = append(aad, salt...)
	ciphertext := gcm.Seal(nil, nonce, plaintext, aad)

	out := make([]byte, 0, len(envelopeMagic)+saltSize+nonceSize+len(ciphertext))
	out = append(out, envelopeMagic...)
	out = append(out, salt...)
	out = append(out, nonce...)
	out = append(out, ciphertext...)
	return out, nil
}

// Decrypt authenticates and decrypts a vault envelope produced by Encrypt.
func Decrypt(data []byte, passphrase string) ([]byte, error) {
	if passphrase == "" {
		return nil, ErrEmptyPassphrase
	}
	if len(data) < minEnvelopeSize || string(data[:len(envelopeMagic)]) != envelopeMagic {
		return nil, ErrInvalidEnvelope
	}
	rest := data[len(envelopeMagic):]
	salt := rest[:saltSize]
	nonce := rest[saltSize : saltSize+nonceSize]
	ciphertext := rest[saltSize+nonceSize:]

	key := argon2.IDKey([]byte(passphrase), salt, argonTime, argonMemoryKiB, argonThreads, keySize)
	block, err := aes.NewCipher(key)
	if err != nil {
		return nil, fmt.Errorf("vault: cipher: %w", err)
	}
	gcm, err := cipher.NewGCM(block)
	if err != nil {
		return nil, fmt.Errorf("vault: gcm: %w", err)
	}
	aad := make([]byte, 0, len(envelopeMagic)+saltSize)
	aad = append(aad, envelopeMagic...)
	aad = append(aad, salt...)
	plaintext, err := gcm.Open(nil, nonce, ciphertext, aad)
	if err != nil {
		return nil, ErrDecrypt
	}
	return plaintext, nil
}

// WriteFile encrypts plaintext and writes the envelope to path with mode 0600.
func WriteFile(path string, plaintext []byte, passphrase string) error {
	data, err := Encrypt(plaintext, passphrase)
	if err != nil {
		return err
	}
	if err := os.WriteFile(path, data, 0o600); err != nil {
		return fmt.Errorf("vault: write %s: %w", path, err)
	}
	if err := os.Chmod(path, 0o600); err != nil {
		return fmt.Errorf("vault: chmod %s: %w", path, err)
	}
	return nil
}

// ReadFile reads a vault envelope from path and decrypts it.
func ReadFile(path string, passphrase string) ([]byte, error) {
	data, err := os.ReadFile(path)
	if err != nil {
		return nil, fmt.Errorf("vault: read %s: %w", path, err)
	}
	return Decrypt(data, passphrase)
}
