package vault

import (
	"bytes"
	"errors"
	"os"
	"path/filepath"
	"testing"
)

func TestEncryptDecryptRoundTrip(t *testing.T) {
	plaintext := []byte("secret material: NT hash 0123456789abcdef0123456789abcdef")
	env, err := Encrypt(plaintext, "correct horse battery staple")
	if err != nil {
		t.Fatalf("Encrypt: %v", err)
	}
	if bytes.Contains(env, []byte("secret material")) {
		t.Fatal("envelope must not contain plaintext")
	}
	got, err := Decrypt(env, "correct horse battery staple")
	if err != nil {
		t.Fatalf("Decrypt: %v", err)
	}
	if !bytes.Equal(got, plaintext) {
		t.Fatalf("roundtrip mismatch: %q", got)
	}
}

func TestEncryptUsesFreshSaltAndNonce(t *testing.T) {
	a, err := Encrypt([]byte("x"), "pass")
	if err != nil {
		t.Fatal(err)
	}
	b, err := Encrypt([]byte("x"), "pass")
	if err != nil {
		t.Fatal(err)
	}
	if bytes.Equal(a, b) {
		t.Fatal("two encryptions of the same plaintext must differ")
	}
}

func TestDecryptWrongPassphrase(t *testing.T) {
	env, err := Encrypt([]byte("hello"), "right")
	if err != nil {
		t.Fatal(err)
	}
	if _, err := Decrypt(env, "wrong"); !errors.Is(err, ErrDecrypt) {
		t.Fatalf("expected ErrDecrypt, got %v", err)
	}
}

func TestDecryptTamperedCiphertext(t *testing.T) {
	env, err := Encrypt([]byte("hello world"), "pass")
	if err != nil {
		t.Fatal(err)
	}
	env[len(env)-1] ^= 0x01
	if _, err := Decrypt(env, "pass"); !errors.Is(err, ErrDecrypt) {
		t.Fatalf("expected ErrDecrypt for tampered ciphertext, got %v", err)
	}
	// Tampering with the magic/salt must be rejected as invalid or undecryptable.
	env2, err := Encrypt([]byte("hello world"), "pass")
	if err != nil {
		t.Fatal(err)
	}
	env2[len(envelopeMagic)] ^= 0x01
	if _, err := Decrypt(env2, "pass"); !errors.Is(err, ErrDecrypt) {
		t.Fatalf("expected ErrDecrypt for tampered salt, got %v", err)
	}
}

func TestDecryptInvalidEnvelopes(t *testing.T) {
	if _, err := Decrypt(nil, "pass"); !errors.Is(err, ErrInvalidEnvelope) {
		t.Fatalf("empty input: %v", err)
	}
	if _, err := Decrypt([]byte("not a vault"), "pass"); !errors.Is(err, ErrInvalidEnvelope) {
		t.Fatalf("bad magic: %v", err)
	}
	if _, err := Decrypt(make([]byte, 100), "pass"); !errors.Is(err, ErrInvalidEnvelope) {
		t.Fatalf("zeroes: %v", err)
	}
}

func TestEmptyPassphrase(t *testing.T) {
	if _, err := Encrypt([]byte("x"), ""); !errors.Is(err, ErrEmptyPassphrase) {
		t.Fatalf("Encrypt empty passphrase: %v", err)
	}
	env, err := Encrypt([]byte("x"), "pass")
	if err != nil {
		t.Fatal(err)
	}
	if _, err := Decrypt(env, ""); !errors.Is(err, ErrEmptyPassphrase) {
		t.Fatalf("Decrypt empty passphrase: %v", err)
	}
}

func TestFileRoundTrip(t *testing.T) {
	dir := t.TempDir()
	path := filepath.Join(dir, "vault.bin")
	want := []byte("cached tickets")
	if err := WriteFile(path, want, "pass"); err != nil {
		t.Fatalf("WriteFile: %v", err)
	}
	info, err := os.Stat(path)
	if err != nil {
		t.Fatal(err)
	}
	if info.Size() == 0 {
		t.Fatal("vault file is empty")
	}
	got, err := ReadFile(path, "pass")
	if err != nil {
		t.Fatalf("ReadFile: %v", err)
	}
	if !bytes.Equal(got, want) {
		t.Fatalf("roundtrip mismatch: %q", got)
	}
	if _, err := ReadFile(path, "wrong"); !errors.Is(err, ErrDecrypt) {
		t.Fatalf("expected ErrDecrypt, got %v", err)
	}
}
