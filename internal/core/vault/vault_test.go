package vault

import (
	"bytes"
	"crypto/aes"
	"crypto/cipher"
	"errors"
	"os"
	"path/filepath"
	"testing"

	"golang.org/x/crypto/argon2"
)

func buildV1Envelope(t *testing.T, plaintext []byte, passphrase string, salt, nonce []byte) []byte {
	t.Helper()
	key := argon2.IDKey([]byte(passphrase), salt, defaultTime, defaultMemKiB, defaultThread, keySize)
	defer clear(key)
	block, err := aes.NewCipher(key)
	if err != nil {
		t.Fatal(err)
	}
	gcm, err := cipher.NewGCM(block)
	if err != nil {
		t.Fatal(err)
	}
	aad := append([]byte(envelopeMagicV1), salt...)
	ct := gcm.Seal(nil, nonce, plaintext, aad)
	out := append([]byte(envelopeMagicV1), salt...)
	out = append(out, nonce...)
	return append(out, ct...)
}

func TestEncryptDecryptRoundTrip(t *testing.T) {
	plaintext := []byte("secret material: NT hash 0123456789abcdef0123456789abcdef")
	env, err := Encrypt(plaintext, "correct horse battery staple")
	if err != nil {
		t.Fatalf("Encrypt: %v", err)
	}
	if !bytes.HasPrefix(env, []byte(envelopeMagicV2)) {
		t.Fatalf("envelope magic = %q, want %q", env[:len(envelopeMagicV2)], envelopeMagicV2)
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

func TestEncryptWithCustomParams(t *testing.T) {
	plaintext := []byte("custom kdf params")
	params := Params{Time: 2, MemoryKiB: 1024, Threads: 1}
	env, err := EncryptWithParams(plaintext, "pass", params)
	if err != nil {
		t.Fatalf("EncryptWithParams: %v", err)
	}
	rest := env[len(envelopeMagicV2):]
	gotParams := decodeParams(rest[saltSize : saltSize+kdfHeaderSize])
	if gotParams != params {
		t.Fatalf("stored params=%+v want %+v", gotParams, params)
	}
	got, err := Decrypt(env, "pass")
	if err != nil || !bytes.Equal(got, plaintext) {
		t.Fatalf("decrypt custom params got=%q err=%v", got, err)
	}
	// KDF parameters are authenticated; tampering must fail decryption.
	tampered := append([]byte(nil), env...)
	tampered[len(envelopeMagicV2)+saltSize] ^= 0x01
	if _, err := Decrypt(tampered, "pass"); !errors.Is(err, ErrDecrypt) {
		t.Fatalf("tampered KDF params: got %v, want ErrDecrypt", err)
	}
}

func TestEncryptRejectsInvalidParams(t *testing.T) {
	for _, p := range []Params{
		{Time: 0, MemoryKiB: 1024, Threads: 1},
		{Time: 1, MemoryKiB: 0, Threads: 1},
		{Time: 1, MemoryKiB: 1024, Threads: 0},
		{Time: 1, MemoryKiB: 8, Threads: 4},
		{Time: 1, MemoryKiB: maxMemoryKiB + 1, Threads: 1},
	} {
		if _, err := EncryptWithParams([]byte("x"), "pass", p); !errors.Is(err, ErrInvalidParams) {
			t.Errorf("params %+v: err=%v want ErrInvalidParams", p, err)
		}
	}
}

func TestDecryptV1Compatibility(t *testing.T) {
	salt := bytes.Repeat([]byte{0x11}, saltSize)
	nonce := bytes.Repeat([]byte{0x22}, nonceSize)
	plaintext := []byte("legacy ADIOEV1 vault content")
	env := buildV1Envelope(t, plaintext, "legacy-pass", salt, nonce)
	if !bytes.HasPrefix(env, []byte(envelopeMagicV1)) {
		t.Fatalf("fixture magic=%q", env[:len(envelopeMagicV1)])
	}
	got, err := Decrypt(env, "legacy-pass")
	if err != nil {
		t.Fatalf("Decrypt v1: %v", err)
	}
	if !bytes.Equal(got, plaintext) {
		t.Fatalf("v1 plaintext mismatch: %q", got)
	}
	env[len(env)-1] ^= 0x01
	if _, err := Decrypt(env, "legacy-pass"); !errors.Is(err, ErrDecrypt) {
		t.Fatalf("tampered v1: got %v, want ErrDecrypt", err)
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
	env2[len(envelopeMagicV2)] ^= 0x01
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
	// A v2 envelope with hostile huge KDF memory must be rejected before KDF.
	bad := make([]byte, minEnvelopeV2)
	copy(bad, envelopeMagicV2)
	encodeParams(bad[len(envelopeMagicV2)+saltSize:], Params{Time: 1, MemoryKiB: maxMemoryKiB + 1, Threads: 1})
	if _, err := Decrypt(bad, "pass"); !errors.Is(err, ErrInvalidEnvelope) {
		t.Fatalf("hostile KDF params: %v", err)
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
	entries, err := os.ReadDir(dir)
	if err != nil {
		t.Fatal(err)
	}
	for _, entry := range entries {
		if entry.Name() != "vault.bin" {
			t.Fatalf("unexpected leftover temp file %q", entry.Name())
		}
	}
}
