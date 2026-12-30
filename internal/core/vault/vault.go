// Package vault implements authenticated encryption for optional secret
// storage (vault.bin). Secrets are never persisted by default; callers opt in
// and supply a passphrase, from which a key is derived with Argon2id and used
// with AES-256-GCM.
package vault

import (
	"crypto/aes"
	"crypto/cipher"
	"crypto/rand"
	"encoding/binary"
	"errors"
	"fmt"
	"os"

	"golang.org/x/crypto/argon2"

	"github.com/Ganron007/AD-IOE/internal/core/fsutil"
)

const (
	envelopeMagicV1 = "ADIOEV1\n"
	envelopeMagicV2 = "ADIOEV2\n"
	saltSize        = 16
	nonceSize       = 12
	keySize         = 32
	kdfHeaderSize   = 4 + 4 + 1 // time, memKiB, threads
	minEnvelopeV1   = len(envelopeMagicV1) + saltSize + nonceSize + 16
	minEnvelopeV2   = len(envelopeMagicV2) + saltSize + kdfHeaderSize + nonceSize + 16

	// Bounds accepted for KDF parameters from either callers or vault headers.
	// They keep a malformed or hostile envelope from triggering an unbounded
	// Argon2id allocation before authentication can fail.
	minTime       = uint32(1)
	maxTime       = uint32(100)
	minMemoryKiB  = uint32(8)
	maxMemoryKiB  = uint32(1 << 20) // 1 GiB
	minThreads    = uint8(1)
	maxThreads    = uint8(64)
	defaultTime   = uint32(1)
	defaultMemKiB = uint32(64 * 1024) // 64 MiB
	defaultThread = uint8(4)
)

var (
	// ErrInvalidEnvelope is returned when input is not a vault envelope.
	ErrInvalidEnvelope = errors.New("vault: invalid envelope")
	// ErrInvalidParams is returned when Argon2id parameters are outside the
	// supported bounds.
	ErrInvalidParams = errors.New("vault: invalid Argon2id parameters")
	// ErrEmptyPassphrase is returned when an empty passphrase is supplied.
	ErrEmptyPassphrase = errors.New("vault: passphrase must not be empty")
	// ErrDecrypt is returned when authentication fails (wrong passphrase or
	// modified ciphertext).
	ErrDecrypt = errors.New("vault: decryption failed (wrong passphrase or tampered data)")
)

// Params holds the Argon2id key-derivation parameters stored in a v2 vault
// header. Values are authenticated as additional data.
type Params struct {
	Time      uint32
	MemoryKiB uint32
	Threads   uint8
}

// DefaultParams returns the default Argon2id parameters used for new vaults.
func DefaultParams() Params {
	return Params{Time: defaultTime, MemoryKiB: defaultMemKiB, Threads: defaultThread}
}

func (p Params) validate() error {
	if p.Time < minTime || p.Time > maxTime {
		return fmt.Errorf("%w: time %d outside %d..%d", ErrInvalidParams, p.Time, minTime, maxTime)
	}
	if p.MemoryKiB < minMemoryKiB || p.MemoryKiB > maxMemoryKiB {
		return fmt.Errorf("%w: memory %d KiB outside %d..%d", ErrInvalidParams, p.MemoryKiB, minMemoryKiB, maxMemoryKiB)
	}
	if p.Threads < minThreads || p.Threads > maxThreads {
		return fmt.Errorf("%w: threads %d outside %d..%d", ErrInvalidParams, p.Threads, minThreads, maxThreads)
	}
	if uint64(p.MemoryKiB) < 8*uint64(p.Threads) {
		return fmt.Errorf("%w: memory %d KiB is too small for %d threads", ErrInvalidParams, p.MemoryKiB, p.Threads)
	}
	return nil
}

func encodeParams(dst []byte, p Params) {
	binary.LittleEndian.PutUint32(dst[0:4], p.Time)
	binary.LittleEndian.PutUint32(dst[4:8], p.MemoryKiB)
	dst[8] = p.Threads
}

func decodeParams(src []byte) Params {
	return Params{
		Time:      binary.LittleEndian.Uint32(src[0:4]),
		MemoryKiB: binary.LittleEndian.Uint32(src[4:8]),
		Threads:   src[8],
	}
}

func deriveKey(passphrase string, salt []byte, p Params) []byte {
	return argon2.IDKey([]byte(passphrase), salt, p.Time, p.MemoryKiB, p.Threads, keySize)
}

// Encrypt derives a key from passphrase with Argon2id using DefaultParams and
// returns an ADIOEV2 envelope:
//
//	magic "ADIOEV2\n" || salt(16) || time(4) || memKiB(4) || threads(1) || nonce(12) || AES-256-GCM ciphertext
//
// The magic, salt and KDF parameters are authenticated as additional data.
func Encrypt(plaintext []byte, passphrase string) ([]byte, error) {
	return EncryptWithParams(plaintext, passphrase, DefaultParams())
}

// EncryptWithParams is Encrypt with explicit Argon2id parameters stored in the
// authenticated v2 header.
func EncryptWithParams(plaintext []byte, passphrase string, params Params) ([]byte, error) {
	if passphrase == "" {
		return nil, ErrEmptyPassphrase
	}
	if err := params.validate(); err != nil {
		return nil, err
	}
	salt := make([]byte, saltSize)
	if _, err := rand.Read(salt); err != nil {
		return nil, fmt.Errorf("vault: generate salt: %w", err)
	}
	nonce := make([]byte, nonceSize)
	if _, err := rand.Read(nonce); err != nil {
		return nil, fmt.Errorf("vault: generate nonce: %w", err)
	}
	aad := make([]byte, 0, len(envelopeMagicV2)+saltSize+kdfHeaderSize)
	aad = append(aad, envelopeMagicV2...)
	aad = append(aad, salt...)
	kdfHeader := make([]byte, kdfHeaderSize)
	encodeParams(kdfHeader, params)
	aad = append(aad, kdfHeader...)

	key := deriveKey(passphrase, salt, params)
	defer clear(key)
	block, err := aes.NewCipher(key)
	if err != nil {
		return nil, fmt.Errorf("vault: cipher: %w", err)
	}
	gcm, err := cipher.NewGCM(block)
	if err != nil {
		return nil, fmt.Errorf("vault: gcm: %w", err)
	}
	ciphertext := gcm.Seal(nil, nonce, plaintext, aad)

	out := make([]byte, 0, len(aad)+nonceSize+len(ciphertext))
	out = append(out, aad...)
	out = append(out, nonce...)
	out = append(out, ciphertext...)
	return out, nil
}

// Decrypt authenticates and decrypts a vault envelope produced by Encrypt or
// EncryptWithParams. ADIOEV1 envelopes remain supported for backwards
// compatibility.
func Decrypt(data []byte, passphrase string) ([]byte, error) {
	if passphrase == "" {
		return nil, ErrEmptyPassphrase
	}
	if len(data) < len(envelopeMagicV1) {
		return nil, ErrInvalidEnvelope
	}
	var (
		magic    string
		aadEnd   int
		salt     []byte
		nonce    []byte
		ctStart  int
		params   Params
		isV2     bool
		expected int
	)
	switch string(data[:len(envelopeMagicV2)]) {
	case envelopeMagicV2:
		isV2 = true
		magic = envelopeMagicV2
		expected = minEnvelopeV2
		aadEnd = len(envelopeMagicV2) + saltSize + kdfHeaderSize
	case envelopeMagicV1:
		magic = envelopeMagicV1
		expected = minEnvelopeV1
		aadEnd = len(envelopeMagicV1) + saltSize
	default:
		return nil, ErrInvalidEnvelope
	}
	if len(data) < expected {
		return nil, ErrInvalidEnvelope
	}
	rest := data[len(magic):]
	salt = rest[:saltSize]
	if isV2 {
		params = decodeParams(rest[saltSize : saltSize+kdfHeaderSize])
		if err := params.validate(); err != nil {
			return nil, ErrInvalidEnvelope
		}
		ctStart = aadEnd + nonceSize
		nonce = data[aadEnd:ctStart]
	} else {
		params = Params{Time: defaultTime, MemoryKiB: defaultMemKiB, Threads: defaultThread}
		ctStart = aadEnd + nonceSize
		nonce = data[aadEnd:ctStart]
	}
	ciphertext := data[ctStart:]
	aad := data[:aadEnd]

	key := deriveKey(passphrase, salt, params)
	defer clear(key)
	block, err := aes.NewCipher(key)
	if err != nil {
		return nil, fmt.Errorf("vault: cipher: %w", err)
	}
	gcm, err := cipher.NewGCM(block)
	if err != nil {
		return nil, fmt.Errorf("vault: gcm: %w", err)
	}
	plaintext, err := gcm.Open(nil, nonce, ciphertext, aad)
	if err != nil {
		return nil, ErrDecrypt
	}
	return plaintext, nil
}

// WriteFile encrypts plaintext and atomically writes the v2 envelope to path
// with mode 0600 using a synced same-directory temporary file and rename.
func WriteFile(path string, plaintext []byte, passphrase string) error {
	data, err := Encrypt(plaintext, passphrase)
	if err != nil {
		return err
	}
	if err := fsutil.WriteFileAtomic0600(path, data); err != nil {
		return fmt.Errorf("vault: write %s: %w", path, err)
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
