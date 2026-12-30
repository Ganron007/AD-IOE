package offline

import (
	"crypto/aes"
	"crypto/cipher"
	"crypto/des"
	"crypto/hmac"
	"crypto/rand"
	"crypto/rsa"
	"crypto/sha1"
	"crypto/sha512"
	"crypto/x509"
	"encoding/binary"
	"encoding/pem"
	"fmt"
	"hash"
	"unicode/utf16"

	"golang.org/x/crypto/pbkdf2"

	manticoremd4 "github.com/TheManticoreProject/Manticore/crypto/md4"
)

const (
	algSHA1    uint32 = 0x8004
	algHMAC    uint32 = 0x8009
	algSHA512  uint32 = 0x800e
	alg3DES    uint32 = 0x6603
	alg3DES112 uint32 = 0x6609
	algAES256  uint32 = 0x6610

	// maxDPAPIRounds bounds an attacker-controlled PBKDF iteration count from
	// master-key evidence. Legitimate DPAPI master keys use thousands of
	// rounds; this ceiling prevents a tiny crafted file from consuming hours
	// of CPU per candidate key.
	maxDPAPIRounds uint32 = 1_000_000
)

// DPAPIBlob is the parsed header of a DPAPI CryptProtectData blob.
type DPAPIBlob struct {
	Version          uint32
	ProviderGUID     [16]byte
	MasterKeyGUID    [16]byte
	MasterKeyVersion uint32
	Flags            uint32
	Description      string
	CryptAlgo        uint32
	CryptKeyLen      uint32
	Salt             []byte
	HMACKey          []byte
	HashAlgo         uint32
	HashLen          uint32
	HMAC             []byte
	Data             []byte
	Signature        []byte
	raw              []byte
}

// ParseDPAPIBlob parses a raw DPAPI blob without decrypting it.
func ParseDPAPIBlob(raw []byte) (DPAPIBlob, error) {
	r := binaryReader{data: raw}
	var out DPAPIBlob
	var err error
	if out.Version, err = r.u32(); err != nil {
		return out, err
	}
	if out.Version != 1 && out.Version != 2 {
		return out, fmt.Errorf("dpapi: unsupported blob version %d", out.Version)
	}
	if err = r.readInto(out.ProviderGUID[:]); err != nil {
		return out, err
	}
	if out.MasterKeyVersion, err = r.u32(); err != nil {
		return out, err
	}
	if err = r.readInto(out.MasterKeyGUID[:]); err != nil {
		return out, err
	}
	if out.Flags, err = r.u32(); err != nil {
		return out, err
	}
	descLen, err := r.u32()
	if err != nil {
		return out, err
	}
	desc, err := r.bytes(int(descLen))
	if err != nil {
		return out, err
	}
	out.Description = decodeUTF16LE(desc)
	if out.CryptAlgo, err = r.u32(); err != nil {
		return out, err
	}
	if out.CryptKeyLen, err = r.u32(); err != nil {
		return out, err
	}
	if out.Salt, err = r.sizedBytes(); err != nil {
		return out, err
	}
	if out.HMACKey, err = r.sizedBytes(); err != nil {
		return out, err
	}
	if out.HashAlgo, err = r.u32(); err != nil {
		return out, err
	}
	if out.HashLen, err = r.u32(); err != nil {
		return out, err
	}
	if out.HMAC, err = r.sizedBytes(); err != nil {
		return out, err
	}
	if out.Data, err = r.sizedBytes(); err != nil {
		return out, err
	}
	if out.Signature, err = r.sizedBytes(); err != nil {
		return out, err
	}
	out.raw = append([]byte(nil), raw...)
	return out, nil
}

// DecryptDPAPIBlob decrypts a DPAPI blob with a recovered 64-byte master key.
// entropy is the optional application entropy supplied to CryptProtectData.
func DecryptDPAPIBlob(raw, masterKey, entropy []byte) ([]byte, error) {
	blob, err := ParseDPAPIBlob(raw)
	if err != nil {
		return nil, err
	}
	if len(masterKey) == 0 {
		return nil, fmt.Errorf("dpapi: master key is required")
	}
	keyHash := sha1.Sum(masterKey)
	hashFn, err := dpapiHash(blob.HashAlgo)
	if err != nil {
		return nil, err
	}
	if !verifyDPAPIHMAC(blob, keyHash[:], entropy, hashFn) {
		return nil, fmt.Errorf("dpapi: HMAC verification failed")
	}
	mac := hmac.New(hashFn, keyHash[:])
	mac.Write(blob.Salt)
	if len(entropy) > 0 {
		mac.Write(entropy)
	}
	sessionKey := mac.Sum(nil)
	keyLen, ivLen, err := cipherKeyIV(blob.CryptAlgo)
	if err != nil {
		return nil, err
	}
	derived := deriveDPAPIKey(sessionKey, blob.Salt, keyLen+ivLen, 1, hashFn, true)
	block, err := dpapiBlockCipher(blob.CryptAlgo, derived[:keyLen])
	if err != nil {
		return nil, err
	}
	if len(blob.Data) == 0 || len(blob.Data)%block.BlockSize() != 0 {
		return nil, fmt.Errorf("dpapi: invalid ciphertext length %d", len(blob.Data))
	}
	plainPadded := make([]byte, len(blob.Data))
	cipher.NewCBCDecrypter(block, make([]byte, ivLen)).CryptBlocks(plainPadded, blob.Data)
	plain, err := pkcs7Unpad(plainPadded, block.BlockSize())
	if err != nil {
		return nil, err
	}
	return plain, nil
}

// DecryptMasterKeyWithPassword decrypts a DPAPI master-key file with a user
// password and SID. It tries the legacy SHA1, NT-hash and Protected Users
// derivations and returns the recovered 64-byte master key.
func DecryptMasterKeyWithPassword(raw []byte, password, sid string) ([]byte, error) {
	if password == "" || sid == "" {
		return nil, fmt.Errorf("dpapi: password and SID are required")
	}
	block, err := parseMasterKeyFile(raw)
	if err != nil {
		return nil, err
	}
	utfPass := encodeUTF16LE(password)
	sha := sha1.Sum(utfPass)
	ntSum := manticoremd4.Sum(utfPass)
	nt := ntSum[:]
	keys := [][]byte{deriveUserKey(sha[:], sid), deriveUserKey(nt, sid)}
	// Protected Users derivation (PBKDF2-SHA512).
	tmp := pbkdf2.Key(nt[:], []byte(sid), 10000, 32, sha512.New)
	tmp2 := pbkdf2.Key(tmp, []byte(sid), 1, 16, sha512.New)
	keys = append(keys, deriveUserKey(tmp2, sid))
	for _, key := range keys {
		if mk, err := decryptMasterKeyBlock(block, key); err == nil {
			return mk, nil
		}
	}
	return nil, fmt.Errorf("dpapi: password/SID did not decrypt the master key")
}

// DecryptMasterKeyWithHash decrypts a master-key file with a precomputed
// SHA1 (20-byte) or NT (16-byte) password hash and SID.
func DecryptMasterKeyWithHash(raw []byte, passwordHash []byte, sid string) ([]byte, error) {
	if (len(passwordHash) != 16 && len(passwordHash) != 20) || sid == "" {
		return nil, fmt.Errorf("dpapi: a 16-byte NT hash or 20-byte SHA1 hash and SID are required")
	}
	block, err := parseMasterKeyFile(raw)
	if err != nil {
		return nil, err
	}
	keys := [][]byte{deriveUserKey(passwordHash, sid)}
	if len(passwordHash) == 16 {
		tmp := pbkdf2.Key(passwordHash, []byte(sid), 10000, 32, sha512.New)
		tmp2 := pbkdf2.Key(tmp, []byte(sid), 1, 16, sha512.New)
		keys = append(keys, deriveUserKey(tmp2, sid))
	}
	for _, key := range keys {
		if mk, err := decryptMasterKeyBlock(block, key); err == nil {
			return mk, nil
		}
	}
	return nil, fmt.Errorf("dpapi: password hash/SID did not decrypt the master key")
}

// DecryptDomainMasterKey unwraps the domain backup-key secret from a
// master-key file using an RSA private key (PEM PKCS#1 or PKCS#8).
func DecryptDomainMasterKey(raw []byte, keyPEM []byte) ([]byte, error) {
	block, err := parseMasterKeyFile(raw)
	if err != nil {
		return nil, err
	}
	if len(block.domainKey) == 0 {
		return nil, fmt.Errorf("dpapi: master-key file has no domain-key block")
	}
	key, err := parseRSAPrivateKey(keyPEM)
	if err != nil {
		return nil, err
	}
	r := binaryReader{data: block.domainKey}
	if _, err = r.u32(); err != nil { // version
		return nil, err
	}
	secretLen, err := r.u32()
	if err != nil {
		return nil, err
	}
	if _, err = r.u32(); err != nil { // access-check length
		return nil, err
	}
	var guid [16]byte
	if err = r.readInto(guid[:]); err != nil {
		return nil, err
	}
	secret, err := r.bytes(int(secretLen))
	if err != nil {
		return nil, err
	}
	plain, err := rsa.DecryptPKCS1v15(rand.Reader, key, secret)
	if err != nil {
		return nil, fmt.Errorf("dpapi: RSA unwrap domain master key: %w", err)
	}
	if len(plain) != 64 {
		return nil, fmt.Errorf("dpapi: domain master key has %d bytes, want 64", len(plain))
	}
	return plain, nil
}

type masterKeyBlock struct {
	version   uint32
	salt      []byte
	rounds    uint32
	hashAlgo  uint32
	cryptAlgo uint32
	data      []byte
	domainKey []byte
}

func parseMasterKeyFile(raw []byte) (masterKeyBlock, error) {
	var out masterKeyBlock
	r := binaryReader{data: raw}
	if _, err := r.u32(); err != nil {
		return out, err
	}
	if _, err := r.u32(); err != nil {
		return out, err
	}
	if _, err := r.u32(); err != nil {
		return out, err
	}
	if _, err := r.bytes(72); err != nil { // GUID as UTF-16LE
		return out, err
	}
	if _, err := r.u32(); err != nil {
		return out, err
	}
	if _, err := r.u32(); err != nil { // policy
		return out, err
	}
	if _, err := r.u32(); err != nil { // flags
		return out, err
	}
	masterLen, err := r.u64()
	if err != nil {
		return out, err
	}
	backupLen, err := r.u64()
	if err != nil {
		return out, err
	}
	credHistLen, err := r.u64()
	if err != nil {
		return out, err
	}
	domainLen, err := r.u64()
	if err != nil {
		return out, err
	}
	masterRaw, err := r.bytesU64(masterLen)
	if err != nil {
		return out, err
	}
	if _, err := r.bytesU64(backupLen); err != nil {
		return out, err
	}
	if _, err := r.bytesU64(credHistLen); err != nil {
		return out, err
	}
	out.domainKey, err = r.bytesU64(domainLen)
	if err != nil {
		return out, err
	}
	if masterLen == 0 {
		return out, nil
	}
	mr := binaryReader{data: masterRaw}
	if out.version, err = mr.u32(); err != nil {
		return out, err
	}
	if out.salt, err = mr.bytes(16); err != nil {
		return out, err
	}
	if out.rounds, err = mr.u32(); err != nil {
		return out, err
	}
	if out.rounds == 0 || out.rounds > maxDPAPIRounds {
		return out, fmt.Errorf("dpapi: implausible master-key iteration count %d (maximum %d)", out.rounds, maxDPAPIRounds)
	}
	if out.hashAlgo, err = mr.u32(); err != nil {
		return out, err
	}
	if out.cryptAlgo, err = mr.u32(); err != nil {
		return out, err
	}
	out.data = append([]byte(nil), masterRaw[mr.offset:]...)
	return out, nil
}

func decryptMasterKeyBlock(block masterKeyBlock, key []byte) ([]byte, error) {
	if len(block.data) == 0 {
		return nil, fmt.Errorf("dpapi: invalid master-key ciphertext length")
	}
	hashFn, err := dpapiHash(block.hashAlgo)
	if err != nil {
		return nil, err
	}
	keyLen, ivLen, err := cipherKeyIV(block.cryptAlgo)
	if err != nil {
		return nil, err
	}
	c, err := dpapiBlockCipher(block.cryptAlgo, make([]byte, keyLen))
	if err != nil {
		return nil, err
	}
	if len(block.data)%c.BlockSize() != 0 {
		return nil, fmt.Errorf("dpapi: invalid master-key ciphertext length")
	}
	derived := deriveDPAPIKey(key, block.salt, keyLen+ivLen, int(block.rounds), hashFn, true)
	c, err = dpapiBlockCipher(block.cryptAlgo, derived[:keyLen])
	if err != nil {
		return nil, err
	}
	clear := make([]byte, len(block.data))
	cipher.NewCBCDecrypter(c, derived[keyLen:keyLen+ivLen]).CryptBlocks(clear, block.data)
	if len(clear) < 16+hashFn().Size()+64 {
		return nil, fmt.Errorf("dpapi: decrypted master-key block too short")
	}
	hmacSalt := clear[:16]
	expected := clear[16 : 16+hashFn().Size()]
	master := clear[len(clear)-64:]
	macKey := hmac.New(hashFn, key)
	macKey.Write(hmacSalt)
	computedMAC := hmac.New(hashFn, macKey.Sum(nil))
	computedMAC.Write(master)
	if !hmac.Equal(expected, computedMAC.Sum(nil)) {
		return nil, fmt.Errorf("dpapi: master-key HMAC mismatch")
	}
	return append([]byte(nil), master...), nil
}

func verifyDPAPIHMAC(blob DPAPIBlob, keyHash, entropy []byte, hashFn func() hash.Hash) bool {
	end := len(blob.raw) - len(blob.Signature) - 4
	if end < 20 {
		return false
	}
	toSign := blob.raw[20:end]
	// Legacy HMAC construction.
	blockSize := hashFn().BlockSize()
	padded := append(append([]byte(nil), keyHash...), make([]byte, blockSize)...)
	ipad := make([]byte, blockSize)
	opad := make([]byte, blockSize)
	for i := 0; i < blockSize; i++ {
		ipad[i] = padded[i] ^ 0x36
		opad[i] = padded[i] ^ 0x5c
	}
	a := hashFn()
	a.Write(ipad)
	a.Write(blob.HMAC)
	outer := hashFn()
	outer.Write(opad)
	outer.Write(a.Sum(nil))
	if len(entropy) > 0 {
		outer.Write(entropy)
	}
	outer.Write(toSign)
	if hmac.Equal(outer.Sum(nil), blob.Signature) {
		return true
	}
	// Newer HMAC construction.
	mac := hmac.New(hashFn, keyHash)
	mac.Write(blob.HMAC)
	if len(entropy) > 0 {
		mac.Write(entropy)
	}
	mac.Write(toSign)
	return hmac.Equal(mac.Sum(nil), blob.Signature)
}

func deriveDPAPIKey(preKey, salt []byte, keyLen, rounds int, hashFn func() hash.Hash, useHMAC bool) []byte {
	if rounds < 1 {
		rounds = 1
	}
	out := make([]byte, 0, keyLen)
	for counter := uint32(1); len(out) < keyLen; counter++ {
		var buf [4]byte
		binary.BigEndian.PutUint32(buf[:], counter)
		input := append(append([]byte(nil), salt...), buf[:]...)
		var derived []byte
		if useHMAC {
			mac := hmac.New(hashFn, preKey)
			mac.Write(input)
			derived = mac.Sum(nil)
		} else {
			h := hashFn()
			h.Write(preKey)
			h.Write(input)
			derived = h.Sum(nil)
		}
		for r := 1; r < rounds; r++ {
			var actual []byte
			if useHMAC {
				mac := hmac.New(hashFn, preKey)
				mac.Write(derived)
				actual = mac.Sum(nil)
			} else {
				h := hashFn()
				h.Write(preKey)
				h.Write(derived)
				actual = h.Sum(nil)
			}
			for i := range derived {
				derived[i] ^= actual[i]
			}
		}
		out = append(out, derived...)
	}
	return out[:keyLen]
}

func dpapiHash(algo uint32) (func() hash.Hash, error) {
	switch algo {
	case algSHA1, algHMAC:
		return sha1.New, nil
	case algSHA512:
		return sha512.New, nil
	default:
		return nil, fmt.Errorf("dpapi: unsupported hash algorithm 0x%08x", algo)
	}
}

func cipherKeyIV(algo uint32) (int, int, error) {
	switch algo {
	case alg3DES, alg3DES112:
		return 24, 8, nil
	case algAES256:
		return 32, 16, nil
	default:
		return 0, 0, fmt.Errorf("dpapi: unsupported cipher algorithm 0x%08x", algo)
	}
}

func dpapiBlockCipher(algo uint32, key []byte) (cipher.Block, error) {
	switch algo {
	case alg3DES, alg3DES112:
		return des.NewTripleDESCipher(key)
	case algAES256:
		return aes.NewCipher(key)
	default:
		return nil, fmt.Errorf("dpapi: unsupported cipher algorithm 0x%08x", algo)
	}
}

func deriveUserKey(passwordHash []byte, sid string) []byte {
	mac := hmac.New(sha1.New, passwordHash)
	mac.Write(encodeUTF16LE(sid + "\x00"))
	return mac.Sum(nil)
}

func parseRSAPrivateKey(keyPEM []byte) (*rsa.PrivateKey, error) {
	block, _ := pem.Decode(keyPEM)
	if block == nil {
		return nil, fmt.Errorf("dpapi: RSA private key PEM decode failed")
	}
	if key, err := x509.ParsePKCS1PrivateKey(block.Bytes); err == nil {
		return key, nil
	}
	key, err := x509.ParsePKCS8PrivateKey(block.Bytes)
	if err != nil {
		return nil, fmt.Errorf("dpapi: parse RSA private key: %w", err)
	}
	rsaKey, ok := key.(*rsa.PrivateKey)
	if !ok {
		return nil, fmt.Errorf("dpapi: private key is not RSA")
	}
	return rsaKey, nil
}

func pkcs7Unpad(data []byte, blockSize int) ([]byte, error) {
	if len(data) == 0 || len(data)%blockSize != 0 {
		return nil, fmt.Errorf("dpapi: invalid padded data length")
	}
	pad := int(data[len(data)-1])
	if pad == 0 || pad > blockSize || pad > len(data) {
		return nil, fmt.Errorf("dpapi: invalid PKCS#7 padding")
	}
	for _, b := range data[len(data)-pad:] {
		if int(b) != pad {
			return nil, fmt.Errorf("dpapi: invalid PKCS#7 padding")
		}
	}
	return data[:len(data)-pad], nil
}

type binaryReader struct {
	data   []byte
	offset int
}

func (r *binaryReader) u32() (uint32, error) {
	if r.offset+4 > len(r.data) {
		return 0, fmt.Errorf("dpapi: truncated 32-bit field")
	}
	v := binary.LittleEndian.Uint32(r.data[r.offset : r.offset+4])
	r.offset += 4
	return v, nil
}

func (r *binaryReader) u64() (uint64, error) {
	if r.offset+8 > len(r.data) {
		return 0, fmt.Errorf("dpapi: truncated 64-bit field")
	}
	v := binary.LittleEndian.Uint64(r.data[r.offset : r.offset+8])
	r.offset += 8
	return v, nil
}

func (r *binaryReader) bytes(n int) ([]byte, error) {
	if n < 0 || r.offset > len(r.data) || n > len(r.data)-r.offset {
		return nil, fmt.Errorf("dpapi: truncated byte field")
	}
	out := append([]byte(nil), r.data[r.offset:r.offset+n]...)
	r.offset += n
	return out, nil
}

// bytesU64 reads a uint64 length field without converting to int before the
// bounds check (a huge value would otherwise overflow on 64-bit systems).
func (r *binaryReader) bytesU64(n uint64) ([]byte, error) {
	if r.offset > len(r.data) || n > uint64(len(r.data)-r.offset) {
		return nil, fmt.Errorf("dpapi: field length %d exceeds remaining %d bytes", n, len(r.data)-r.offset)
	}
	return r.bytes(int(n))
}

func (r *binaryReader) sizedBytes() ([]byte, error) {
	n, err := r.u32()
	if err != nil {
		return nil, err
	}
	return r.bytes(int(n))
}

func (r *binaryReader) readInto(out []byte) error {
	b, err := r.bytes(len(out))
	if err != nil {
		return err
	}
	copy(out, b)
	return nil
}

func encodeUTF16LE(value string) []byte {
	units := utf16.Encode([]rune(value))
	out := make([]byte, len(units)*2)
	for i, u := range units {
		binary.LittleEndian.PutUint16(out[i*2:], u)
	}
	return out
}
