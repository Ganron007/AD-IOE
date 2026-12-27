package offline

import (
	"bytes"
	"crypto/aes"
	"crypto/cipher"
	"crypto/hmac"
	"crypto/rand"
	"crypto/rsa"
	"crypto/sha1"
	"crypto/x509"
	"encoding/binary"
	"encoding/pem"
	"strings"
	"testing"
)

func TestDPAPIMasterKeyAndBlobRoundTrip(t *testing.T) {
	sid := "S-1-5-21-1-2-3-1001"
	password := []byte("correct horse battery staple")
	pwdSHA := sha1.Sum(encodeUTF16LE(string(password)))
	userKey := deriveUserKey(pwdSHA[:], sid)
	salt := bytes.Repeat([]byte{0x11}, 16)
	rounds := uint32(2)
	master := bytes.Repeat([]byte{0x42}, 64)
	hmacSalt := bytes.Repeat([]byte{0x22}, 16)
	macKey := hmac.New(sha1.New, userKey)
	macKey.Write(hmacSalt)
	expectedMAC := hmac.New(sha1.New, macKey.Sum(nil))
	expectedMAC.Write(master)
	clear := append(append([]byte(nil), hmacSalt...), expectedMAC.Sum(nil)...)
	clear = append(clear, make([]byte, 48-len(clear))...)
	clear = append(clear, master...)
	derived := deriveDPAPIKey(userKey, salt, 48, int(rounds), sha1.New, true)
	blockCipher, _ := aes.NewCipher(derived[:32])
	ciphertext := make([]byte, len(clear))
	cipher.NewCBCEncrypter(blockCipher, derived[32:48]).CryptBlocks(ciphertext, clear)
	masterBlock := buildMasterKeyBlock(salt, rounds, algHMAC, algAES256, ciphertext)
	masterFile := buildMasterKeyFile(masterBlock, nil)

	gotMaster, err := DecryptMasterKeyWithHash(masterFile, pwdSHA[:], sid)
	if err != nil {
		t.Fatalf("DecryptMasterKeyWithHash: %v", err)
	}
	if !bytes.Equal(gotMaster, master) {
		t.Fatalf("master key mismatch: %x", gotMaster)
	}
	if _, err := DecryptMasterKeyWithPassword(masterFile, string(password), sid); err != nil {
		t.Fatalf("DecryptMasterKeyWithPassword: %v", err)
	}
	if _, err := DecryptMasterKeyWithHash(masterFile, bytes.Repeat([]byte{0x99}, 20), sid); err == nil {
		t.Fatal("wrong hash unexpectedly decrypted master key")
	}

	plain := []byte("DPAPI secret payload")
	entropy := []byte("app-entropy")
	blob := buildDPAPIBlob(t, master, plain, entropy)
	got, err := DecryptDPAPIBlob(blob, master, entropy)
	if err != nil {
		t.Fatalf("DecryptDPAPIBlob: %v", err)
	}
	if !bytes.Equal(got, plain) {
		t.Fatalf("plaintext mismatch: %q", got)
	}
	if _, err := DecryptDPAPIBlob(blob, master, []byte("wrong")); err == nil {
		t.Fatal("wrong entropy unexpectedly decrypted blob")
	}
	if _, err := DecryptDPAPIBlob(blob, bytes.Repeat([]byte{0x33}, 64), entropy); err == nil {
		t.Fatal("wrong master key unexpectedly decrypted blob")
	}
	tampered := append([]byte(nil), blob...)
	tampered[len(tampered)-1] ^= 0xff
	if _, err := DecryptDPAPIBlob(tampered, master, entropy); err == nil || !strings.Contains(err.Error(), "HMAC verification failed") {
		t.Fatalf("tampered blob must fail HMAC before decrypt/unpad, got %v", err)
	}
}

func TestDecryptDomainMasterKeyRoundTrip(t *testing.T) {
	key, err := rsa.GenerateKey(rand.Reader, 2048)
	if err != nil {
		t.Fatal(err)
	}
	master := bytes.Repeat([]byte{0x5a}, 64)
	guid := bytes.Repeat([]byte{0x77}, 16)
	secret, err := rsa.EncryptPKCS1v15(rand.Reader, &key.PublicKey, master)
	if err != nil {
		t.Fatal(err)
	}
	domain := buildDomainKeyBlock(guid, secret)
	masterFile := buildMasterKeyFile(nil, domain)
	keyPEM := pem.EncodeToMemory(&pem.Block{Type: "RSA PRIVATE KEY", Bytes: x509.MarshalPKCS1PrivateKey(key)})
	got, err := DecryptDomainMasterKey(masterFile, keyPEM)
	if err != nil {
		t.Fatalf("DecryptDomainMasterKey: %v", err)
	}
	if !bytes.Equal(got, master) {
		t.Fatalf("domain master key mismatch: %x", got)
	}
}

func buildMasterKeyBlock(salt []byte, rounds uint32, hashAlgo, cryptAlgo uint32, data []byte) []byte {
	out := make([]byte, 0, 24+len(data))
	put32 := func(v uint32) { var b [4]byte; binary.LittleEndian.PutUint32(b[:], v); out = append(out, b[:]...) }
	put32(2)
	out = append(out, salt...)
	put32(rounds)
	put32(hashAlgo)
	put32(cryptAlgo)
	out = append(out, data...)
	return out
}

func buildMasterKeyFile(masterBlock, domainBlock []byte) []byte {
	out := make([]byte, 0)
	put32 := func(v uint32) { var b [4]byte; binary.LittleEndian.PutUint32(b[:], v); out = append(out, b[:]...) }
	put64 := func(v uint64) { var b [8]byte; binary.LittleEndian.PutUint64(b[:], v); out = append(out, b[:]...) }
	put32(1)
	put32(0)
	put32(0)
	out = append(out, encodeUTF16LE("12345678-1234-1234-1234-123456789abc")...)
	put32(0)
	put32(0)
	put32(0)
	put64(uint64(len(masterBlock)))
	put64(0)
	put64(0)
	put64(uint64(len(domainBlock)))
	out = append(out, masterBlock...)
	out = append(out, domainBlock...)
	return out
}

func buildDomainKeyBlock(guid, secret []byte) []byte {
	out := make([]byte, 0)
	put32 := func(v uint32) { var b [4]byte; binary.LittleEndian.PutUint32(b[:], v); out = append(out, b[:]...) }
	put32(1)
	put32(uint32(len(secret)))
	put32(0)
	out = append(out, guid...)
	out = append(out, secret...)
	return out
}

func buildDPAPIBlob(t *testing.T, master, plain, entropy []byte) []byte {
	t.Helper()
	keyHash := sha1.Sum(master)
	salt := bytes.Repeat([]byte{0x33}, 16)
	hmacKey := bytes.Repeat([]byte{0x44}, 20)
	mac := hmac.New(sha1.New, keyHash[:])
	mac.Write(salt)
	mac.Write(entropy)
	sessionKey := mac.Sum(nil)
	derived := deriveDPAPIKey(sessionKey, salt, 48, 1, sha1.New, true)
	blockCipher, _ := aes.NewCipher(derived[:32])
	pad := 16 - len(plain)%16
	padded := append(append([]byte(nil), plain...), bytes.Repeat([]byte{byte(pad)}, pad)...)
	data := make([]byte, len(padded))
	cipher.NewCBCEncrypter(blockCipher, make([]byte, 16)).CryptBlocks(data, padded)

	// Build once with a placeholder signature to compute the signed region.
	var raw []byte
	put32 := func(v uint32) {
		var b [4]byte
		binary.LittleEndian.PutUint32(b[:], v)
		out := b[:]
		raw = append(raw, out...)
	}
	putBytes := func(b []byte) { raw = append(raw, b...) }
	putSized := func(b []byte) { put32(uint32(len(b))); putBytes(b) }
	put32(2)
	putBytes(make([]byte, 16))
	put32(1)
	putBytes(bytes.Repeat([]byte{0x55}, 16))
	put32(0)
	put32(0)
	put32(algAES256)
	put32(32)
	putSized(salt)
	putSized(hmacKey)
	put32(algSHA1)
	put32(20)
	putSized(make([]byte, 20))
	putSized(data)
	putSized(make([]byte, 20))

	toSign := raw[20 : len(raw)-24]
	// Use the newer HMAC construction for the synthetic signature.
	sigMAC := hmac.New(sha1.New, keyHash[:])
	sigMAC.Write(make([]byte, 20))
	sigMAC.Write(entropy)
	sigMAC.Write(toSign)
	signature := sigMAC.Sum(nil)
	copy(raw[len(raw)-20:], signature)
	return raw
}
