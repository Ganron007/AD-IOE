package offline

import (
	"crypto/aes"
	"crypto/cipher"
	"crypto/des"
	"crypto/md5"
	"crypto/rc4"
	"crypto/sha256"
	"encoding/binary"
	"encoding/hex"
	"fmt"
	"strings"
	"time"
	"unicode/utf16"
)

// transformDESKey expands a 7-byte key into the 8-byte odd-parity DES key used
// by the RID-based SAM hash encryption ([MS-SAMR] 2.2.11.1.2).
func transformDESKey(in []byte) []byte {
	out := make([]byte, 8)
	out[0] = in[0] >> 1
	out[1] = ((in[0] & 0x01) << 6) | (in[1] >> 2)
	out[2] = ((in[1] & 0x03) << 5) | (in[2] >> 3)
	out[3] = ((in[2] & 0x07) << 4) | (in[3] >> 4)
	out[4] = ((in[3] & 0x0F) << 3) | (in[4] >> 5)
	out[5] = ((in[4] & 0x1F) << 2) | (in[5] >> 6)
	out[6] = ((in[5] & 0x3F) << 1) | (in[6] >> 7)
	out[7] = in[6] & 0x7F
	for i := range out {
		out[i] = (out[i] << 1) & 0xFE
	}
	return out
}

// deriveDESKeys derives the two DES keys for a RID per [MS-SAMR] 2.2.11.1.3.
func deriveDESKeys(rid uint32) (key1, key2 []byte) {
	var b [4]byte
	binary.LittleEndian.PutUint32(b[:], rid)
	key1 = transformDESKey([]byte{b[0], b[1], b[2], b[3], b[0], b[1], b[2]})
	key2 = transformDESKey([]byte{b[3], b[0], b[1], b[2], b[3], b[0], b[1]})
	return key1, key2
}

func desDecryptECB(key, data []byte) ([]byte, error) {
	if len(key) != 8 {
		return nil, fmt.Errorf("DES key must be 8 bytes, got %d", len(key))
	}
	if len(data)%8 != 0 {
		return nil, fmt.Errorf("DES ciphertext length %d is not a multiple of 8", len(data))
	}
	block, err := des.NewCipher(key)
	if err != nil {
		return nil, err
	}
	out := make([]byte, len(data))
	for i := 0; i < len(data); i += 8 {
		block.Decrypt(out[i:i+8], data[i:i+8])
	}
	return out, nil
}

// aesCBCDecrypt decrypts AES-CBC ciphertext with the supplied key and IV. A
// trailing partial block is zero-padded to 16 bytes, matching the reference
// behaviour used for SAM/LSA blobs (no PKCS#7 unpadding is applied).
func aesCBCDecrypt(key, ciphertext, iv []byte) ([]byte, error) {
	block, err := aes.NewCipher(key)
	if err != nil {
		return nil, fmt.Errorf("AES key: %w", err)
	}
	if len(iv) != aes.BlockSize {
		return nil, fmt.Errorf("AES IV must be %d bytes, got %d", aes.BlockSize, len(iv))
	}
	if len(ciphertext) == 0 {
		return nil, nil
	}
	if rem := len(ciphertext) % aes.BlockSize; rem != 0 {
		padded := make([]byte, len(ciphertext)+(aes.BlockSize-rem))
		copy(padded, ciphertext)
		ciphertext = padded
	}
	out := make([]byte, len(ciphertext))
	cipher.NewCBCDecrypter(block, iv).CryptBlocks(out, ciphertext)
	return out, nil
}

func rc4XOR(key, data []byte) ([]byte, error) {
	c, err := rc4.NewCipher(key)
	if err != nil {
		return nil, err
	}
	out := make([]byte, len(data))
	c.XORKeyStream(out, data)
	return out, nil
}

func md5Parts(parts ...[]byte) []byte {
	h := md5.New()
	for _, p := range parts {
		_, _ = h.Write(p)
	}
	return h.Sum(nil)
}

// sha256Repeat computes SHA-256(key || value repeated rounds times), matching
// the LSA key derivation ([MS-LSAD]).
func sha256Repeat(key, value []byte, rounds int) []byte {
	h := sha256.New()
	_, _ = h.Write(key)
	for i := 0; i < rounds; i++ {
		_, _ = h.Write(value)
	}
	return h.Sum(nil)
}

func decodeUTF16LE(b []byte) string {
	u := make([]uint16, 0, len(b)/2)
	for i := 0; i+1 < len(b); i += 2 {
		u = append(u, binary.LittleEndian.Uint16(b[i:i+2]))
	}
	return string(utf16.Decode(u))
}

func le16(b []byte) uint16 {
	if len(b) < 2 {
		return 0
	}
	return binary.LittleEndian.Uint16(b[:2])
}

func le32(b []byte) uint32 {
	if len(b) < 4 {
		return 0
	}
	return binary.LittleEndian.Uint32(b[:4])
}

func pad4(n int) int {
	if r := n % 4; r != 0 {
		return n + (4 - r)
	}
	return n
}

func mustHex(s string) []byte {
	b, err := hex.DecodeString(s)
	if err != nil {
		panic("offline: fixed hex constant invalid: " + err.Error())
	}
	return b
}

// filetimeToTime converts a Windows FILETIME (100ns ticks since 1601-01-01) to
// UTC time. Zero returns the zero time.
func filetimeToTime(ft uint64) time.Time {
	if ft == 0 {
		return time.Time{}
	}
	const unixEpochDelta = 116444736000000000 // 100ns intervals between 1601 and 1970
	if ft < unixEpochDelta {
		return time.Time{}
	}
	ticks := ft - unixEpochDelta
	secs := int64(ticks / 10_000_000)
	nsec := int64(ticks%10_000_000) * 100
	return time.Unix(secs, nsec).UTC()
}

func trimNul(s string) string {
	return strings.TrimRight(s, "\x00")
}
