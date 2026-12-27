package offline

import (
	"crypto/aes"
	"crypto/cipher"
	"crypto/des"
	"encoding/binary"
	"encoding/hex"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"
	"unicode/utf16"

	"github.com/Ganron007/AD-IOE/internal/testutil"
)

func writeTempHive(t *testing.T, root testutil.HiveKey) string {
	t.Helper()
	data := testutil.BuildHive(root)
	p := filepath.Join(t.TempDir(), strings.ToLower(root.Name)+".hive")
	if err := os.WriteFile(p, data, 0o644); err != nil {
		t.Fatal(err)
	}
	return p
}

func classBytes(s string, asUTF16 bool) []byte {
	if !asUTF16 {
		return []byte(s)
	}
	u := utf16.Encode([]rune(s))
	out := make([]byte, len(u)*2)
	for i, c := range u {
		binary.LittleEndian.PutUint16(out[i*2:], c)
	}
	return out
}

// buildSystemHive builds a SYSTEM hive whose boot-key class data is the given
// 32-char scrambled hex string (split 8+8+8+8 across JD/Skew1/GBG/Data).
func buildSystemHive(scrambledHex string, classUTF16 bool) testutil.HiveKey {
	chunks := []string{scrambledHex[0:8], scrambledHex[8:16], scrambledHex[16:24], scrambledHex[24:32]}
	mk := func(name, chunk string) testutil.HiveKey {
		return testutil.HiveKey{Name: name, ClassData: classBytes(chunk, classUTF16)}
	}
	return testutil.HiveKey{
		Name: "SYSTEM",
		Subkeys: []testutil.HiveKey{
			{Name: "Select", Values: []testutil.HiveValue{{Name: "Current", Type: testutil.RegDword, Data: testutil.U32(1)}}},
			{Name: "ControlSet001", Subkeys: []testutil.HiveKey{
				{Name: "Control", Subkeys: []testutil.HiveKey{
					{Name: "Lsa", Subkeys: []testutil.HiveKey{
						mk("JD", chunks[0]), mk("Skew1", chunks[1]), mk("GBG", chunks[2]), mk("Data", chunks[3]),
					}},
				}},
			}},
		},
	}
}

func timeToFiletime(t time.Time) uint64 {
	if t.IsZero() {
		return 0
	}
	const delta = 116444736000000000
	return uint64(t.Unix())*10_000_000 + uint64(t.Nanosecond()/100) + delta
}

func aesCBCEncrypt(t *testing.T, key, iv, plain []byte) []byte {
	t.Helper()
	block, err := aes.NewCipher(key)
	if err != nil {
		t.Fatalf("aes.NewCipher: %v", err)
	}
	pad := aes.BlockSize - len(plain)%aes.BlockSize
	padded := append(append([]byte(nil), plain...), make([]byte, pad)...)
	for i := len(padded) - pad; i < len(padded); i++ {
		padded[i] = byte(pad)
	}
	out := make([]byte, len(padded))
	cipher.NewCBCEncrypter(block, iv).CryptBlocks(out, padded)
	return out
}

func desEncryptECB(t *testing.T, key, data []byte) []byte {
	t.Helper()
	block, err := des.NewCipher(key)
	if err != nil {
		t.Fatalf("des.NewCipher: %v", err)
	}
	if len(data)%8 != 0 {
		t.Fatalf("des plaintext length %d not multiple of 8", len(data))
	}
	out := make([]byte, len(data))
	for i := 0; i < len(data); i += 8 {
		block.Encrypt(out[i:i+8], data[i:i+8])
	}
	return out
}

func mustHexOffline(t *testing.T, s string) []byte {
	t.Helper()
	b, err := hex.DecodeString(s)
	if err != nil {
		t.Fatalf("hex.DecodeString(%q): %v", s, err)
	}
	return b
}

func seqBytes(n int, start byte) []byte {
	out := make([]byte, n)
	for i := range out {
		out[i] = start + byte(i)
	}
	return out
}
