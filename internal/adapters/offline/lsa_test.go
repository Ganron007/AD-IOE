package offline

import (
	"encoding/binary"
	"encoding/hex"
	"testing"

	"github.com/Ganron007/AD-IOE/internal/testutil"
)

func buildLSAVistaValue(t *testing.T, key, prefix, secret []byte) []byte {
	t.Helper()
	plain := make([]byte, 16+len(secret))
	binary.LittleEndian.PutUint32(plain[0:4], uint32(len(secret)))
	copy(plain[16:], secret)
	tmpKey := sha256Repeat(key, prefix, 1000)
	cipherText := aesCBCEncrypt(t, tmpKey, make([]byte, 16), plain)
	out := make([]byte, 28+32+len(cipherText))
	binary.LittleEndian.PutUint32(out[0:4], 1) // version
	copy(out[28:60], prefix)
	copy(out[60:], cipherText)
	return out
}

func TestLSAKeyAndSecretsVista(t *testing.T) {
	bootKey := seqBytes(16, 0x10)
	lsaKey := seqBytes(32, 0x80)
	// PolEKList: secret layout is 52 filler bytes followed by the 32-byte LSA key.
	polSecret := append(seqBytes(52, 0x01), lsaKey...)
	polValue := buildLSAVistaValue(t, bootKey, seqBytes(32, 0xA0), polSecret)

	dpapiSecret := seqBytes(44, 0x20)
	serviceSecret := testutil.UTF16LE("SvcPassw0rd!")
	nlkmKey := append(seqBytes(16, 0x55), seqBytes(16, 0x66)...)
	// 0x66.. cache key is the last 16 bytes of nlkmKey

	root := testutil.HiveKey{
		Name: "SECURITY",
		Subkeys: []testutil.HiveKey{
			{Name: "Policy", Subkeys: []testutil.HiveKey{
				{Name: "PolEKList", Values: []testutil.HiveValue{{Name: "", Type: testutil.RegBinary, Data: polValue}}},
				{Name: "Secrets", Subkeys: []testutil.HiveKey{
					{Name: "DPAPI_SYSTEM", Subkeys: []testutil.HiveKey{
						{Name: "CurrVal", Values: []testutil.HiveValue{{Name: "", Type: testutil.RegBinary, Data: buildLSAVistaValue(t, lsaKey, seqBytes(32, 0xB0), dpapiSecret)}}},
					}},
					{Name: "_SC_MyService", Subkeys: []testutil.HiveKey{
						{Name: "CurrVal", Values: []testutil.HiveValue{{Name: "", Type: testutil.RegBinary, Data: buildLSAVistaValue(t, lsaKey, seqBytes(32, 0xC0), serviceSecret)}}},
					}},
					{Name: "NL$KM", Subkeys: []testutil.HiveKey{
						{Name: "CurrVal", Values: []testutil.HiveValue{{Name: "", Type: testutil.RegBinary, Data: buildLSAVistaValue(t, lsaKey, seqBytes(32, 0xD0), nlkmKey)}}},
					}},
				}},
			},
			},
			{Name: "Cache", Values: []testutil.HiveValue{
				{Name: "NL$IterationCount", Type: testutil.RegDword, Data: testutil.U32(10)},
				{Name: "NL$1", Type: testutil.RegBinary, Data: buildNLCacheRecord(t, nlkmKey[16:32])},
				{Name: "NL$Control", Type: testutil.RegBinary, Data: make([]byte, 16)},
			}},
		},
	}
	securityPath := writeTempHive(t, root)

	secrets, err := DumpLSASecretsWithBootKey(securityPath, bootKey, false)
	if err != nil {
		t.Fatalf("DumpLSASecretsWithBootKey: %v", err)
	}
	byName := map[string][]byte{}
	for _, s := range secrets {
		byName[s.Name] = s.Raw
	}
	if got := byName["DPAPI_SYSTEM"]; hex.EncodeToString(got) != hex.EncodeToString(dpapiSecret) {
		t.Fatalf("DPAPI_SYSTEM mismatch: %x", got)
	}
	if got := byName["_SC_MyService"]; hex.EncodeToString(got) != hex.EncodeToString(serviceSecret) {
		t.Fatalf("_SC_MyService mismatch: %x", got)
	}
	if got := byName["NL$KM"]; hex.EncodeToString(got) != hex.EncodeToString(nlkmKey) {
		t.Fatalf("NL$KM mismatch: %x", got)
	}

	creds, err := DumpCachedCredentialsWithBootKey(securityPath, bootKey)
	if err != nil {
		t.Fatalf("DumpCachedCredentialsWithBootKey: %v", err)
	}
	if len(creds) != 1 {
		t.Fatalf("got %d cached credentials, want 1", len(creds))
	}
	c := creds[0]
	if c.Username != "alice" || c.Domain != "lab.local" || c.IterationCount != 10240 {
		t.Fatalf("unexpected cached credential: %+v", c)
	}
	if c.DCC2Hash != hex.EncodeToString(seqBytes(16, 0xAA)) {
		t.Fatalf("DCC2 hash = %s", c.DCC2Hash)
	}
	if c.DCC2Hashcat() != "$DCC2$10240#alice#"+hex.EncodeToString(seqBytes(16, 0xAA)) {
		t.Fatalf("hashcat format = %s", c.DCC2Hashcat())
	}
}

func buildNLCacheRecord(t *testing.T, cacheKey []byte) []byte {
	t.Helper()
	username := testutil.UTF16LE("alice")
	domain := testutil.UTF16LE("LAB")
	dnsDomain := testutil.UTF16LE("lab.local")
	hash := seqBytes(16, 0xAA)

	// The plaintext starts with the 16-byte DCC2 hash; the user/domain strings
	// begin at offset 0x48.
	plain := make([]byte, 0, 160)
	plain = append(plain, hash...)
	plain = append(plain, make([]byte, 0x48-len(plain))...)
	plain = append(plain, username...)
	plain = append(plain, make([]byte, pad4(len(username))-len(username))...)
	plain = append(plain, domain...)
	plain = append(plain, make([]byte, pad4(len(domain))-len(domain))...)
	plain = append(plain, dnsDomain...)
	plain = append(plain, make([]byte, pad4(len(dnsDomain))-len(dnsDomain))...)
	iv := seqBytes(16, 0x30)
	cipherText := aesCBCEncrypt(t, cacheKey, iv, plain)

	rec := make([]byte, 96+len(cipherText))
	binary.LittleEndian.PutUint16(rec[0:2], uint16(len(username)))
	binary.LittleEndian.PutUint16(rec[2:4], uint16(len(domain)))
	binary.LittleEndian.PutUint16(rec[60:62], uint16(len(dnsDomain)))
	binary.LittleEndian.PutUint32(rec[48:52], 1) // encrypted flag
	copy(rec[64:80], iv)
	copy(rec[96:], cipherText)
	return rec
}
