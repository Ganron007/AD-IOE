package offline

import (
	"encoding/binary"
	"encoding/hex"
	"testing"
	"time"

	"github.com/Ganron007/AD-IOE/internal/testutil"
)

const testScrambled = "00112233445566778899aabbccddeeff"

var testBootKey = []byte{0x88, 0x55, 0x44, 0x22, 0xbb, 0x99, 0xdd, 0x33, 0x00, 0x66, 0x11, 0xcc, 0xee, 0xaa, 0xff, 0x77}

func buildDomainF(t *testing.T, bootKey []byte, hashedBootKey []byte, oldStyle bool) []byte {
	t.Helper()
	f := make([]byte, 0x68+80)
	if oldStyle {
		salt := []byte("0123456789abcdef")
		key := hashedBootKey[:16]
		checksum := md5Parts(key, []byte(samDigitsConst), key, []byte(samQwertyConst))
		rc4Key := md5Parts(salt, []byte(samQwertyConst), bootKey, []byte(samDigitsConst))
		enc, err := rc4XOR(rc4Key, append(append([]byte(nil), key...), checksum...))
		if err != nil {
			t.Fatal(err)
		}
		key0 := f[0x68:]
		key0[0] = 1 // revision 1 => RC4 SAM_KEY_DATA
		copy(key0[8:24], salt)
		copy(key0[24:40], enc[:16])
		copy(key0[40:56], enc[16:32])
		return f
	}
	salt := []byte("fedcba9876543210")
	cipherText := aesCBCEncrypt(t, bootKey[:16], salt, hashedBootKey[:16])
	key0 := f[0x68:]
	key0[0] = 2 // revision 2 => AES SAM_KEY_DATA_AES
	binary.LittleEndian.PutUint32(key0[12:16], uint32(len(cipherText)))
	copy(key0[16:32], salt)
	copy(key0[32:], cipherText)
	return f
}

func buildUserV(t *testing.T, rid uint32, name string, lmHash, ntHash []byte, hashedBootKey []byte, oldStyle bool) []byte {
	t.Helper()
	ntConst := "NTPASSWORD\x00"
	lmConst := "LMPASSWORD\x00"
	k1, k2 := deriveDESKeys(rid)

	encodeBlob := func(hash []byte, constant string) []byte {
		middle := append(desEncryptECB(t, k1, hash[:8]), desEncryptECB(t, k2, hash[8:16])...)
		if oldStyle {
			rc4Key := md5Parts(hashedBootKey[:16], le32B(rid), []byte(constant))
			enc, err := rc4XOR(rc4Key, middle)
			if err != nil {
				t.Fatal(err)
			}
			blob := make([]byte, 20)
			blob[0] = 2 // PekID
			binary.LittleEndian.PutUint16(blob[2:4], 1)
			copy(blob[4:], enc)
			return blob
		}
		salt := []byte("saltsalt12345678")
		enc := aesCBCEncrypt(t, hashedBootKey[:16], salt, middle)
		blob := make([]byte, 24+len(enc))
		blob[0] = 2
		binary.LittleEndian.PutUint16(blob[2:4], 2)
		copy(blob[8:24], salt)
		copy(blob[24:], enc)
		return blob
	}
	lmBlob := encodeBlob(lmHash, lmConst)
	ntBlob := encodeBlob(ntHash, ntConst)

	var nameUTF16 []byte
	for _, c := range []rune(name) {
		var b [2]byte
		binary.LittleEndian.PutUint16(b[:], uint16(c))
		nameUTF16 = append(nameUTF16, b[:]...)
	}
	body := append([]byte(nil), nameUTF16...)
	lmOff := len(body)
	body = append(body, lmBlob...)
	ntOff := len(body)
	body = append(body, ntBlob...)

	v := make([]byte, 204+len(body))
	binary.LittleEndian.PutUint32(v[0x0C:0x10], 0)
	binary.LittleEndian.PutUint32(v[0x10:0x14], uint32(len(nameUTF16)))
	binary.LittleEndian.PutUint32(v[0x9C:0xA0], uint32(lmOff))
	binary.LittleEndian.PutUint32(v[0xA0:0xA4], uint32(len(lmBlob)))
	binary.LittleEndian.PutUint32(v[0xA8:0xAC], uint32(ntOff))
	binary.LittleEndian.PutUint32(v[0xAC:0xB0], uint32(len(ntBlob)))
	copy(v[204:], body)
	return v
}

func buildUserF(disabled bool, pwdLastSet time.Time) []byte {
	f := make([]byte, 80)
	var grouped uint16
	if disabled {
		grouped |= 0x0001
	}
	binary.LittleEndian.PutUint16(f[56:58], grouped)
	binary.LittleEndian.PutUint64(f[24:32], timeToFiletime(pwdLastSet))
	return f
}

func buildSAMHive(t *testing.T, bootKey, hashedBootKey []byte, oldStyle bool, accounts []struct {
	rid      uint32
	name     string
	lm, nt   []byte
	disabled bool
	pwdSet   time.Time
}) testutil.HiveKey {
	t.Helper()
	users := testutil.HiveKey{Name: "Users"}
	for _, a := range accounts {
		ridHex := hex.EncodeToString([]byte{byte(a.rid >> 24), byte(a.rid >> 16), byte(a.rid >> 8), byte(a.rid)})
		users.Subkeys = append(users.Subkeys, testutil.HiveKey{
			Name: ridHex,
			Values: []testutil.HiveValue{
				{Name: "F", Type: testutil.RegBinary, Data: buildUserF(a.disabled, a.pwdSet)},
				{Name: "V", Type: testutil.RegBinary, Data: buildUserV(t, a.rid, a.name, a.lm, a.nt, hashedBootKey, oldStyle)},
			},
		})
	}
	return testutil.HiveKey{
		Name: "SAM",
		Subkeys: []testutil.HiveKey{
			{Name: "Domains", Subkeys: []testutil.HiveKey{
				{Name: "Account",
					Values:  []testutil.HiveValue{{Name: "F", Type: testutil.RegBinary, Data: buildDomainF(t, bootKey, hashedBootKey, oldStyle)}},
					Subkeys: []testutil.HiveKey{users},
				},
			}},
		},
	}
}

func TestDumpSAMOldAndNewStyle(t *testing.T) {
	lmHash := mustHexOffline(t, "e52cac67419a9a224a3b108f3fa6cb6d")
	ntHash := mustHexOffline(t, "8846f7eaee8fb117ad06bdd830b7586c")
	pwdSet := time.Date(2026, 1, 2, 3, 4, 5, 0, time.UTC)

	for _, oldStyle := range []bool{false, true} {
		hashedBootKey := seqBytes(16, 0x40)
		systemPath := writeTempHive(t, buildSystemHive(testScrambled, false))
		samRoot := buildSAMHive(t, testBootKey, hashedBootKey, oldStyle, []struct {
			rid      uint32
			name     string
			lm, nt   []byte
			disabled bool
			pwdSet   time.Time
		}{
			{rid: 500, name: "Administrator", lm: lmHash, nt: ntHash, disabled: false, pwdSet: pwdSet},
			{rid: 1001, name: "guest2", lm: emptyLMHash, nt: emptyNTHash, disabled: true, pwdSet: time.Time{}},
		})
		samPath := writeTempHive(t, samRoot)
		accounts, err := DumpSAM(samPath, systemPath)
		if err != nil {
			t.Fatalf("DumpSAM(oldStyle=%v): %v", oldStyle, err)
		}
		if len(accounts) != 2 {
			t.Fatalf("got %d accounts, want 2", len(accounts))
		}
		admin := accounts[0]
		if admin.RID != 500 || admin.Name != "Administrator" {
			t.Fatalf("unexpected admin account: %+v", admin)
		}
		if admin.LMHashHex() != "e52cac67419a9a224a3b108f3fa6cb6d" || admin.NTHashHex() != "8846f7eaee8fb117ad06bdd830b7586c" {
			t.Fatalf("oldStyle=%v wrong hashes LM=%s NT=%s", oldStyle, admin.LMHashHex(), admin.NTHashHex())
		}
		if admin.Disabled {
			t.Fatal("admin should be enabled")
		}
		if !admin.PasswordLastSet.Equal(pwdSet) {
			t.Fatalf("pwdLastSet = %s, want %s", admin.PasswordLastSet, pwdSet)
		}
		if admin.SecretsdumpLine() != "Administrator:500:e52cac67419a9a224a3b108f3fa6cb6d:8846f7eaee8fb117ad06bdd830b7586c:::" {
			t.Fatalf("unexpected secretsdump line: %s", admin.SecretsdumpLine())
		}
		guest := accounts[1]
		if guest.RID != 1001 || guest.Name != "guest2" || !guest.Disabled {
			t.Fatalf("unexpected guest account: %+v", guest)
		}
		if guest.NTHashHex() != hex.EncodeToString(emptyNTHash) {
			t.Fatalf("guest NT hash = %s", guest.NTHashHex())
		}
	}
}

func TestHashedBootKeyChecksumFailure(t *testing.T) {
	bootKey := testBootKey
	hashed := seqBytes(16, 0x11)
	f := buildDomainF(t, bootKey, hashed, true)
	// Corrupt the checksum bytes inside Key0.
	f[0x68+40] ^= 0xFF
	if _, err := hashedBootKeyFromDomainF(f, bootKey); err == nil {
		t.Fatal("expected checksum failure")
	}
}
