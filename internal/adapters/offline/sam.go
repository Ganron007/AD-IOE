package offline

import (
	"bytes"
	"encoding/binary"
	"encoding/hex"
	"fmt"
	"sort"
	"strconv"
	"strings"
	"time"

	"github.com/Ganron007/AD-IOE/internal/core/model"

	"github.com/TheManticoreProject/Manticore/windows/registry/regf"
)

// SAMAccount is one local account recovered from a SAM hive.
type SAMAccount struct {
	Name            string
	RID             uint32
	LMHash          []byte
	NTHash          []byte
	Disabled        bool
	PasswordLastSet time.Time
}

// LMHashHex returns the lowercase hex LM hash.
func (a SAMAccount) LMHashHex() string { return hex.EncodeToString(a.LMHash) }

// NTHashHex returns the lowercase hex NT hash.
func (a SAMAccount) NTHashHex() string { return hex.EncodeToString(a.NTHash) }

// SecretsdumpLine formats the account as "name:rid:lm:nt:::".
func (a SAMAccount) SecretsdumpLine() string {
	return fmt.Sprintf("%s:%d:%s:%s:::", a.Name, a.RID, a.LMHashHex(), a.NTHashHex())
}

var (
	emptyLMHash = mustHex("aad3b435b51404eeaad3b435b51404ee")
	emptyNTHash = mustHex("31d6cfe0d16ae931b73c59d7e0c089c0")
)

// SAMEntities converts local SAM accounts into model entities without secret
// material (hashes are never placed in entity data).
func SAMEntities(accounts []SAMAccount, artifactID string) []model.Entity {
	out := make([]model.Entity, 0, len(accounts))
	for _, a := range accounts {
		acctType := "user"
		if strings.HasSuffix(strings.TrimSpace(a.Name), "$") {
			acctType = "machine"
		}
		adminCount := uint32(0)
		if a.RID == 500 {
			adminCount = 1
		}
		data := map[string]any{
			"sam_account_name": a.Name,
			"rid":              a.RID,
			"enabled":          !a.Disabled,
			"account_type":     acctType,
			"admin_count":      adminCount,
		}
		if fp := HashFingerprint(a.NTHash); fp != "" {
			data["nt_hash_fingerprint"] = fp
		}
		if fp := HashFingerprint(a.LMHash); fp != "" {
			data["lm_hash_fingerprint"] = fp
		}
		if !a.PasswordLastSet.IsZero() {
			data["pwd_last_set"] = a.PasswordLastSet.Format(time.RFC3339)
		}
		ent := model.Entity{
			Type: "account",
			Key:  fmt.Sprintf("rid:%d", a.RID),
			Name: a.Name,
			Data: data,
		}
		if artifactID != "" {
			ent.EvidenceRefs = []model.EvidenceRef{{ArtifactID: artifactID, Locator: fmt.Sprintf("sam:rid=%d", a.RID)}}
		}
		out = append(out, ent)
	}
	return out
}

const (
	samQwertyConst  = "!@#$%^&*()qwertyUIOPAzxcvbnmQQQQQQQQQQQQ)(*@&%\x00"
	samDigitsConst  = "0123456789012345678901234567890123456789\x00"
	lmPasswordConst = "LMPASSWORD\x00"
	ntPasswordConst = "NTPASSWORD\x00"
)

// DumpSAM derives the boot key from systemPath and dumps local accounts from
// the SAM hive at samPath.
func DumpSAM(samPath, systemPath string) ([]SAMAccount, error) {
	bootKey, err := DeriveBootKey(systemPath)
	if err != nil {
		return nil, err
	}
	return DumpSAMWithBootKey(samPath, bootKey)
}

// DumpSAMWithBootKey dumps local accounts from a SAM hive using a caller-supplied
// 16-byte boot key.
func DumpSAMWithBootKey(samPath string, bootKey []byte) ([]SAMAccount, error) {
	if len(bootKey) < 16 {
		return nil, fmt.Errorf("offline: boot key must be at least 16 bytes")
	}
	h, err := regf.Open(samPath)
	if err != nil {
		return nil, fmt.Errorf("offline: open SAM hive: %w", err)
	}
	defer h.Close()

	_, fData, err := h.GetValue(`Domains\Account`, "F")
	if err != nil {
		return nil, fmt.Errorf("offline: read SAM account F value: %w", err)
	}
	hashedBootKey, err := hashedBootKeyFromDomainF(fData, bootKey[:16])
	if err != nil {
		return nil, err
	}
	rids, err := h.EnumKey(`Domains\Account\Users`)
	if err != nil {
		return nil, fmt.Errorf("offline: enumerate SAM users: %w", err)
	}
	sort.Strings(rids)
	var accounts []SAMAccount
	for _, sub := range rids {
		if strings.EqualFold(sub, "Names") {
			continue
		}
		rid, err := strconv.ParseUint(sub, 16, 32)
		if err != nil {
			continue
		}
		_, vData, err := h.GetValue(`Domains\Account\Users\`+sub, "V")
		if err != nil {
			return nil, fmt.Errorf("offline: read V value for RID %s: %w", sub, err)
		}
		name, lmBlob, ntBlob, err := parseSAMUserV(vData)
		if err != nil {
			return nil, fmt.Errorf("offline: parse V value for RID %s: %w", sub, err)
		}
		acct := SAMAccount{Name: name, RID: uint32(rid)}
		if _, uf, err := h.GetValue(`Domains\Account\Users\`+sub, "F"); err == nil {
			acct.Disabled, acct.PasswordLastSet = parseSAMUserF(uf)
		}
		styleBlob := ntBlob
		if len(styleBlob) == 0 {
			styleBlob = lmBlob
		}
		newStyle := !(len(styleBlob) >= 3 && styleBlob[2] == 0x01)
		if len(lmBlob) > 0 {
			lm, err := decryptSAMHash(hashedBootKey, acct.RID, lmBlob, lmPasswordConst, newStyle)
			if err != nil {
				return nil, fmt.Errorf("offline: decrypt LM hash for %s: %w", name, err)
			}
			acct.LMHash = lm
		}
		if len(ntBlob) > 0 {
			nt, err := decryptSAMHash(hashedBootKey, acct.RID, ntBlob, ntPasswordConst, newStyle)
			if err != nil {
				return nil, fmt.Errorf("offline: decrypt NT hash for %s: %w", name, err)
			}
			acct.NTHash = nt
		}
		if len(acct.LMHash) == 0 {
			acct.LMHash = append([]byte(nil), emptyLMHash...)
		}
		if len(acct.NTHash) == 0 {
			acct.NTHash = append([]byte(nil), emptyNTHash...)
		}
		accounts = append(accounts, acct)
	}
	sort.Slice(accounts, func(i, j int) bool { return accounts[i].RID < accounts[j].RID })
	return accounts, nil
}

// hashedBootKeyFromDomainF decrypts the SAM "hashed boot key" from the
// DOMAIN_ACCOUNT_F "F" value. Key0 starts at offset 0x68. Revision 1 is the RC4
// form (SAM_KEY_DATA); revision 2 is the AES form (SAM_KEY_DATA_AES).
func hashedBootKeyFromDomainF(f []byte, bootKey []byte) ([]byte, error) {
	const key0Offset = 0x68
	if len(f) < key0Offset+4 {
		return nil, fmt.Errorf("offline: SAM F value too short (%d bytes)", len(f))
	}
	key0 := f[key0Offset:]
	switch key0[0] {
	case 1:
		if len(key0) < 56 {
			return nil, fmt.Errorf("offline: SAM_KEY_DATA too short")
		}
		salt := key0[8:24]
		key := key0[24:40]
		checksum := key0[40:56]
		rc4Key := md5Parts(salt, []byte(samQwertyConst), bootKey[:16], []byte(samDigitsConst))
		enc := make([]byte, 0, 32)
		enc = append(enc, key...)
		enc = append(enc, checksum...)
		out, err := rc4XOR(rc4Key, enc)
		if err != nil {
			return nil, fmt.Errorf("offline: RC4 hashed boot key: %w", err)
		}
		check := md5Parts(out[:16], []byte(samDigitsConst), out[:16], []byte(samQwertyConst))
		if !bytes.Equal(check, out[16:32]) {
			return nil, fmt.Errorf("offline: hashed boot key checksum mismatch (SysKey startup password in use?)")
		}
		return out[:16], nil
	case 2:
		if len(key0) < 32 {
			return nil, fmt.Errorf("offline: SAM_KEY_DATA_AES too short")
		}
		salt := key0[16:32]
		dataLen := int(binary.LittleEndian.Uint32(key0[12:16]))
		if dataLen < 0 || 32+dataLen > len(key0) {
			return nil, fmt.Errorf("offline: SAM_KEY_DATA_AES length out of range")
		}
		plain, err := aesCBCDecrypt(bootKey[:16], key0[32:32+dataLen], salt)
		if err != nil {
			return nil, fmt.Errorf("offline: AES hashed boot key: %w", err)
		}
		if len(plain) < 16 {
			return nil, fmt.Errorf("offline: AES hashed boot key too short")
		}
		return plain[:16], nil
	default:
		return nil, fmt.Errorf("offline: unsupported SAM key revision %d", key0[0])
	}
}

// parseSAMUserV extracts the account name and raw LM/NT hash blobs from a user
// "V" value. Offsets are relative to the payload starting at 0xCC.
func parseSAMUserV(v []byte) (name string, lmBlob, ntBlob []byte, err error) {
	const dataOffset = 0xCC
	if len(v) < dataOffset {
		return "", nil, nil, fmt.Errorf("V value too short (%d bytes)", len(v))
	}
	nameOff := int(le32(v[0x0C:0x10]))
	nameLen := int(le32(v[0x10:0x14]))
	lmOff := int(le32(v[0x9C:0xA0]))
	lmLen := int(le32(v[0xA0:0xA4]))
	ntOff := int(le32(v[0xA8:0xAC]))
	ntLen := int(le32(v[0xAC:0xB0]))
	body := v[dataOffset:]
	if nameOff < 0 || nameLen < 0 || nameOff+nameLen > len(body) {
		return "", nil, nil, fmt.Errorf("name range out of bounds")
	}
	if lmOff < 0 || lmLen < 0 || lmOff+lmLen > len(body) {
		return "", nil, nil, fmt.Errorf("LM hash range out of bounds")
	}
	if ntOff < 0 || ntLen < 0 || ntOff+ntLen > len(body) {
		return "", nil, nil, fmt.Errorf("NT hash range out of bounds")
	}
	name = strings.TrimRight(decodeUTF16LE(body[nameOff:nameOff+nameLen]), "\x00")
	if lmLen > 0 {
		lmBlob = append([]byte(nil), body[lmOff:lmOff+lmLen]...)
	}
	if ntLen > 0 {
		ntBlob = append([]byte(nil), body[ntOff:ntOff+ntLen]...)
	}
	return name, lmBlob, ntBlob, nil
}

// parseSAMUserF extracts the disabled flag and pwdLastSet timestamp from a user
// "F" value (USER_ACCOUNT_F).
func parseSAMUserF(f []byte) (disabled bool, pwdLastSet time.Time) {
	if len(f) >= 58 {
		grouped := binary.LittleEndian.Uint16(f[56:58])
		disabled = grouped&0x0001 != 0
	}
	if len(f) >= 32 {
		ft := binary.LittleEndian.Uint64(f[24:32])
		pwdLastSet = filetimeToTime(ft)
	}
	return disabled, pwdLastSet
}

// decryptSAMHash decrypts a single stored SAM hash blob (old-style RC4 + DES,
// or new-style AES + DES) into the 16-byte plaintext LM/NT hash.
func decryptSAMHash(hashedBootKey []byte, rid uint32, blob []byte, constant string, newStyle bool) ([]byte, error) {
	if len(hashedBootKey) < 16 {
		return nil, fmt.Errorf("hashed boot key too short")
	}
	key1, key2 := deriveDESKeys(rid)
	var middle []byte
	if !newStyle {
		if len(blob) < 20 {
			return nil, fmt.Errorf("old-style hash blob too short (%d bytes)", len(blob))
		}
		rc4Key := md5Parts(hashedBootKey[:16], le32B(rid), []byte(constant))
		out, err := rc4XOR(rc4Key, blob[4:20])
		if err != nil {
			return nil, err
		}
		middle = out
	} else {
		if len(blob) < 24+16 {
			return nil, fmt.Errorf("AES hash blob too short (%d bytes)", len(blob))
		}
		salt := blob[8:24]
		plain, err := aesCBCDecrypt(hashedBootKey[:16], blob[24:], salt)
		if err != nil {
			return nil, err
		}
		if len(plain) < 16 {
			return nil, fmt.Errorf("AES hash plaintext too short")
		}
		middle = plain[:16]
	}
	first, err := desDecryptECB(key1, middle[:8])
	if err != nil {
		return nil, err
	}
	second, err := desDecryptECB(key2, middle[8:16])
	if err != nil {
		return nil, err
	}
	return append(first, second...), nil
}

func le32B(v uint32) []byte {
	var b [4]byte
	binary.LittleEndian.PutUint32(b[:], v)
	return b[:]
}
