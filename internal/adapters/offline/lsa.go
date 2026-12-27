package offline

import (
	"bytes"
	"crypto/des"
	"crypto/md5"
	"encoding/binary"
	"encoding/hex"
	"fmt"
	"sort"
	"strings"

	"github.com/TheManticoreProject/Manticore/windows/registry/regf"
)

// LSASecret is one decrypted LSA secret value from the SECURITY hive.
type LSASecret struct {
	Name    string
	History bool
	Raw     []byte
}

// CachedCredential is one decrypted cached domain logon entry (DCC2).
type CachedCredential struct {
	Domain         string `json:"domain"`
	Username       string `json:"username"`
	DCC2Hash       string `json:"dcc2_hash"`
	IterationCount int    `json:"iteration_count"`
}

// DCC2Hashcat formats the cached credential in hashcat mode 2100 syntax.
func (c CachedCredential) DCC2Hashcat() string {
	return fmt.Sprintf("$DCC2$%d#%s#%s", c.IterationCount, c.Username, c.DCC2Hash)
}

// DumpLSASecrets decrypts LSA secrets from a SECURITY hive; the boot key comes
// from the SYSTEM hive at systemPath.
func DumpLSASecrets(securityPath, systemPath string, includeHistory bool) ([]LSASecret, error) {
	bootKey, err := DeriveBootKey(systemPath)
	if err != nil {
		return nil, err
	}
	return DumpLSASecretsWithBootKey(securityPath, bootKey, includeHistory)
}

// DumpLSASecretsWithBootKey decrypts LSA secrets using a caller-supplied boot key.
func DumpLSASecretsWithBootKey(securityPath string, bootKey []byte, includeHistory bool) ([]LSASecret, error) {
	if len(bootKey) < 16 {
		return nil, fmt.Errorf("offline: boot key must be at least 16 bytes")
	}
	h, err := regf.Open(securityPath)
	if err != nil {
		return nil, fmt.Errorf("offline: open SECURITY hive: %w", err)
	}
	defer h.Close()

	lsaKey, vista, err := deriveLSAKey(h, bootKey[:16])
	if err != nil {
		return nil, err
	}
	names, err := h.EnumKey(`Policy\Secrets`)
	if err != nil {
		return nil, fmt.Errorf("offline: enumerate LSA secrets: %w", err)
	}
	sort.Strings(names)
	var out []LSASecret
	for _, name := range names {
		if strings.EqualFold(name, "NL$Control") {
			continue
		}
		valueTypes := []string{"CurrVal"}
		if includeHistory {
			valueTypes = append(valueTypes, "OldVal")
		}
		for _, vt := range valueTypes {
			value, err := hiveDefaultValue(h, `Policy\Secrets\`+name+`\`+vt)
			if err != nil || len(value) == 0 {
				continue
			}
			secret, err := decryptLSAValue(vista, lsaKey, value)
			if err != nil {
				continue
			}
			if len(secret) == 0 || bytes.HasPrefix(secret, []byte{0, 0}) {
				continue
			}
			out = append(out, LSASecret{Name: name, History: vt == "OldVal", Raw: secret})
		}
	}
	return out, nil
}

// DumpCachedCredentials decrypts cached domain logon hashes (DCC2) from a
// SECURITY hive. Legacy (pre-Vista PolSecretEncryptionKey) cache decryption is
// not supported.
func DumpCachedCredentials(securityPath, systemPath string) ([]CachedCredential, error) {
	bootKey, err := DeriveBootKey(systemPath)
	if err != nil {
		return nil, err
	}
	return DumpCachedCredentialsWithBootKey(securityPath, bootKey)
}

// DumpCachedCredentialsWithBootKey decrypts cached credentials using a supplied
// boot key.
func DumpCachedCredentialsWithBootKey(securityPath string, bootKey []byte) ([]CachedCredential, error) {
	if len(bootKey) < 16 {
		return nil, fmt.Errorf("offline: boot key must be at least 16 bytes")
	}
	h, err := regf.Open(securityPath)
	if err != nil {
		return nil, fmt.Errorf("offline: open SECURITY hive: %w", err)
	}
	defer h.Close()

	valueNames, err := h.EnumValues(`Cache`)
	if err != nil {
		return nil, nil // no Cache key
	}
	lsaKey, vista, err := deriveLSAKey(h, bootKey[:16])
	if err != nil {
		return nil, err
	}
	if !vista {
		return nil, fmt.Errorf("offline: legacy cached credentials decryption is not supported")
	}
	nlkmData, err := hiveDefaultValue(h, `Policy\Secrets\NL$KM\CurrVal`)
	if err != nil {
		return nil, fmt.Errorf("offline: read NL$KM secret: %w", err)
	}
	nlkmKey, err := decryptLSAValue(vista, lsaKey, nlkmData)
	if err != nil {
		return nil, fmt.Errorf("offline: decrypt NL$KM: %w", err)
	}
	if len(nlkmKey) < 32 {
		return nil, fmt.Errorf("offline: NL$KM secret too short (%d bytes)", len(nlkmKey))
	}
	cacheKey := nlkmKey[16:32]

	iterations := 10240
	if _, data, err := h.GetValue(`Cache`, "NL$IterationCount"); err == nil && len(data) >= 4 {
		raw := binary.LittleEndian.Uint32(data[:4])
		if raw > 10240 {
			iterations = int(raw & 0xFFFFFC00)
		} else {
			iterations = int(raw) * 1024
		}
	}

	var out []CachedCredential
	for _, name := range valueNames {
		if strings.EqualFold(name, "NL$Control") || strings.EqualFold(name, "NL$IterationCount") {
			continue
		}
		_, data, err := h.GetValue(`Cache`, name)
		if err != nil || len(data) < 96 {
			continue
		}
		userLen := int(le16(data[0:2]))
		domainLen := int(le16(data[2:4]))
		dnsLen := int(le16(data[60:62]))
		flags := le32(data[48:52])
		iv := data[64:80]
		if bytes.Equal(iv, make([]byte, 16)) || flags&1 == 0 {
			continue
		}
		plain, err := aesCBCDecrypt(cacheKey, data[96:], iv)
		if err != nil || len(plain) < 0x48+16 {
			continue
		}
		hash := plain[:16]
		body := plain[0x48:]
		if userLen < 0 || userLen > len(body) {
			continue
		}
		username := strings.TrimRight(decodeUTF16LE(body[:userLen]), "\x00")
		pos := pad4(userLen) + pad4(domainLen)
		if pos > len(body) {
			continue
		}
		body = body[pos:]
		if dnsLen > len(body) {
			continue
		}
		domain := strings.TrimRight(decodeUTF16LE(body[:dnsLen]), "\x00")
		out = append(out, CachedCredential{
			Domain:         domain,
			Username:       username,
			DCC2Hash:       hex.EncodeToString(hash),
			IterationCount: iterations,
		})
	}
	return out, nil
}

func hiveDefaultValue(h *regf.Hive, keyPath string) ([]byte, error) {
	_, data, err := h.GetValue(keyPath, "")
	return data, err
}

// deriveLSAKey returns the LSA key from PolEKList (Vista+) or
// PolSecretEncryptionKey (legacy). vista reports which form was used.
func deriveLSAKey(h *regf.Hive, bootKey []byte) (key []byte, vista bool, err error) {
	if data, err := hiveDefaultValue(h, `Policy\PolEKList`); err == nil && len(data) > 0 {
		lsaKey, err := decryptLSAKeyVista(bootKey, data)
		if err != nil {
			return nil, false, err
		}
		return lsaKey, true, nil
	}
	data, err := hiveDefaultValue(h, `Policy\PolSecretEncryptionKey`)
	if err != nil {
		return nil, false, fmt.Errorf("offline: read LSA key (PolEKList/PolSecretEncryptionKey): %w", err)
	}
	if len(data) < 76 {
		return nil, false, fmt.Errorf("offline: PolSecretEncryptionKey too short (%d bytes)", len(data))
	}
	md := md5.New()
	_, _ = md.Write(bootKey[:16])
	for i := 0; i < 1000; i++ {
		_, _ = md.Write(data[60:76])
	}
	tmpKey := md.Sum(nil)
	plain, err := rc4XOR(tmpKey, data[12:60])
	if err != nil {
		return nil, false, err
	}
	if len(plain) < 0x20 {
		return nil, false, fmt.Errorf("offline: legacy LSA key plaintext too short")
	}
	return append([]byte(nil), plain[0x10:0x20]...), false, nil
}

// decryptLSAKeyVista decrypts the first key record from a PolEKList value.
func decryptLSAKeyVista(bootKey, data []byte) ([]byte, error) {
	const lsaSecretHeader = 28 // version(4)+EncKeyID(16)+EncAlgorithm(4)+Flags(4)
	if len(data) < lsaSecretHeader+32+16 {
		return nil, fmt.Errorf("offline: PolEKList value too short (%d bytes)", len(data))
	}
	encrypted := data[lsaSecretHeader:]
	tmpKey := sha256Repeat(bootKey[:16], encrypted[:32], 1000)
	plain, err := aesCBCDecrypt(tmpKey, encrypted[32:], make([]byte, 16))
	if err != nil {
		return nil, fmt.Errorf("offline: decrypt PolEKList: %w", err)
	}
	secret, err := parseLSASecretBlob(plain)
	if err != nil {
		return nil, fmt.Errorf("offline: parse PolEKList blob: %w", err)
	}
	if len(secret) < 52+32 {
		return nil, fmt.Errorf("offline: PolEKList secret too short (%d bytes)", len(secret))
	}
	return append([]byte(nil), secret[52:84]...), nil
}

func parseLSASecretBlob(plain []byte) ([]byte, error) {
	if len(plain) < 16 {
		return nil, fmt.Errorf("LSA secret blob too short")
	}
	length := int(le32(plain[0:4]))
	if length < 0 || 16+length > len(plain) {
		return nil, fmt.Errorf("LSA secret blob length %d out of range (plaintext %d)", length, len(plain))
	}
	return plain[16 : 16+length], nil
}

// decryptLSAValue decrypts a default value of Policy\Secrets\<name>\CurrVal
// (or OldVal) using the LSA key.
func decryptLSAValue(vista bool, lsaKey, data []byte) ([]byte, error) {
	if vista {
		const lsaSecretHeader = 28
		if len(data) < lsaSecretHeader+32+16 {
			return nil, fmt.Errorf("LSA secret value too short (%d bytes)", len(data))
		}
		encrypted := data[lsaSecretHeader:]
		tmpKey := sha256Repeat(lsaKey, encrypted[:32], 1000)
		plain, err := aesCBCDecrypt(tmpKey, encrypted[32:], make([]byte, 16))
		if err != nil {
			return nil, err
		}
		return parseLSASecretBlob(plain)
	}
	return decryptLegacyLSASecret(lsaKey, data)
}

// decryptLegacyLSASecret implements the pre-Vista [MS-LSAD] 5.1.2 DES-based
// secret decryption.
func decryptLegacyLSASecret(key, value []byte) ([]byte, error) {
	if len(value) < 4 {
		return nil, fmt.Errorf("legacy LSA secret too short")
	}
	size := int(le32(value[:4]))
	if size <= 0 || size > len(value) {
		return nil, fmt.Errorf("legacy LSA secret size %d out of range", size)
	}
	cipherText := value[len(value)-size:]
	key0 := append([]byte(nil), key...)
	var plain []byte
	for len(cipherText) > 0 {
		if len(cipherText) < 8 {
			cipherText = append(cipherText, make([]byte, 8-len(cipherText))...)
		}
		if len(key0) < 7 {
			return nil, fmt.Errorf("legacy LSA key too short")
		}
		block, err := des.NewCipher(transformDESKey(key0[:7]))
		if err != nil {
			return nil, err
		}
		var out [8]byte
		block.Decrypt(out[:], cipherText[:8])
		plain = append(plain, out[:]...)
		cipherText = cipherText[8:]
		key0 = key0[7:]
		if len(key0) < 7 {
			key0 = key[len(key0):]
		}
	}
	if len(plain) < 8 {
		return nil, fmt.Errorf("legacy LSA plaintext too short")
	}
	secretLen := int(le32(plain[0:4]))
	if secretLen < 0 || 8+secretLen > len(plain) {
		return nil, fmt.Errorf("legacy LSA secret length %d out of range", secretLen)
	}
	return append([]byte(nil), plain[8:8+secretLen]...), nil
}
