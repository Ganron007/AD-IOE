// Package keycred parses Windows Hello for Business / msDS-KeyCredentialLink
// blobs. Manticore types never leak out.
package keycred

import (
	"crypto/sha256"
	"encoding/hex"
	"fmt"
	"strings"
	"time"

	"github.com/TheManticoreProject/Manticore/network/ldap"
	"github.com/TheManticoreProject/Manticore/windows/cng/bcrypt/keys"
	"github.com/TheManticoreProject/Manticore/windows/keycredentiallink"
	"github.com/TheManticoreProject/Manticore/windows/keycredentiallink/key/source"
	"github.com/TheManticoreProject/Manticore/windows/keycredentiallink/key/usage"
)

// Credential is a normalized KeyCredentialLink entry without raw key material.
type Credential struct {
	Identifier       string    `json:"identifier"`
	KeyHash          string    `json:"key_hash,omitempty"`
	KeyMaterialFP    string    `json:"key_material_fingerprint,omitempty"`
	Usage            string    `json:"usage,omitempty"`
	UsageValue       uint8     `json:"usage_value"`
	LegacyUsage      string    `json:"legacy_usage,omitempty"`
	Source           string    `json:"source,omitempty"`
	SourceValue      uint8     `json:"source_value"`
	DeviceID         string    `json:"device_id,omitempty"`
	CreationTime     time.Time `json:"creation_time,omitempty"`
	LastLogonTime    time.Time `json:"last_logon_time,omitempty"`
	IntegrityValid   bool      `json:"integrity_valid"`
	RawDNWithBinary  string    `json:"dn_with_binary"`
	Anomalous        bool      `json:"anomalous,omitempty"`
	AnomalyReasons   []string  `json:"anomaly_reasons,omitempty"`
	PrivilegedKey    bool      `json:"privileged_key,omitempty"`
	SuspiciousSource bool      `json:"suspicious_source,omitempty"`
}

// ParseDNWithBinary parses a single msDS-KeyCredentialLink attribute value.
func ParseDNWithBinary(value string) (Credential, error) {
	value = strings.TrimSpace(value)
	if value == "" {
		return Credential{}, fmt.Errorf("keycred: empty attribute value")
	}
	var dnb ldap.DNWithBinary
	if _, err := dnb.Unmarshal([]byte(value)); err != nil {
		return Credential{}, fmt.Errorf("keycred: parse DNWithBinary: %w", err)
	}
	return ParseBinary(dnb.BinaryData)
}

// ParseBinary parses the raw KEYCREDENTIALLINK_BLOB carried by a
// msDS-KeyCredentialLink value. It is used by selective removal, where the
// LDAP helper passes only the binary blob rather than the DN-with-binary.
func ParseBinary(raw []byte) (Credential, error) {
	if len(raw) == 0 {
		return Credential{}, fmt.Errorf("keycred: empty binary blob")
	}
	var kc keycredentiallink.KeyCredentialLink
	if _, err := kc.Unmarshal(raw); err != nil {
		return Credential{}, fmt.Errorf("keycred: parse KeyCredentialLink: %w", err)
	}
	return credentialFromKCL(&kc, ""), nil
}

func credentialFromKCL(kc *keycredentiallink.KeyCredentialLink, rawDNWithBinary string) Credential {
	cred := Credential{
		Identifier:      kc.Identifier,
		KeyHash:         hex.EncodeToString(kc.KeyHash),
		LegacyUsage:     kc.LegacyUsage,
		RawDNWithBinary: rawDNWithBinary,
		IntegrityValid:  kc.CheckIntegrity(),
	}
	if kc.KeyMaterial != nil {
		if fp, ok := publicKeyFingerprint(kc.KeyMaterial); ok {
			cred.KeyMaterialFP = fp
		} else {
			cred.AnomalyReasons = append(cred.AnomalyReasons, "private-key-material")
		}
	} else {
		cred.AnomalyReasons = append(cred.AnomalyReasons, "missing-key-material")
	}
	if kc.Usage != nil {
		cred.UsageValue = kc.Usage.Value
		cred.Usage = UsageName(kc.Usage.Value)
	} else {
		cred.AnomalyReasons = append(cred.AnomalyReasons, "missing-key-usage")
	}
	if expected := kc.ComputeKeyIdentifier(); expected != "" && !strings.EqualFold(expected, kc.Identifier) {
		cred.AnomalyReasons = append(cred.AnomalyReasons, "key-id-mismatch")
	}
	if kc.Source != nil {
		cred.SourceValue = kc.Source.Value
		cred.Source = kc.Source.String()
	}
	if kc.DeviceId != nil {
		cred.DeviceID = strings.ToLower(kc.DeviceId.ToFormatD())
	}
	if kc.CreationTime != nil {
		cred.CreationTime = kc.CreationTime.GetTime().UTC()
	}
	if kc.LastLogonTime != nil {
		cred.LastLogonTime = kc.LastLogonTime.GetTime().UTC()
	}
	Classify(&cred)
	return cred
}

// publicKeyFingerprint returns a SHA-256 fingerprint over the marshalled key
// material, but only for public key blobs. Some vendored Fingerprint methods
// include private components (primes, ECC scalar, DSA exponent), so they must
// never be persisted in a workspace or report.
func publicKeyFingerprint(km interface {
	Marshal() ([]byte, error)
}) (string, bool) {
	switch km.(type) {
	case *keys.BCRYPT_RSA_PRIVATE_KEY, *keys.BCRYPT_ECC_PRIVATE_KEY, *keys.BCRYPT_DSA_PRIVATE_KEY:
		return "", false
	}
	raw, err := km.Marshal()
	if err != nil {
		return "", false
	}
	return "sha256:" + SHA256Hex(raw), true
}

// ParseAll parses every msDS-KeyCredentialLink value on an object.
func ParseAll(values []string) ([]Credential, error) {
	out := make([]Credential, 0, len(values))
	for _, v := range values {
		c, err := ParseDNWithBinary(v)
		if err != nil {
			return nil, err
		}
		out = append(out, c)
	}
	return out, nil
}

// UsageName maps a KEY_USAGE integer to a readable name.
func UsageName(v uint8) string {
	switch v {
	case usage.KeyUsage_AdminKey:
		return "AdminKey"
	case usage.KeyUsage_NGC:
		return "NGC"
	case usage.KeyUsage_STK:
		return "STK"
	case usage.KeyUsage_BitlockerRecovery:
		return "BitLockerRecovery"
	case usage.KeyUsage_Other:
		return "Other"
	case usage.KeyUsage_FIDO:
		return "FIDO"
	case usage.KeyUsage_FEK:
		return "FEK"
	case usage.KeyUsage_DPAPI:
		return "DPAPI"
	default:
		return fmt.Sprintf("Unknown(%d)", v)
	}
}

// Classify marks key-credential anomalies used by inventory and rules: a
// privileged (AdminKey) credential, an invalid integrity hash, a missing
// device ID while the key claims to be a device-bound STK, or an Azure AD key
// source on a domain object with no device.
func Classify(c *Credential) {
	reasons := append([]string(nil), c.AnomalyReasons...)
	if c.UsageValue == usage.KeyUsage_AdminKey {
		c.PrivilegedKey = true
		reasons = append(reasons, "admin-key")
	}
	if !c.IntegrityValid {
		reasons = append(reasons, "invalid-integrity")
	}
	if c.SourceValue == source.KeySource_AzureAD {
		c.SuspiciousSource = true
		reasons = append(reasons, "azuread-source")
	}
	if c.UsageValue == usage.KeyUsage_STK && c.DeviceID == "" {
		reasons = append(reasons, "device-key-without-device-id")
	}
	if !c.CreationTime.IsZero() && c.CreationTime.After(time.Now().UTC().Add(24*time.Hour)) {
		reasons = append(reasons, "future-creation-time")
	}
	if len(reasons) > 0 {
		c.Anomalous = true
		c.AnomalyReasons = reasons
	}
}

// SHA256Hex is a small helper for stable non-secret key identifiers.
func SHA256Hex(b []byte) string {
	s := sha256.Sum256(b)
	return hex.EncodeToString(s[:])
}
