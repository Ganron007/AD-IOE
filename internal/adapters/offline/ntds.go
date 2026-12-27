package offline

import (
	"crypto/sha256"
	"encoding/binary"
	"encoding/hex"
	"fmt"
	"sort"
	"strconv"
	"strings"
	"time"

	"github.com/Ganron007/AD-IOE/internal/core/model"

	"github.com/TheManticoreProject/Manticore/windows/database/ese"
	"github.com/TheManticoreProject/Manticore/windows/database/ntds"
)

// Well-known AD attribute IDs (used as the numeric suffix of "ATT<x><id>"
// ESE columns). Columns are resolved by suffix so a different encoding letter
// in a given database does not matter.
const (
	attrIDPwdLastSet         uint32 = 589920
	attrIDLastLogon          uint32 = 589876
	attrIDLastLogonTimestamp uint32 = 591520
	attrIDSIDHistory         uint32 = 590433
	attrIDServicePrincipal   uint32 = 590595
	attrIDUserPrincipalName  uint32 = 590480
)

// NTDSAccount is one account recovered from ntds.dit with core secret material
// and the extended directory attributes used by the exposure rules.
type NTDSAccount struct {
	SAMAccountName     string
	UPN                string
	RID                uint32
	UserAccountControl uint32
	Enabled            bool
	PasswordLastSet    time.Time
	LastLogonTimestamp time.Time
	AdminCount         uint32
	SPNs               []string
	SIDHistoryPresent  bool
	LMHash             []byte
	NTHash             []byte
}

// LMHashHex returns the lowercase hex LM hash.
func (a NTDSAccount) LMHashHex() string { return hex.EncodeToString(a.LMHash) }

// NTHashHex returns the lowercase hex NT hash.
func (a NTDSAccount) NTHashHex() string { return hex.EncodeToString(a.NTHash) }

// SecretsdumpLine formats the account in secretsdump style.
func (a NTDSAccount) SecretsdumpLine() string {
	return fmt.Sprintf("%s:%d:%s:%s:::", a.SAMAccountName, a.RID, a.LMHashHex(), a.NTHashHex())
}

// IsMachine reports whether the account looks like a computer account.
func (a NTDSAccount) IsMachine() bool {
	return strings.HasSuffix(strings.TrimSpace(a.SAMAccountName), "$")
}

// LoadNTDS reads ntds.dit at ditPath with the supplied boot key and returns all
// security-principal accounts. Raw LM/NT hashes are returned on the struct for
// explicit secret workflows; use NTDSEntities for persistence/reporting.
func LoadNTDS(ditPath string, bootKey []byte) ([]NTDSAccount, error) {
	if len(bootKey) < 16 {
		return nil, fmt.Errorf("offline: boot key must be at least 16 bytes")
	}
	db, err := ese.Open(ditPath)
	if err != nil {
		return nil, fmt.Errorf("offline: open ntds.dit: %w", err)
	}
	defer db.Close()
	table, err := db.Table("datatable")
	if err != nil {
		return nil, fmt.Errorf("offline: open datatable: %w", err)
	}
	attrCols, err := resolveExtendedAttributes(table)
	if err != nil {
		return nil, err
	}

	accounts := map[uint32]*NTDSAccount{}
	err = ntds.Dump(db, bootKey[:16], func(a ntds.Account) error {
		enabled := true
		if a.HasUAC && a.UserAccountControl&0x0002 != 0 {
			enabled = false
		}
		accounts[a.RID] = &NTDSAccount{
			SAMAccountName:     a.SAMAccountName,
			RID:                a.RID,
			UserAccountControl: a.UserAccountControl,
			Enabled:            enabled,
			LMHash:             append([]byte(nil), a.LMHash...),
			NTHash:             append([]byte(nil), a.NTHash...),
		}
		return nil
	})
	if err != nil {
		return nil, fmt.Errorf("offline: dump ntds accounts: %w", err)
	}

	cur, err := table.Rows()
	if err != nil {
		return nil, fmt.Errorf("offline: scan datatable: %w", err)
	}
	for cur.Next() {
		row := cur.Row()
		sid, ok := row.Raw(ntds.AttObjectSid)
		if !ok || len(sid) < 4 {
			continue
		}
		rid := binary.BigEndian.Uint32(sid[len(sid)-4:])
		acct := accounts[rid]
		if acct == nil {
			continue
		}
		upnCol := attrCols["userprincipalname"]
		if upnCol == "" {
			upnCol = ntds.AttUserPrincipalName
		}
		if upn, ok := row.String(upnCol); ok {
			acct.UPN = strings.TrimRight(upn, "\x00")
		}
		if col := attrCols["pwdlastset"]; col != "" {
			if ft, ok := row.Int64(col); ok && ft > 0 {
				acct.PasswordLastSet = filetimeToTime(uint64(ft))
			}
		}
		if col := attrCols["lastlogontimestamp"]; col != "" {
			if ft, ok := row.Int64(col); ok && ft > 0 {
				acct.LastLogonTimestamp = filetimeToTime(uint64(ft))
			}
		} else if col := attrCols["lastlogon"]; col != "" {
			if ft, ok := row.Int64(col); ok && ft > 0 {
				acct.LastLogonTimestamp = filetimeToTime(uint64(ft))
			}
		}
		if col := attrCols["serviceprincipalname"]; col != "" {
			if s, ok := row.String(col); ok {
				acct.SPNs = splitMultiString(s)
			}
		}
		if col := attrCols["sidhistory"]; col != "" {
			if raw, ok := row.Raw(col); ok && len(raw) > 0 {
				acct.SIDHistoryPresent = true
			}
		}
	}
	if err := cur.Err(); err != nil {
		return nil, fmt.Errorf("offline: scan datatable: %w", err)
	}
	out := make([]NTDSAccount, 0, len(accounts))
	for _, a := range accounts {
		out = append(out, *a)
	}
	sort.Slice(out, func(i, j int) bool { return out[i].RID < out[j].RID })
	return out, nil
}

// HashFingerprint returns the SHA-256 hex fingerprint of a raw NT/LM hash.
// It lets rules detect duplicate/reused or empty passwords without ever
// placing raw hash material in the model.
func HashFingerprint(hash []byte) string {
	if len(hash) == 0 {
		return ""
	}
	sum := sha256.Sum256(hash)
	return hex.EncodeToString(sum[:])
}

// NTDSEntities converts accounts to model entities without secret material.
func NTDSEntities(accounts []NTDSAccount, artifactID string) []model.Entity {
	out := make([]model.Entity, 0, len(accounts))
	for _, a := range accounts {
		data := map[string]any{
			"sam_account_name":     a.SAMAccountName,
			"rid":                  a.RID,
			"user_account_control": a.UserAccountControl,
			"enabled":              a.Enabled,
			"admin_count":          a.AdminCount,
			"account_type":         "user",
			"sid_history":          a.SIDHistoryPresent,
		}
		if fp := HashFingerprint(a.NTHash); fp != "" {
			data["nt_hash_fingerprint"] = fp
		}
		if fp := HashFingerprint(a.LMHash); fp != "" {
			data["lm_hash_fingerprint"] = fp
		}
		if a.IsMachine() {
			data["account_type"] = "machine"
		}
		if a.UPN != "" {
			data["upn"] = a.UPN
		}
		if len(a.SPNs) > 0 {
			data["spns"] = a.SPNs
		}
		if !a.PasswordLastSet.IsZero() {
			data["pwd_last_set"] = a.PasswordLastSet.Format(time.RFC3339)
		}
		if !a.LastLogonTimestamp.IsZero() {
			data["last_logon_timestamp"] = a.LastLogonTimestamp.Format(time.RFC3339)
		}
		ent := model.Entity{
			Type: "account",
			Key:  fmt.Sprintf("rid:%d", a.RID),
			Name: a.SAMAccountName,
			Data: data,
		}
		if artifactID != "" {
			ent.EvidenceRefs = []model.EvidenceRef{{ArtifactID: artifactID, Locator: "ntds:rid=" + strconv.FormatUint(uint64(a.RID), 10)}}
		}
		out = append(out, ent)
	}
	return out
}

// resolveExtendedAttributes maps lowercase attribute names to the ESE column
// name that stores them, resolving each known attribute ID to whichever
// "ATT<x><id>" column exists in the datatable.
func resolveExtendedAttributes(table *ese.Table) (map[string]string, error) {
	colByAttrID := map[uint32]string{}
	for _, col := range table.Columns() {
		if !strings.HasPrefix(col.Name, "ATT") || len(col.Name) <= 4 {
			continue
		}
		n, err := strconv.ParseUint(col.Name[4:], 10, 32)
		if err != nil {
			continue
		}
		colByAttrID[uint32(n)] = col.Name
	}
	out := map[string]string{}
	for name, id := range map[string]uint32{
		"pwdlastset":           attrIDPwdLastSet,
		"lastlogon":            attrIDLastLogon,
		"lastlogontimestamp":   attrIDLastLogonTimestamp,
		"sidhistory":           attrIDSIDHistory,
		"serviceprincipalname": attrIDServicePrincipal,
		"userprincipalname":    attrIDUserPrincipalName,
	} {
		if col := colByAttrID[id]; col != "" {
			out[name] = col
		}
	}
	return out, nil
}

func splitMultiString(s string) []string {
	s = strings.TrimRight(s, "\x00")
	if s == "" {
		return nil
	}
	parts := strings.FieldsFunc(s, func(r rune) bool {
		return r == '\x00' || r == ';'
	})
	var out []string
	for _, p := range parts {
		if p = strings.TrimSpace(strings.TrimRight(p, "\x00")); p != "" {
			out = append(out, p)
		}
	}
	return out
}
