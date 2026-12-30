package directory

import (
	"encoding/binary"
	"testing"
	"time"
	"unicode/utf16"

	tattributes "github.com/TheManticoreProject/Manticore/windows/activedirectory/attributes"
	gldap "github.com/go-ldap/ldap/v3"

	"github.com/Ganron007/AD-IOE/internal/core/model"
)

func entry(dn string, attrs map[string][]string) *gldap.Entry {
	return gldap.NewEntry(dn, attrs)
}

func binarySID(rid uint32) []byte {
	out := []byte{1, 5, 0, 0, 0, 0, 0, 5, 21, 0, 0, 0, 1, 0, 0, 0, 2, 0, 0, 0, 3, 0, 0, 0}
	var b [4]byte
	binary.LittleEndian.PutUint32(b[:], rid)
	return append(out, b[:]...)
}

func filetime(t time.Time) string {
	const delta = 116444736000000000
	v := uint64(t.Unix())*10_000_000 + delta
	return uint64String(v)
}

func uint64String(v uint64) string {
	var b [20]byte
	i := len(b)
	for {
		i--
		b[i] = byte('0' + v%10)
		v /= 10
		if v == 0 {
			break
		}
	}
	return string(b[i:])
}

func TestSIDString(t *testing.T) {
	s, err := SIDString(binarySID(1000))
	if err != nil {
		t.Fatal(err)
	}
	if s != "S-1-5-21-1-2-3-1000" {
		t.Fatalf("SIDString = %q", s)
	}
}

func TestEntitiesFromEntries(t *testing.T) {
	old := time.Date(2021, 1, 2, 3, 4, 5, 0, time.UTC)
	entries := []*gldap.Entry{
		entry("CN=Alice,OU=Users,DC=lab,DC=local", map[string][]string{
			"objectClass":              {"top", "person", "user"},
			"objectSid":                {string(binarySID(1001))},
			"sAMAccountName":           {"alice"},
			"userPrincipalName":        {"alice@lab.local"},
			"userAccountControl":       {"512"},
			"pwdLastSet":               {filetime(old)},
			"servicePrincipalName":     {"MSSQLSvc/sql.lab.local:1433"},
			"adminCount":               {"1"},
			"sIDHistory":               {string(binarySID(1500))},
			"msDS-AllowedToDelegateTo": {"cifs/files.lab.local"},
		}),
		entry("CN=SQL01,OU=Servers,DC=lab,DC=local", map[string][]string{
			"objectClass":        {"top", "person", "organizationalPerson", "user", "computer"},
			"objectSid":          {string(binarySID(2001))},
			"sAMAccountName":     {"SQL01$"},
			"userAccountControl": {"532480"}, // machine account with TRUSTED_FOR_DELEGATION (0x80000)
		}),
		entry("CN=Domain Admins,CN=Users,DC=lab,DC=local", map[string][]string{
			"objectClass":    {"top", "group"},
			"objectSid":      {string(binarySID(512))},
			"sAMAccountName": {"Domain Admins"},
			"member":         {"CN=Alice,OU=Users,DC=lab,DC=local"},
		}),
		entry("DC=lab,DC=local", map[string][]string{
			"objectClass":               {"top", "domain", "domainDNS"},
			"name":                      {"lab"},
			"ms-DS-MachineAccountQuota": {"10"},
		}),
		entry("CN=lab.local,CN=System,DC=lab,DC=local", map[string][]string{
			"objectClass":    {"top", "leaf", "trustedDomain"},
			"trustPartner":   {"lab.local"},
			"trustDirection": {"3"},
		}),
	}
	entities, err := EntitiesFromEntries(entries, SnapshotOptions{ArtifactID: "art-ldap"})
	if err != nil {
		t.Fatal(err)
	}
	if len(entities) != 5 {
		t.Fatalf("got %d entities, want 5", len(entities))
	}
	byType := map[string][]model.Entity{}
	for _, e := range entities {
		byType[e.Type] = append(byType[e.Type], e)
		if len(e.EvidenceRefs) != 1 || e.EvidenceRefs[0].ArtifactID != "art-ldap" {
			t.Fatalf("entity %s missing evidence: %+v", e.Key, e.EvidenceRefs)
		}
	}
	alice := byType["account"][0]
	if alice.Key != "S-1-5-21-1-2-3-1001" || alice.Name != "alice" || alice.Data["account_type"] != "user" {
		t.Fatalf("unexpected alice entity: %+v", alice)
	}
	if alice.Data["enabled"] != true || alice.Data["admin_count"] != uint32(1) || alice.Data["sid_history"] != true {
		t.Fatalf("unexpected alice data: %+v", alice.Data)
	}
	if spns, _ := alice.Data["spns"].([]string); len(spns) != 1 || spns[0] != "MSSQLSvc/sql.lab.local:1433" {
		t.Fatalf("unexpected spns: %+v", alice.Data["spns"])
	}
	if alice.Data["pwd_last_set"] != old.Format(time.RFC3339) {
		t.Fatalf("pwd_last_set = %v", alice.Data["pwd_last_set"])
	}
	computer := byType["account"][1]
	if computer.Data["account_type"] != "machine" || computer.Data["user_account_control"] != uint32(532480) {
		t.Fatalf("unexpected computer: %+v", computer.Data)
	}
	group := byType["group"][0]
	if group.Name != "Domain Admins" || group.Data["member_count"] != 1 {
		t.Fatalf("unexpected group: %+v", group)
	}
	domain := byType["domain"][0]
	if domain.Data["machine_account_quota"] != uint32(10) {
		t.Fatalf("unexpected domain: %+v", domain.Data)
	}
	trust := byType["trust"][0]
	if trust.Name != "lab.local" || trust.Data["trust_direction"] != uint32(3) {
		t.Fatalf("unexpected trust: %+v", trust)
	}
}

func TestTemplateEntities(t *testing.T) {
	entries := []*gldap.Entry{
		entry("CN=Vuln,CN=Certificate Templates,CN=Public Key Services,CN=Services,CN=Configuration,DC=lab,DC=local", map[string][]string{
			"name":                          {"VulnTemplate"},
			"displayName":                   {"Vulnerable Template"},
			"msPKI-Certificate-Name-Flag":   {"1"},
			"msPKI-Enrollment-Flag":         {"0"},
			"pKIExtendedKeyUsage":           {"1.3.6.1.5.5.7.3.2"},
			"msPKI-Template-Schema-Version": {"2"},
		}),
		entry("CN=Any,CN=Certificate Templates,CN=Public Key Services,CN=Services,CN=Configuration,DC=lab,DC=local", map[string][]string{
			"name":                        {"AnyTemplate"},
			"pKIExtendedKeyUsage":         {"2.5.29.37.0"},
			"msPKI-Certificate-Name-Flag": {"0"},
		}),
	}
	ents := TemplateEntitiesFromEntries(entries, "art-adcs")
	if len(ents) != 2 {
		t.Fatalf("got %d templates", len(ents))
	}
	if ents[0].Type != "certificate_template" || ents[0].Data["enrollee_supplies_subject"] != true || ents[0].Data["client_auth"] != true {
		t.Fatalf("unexpected ESC1 template entity: %+v", ents[0].Data)
	}
	if ents[1].Data["any_purpose"] != true {
		t.Fatalf("unexpected ESC2 template entity: %+v", ents[1].Data)
	}
}

func TestParseGMSAPasswordBlob(t *testing.T) {
	// 240-byte "managed password" bytes is typical; use a UTF-16LE string for testability.
	pass := "SuperSecretGMSA-Passw0rd!"
	u := utf16.Encode([]rune(pass))
	var pwBytes []byte
	for _, c := range u {
		var b [2]byte
		binary.LittleEndian.PutUint16(b[:], c)
		pwBytes = append(pwBytes, b[:]...)
	}
	blob := &tattributes.ManagedPasswordBlob{
		CurrentPasswordBytes:           pwBytes,
		PreviousPasswordBytes:          append([]byte(nil), pwBytes...),
		QueryPasswordIntervalTicks:     864000000000,
		UnchangedPasswordIntervalTicks: 2592000000000,
	}
	raw := tattributes.MarshalManagedPasswordBlob(blob)
	gotPass, gotHash, err := ParseGMSAPasswordBlob(raw)
	if err != nil {
		t.Fatalf("ParseGMSAPasswordBlob: %v", err)
	}
	if gotPass != pass {
		t.Fatalf("password = %q, want %q", gotPass, pass)
	}
	if len(gotHash) != 32 {
		t.Fatalf("hash = %q", gotHash)
	}
	info, err := ParseGMSAPasswordInfo(raw)
	if err != nil {
		t.Fatalf("ParseGMSAPasswordInfo: %v", err)
	}
	if !info.HasPreviousPassword {
		t.Fatal("expected HasPreviousPassword true")
	}
	if info.QueryPasswordIntervalTicks != 864000000000 || info.UnchangedPasswordIntervalTicks != 2592000000000 {
		t.Fatalf("interval metadata = %+v", info)
	}
	noPrev := &tattributes.ManagedPasswordBlob{CurrentPasswordBytes: pwBytes, QueryPasswordIntervalTicks: 1, UnchangedPasswordIntervalTicks: 1}
	info, err = ParseGMSAPasswordInfo(tattributes.MarshalManagedPasswordBlob(noPrev))
	if err != nil || info.HasPreviousPassword {
		t.Fatalf("no previous metadata = %+v err=%v", info, err)
	}
	if _, _, err := ParseGMSAPasswordBlob([]byte("short")); err == nil {
		t.Fatal("short blob must error")
	}
}
