package directory

import (
	"testing"

	gldap "github.com/go-ldap/ldap/v3"

	"github.com/Ganron007/AD-IOE/internal/adapters/acl"
	aclmodify "github.com/Ganron007/AD-IOE/internal/adapters/acl/modify"
	"github.com/Ganron007/AD-IOE/internal/adapters/keycred/compose"
	"github.com/Ganron007/AD-IOE/internal/core/model"
)

func TestEntitiesFromEntriesACLAndKeyCred(t *testing.T) {
	const baseSDDL = "O:SYG:SYD:"
	domainSD := sdWithACEs(t, baseSDDL, aclmodify.ACETemplate{
		TrusteeSID: "S-1-5-21-1-2-3-1105", Mask: 0x00000100, ExtendedRightGUID: acl.GUIDReplicationGetChanges,
	})
	adminSD := sdWithACEs(t, baseSDDL, aclmodify.ACETemplate{
		TrusteeSID: "S-1-5-21-1-2-3-1105", Mask: 0x00040000, // WriteDACL
	})
	priv, blob, err := compose.NewCNGRSAKey(2048)
	if err != nil {
		t.Fatalf("NewCNGRSAKey: %v", err)
	}
	_ = priv
	wsDN := "CN=WS01,CN=Computers,DC=lab,DC=local"
	kcValue, err := compose.ComposeForComputer(wsDN, blob)
	if err != nil {
		t.Fatalf("ComposeForComputer: %v", err)
	}

	entries := []*gldap.Entry{
		entry("CN=Alice,OU=Users,DC=lab,DC=local", map[string][]string{
			"objectClass":    {"top", "person", "user"},
			"objectSid":      {string(binarySID(1105))},
			"sAMAccountName": {"alice"},
		}),
		entry(wsDN, map[string][]string{
			"objectClass":            {"top", "person", "user", "computer"},
			"objectSid":              {string(binarySID(2001))},
			"sAMAccountName":         {"WS01$"},
			"msDS-KeyCredentialLink": {kcValue},
			"userAccountControl":     {"4096"},
		}),
		entry("CN=Domain Admins,CN=Users,DC=lab,DC=local", map[string][]string{
			"objectClass":    {"top", "group"},
			"objectSid":      {string(binarySID(512))},
			"sAMAccountName": {"Domain Admins"},
			"member":         {"CN=Alice,OU=Users,DC=lab,DC=local"},
		}),
		entry("DC=lab,DC=local", map[string][]string{
			"objectClass":          {"top", "domain", "domainDNS"},
			"name":                 {"lab"},
			"objectSid":            {string(binarySID(1000))},
			"nTSecurityDescriptor": {domainSD},
		}),
		entry("CN=AdminSDHolder,CN=System,DC=lab,DC=local", map[string][]string{
			"objectClass":          {"top", "container"},
			"name":                 {"AdminSDHolder"},
			"nTSecurityDescriptor": {adminSD},
		}),
	}
	ents, err := EntitiesFromEntries(entries, SnapshotOptions{ArtifactID: "art-snap", IncludeACLs: true, IncludeKeyCred: true})
	if err != nil {
		t.Fatalf("EntitiesFromEntries: %v", err)
	}
	byType := map[string][]model.Entity{}
	for _, e := range ents {
		byType[e.Type] = append(byType[e.Type], e)
	}
	for _, e := range byType["account"] {
		if e.Name == "alice" && e.Data["privileged_member"] != true {
			t.Errorf("privileged group membership not propagated: %+v", e.Data)
		}
	}
	for _, e := range byType["group"] {
		if e.Name == "Domain Admins" && e.Data["privileged_group"] != true {
			t.Errorf("privileged group not marked: %+v", e.Data)
		}
	}
	if len(byType["key_credential"]) != 1 {
		t.Fatalf("key_credential entities: %+v", byType["key_credential"])
	}
	kc := byType["key_credential"][0]
	if kc.Data["owner_dn"] != wsDN || kc.Data["owner_name"] != "WS01$" {
		t.Errorf("unexpected keycred owner: %+v", kc.Data)
	}
	if len(byType["ace"]) != 2 {
		t.Fatalf("got %d ACEs: %+v", len(byType["ace"]), byType["ace"])
	}
	var domainEntity, adminACE, domainACE model.Entity
	for _, e := range byType["domain"] {
		domainEntity = e
	}
	for _, a := range byType["ace"] {
		if a.Data["object_type"] == "adminsdholder" {
			adminACE = a
		}
		if a.Data["object_type"] == "domain" {
			domainACE = a
		}
	}
	if domainACE.Key == "" || domainACE.Data["trustee_sid"] != "S-1-5-21-1-2-3-1105" {
		t.Errorf("domain ACE missing/incorrect: %+v", domainACE)
	}
	if domainACE.Data["dcsync"] != true || domainACE.Data["dangerous"] != true {
		t.Errorf("domain ACE not flagged as DCSync: %+v", domainACE.Data)
	}
	if len(adminACE.Key) == 0 || adminACE.Data["object_type"] != "adminsdholder" {
		t.Errorf("AdminSDHolder ACE missing: %+v", adminACE)
	}
	if domainEntity.Data["acl_dangerous_count"] != 1 {
		t.Errorf("domain acl_dangerous_count = %v", domainEntity.Data["acl_dangerous_count"])
	}
	if rights, _ := domainEntity.Data["dcsync_rights"].([]string); len(rights) != 1 {
		t.Errorf("domain dcsync_rights = %+v", domainEntity.Data["dcsync_rights"])
	}
}

func TestEntitiesFromEntriesWithoutOptionalData(t *testing.T) {
	entries := []*gldap.Entry{
		entry("CN=Alice,OU=Users,DC=lab,DC=local", map[string][]string{
			"objectClass":    {"top", "person", "user"},
			"objectSid":      {string(binarySID(1105))},
			"sAMAccountName": {"alice"},
		}),
	}
	ents, err := EntitiesFromEntries(entries, SnapshotOptions{ArtifactID: "art"})
	if err != nil {
		t.Fatal(err)
	}
	for _, e := range ents {
		if e.Type == "key_credential" || e.Type == "ace" {
			t.Errorf("unexpected optional entity without flags: %s", e.Type)
		}
	}
}
