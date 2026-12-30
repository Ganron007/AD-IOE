package acl

import (
	"strings"
	"testing"

	"github.com/TheManticoreProject/winacl/rights"
	"github.com/TheManticoreProject/winacl/securitydescriptor"
)

func sddlBytesForTest(t *testing.T, sddl string) []byte {
	t.Helper()
	var sd securitydescriptor.NtSecurityDescriptor
	if _, err := sd.FromSDDLString(sddl); err != nil {
		t.Fatalf("FromSDDLString: %v", err)
	}
	raw, err := sd.Marshal()
	if err != nil {
		t.Fatalf("Marshal: %v", err)
	}
	return raw
}

func TestParseSDDLDCSyncAndExtendedRights(t *testing.T) {
	// Well-known trustee aliases are required here because winacl's SDDL parser
	// does not round-trip arbitrary numeric SIDs; binary descriptors (ParseRaw)
	// preserve every SID.
	const sddl = "O:DAG:DAD:(A;;GA;;;WD)(A;CI;CCDCSDDTCR;;;AU)(A;;CR;1131f6aa-9c07-11d1-f79f-00c04fc2dcd2;;;BA)(A;;CR;1131f6ad-9c07-11d1-f79f-00c04fc2dcd2;;;BA)(A;;CR;00299570-246d-11d0-a768-00aa006e0529;;;DA)"
	sd, err := ParseSDDL(sddl)
	if err != nil {
		t.Fatalf("ParseSDDL: %v", err)
	}
	if sd.OwnerSID == "" || sd.GroupSID == "" {
		t.Fatalf("owner/group not parsed: owner=%q group=%q", sd.OwnerSID, sd.GroupSID)
	}
	if len(sd.DACL) != 5 {
		t.Fatalf("dacl len = %d, want 5: %+v", len(sd.DACL), sd.DACL)
	}
	var foundDCSync, foundForce, foundGeneric, foundExtended bool
	for i := range sd.DACL {
		a := &sd.DACL[i]
		// DCSync is scoped to a non-inherit-only ACE on a domain NC root.
		a.ObjectType = "domain"
		a.ObjectDN = "DC=lab,DC=local"
		ClassifyACE(a)
		if strings.EqualFold(a.ExtendedRightGUID, GUIDReplicationGetChanges) || strings.EqualFold(a.ExtendedRightGUID, GUIDReplicationGetChangesAll) {
			if !a.DCSync {
				t.Errorf("replication ACE not marked DCSync: %+v", a)
			}
			if a.ExtendedRightName == "" {
				t.Errorf("extended right name missing: %+v", a)
			}
			foundDCSync = true
		}
		if strings.EqualFold(a.ExtendedRightGUID, GUIDUserForceChangePassword) {
			foundForce = true
			if !a.Dangerous {
				t.Errorf("force-change-password ACE not dangerous: %+v", a)
			}
			if !strings.Contains(strings.Join(a.DangerousReasons, ","), "ForceChangePassword") {
				t.Errorf("reasons = %v, want ForceChangePassword", a.DangerousReasons)
			}
		}
		if a.TrusteeName == "Everyone" || a.TrusteeSID == "S-1-1-0" {
			foundGeneric = true
			if !a.Dangerous {
				t.Errorf("generic ACE not dangerous: %+v", a)
			}
			if len(a.Rights) == 0 {
				t.Errorf("rights empty")
			}
			if !a.DCSync {
				t.Errorf("GenericAll allow should be DCSync-relevant: %+v", a)
			}
		}
		if a.TrusteeName == "Authenticated Users" {
			foundExtended = true
			if a.ExtendedRightGUID != "" {
				t.Errorf("unexpected GUID %q", a.ExtendedRightGUID)
			}
		}
	}
	if !foundDCSync || !foundForce || !foundGeneric || !foundExtended {
		t.Fatalf("missing ACEs: dcsync=%v force=%v generic=%v extended=%v\n%+v", foundDCSync, foundForce, foundGeneric, foundExtended, sd.DACL)
	}
}

func TestParseSDDLDCSyncGuidsOnly(t *testing.T) {
	const sddl = "O:SYG:SYD:(A;;CR;1131f6aa-9c07-11d1-f79f-00c04fc2dcd2;;;BA)(A;;CR;1131f6ad-9c07-11d1-f79f-00c04fc2dcd2;;;BA)(A;;CR;00299570-246d-11d0-a768-00aa006e0529;;;DA)"
	sd, err := ParseSDDL(sddl)
	if err != nil {
		t.Fatalf("ParseSDDL: %v", err)
	}
	if len(sd.DACL) != 3 {
		t.Fatalf("dacl = %+v", sd.DACL)
	}
	for i := range sd.DACL {
		sd.DACL[i].ObjectType = "domain"
		sd.DACL[i].ObjectDN = "DC=lab,DC=local"
		ClassifyACE(&sd.DACL[i])
	}
	if !sd.DACL[0].DCSync || !sd.DACL[1].DCSync {
		t.Errorf("replication GUIDs should mark DCSync: %+v", sd.DACL[:2])
	}
	if sd.DACL[2].DCSync {
		t.Errorf("force-change-password must not mark DCSync: %+v", sd.DACL[2])
	}
	if sd.DACL[0].Key() == sd.DACL[1].Key() {
		t.Errorf("distinct ACEs share a key")
	}
	if sd.DACL[0].Key() != sd.DACL[0].Key() {
		t.Errorf("ACE key is not stable")
	}
}

func TestParseSDDLDenyAndInheritanceFlags(t *testing.T) {
	const sddl = "O:SYG:SYD:(D;;GA;;;WD)(A;CI;GA;;;AU)(A;IO;GA;;;BA)"
	sd, err := ParseSDDL(sddl)
	if err != nil {
		t.Fatalf("ParseSDDL: %v", err)
	}
	if len(sd.DACL) != 3 {
		t.Fatalf("dacl = %+v", sd.DACL)
	}
	if ACEIsAllow(sd.DACL[0].TypeValue) {
		t.Errorf("deny ACE reported as allow: %+v", sd.DACL[0])
	}
	if sd.DACL[0].Dangerous {
		t.Errorf("deny ACE must not be flagged dangerous: %+v", sd.DACL[0])
	}
	if sd.DACL[1].Inherited {
		t.Errorf("CI ACE flagged inherited: %+v", sd.DACL[1])
	}
	if sd.DACL[2].Inherited {
		t.Errorf("IO ACE flagged inherited: %+v", sd.DACL[2])
	}
	if !sd.DACL[2].InheritOnly {
		t.Errorf("IO ACE not flagged inherit-only: %+v", sd.DACL[2])
	}
}

func TestEffectiveRightsDenyWins(t *testing.T) {
	aces := []ACE{
		{ObjectDN: "cn=x", TrusteeSID: "S-1-5-21-1-1-1-1001", TypeValue: 0x00, Mask: 0x000F01FF},
		{ObjectDN: "cn=x", TrusteeSID: "S-1-5-21-1-1-1-513", TypeValue: 0x00, Mask: 0x00020000},
		{ObjectDN: "cn=x", TrusteeSID: "S-1-5-21-1-1-1-1001", TypeValue: 0x01, Mask: 0x00020000},
	}
	eff := EffectiveRights(aces, []string{"S-1-5-21-1-1-1-1001", "S-1-5-21-1-1-1-513"})
	if eff["cn=x"]&0x00020000 != 0 {
		t.Errorf("deny did not clear bit: %08x", eff["cn=x"])
	}
	if eff["cn=x"]&0x00000001 == 0 {
		t.Errorf("unrelated right lost: %08x", eff["cn=x"])
	}
	if got := DangerousACE(0x000F01FF, 0x00, ""); !got {
		t.Errorf("GenericAll not dangerous")
	}
	if got := DangerousACE(0x00020000, 0x00, GUIDUserForceChangePassword); got {
		t.Errorf("generic write without GenericWrite/GenericAll should not be flagged by DangerousACE")
	}
	if got := DangerousACE(0x10, 0x01, ""); got {
		t.Errorf("deny mask flagged dangerous")
	}
}

func TestGraphPaths(t *testing.T) {
	aces := []ACE{
		{ObjectDN: "S-1-5-21-1-1-1-500", TrusteeSID: "S-1-5-21-1-1-1-1001", TypeValue: 0x00, Mask: 0x000F01FF, Dangerous: true, DangerousReasons: []string{"GenericAll"}},
		{ObjectDN: "S-1-5-21-1-1-1-512", TrusteeSID: "S-1-5-21-1-1-1-500", TypeValue: 0x00, Mask: 0x000F01FF, Dangerous: true, DangerousReasons: []string{"GenericAll"}},
		{ObjectDN: "S-1-5-21-1-1-1-512", TrusteeSID: "S-1-5-21-1-1-1-9999", TypeValue: 0x00, Mask: 0x000F01FF, Dangerous: true, DangerousReasons: []string{"GenericAll"}},
	}
	members := map[string][]string{"S-1-5-21-1-1-1-1002": {"S-1-5-21-1-1-1-512"}}
	edges := BuildGraph(aces, members)
	if len(edges) < 3 {
		t.Fatalf("edges = %+v", edges)
	}
	paths := FindPaths(edges, "s-1-5-21-1-1-1-1001", "S-1-5-21-1-1-1-512")
	if len(paths) == 0 {
		t.Fatalf("no path found")
	}
	if len(paths[0]) != 2 {
		t.Errorf("shortest path should be 2 hops, got %d: %+v", len(paths[0]), paths[0])
	}
	if got := FindPaths(edges, "S-1-1", "S-1-2"); got != nil {
		t.Errorf("unexpected path: %+v", got)
	}
	if got := FindPaths(edges, "", "x"); got != nil {
		t.Errorf("unexpected path for empty from: %+v", got)
	}
}

func TestDCSyncRequiresDomainNCContextAndNotInheritOnly(t *testing.T) {
	// GenericAll on a user/OU is not DCSync.
	userACE := ACE{ObjectType: "user", ObjectDN: "CN=alice,OU=Users,DC=lab,DC=local", TrusteeSID: "S-1-5-21-1-2-3-1001", TypeValue: 0x00, Mask: rights.RIGHT_GENERIC_ALL}
	ClassifyACE(&userACE)
	if userACE.DCSync || !userACE.Dangerous {
		t.Fatalf("user GenericAll DCSync=%v dangerous=%v, want false/true", userACE.DCSync, userACE.Dangerous)
	}
	// GenericAll on a domain NC root is DCSync unless inherit-only.
	domainACE := ACE{ObjectType: "domain", ObjectDN: "DC=lab,DC=local", TrusteeSID: "S-1-5-21-1-2-3-1001", TypeValue: 0x00, Mask: rights.RIGHT_GENERIC_ALL}
	ClassifyACE(&domainACE)
	if !domainACE.DCSync {
		t.Fatalf("domain GenericAll should be DCSync: %+v", domainACE)
	}
	inheritOnly := domainACE
	inheritOnly.InheritOnly = true
	ClassifyACE(&inheritOnly)
	if inheritOnly.DCSync {
		t.Fatalf("inherit-only GenericAll must not be DCSync: %+v", inheritOnly)
	}
	// Replication extended rights are DCSync only on domain NC roots.
	replACE := ACE{ObjectType: "user", ObjectDN: "CN=alice,DC=lab,DC=local", TrusteeSID: "S-1-5-21-1-2-3-1001", TypeValue: 0x00, Mask: rights.RIGHT_DS_CONTROL_ACCESS, ExtendedRightGUID: GUIDReplicationGetChanges}
	ClassifyACE(&replACE)
	if replACE.DCSync {
		t.Fatalf("replication right on non-domain object marked DCSync: %+v", replACE)
	}
	// DN-only domain NC context is accepted when no ObjectType is supplied.
	dnOnly := ACE{ObjectDN: "DC=lab,DC=local", TrusteeSID: "S-1-5-21-1-2-3-1001", TypeValue: 0x00, Mask: rights.RIGHT_DS_CONTROL_ACCESS, ExtendedRightGUID: GUIDReplicationGetChangesAll}
	ClassifyACE(&dnOnly)
	if !dnOnly.DCSync {
		t.Fatalf("domain NC DN replication right should be DCSync: %+v", dnOnly)
	}
}

func TestWritePropertyGUIDClassification(t *testing.T) {
	cases := []struct {
		guid   string
		reason string
	}{
		{GUIDDSKeyCredentialLink, "WriteKeyCredentialLink"},
		{GUIDDSAllowedToActOnBehalfOfOtherIdentity, "WriteRBCD"},
		{GUIDDSServicePrincipalName, "WriteSPN"},
		{GUIDDSMember, "WriteMember"},
		{GUIDDSUserAccountControl, "WriteUserAccountControl"},
		{GUIDDSScriptPath, "WriteScriptPath"},
	}
	for _, tc := range cases {
		a := ACE{TrusteeSID: "S-1-5-21-1-2-3-1001", TypeValue: 0x00, Mask: rights.RIGHT_DS_WRITE_PROPERTY, ExtendedRightGUID: tc.guid}
		ClassifyACE(&a)
		if !a.Dangerous || !strings.Contains(strings.Join(a.DangerousReasons, ","), tc.reason) {
			t.Errorf("WriteProperty %s: dangerous=%v reasons=%v, want %s", tc.guid, a.Dangerous, a.DangerousReasons, tc.reason)
		}
	}
	// A write-property ACE with an unknown property GUID is not promoted to a
	// dangerous ACL abuse by itself.
	unknown := ACE{TrusteeSID: "S-1-5-21-1-2-3-1001", TypeValue: 0x00, Mask: rights.RIGHT_DS_WRITE_PROPERTY, ExtendedRightGUID: "11111111-1111-1111-1111-111111111111"}
	ClassifyACE(&unknown)
	if unknown.Dangerous {
		t.Fatalf("unknown WriteProperty GUID should not be dangerous: %+v", unknown)
	}
}

func TestEffectiveRightsObjectTypeScopedDeny(t *testing.T) {
	const dn = "CN=alice,DC=lab,DC=local"
	const sid = "S-1-5-21-1-2-3-1001"
	aces := []ACE{
		{ObjectDN: dn, TrusteeSID: sid, TypeValue: 0x00, Mask: rights.RIGHT_DS_WRITE_PROPERTY, ExtendedRightGUID: GUIDDSKeyCredentialLink},
		{ObjectDN: dn, TrusteeSID: sid, TypeValue: 0x01, Mask: rights.RIGHT_DS_WRITE_PROPERTY, ExtendedRightGUID: GUIDDSUserAccountControl},
	}
	got := EffectiveRightsForObject(aces, []string{sid}, dn)[dn]
	if got&rights.RIGHT_DS_WRITE_PROPERTY == 0 {
		t.Fatalf("property-scoped deny on unrelated GUID erased WriteProperty allow: %#x", got)
	}
	// Unscoped deny still wins over object-scoped allows.
	aces = append(aces, ACE{ObjectDN: dn, TrusteeSID: sid, TypeValue: 0x01, Mask: rights.RIGHT_DS_WRITE_PROPERTY})
	got = EffectiveRightsForObject(aces, []string{sid}, dn)[dn]
	if got&rights.RIGHT_DS_WRITE_PROPERTY != 0 {
		t.Fatalf("unscoped deny did not clear WriteProperty: %#x", got)
	}
}

func TestFindPathsDiamondThroughSharedNode(t *testing.T) {
	edges := []GraphEdge{
		{From: "start", To: "a", Right: "GenericAll", Kind: "ace"},
		{From: "start", To: "b", Right: "GenericAll", Kind: "ace"},
		{From: "a", To: "c", Right: "GenericAll", Kind: "ace"},
		{From: "b", To: "c", Right: "GenericAll", Kind: "ace"},
		{From: "c", To: "goal", Right: "GenericAll", Kind: "ace"},
	}
	paths := FindPaths(edges, "start", "goal")
	if len(paths) != 2 {
		t.Fatalf("diamond paths = %d, want 2: %+v", len(paths), paths)
	}
}

func TestParseRawRejectsGarbage(t *testing.T) {
	if _, err := ParseRaw([]byte{1, 2, 3}); err == nil {
		t.Errorf("ParseRaw accepted garbage")
	}
	if _, err := ParseSDDL("not-an-sddl"); err == nil {
		t.Errorf("ParseSDDL accepted garbage")
	}
}

func TestParseRawRoundTrip(t *testing.T) {
	sd, err := ParseSDDL("O:SYG:SYD:(A;;GA;;;WD)")
	if err != nil {
		t.Fatalf("ParseSDDL: %v", err)
	}
	// Exercise binary parsing via winacl's SDDL-to-binary marshaling.
	raw := sddlBytesForTest(t, "O:SYG:SYD:(A;;GA;;;WD)")
	sd2, err := ParseRaw(raw)
	if err != nil {
		t.Fatalf("ParseRaw: %v", err)
	}
	if len(sd2.DACL) != 1 || !sd2.DACL[0].Dangerous || sd2.DACL[0].TrusteeSID == "" {
		t.Fatalf("unexpected raw parse: %+v (sddl=%+v)", sd2, sd)
	}
}
