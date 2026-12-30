package modify

import (
	"strings"
	"testing"

	"github.com/Ganron007/AD-IOE/internal/adapters/acl"
)

func TestModifyDACLAddAndRemove(t *testing.T) {
	raw, err := EncodeSDDL("O:SYG:SYD:(A;;GA;;;WD)")
	if err != nil {
		t.Fatal(err)
	}
	out, err := ModifyDACL(raw, &ACETemplate{
		TrusteeSID:        "S-1-5-21-1-2-3-1105",
		Mask:              0x00000100,
		ExtendedRightGUID: acl.GUIDReplicationGetChanges,
	}, nil)
	if err != nil {
		t.Fatalf("ModifyDACL add: %v", err)
	}
	sd, err := acl.ParseRaw(out)
	if err != nil {
		t.Fatalf("ParseRaw: %v", err)
	}
	if len(sd.DACL) != 2 {
		t.Fatalf("dacl len=%d: %+v", len(sd.DACL), sd.DACL)
	}
	var added *acl.ACE
	for i := range sd.DACL {
		if sd.DACL[i].TrusteeSID == "S-1-5-21-1-2-3-1105" {
			added = &sd.DACL[i]
		}
	}
	if added == nil {
		t.Fatalf("added ACE missing: %+v", sd.DACL)
	}
	// The ACL engine scopes DCSync to non-inherit-only ACEs on a domain NC.
	added.ObjectType = "domain"
	added.ObjectDN = "DC=lab,DC=local"
	acl.ClassifyACE(added)
	if !added.DCSync || added.ExtendedRightGUID != acl.GUIDReplicationGetChanges {
		t.Errorf("added ACE not parsed as DCSync: %+v", *added)
	}
	if added.Mask != 0x00000100 {
		t.Errorf("mask = %#x", added.Mask)
	}
	// Removing the added ACE keeps the original Everyone ACE.
	reduced, err := ModifyDACL(out, nil, func(a acl.ACE) bool {
		return strings.EqualFold(a.TrusteeSID, "S-1-5-21-1-2-3-1105")
	})
	if err != nil {
		t.Fatalf("ModifyDACL remove: %v", err)
	}
	sd2, err := acl.ParseRaw(reduced)
	if err != nil {
		t.Fatalf("ParseRaw reduced: %v", err)
	}
	if len(sd2.DACL) != 1 || sd2.DACL[0].TrusteeSID != "S-1-1-0" {
		t.Fatalf("unexpected reduced DACL: %+v", sd2.DACL)
	}
	if _, err := ModifyDACL(reduced, nil, func(a acl.ACE) bool { return false }); err == nil {
		t.Errorf("expected error when no ACE matched removal")
	}
}

func TestRightsMaskAndPrivileged(t *testing.T) {
	mask, err := RightsMask("genericall")
	if err != nil || mask != 0x10000000 {
		t.Fatalf("RightsMask genericall = %#x, %v", mask, err)
	}
	mask, err = RightsMask("WriteDACL,WriteOwner")
	if err != nil || mask != 0x000C0000 {
		t.Fatalf("RightsMask = %#x, %v", mask, err)
	}
	if _, err := RightsMask("bogus"); err == nil {
		t.Errorf("expected error for unknown right")
	}
	if !acl.IsPrivilegedTrustee(acl.ACE{TrusteeSID: "S-1-5-21-9-9-9-512"}) {
		t.Errorf("Domain Admins RID 512 should be privileged")
	}
	if acl.IsPrivilegedTrustee(acl.ACE{TrusteeSID: "S-1-5-21-9-9-9-1105"}) {
		t.Errorf("arbitrary user RID should not be privileged")
	}
	if acl.IsPrivilegedTrustee(acl.ACE{TrusteeName: "Everyone"}) {
		t.Errorf("Everyone should not be privileged")
	}
}
