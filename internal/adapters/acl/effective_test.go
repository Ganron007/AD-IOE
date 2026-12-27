package acl

import "testing"

func TestEffectiveRightsInheritance(t *testing.T) {
	aces := []ACE{
		{ObjectDN: "DC=lab,DC=local", TrusteeSID: "S-1-5-21-1-2-3-1105", TypeValue: 0, Mask: 0x80000000, Inherited: true},
		{ObjectDN: "CN=child,DC=lab,DC=local", TrusteeSID: "S-1-5-21-1-2-3-1105", TypeValue: 0, Mask: 0x40000000},
	}
	got := EffectiveRightsForObject(aces, []string{"S-1-5-21-1-2-3-1105"}, "CN=child,DC=lab,DC=local")
	if got["CN=child,DC=lab,DC=local"] != 0xC0000000 {
		t.Fatalf("inherited effective rights = %#x", got["CN=child,DC=lab,DC=local"])
	}
}
