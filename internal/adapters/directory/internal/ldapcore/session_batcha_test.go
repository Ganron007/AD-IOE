package ldapcore

import "testing"

func TestKerberosOptionsPropagatePinnedKDCAndRealmMap(t *testing.T) {
	opts := ConnectOptions{
		Host: "dc01.lab.local", Domain: "lab.local", User: "alice", Password: "pw",
		UseKerberos: true, KDC: "dc01.lab.local", Realm: "lab.local",
		CCache: "user.ccache", Kirbi: "user.kirbi", Keytab: "user.keytab", AESKey: "00112233445566778899aabbccddeeff",
		RealmKDCs: map[string]string{"other.local": "dc02.other.local"},
	}
	k := kerberosOptions(opts, "dc01.lab.local")
	if k.Username != "alice" || k.Realm != "LAB.LOCAL" || k.KDC != "dc01.lab.local" {
		t.Fatalf("kerberos options = %+v", k)
	}
	if k.CCachePath != "user.ccache" || k.KirbiPath != "user.kirbi" || k.KeytabPath != "user.keytab" || k.AESKeyHex != opts.AESKey {
		t.Fatalf("kerberos credential material not propagated: %+v", k)
	}
	if k.KDCResolver == nil {
		t.Fatal("pinned KDC resolver not wired")
	}
	if host, err := k.KDCResolver("other.local"); err != nil || host != "dc02.other.local" {
		t.Fatalf("cross-realm resolver = %q, %v", host, err)
	}
	if host, err := k.KDCResolver("LAB.LOCAL"); err != nil || host != "dc01.lab.local" {
		t.Fatalf("home realm resolver = %q, %v", host, err)
	}
	if _, err := k.KDCResolver("unmapped.local"); err == nil {
		t.Fatal("unmapped realm must not fall back to unpinned DNS")
	}
}
