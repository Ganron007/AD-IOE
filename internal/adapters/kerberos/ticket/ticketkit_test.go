package ticket

import (
	"bytes"
	"path/filepath"
	"strings"
	"testing"

	"github.com/TheManticoreProject/Manticore/network/kerberos/v5/credcache/ccache"
	"github.com/TheManticoreProject/Manticore/network/kerberos/v5/credcache/keytab"
)

func TestInspectCCache(t *testing.T) {
	cc := &ccache.CCache{
		DefaultPrincipal: ccache.Principal{Realm: "LAB.LOCAL", Components: []string{"alice"}},
		Credentials: []ccache.Credential{{
			Client:    ccache.Principal{Realm: "LAB.LOCAL", Components: []string{"alice"}},
			Server:    ccache.Principal{Realm: "LAB.LOCAL", Components: []string{"krbtgt", "LAB.LOCAL"}},
			Key:       ccache.Keyblock{EType: 18},
			AuthTime:  1766000000,
			StartTime: 1766000000,
			EndTime:   1766086400,
			Ticket:    []byte{0x01, 0x02},
		}},
	}
	path := filepath.Join(t.TempDir(), "alice.ccache")
	if err := cc.Save(path); err != nil {
		t.Fatal(err)
	}
	info, err := InspectTicketFile(path)
	if err != nil {
		t.Fatalf("InspectTicketFile: %v", err)
	}
	if info.Format != "ccache" || info.DefaultPrincipal != "alice@LAB.LOCAL" || info.TicketCount != 1 {
		t.Fatalf("unexpected inspect: %+v", info)
	}
	if len(info.Credentials) != 1 || info.Credentials[0].Server != "krbtgt/LAB.LOCAL@LAB.LOCAL" || info.Credentials[0].EType != 18 {
		t.Fatalf("unexpected credential: %+v", info.Credentials)
	}
}

func TestInspectKeytab(t *testing.T) {
	kt := keytab.New()
	kt.Add(keytab.Principal{Realm: "LAB.LOCAL", Components: []string{"alice"}}, 18, bytes.Repeat([]byte{0x11}, 32), 7)
	path := filepath.Join(t.TempDir(), "alice.keytab")
	if err := kt.Save(path); err != nil {
		t.Fatal(err)
	}
	info, err := InspectTicketFile(path)
	if err != nil {
		t.Fatalf("InspectTicketFile: %v", err)
	}
	if info.Format != "keytab" || len(info.Keys) != 1 || info.Keys[0].Principal != "alice@LAB.LOCAL" || info.Keys[0].KVNO != 7 || info.Keys[0].EType != 18 {
		t.Fatalf("unexpected keytab inspect: %+v", info)
	}
}

func TestInspectUnknownExtension(t *testing.T) {
	if _, err := InspectTicketFile("ticket.bin"); err == nil {
		t.Fatal("unknown extension must error")
	}
}

func TestHashAndGPPHelpers(t *testing.T) {
	if got := HashNTHex("password"); got != "8846f7eaee8fb117ad06bdd830b7586c" {
		t.Fatalf("NT hash = %s", got)
	}
	if got := HashLMHex("password"); got != "e52cac67419a9a224a3b108f3fa6cb6d" {
		t.Fatalf("LM hash = %s", got)
	}
	if got := HashDCCHex("alice", "password"); len(got) != 32 {
		t.Fatalf("DCC hash = %s", got)
	}
	if got := HashDCC2Hashcat("alice", "Password123!", 10240); !strings.HasPrefix(got, "$DCC2$10240#alice#") {
		t.Fatalf("DCC2 hash = %s", got)
	}
	plain, err := GPPDecrypt("bdajdgpjZqolVYI3h2O2mp+JpxDuZd0xoi2M86z7JuI=")
	if err != nil || plain != "Podalirius" {
		t.Fatalf("GPPDecrypt = %q, %v", plain, err)
	}
}
