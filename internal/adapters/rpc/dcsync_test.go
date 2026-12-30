package rpc

import (
	"errors"
	"testing"
	"time"

	msdrsr "github.com/TheManticoreProject/Manticore/network/dcerpc/ms-protocols/ms-drsr"
)

func TestConfigureDRSRPortReauthorizesResolvedPort(t *testing.T) {
	old := resolveEPM
	t.Cleanup(func() { resolveEPM = old })
	var resolverHost string
	var authorizedPort int
	resolveEPM = func(host string, mapperPort int, uuid string, major, minor uint16, timeout time.Duration) (int, error) {
		resolverHost = host
		if mapperPort != 135 || uuid != "e3514235-4b06-11d1-ab04-00c04fc2dcd2" || major != 4 || minor != 0 {
			t.Fatalf("unexpected EPM lookup: host=%s port=%d uuid=%s version=%d.%d", host, mapperPort, uuid, major, minor)
		}
		return 49152, nil
	}
	c := msdrsr.New("10.0.0.5", nil)
	err := configureDRSRPort(c, DCSyncOptions{
		Host: "10.0.0.5",
		AuthorizePort: func(host string, port int) error {
			if host != "10.0.0.5" {
				t.Fatalf("authorization host=%q", host)
			}
			authorizedPort = port
			return nil
		},
	})
	if err != nil {
		t.Fatal(err)
	}
	if resolverHost != "10.0.0.5" || authorizedPort != 49152 {
		t.Fatalf("resolverHost=%q authorizedPort=%d", resolverHost, authorizedPort)
	}
}

func TestConfigureDRSRPortStopsOnAuthorizationDenial(t *testing.T) {
	old := resolveEPM
	t.Cleanup(func() { resolveEPM = old })
	resolveEPM = func(string, int, string, uint16, uint16, time.Duration) (int, error) { return 49152, nil }
	denied := errors.New("port denied")
	c := msdrsr.New("10.0.0.5", nil)
	if err := configureDRSRPort(c, DCSyncOptions{Host: "10.0.0.5", AuthorizePort: func(string, int) error { return denied }}); !errors.Is(err, denied) {
		t.Fatalf("authorization denial = %v", err)
	}
}
