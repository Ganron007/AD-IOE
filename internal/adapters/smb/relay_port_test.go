package smb

import (
	"errors"
	"testing"
	"time"
)

func TestResolveRelayRPCPortReauthorizesDynamicPort(t *testing.T) {
	old := resolveEPM
	t.Cleanup(func() { resolveEPM = old })
	calls := 0
	resolveEPM = func(host string, mapperPort int, uuid string, major, minor uint16, timeout time.Duration) (int, error) {
		calls++
		if host != "10.0.0.10" || mapperPort != 135 || uuid != "12345678-1234-abcd-ef00-0123456789ab" {
			t.Fatalf("unexpected EPM lookup: host=%s port=%d uuid=%s", host, mapperPort, uuid)
		}
		return 49152, nil
	}
	var authorized int
	port, err := resolveRelayRPCPort(RelayOptions{
		TargetHost: "10.0.0.10", RPCPort: 135, InterfaceUUID: "12345678-1234-abcd-ef00-0123456789ab",
		AuthorizePort: func(_ string, port int) error { authorized = port; return nil },
	})
	if err != nil || port != 49152 || authorized != 49152 || calls != 1 {
		t.Fatalf("port=%d authorized=%d calls=%d err=%v", port, authorized, calls, err)
	}
}

func TestResolveRelayRPCPortStopsOnAuthorizationDenial(t *testing.T) {
	old := resolveEPM
	t.Cleanup(func() { resolveEPM = old })
	resolveEPM = func(string, int, string, uint16, uint16, time.Duration) (int, error) { return 49152, nil }
	denied := errors.New("port denied")
	if _, err := resolveRelayRPCPort(RelayOptions{
		TargetHost: "10.0.0.10", RPCPort: 135, InterfaceUUID: "12345678-1234-abcd-ef00-0123456789ab",
		AuthorizePort: func(string, int) error { return denied },
	}); !errors.Is(err, denied) {
		t.Fatalf("authorization denial = %v", err)
	}
}

func TestResolveRelayRPCPortExplicitPortSkipsEPM(t *testing.T) {
	old := resolveEPM
	t.Cleanup(func() { resolveEPM = old })
	resolveEPM = func(string, int, string, uint16, uint16, time.Duration) (int, error) {
		t.Fatal("explicit RPC port must not query EPM")
		return 0, nil
	}
	var authorized int
	port, err := resolveRelayRPCPort(RelayOptions{
		TargetHost: "10.0.0.10", RPCPort: 445, InterfaceUUID: "12345678-1234-abcd-ef00-0123456789ab",
		AuthorizePort: func(_ string, port int) error { authorized = port; return nil },
	})
	if err != nil || port != 445 || authorized != 445 {
		t.Fatalf("port=%d authorized=%d err=%v", port, authorized, err)
	}
}
