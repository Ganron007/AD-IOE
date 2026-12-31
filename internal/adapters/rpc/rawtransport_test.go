package rpc

import (
	"strings"
	"testing"

	"github.com/TheManticoreProject/Manticore/network/dcerpc/v5/pdu"
	kerberosv5 "github.com/TheManticoreProject/Manticore/network/kerberos/v5"
)

func TestInvokeRawTransportValidationBeforeDial(t *testing.T) {
	if _, err := InvokeRawTransport(HostOpsOptions{Host: "127.0.0.1"}, "tcp", "not-a-uuid", 1, 0, "", 0, nil); err == nil || !strings.Contains(err.Error(), "interface UUID") {
		t.Fatalf("invalid UUID error = %v", err)
	}
	if _, err := InvokeRawTransport(HostOpsOptions{Host: "127.0.0.1"}, "tcp", "12345678-1234-abcd-ef00-0123456789ab", 1, 0, "", 0, nil); err == nil || !strings.Contains(err.Error(), "explicit TCP port") {
		t.Fatalf("TCP without port error = %v", err)
	}
	if _, err := InvokeRawTransport(HostOpsOptions{Host: "127.0.0.1"}, "udp", "12345678-1234-abcd-ef00-0123456789ab", 1, 0, "", 0, nil); err == nil || !strings.Contains(err.Error(), "unsupported raw RPC transport") {
		t.Fatalf("unsupported transport error = %v", err)
	}
	if _, err := InvokeRawTransport(HostOpsOptions{Host: "127.0.0.1"}, "smb", "12345678-1234-abcd-ef00-0123456789ab", 1, 0, "", 0, nil); err == nil || !strings.Contains(err.Error(), "named pipe") {
		t.Fatalf("SMB without pipe error = %v", err)
	}
}

func TestKerberosTCPBinderConfiguresPacketPrivacyAuthLevel(t *testing.T) {
	kc := kerberosv5.NewClient("alice", "LAB.LOCAL", "dc01.lab.local")
	binder := newKerberosTCPBinder("127.0.0.1", 135, kc, "host/dc01.lab.local")
	if binder.AuthLevel != pdu.AuthLevelPktPrivacy {
		t.Fatalf("Kerberos TCP AuthLevel = %d, want %d (AuthLevelPktPrivacy)", binder.AuthLevel, pdu.AuthLevelPktPrivacy)
	}
	if binder.AuthLevel == 0 {
		t.Fatal("Kerberos TCP binder must not leave AuthLevel unset")
	}
	if binder.Timeout <= 0 || binder.Kerberos != kc || binder.SPN != "host/dc01.lab.local" {
		t.Fatalf("Kerberos TCP binder fields = %+v", binder)
	}
	if binder.Host != "127.0.0.1" || binder.Port != 135 {
		t.Fatalf("Kerberos TCP binder endpoint = %s:%d", binder.Host, binder.Port)
	}
}
