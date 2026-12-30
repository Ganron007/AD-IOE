package rpc

import (
	"strings"
	"testing"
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
