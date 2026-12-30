package smb

import (
	"net"
	"testing"
	"time"
)

func TestNewRelaySMB2TargetUsesBoundedTransport(t *testing.T) {
	target := newRelaySMB2Target(net.ParseIP("127.0.0.1"), 445, 2*time.Second)
	if target == nil || target.Transport == nil {
		t.Fatalf("relay SMB2 target missing transport: %+v", target)
	}
	if target.GetPort() != 445 || !target.GetHost().Equal(net.ParseIP("127.0.0.1")) {
		t.Fatalf("relay SMB2 target host/port = %v:%d", target.GetHost(), target.GetPort())
	}
	// A zero timeout must also select the bounded transport path rather than nil.
	if target := newRelaySMB2Target(net.ParseIP("127.0.0.1"), 445, 0); target == nil || target.Transport == nil {
		t.Fatal("default relay SMB2 target missing transport")
	}
}
