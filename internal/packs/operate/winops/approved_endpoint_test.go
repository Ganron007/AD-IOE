package winops

import (
	"net/netip"
	"testing"

	"github.com/Ganron007/AD-IOE/internal/core/policy"
)

func TestPinnedFromApprovedSelectsExactHostPortRegardlessOfOrder(t *testing.T) {
	approved := []policy.Endpoint{
		{Host: "kdc.lab.test", Port: 88, Addr: netip.MustParseAddr("10.0.0.10")},
		{Host: "callback.lab.test", Port: 445, Addr: netip.MustParseAddr("10.0.0.20")},
		{Host: "target.lab.test", Port: 445, Addr: netip.MustParseAddr("10.0.0.30")},
	}
	target, err := pinnedFromApproved(approved, "target.lab.test", 445)
	if err != nil {
		t.Fatalf("select target: %v", err)
	}
	if target.DialHost() != "10.0.0.30" || target.Port != 445 {
		t.Fatalf("selected target = %+v, want 10.0.0.30:445", target)
	}
	callback, err := pinnedFromApproved(approved, "callback.lab.test", 445)
	if err != nil {
		t.Fatalf("select callback: %v", err)
	}
	if callback.DialHost() != "10.0.0.20" {
		t.Fatalf("selected callback = %+v, want 10.0.0.20:445", callback)
	}
	kdc, err := pinnedFromApproved(approved, "kdc.lab.test", 88)
	if err != nil {
		t.Fatalf("select KDC: %v", err)
	}
	if kdc.DialHost() != "10.0.0.10" || kdc.Port != 88 {
		t.Fatalf("selected KDC = %+v, want 10.0.0.10:88", kdc)
	}
	if _, err := pinnedFromApproved(approved, "target.lab.test", 88); err == nil {
		t.Fatal("missing exact host/port endpoint must fail closed")
	}
	if _, err := pinnedFromApproved(approved[:2], "target.lab.test", 445); err == nil {
		t.Fatal("missing target endpoint must fail closed even with other approved endpoints")
	}
}
