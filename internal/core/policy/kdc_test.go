package policy

import (
	"testing"
	"time"

	"github.com/Ganron007/AD-IOE/internal/core/workspace"
)

func TestKerberosKDCEndpointsAndPinning(t *testing.T) {
	endpoints := KerberosKDCEndpoints("dc01.lab.test", map[string]string{
		"OTHER.LOCAL": "dc02.other.test",
		"SAME.LOCAL":  "dc01.lab.test",
	})
	if len(endpoints) != 2 {
		t.Fatalf("KDC endpoints = %+v, want deduped home + one realm", endpoints)
	}
	for _, ep := range endpoints {
		if ep.Port != 88 {
			t.Fatalf("KDC endpoint %+v not port 88", ep)
		}
	}

	res := &recordingResolver{ips: map[string][]string{
		"dc01.lab.test":   {"10.0.0.10"},
		"dc02.other.test": {"10.0.0.20"},
	}}
	g := &Gate{Resolver: res}
	ws := testAuthWS(workspace.Scope{Domains: []string{"lab.test", "other.test"}})
	requested := append([]Endpoint{{Host: "member.lab.test", Port: 445}}, endpoints...)
	res.ips["member.lab.test"] = []string{"10.0.0.30"}
	decision, err := g.Authorize(Request{
		Capability: writeCap(), Workspace: ws, Authorized: true,
		Endpoints: requested, Now: time.Date(2026, 12, 20, 12, 0, 0, 0, time.UTC),
	})
	if err != nil {
		t.Fatalf("Authorize with KDC endpoints: %v", err)
	}
	binding, err := PinKerberosKDC(decision.Endpoints, "dc01.lab.test", map[string]string{"OTHER.LOCAL": "dc02.other.test"})
	if err != nil {
		t.Fatalf("PinKerberosKDC: %v", err)
	}
	if binding.Home != "10.0.0.10" || binding.Realms["OTHER.LOCAL"] != "10.0.0.20" {
		t.Fatalf("KDC binding = %+v", binding)
	}
	if ep, ok := FirstApprovedEndpoint(decision.Endpoints, "member.lab.test", 445); !ok || ep.DialHost() != "10.0.0.30" {
		t.Fatalf("target endpoint = %+v ok=%v", ep, ok)
	}
	if _, err := PinKerberosKDC(decision.Endpoints[:1], "dc01.lab.test", nil); err == nil {
		t.Fatal("missing approved KDC endpoint must fail closed")
	}
}
