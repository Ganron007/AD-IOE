package adops

import (
	"context"
	"net"
	"net/netip"
	"testing"

	"github.com/Ganron007/AD-IOE/internal/cli"
	"github.com/Ganron007/AD-IOE/internal/core/model"
	"github.com/Ganron007/AD-IOE/internal/core/policy"
)

type adopsKDCResolver map[string][]string

func (r adopsKDCResolver) LookupIPAddr(_ context.Context, host string) ([]net.IPAddr, error) {
	var out []net.IPAddr
	for _, raw := range r[host] {
		out = append(out, net.IPAddr{IP: net.ParseIP(raw)})
	}
	if len(out) == 0 {
		return nil, &net.DNSError{Err: "no such host", Name: host, IsNotFound: true}
	}
	return out, nil
}

func TestAdopsLDAPAndHostOptionsPinKDC(t *testing.T) {
	ws := engagementWS(t, "dc01.lab.test", "member.lab.test", "dc02.other.test")
	auth := cli.AuthFlags{
		Kerberos: true, User: "alice", Password: "pw", Domain: "lab.test", DC: "dc01.lab.test",
		RealmKDCs: cli.RealmKDCList{"OTHER.LOCAL": "dc02.other.test"},
	}
	g := &policy.Gate{Resolver: adopsKDCResolver{
		"dc01.lab.test":   {"10.0.0.10"},
		"member.lab.test": {"10.0.0.30"},
		"dc02.other.test": {"10.0.0.20"},
	}}
	endpoints := append([]policy.Endpoint{{Host: "dc01.lab.test", Port: 389}},
		kerberosPolicyEndpoints(auth, "dc01.lab.test")...)
	decision, err := g.Authorize(policy.Request{
		Capability: capability("operate.test.ldap", "test", "low", model.MutationRead),
		Workspace:  ws, Authorized: true, Endpoints: endpoints,
	})
	if err != nil {
		t.Fatalf("Authorize LDAP endpoints: %v", err)
	}
	c := common{auth: auth, port: 389}
	opts, err := c.ldapConnectOptions("10.0.0.10", decision.Endpoints)
	if err != nil {
		t.Fatalf("ldapConnectOptions: %v", err)
	}
	if opts.Host != "dc01.lab.test" || opts.DialHost != "10.0.0.10" {
		t.Fatalf("LDAP host/dial = %q/%q", opts.Host, opts.DialHost)
	}
	if opts.KDC != "10.0.0.10" {
		t.Fatalf("LDAP KDC = %q, want pinned 10.0.0.10", opts.KDC)
	}
	if opts.RealmKDCs["OTHER.LOCAL"] != "10.0.0.20" {
		t.Fatalf("LDAP realm KDCs = %+v", opts.RealmKDCs)
	}
	// Without approved port-88 endpoints the helper must fail closed.
	if _, err := c.ldapConnectOptions("10.0.0.10", decision.Endpoints[:1]); err == nil {
		t.Fatal("ldapConnectOptions must require approved port-88 KDC endpoint")
	}

	// Member-server target != --dc: host options keep ServerName logical while
	// pinning both target and KDC addresses.
	memberAuth := cli.AuthFlags{
		Kerberos: true, User: "alice", Password: "pw", Domain: "lab.test", DC: "dc01.lab.test",
	}
	memberEndpoints := append([]policy.Endpoint{{Host: "member.lab.test", Port: 445}},
		kerberosPolicyEndpoints(memberAuth, "member.lab.test")...)
	memberDecision, err := g.Authorize(policy.Request{
		Capability: capability("operate.test.account", "test", "low", model.MutationRead),
		Workspace:  ws, Authorized: true, Endpoints: memberEndpoints,
	})
	if err != nil {
		t.Fatalf("Authorize member endpoints: %v", err)
	}
	pinned, ok := policy.FirstApprovedEndpoint(memberDecision.Endpoints, "member.lab.test", 445)
	if !ok || pinned.DialHost() != "10.0.0.30" {
		t.Fatalf("member target endpoint = %+v ok=%v", pinned, ok)
	}
	binding, err := policy.PinKerberosKDC(memberDecision.Endpoints, logicalKDCHost(memberAuth, "member.lab.test"), authRealmKDCs(memberAuth))
	if err != nil {
		t.Fatalf("PinKerberosKDC member: %v", err)
	}
	hostOpts := hostOpsFromAuth(memberAuth, "member.lab.test")
	hostOpts.Host = pinned.DialHost()
	hostOpts.KDC = binding.Home
	if hostOpts.ServerName != "member.lab.test" || hostOpts.Host != "10.0.0.30" || hostOpts.KDC != "10.0.0.10" {
		t.Fatalf("member host options = %+v", hostOpts)
	}
}

func TestAdopsLDAPDialHostSelectsExactEndpointRegardlessOfOrder(t *testing.T) {
	c := common{auth: cli.AuthFlags{DC: "dc01.lab.test", Domain: "lab.test", User: "alice", Password: "pw"}}
	endpoints := []policy.Endpoint{
		{Host: "dc01.lab.test", Port: 88, Addr: netip.MustParseAddr("10.0.0.10")},
		{Host: "callback.lab.test", Port: 445, Addr: netip.MustParseAddr("10.0.0.20")},
		{Host: "dc01.lab.test", Port: 636, Addr: netip.MustParseAddr("10.0.0.40")},
		{Host: "dc01.lab.test", Port: 389, Addr: netip.MustParseAddr("10.0.0.30")},
	}
	host, err := c.ldapDialHostFromApproved(endpoints)
	if err != nil {
		t.Fatalf("ldapDialHostFromApproved: %v", err)
	}
	if host != "10.0.0.30" {
		t.Fatalf("dial host = %q, want LDAP target 10.0.0.30 (not KDC/callback)", host)
	}
	if _, err := c.ldapDialHostFromApproved(endpoints[:2]); err == nil {
		t.Fatal("missing LDAP target endpoint must fail closed")
	}
	// Verified TLS still requires the approved target to exist but must keep
	// dialing the logical hostname.
	c.auth.LDAPS = true
	host, err = c.ldapDialHostFromApproved(endpoints)
	if err != nil || host != "" {
		t.Fatalf("LDAPS logical dial host = %q err=%v, want empty/nil", host, err)
	}
	if _, err := c.ldapDialHostFromApproved(endpoints[:2]); err == nil {
		t.Fatal("LDAPS missing LDAP target endpoint must fail closed")
	}
}
