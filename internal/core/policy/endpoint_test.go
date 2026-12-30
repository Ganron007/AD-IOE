package policy

import (
	"context"
	"errors"
	"fmt"
	"net"
	"net/netip"
	"testing"
	"time"

	"github.com/Ganron007/AD-IOE/internal/core/workspace"
)

type recordingResolver struct {
	ips   map[string][]string
	err   error
	calls []string
}

func (r *recordingResolver) LookupIPAddr(_ context.Context, host string) ([]net.IPAddr, error) {
	r.calls = append(r.calls, host)
	if r.err != nil {
		return nil, r.err
	}
	raw, ok := r.ips[host]
	if !ok {
		return nil, fmt.Errorf("no fake record for %s", host)
	}
	out := make([]net.IPAddr, 0, len(raw))
	for _, s := range raw {
		out = append(out, net.IPAddr{IP: net.ParseIP(s)})
	}
	return out, nil
}

func testAuthWS(scope workspace.Scope) *workspace.Workspace {
	from := time.Date(2026, 12, 1, 0, 0, 0, 0, time.UTC)
	until := time.Date(2026, 12, 31, 0, 0, 0, 0, time.UTC)
	return &workspace.Workspace{
		Kind:          workspace.KindEngagement,
		Profile:       string(ProfileOperate),
		Scope:         scope,
		Authorization: &workspace.Authorization{AuthorizedBy: "CISO", Reference: "ENG-PIN", ValidFrom: &from, ValidUntil: &until},
	}
}

func TestAuthorizeResolvesAndPins(t *testing.T) {
	res := &recordingResolver{ips: map[string][]string{"dc01.lab.local": {"10.0.0.5", "fd00::5"}}}
	g := &Gate{Resolver: res}
	ws := testAuthWS(workspace.Scope{Hosts: []string{"dc01.lab.local"}})
	req := Request{
		Capability: writeCap(), Workspace: ws, Authorized: true,
		Endpoints: []Endpoint{{Host: "dc01.lab.local", Port: 445}},
		Now:       time.Date(2026, 12, 20, 12, 0, 0, 0, time.UTC),
	}
	decision, err := g.Authorize(req)
	if err != nil {
		t.Fatalf("Authorize: %v", err)
	}
	if len(decision.Endpoints) != 2 {
		t.Fatalf("approved endpoints = %+v, want 2 resolved addresses", decision.Endpoints)
	}
	if got := decision.Endpoints[0].DialHost(); got != "10.0.0.5" {
		t.Fatalf("first pinned host = %q", got)
	}
	if got := decision.Endpoints[0].DialAddress(); got != "10.0.0.5:445" {
		t.Fatalf("first dial address = %q", got)
	}
	if got := decision.Endpoints[1].DialAddress(); got != "[fd00::5]:445" {
		t.Fatalf("IPv6 dial address = %q", got)
	}
	if len(res.calls) != 1 || res.calls[0] != "dc01.lab.local" {
		t.Fatalf("resolver calls = %v", res.calls)
	}
}

func TestAuthorizeDeniesExcludedResolvedIP(t *testing.T) {
	res := &recordingResolver{ips: map[string][]string{"dc01.lab.local": {"10.0.0.5", "10.0.0.99"}}}
	g := &Gate{Resolver: res}
	ws := testAuthWS(workspace.Scope{
		Hosts:        []string{"dc01.lab.local"},
		ExcludeHosts: []string{"10.0.0.99"},
	})
	req := Request{
		Capability: writeCap(), Workspace: ws, Authorized: true,
		Endpoints: []Endpoint{{Host: "dc01.lab.local", Port: 445}},
		Now:       time.Date(2026, 12, 20, 12, 0, 0, 0, time.UTC),
	}
	if _, err := g.Authorize(req); err == nil || !IsDenial(err) {
		t.Fatalf("DNS answer containing excluded IP must be denied, got %v", err)
	}
}

func TestAuthorizeCIDRScopeRequiresEveryResolvedAddress(t *testing.T) {
	ws := testAuthWS(workspace.Scope{Hosts: []string{"10.0.0.0/24"}})
	now := time.Date(2026, 12, 20, 12, 0, 0, 0, time.UTC)
	for name, test := range map[string]struct {
		ips     []string
		allowed bool
	}{
		"inside CIDR":   {[]string{"10.0.0.5"}, true},
		"outside CIDR":  {[]string{"10.0.1.5"}, false},
		"mixed answers": {[]string{"10.0.0.5", "10.0.1.5"}, false},
	} {
		t.Run(name, func(t *testing.T) {
			g := &Gate{Resolver: &recordingResolver{ips: map[string][]string{"dc01.lab.local": test.ips}}}
			_, err := g.Authorize(Request{
				Capability: writeCap(), Workspace: ws, Authorized: true,
				Endpoints: []Endpoint{{Host: "dc01.lab.local", Port: 445}}, Now: now,
			})
			if test.allowed && err != nil {
				t.Fatalf("expected allowed, got %v", err)
			}
			if !test.allowed && (err == nil || !IsDenial(err)) {
				t.Fatalf("expected denial, got %v", err)
			}
		})
	}
}

func TestAuthorizePortRestrictions(t *testing.T) {
	ws := testAuthWS(workspace.Scope{Hosts: []string{"10.0.0.0/24"}, Ports: []string{"445", "135"}})
	now := time.Date(2026, 12, 20, 12, 0, 0, 0, time.UTC)
	g := &Gate{Resolver: &recordingResolver{ips: map[string][]string{"dc01.lab.local": {"10.0.0.5"}}}}
	base := Request{Capability: writeCap(), Workspace: ws, Authorized: true, Now: now}

	req := base
	req.Endpoints = []Endpoint{{Host: "10.0.0.5", Port: 445}}
	if _, err := g.Authorize(req); err != nil {
		t.Fatalf("allowed port denied: %v", err)
	}
	for name, ep := range map[string]Endpoint{
		"disallowed port": {Host: "10.0.0.5", Port: 389},
		"missing port":    {Host: "10.0.0.5"},
		"zero port":       {Host: "10.0.0.5", Port: 0},
	} {
		req.Endpoints = []Endpoint{ep}
		if _, err := g.Authorize(req); err == nil || !IsDenial(err) {
			t.Errorf("%s: expected denial, got %v", name, err)
		}
	}
	req.Endpoints = nil
	req.Targets = []string{"10.0.0.5"}
	if _, err := g.Authorize(req); err == nil || !IsDenial(err) {
		t.Fatalf("legacy target without port must be denied when ports are restricted")
	}
}

func TestAuthorizeDeniesResolutionFailure(t *testing.T) {
	g := &Gate{Resolver: &recordingResolver{err: errors.New("dns down")}}
	ws := testAuthWS(workspace.Scope{Hosts: []string{"dc01.lab.local"}})
	_, err := g.Authorize(Request{
		Capability: writeCap(), Workspace: ws, Authorized: true,
		Endpoints: []Endpoint{{Host: "dc01.lab.local", Port: 445}},
		Now:       time.Date(2026, 12, 20, 12, 0, 0, 0, time.UTC),
	})
	if err == nil || !IsDenial(err) {
		t.Fatalf("resolution failure must be a policy denial, got %v", err)
	}
}

func TestPreviewIsLexicalAndDoesNotResolve(t *testing.T) {
	res := &recordingResolver{ips: map[string][]string{"dc01.lab.local": {"10.0.0.5"}}}
	g := &Gate{Resolver: res}
	ws := testAuthWS(workspace.Scope{Hosts: []string{"dc01.lab.local"}})
	base := Request{
		Capability: writeCap(), Workspace: ws, Authorized: true,
		Endpoints: []Endpoint{{Host: "dc01.lab.local", Port: 445}},
		Now:       time.Date(2026, 12, 20, 12, 0, 0, 0, time.UTC),
	}
	decision, err := g.Preview(base)
	if err != nil {
		t.Fatalf("Preview: %v", err)
	}
	if len(res.calls) != 0 {
		t.Fatalf("Preview performed DNS lookups: %v", res.calls)
	}
	pinned, ok := decision.First()
	if !ok || pinned.Addr.IsValid() || pinned.DialHost() != "dc01.lab.local" {
		t.Fatalf("preview endpoint = %+v", pinned)
	}
	base.Endpoints = []Endpoint{{Host: "outside.example", Port: 445}}
	if _, err := g.Preview(base); err == nil || !IsDenial(err) {
		t.Fatalf("out-of-scope preview must be denied, got %v", err)
	}
	if len(res.calls) != 0 {
		t.Fatalf("out-of-scope preview performed DNS lookups: %v", res.calls)
	}
	cidrWS := testAuthWS(workspace.Scope{Hosts: []string{"10.0.0.0/24"}})
	base.Workspace = cidrWS
	base.Endpoints = []Endpoint{{Host: "dc01.lab.local", Port: 445}}
	if _, err := g.Preview(base); err != nil {
		t.Fatalf("preview should provisionally allow a hostname when an IP/CIDR scope exists: %v", err)
	}
	if len(res.calls) != 0 {
		t.Fatalf("CIDR preview performed DNS lookups: %v", res.calls)
	}
}

func TestAuthorizeLiteralIPv6Pinned(t *testing.T) {
	g := &Gate{Resolver: &recordingResolver{}}
	ws := testAuthWS(workspace.Scope{Hosts: []string{"::1"}})
	decision, err := g.Authorize(Request{
		Capability: writeCap(), Workspace: ws, Authorized: true,
		Endpoints: []Endpoint{{Host: "::1", Port: 445}},
		Now:       time.Date(2026, 12, 20, 12, 0, 0, 0, time.UTC),
	})
	if err != nil {
		t.Fatalf("Authorize IPv6: %v", err)
	}
	pinned, ok := decision.First()
	if !ok || pinned.DialAddress() != "[::1]:445" {
		t.Fatalf("pinned IPv6 = %+v", pinned)
	}
}

func TestLabLoopbackUsesResolvedAddresses(t *testing.T) {
	now := time.Date(2026, 12, 20, 12, 0, 0, 0, time.UTC)
	labWS := func() *workspace.Workspace {
		return &workspace.Workspace{Kind: workspace.KindCase, Profile: string(ProfileLab)}
	}
	res := &recordingResolver{ips: map[string][]string{"fixture.lab.test": {"127.0.0.1"}, "localhost": {"127.0.0.1"}}}
	g := &Gate{Resolver: res}
	// Literal loopback is allowed in ProfileLab without an engagement and
	// performs no DNS lookup.
	for _, host := range []string{"127.0.0.1", "::1"} {
		decision, err := g.Authorize(Request{
			Capability: writeCap(), Workspace: labWS(), Authorized: true,
			Endpoints: []Endpoint{{Host: host, Port: 445}}, Now: now,
		})
		if err != nil {
			t.Fatalf("literal loopback %q should be allowed without engagement: %v", host, err)
		}
		if len(decision.Endpoints) == 0 {
			t.Fatalf("literal loopback %q returned no pinned endpoint", host)
		}
	}
	if len(res.calls) != 0 {
		t.Fatalf("literal loopback performed DNS lookups: %v", res.calls)
	}
	decision, err := g.Authorize(Request{
		Capability: writeCap(), Workspace: labWS(), Authorized: true,
		Endpoints: []Endpoint{{Host: "localhost", Port: 445}}, Now: now,
	})
	if err != nil || len(decision.Endpoints) == 0 {
		t.Fatalf("localhost should be allowed without engagement: err=%v endpoints=%+v", err, decision.Endpoints)
	}
	res.calls = nil
	// A non-literal lab hostname resolving to loopback still needs a valid
	// engagement authorization: unauthorized runs must not leak DNS queries.
	if _, err := g.Authorize(Request{
		Capability: writeCap(), Workspace: labWS(), Authorized: true,
		Endpoints: []Endpoint{{Host: "fixture.lab.test", Port: 445}}, Now: now,
	}); err == nil || !IsDenial(err) {
		t.Fatalf("lab hostname without engagement must be denied, got %v", err)
	}
	if len(res.calls) != 0 {
		t.Fatalf("unauthorized lab hostname performed DNS lookups: %v", res.calls)
	}

	from, until := now.Add(-time.Hour), now.Add(time.Hour)
	eng := engagementWS(workspace.Scope{Hosts: []string{"fixture.lab.test"}}, &from, &until)
	eng.Profile = string(ProfileLab)
	decision, err = g.Authorize(Request{
		Capability: writeCap(), Workspace: eng, Authorized: true,
		Endpoints: []Endpoint{{Host: "fixture.lab.test", Port: 445}}, Now: now,
	})
	if err != nil {
		t.Fatalf("authorized loopback lab name should be allowed: %v", err)
	}
	if pinned, _ := decision.First(); pinned.DialHost() != "127.0.0.1" {
		t.Fatalf("lab pinned address = %+v", decision.Endpoints)
	}
	if len(res.calls) == 0 {
		t.Fatal("authorized hostname should have resolved")
	}

	res.ips["fixture.lab.test"] = []string{"10.0.0.5"}
	if _, err := (&Gate{Resolver: res}).Authorize(Request{
		Capability: writeCap(), Workspace: labWS(), Authorized: true,
		Endpoints: []Endpoint{{Host: "fixture.lab.test", Port: 445}}, Now: now,
	}); err == nil || !IsDenial(err) {
		t.Fatalf("non-loopback target without scope must be denied, got %v", err)
	}
}

func TestMappedIPv6ExclusionDenied(t *testing.T) {
	scope := workspace.Scope{
		Hosts:        []string{"127.0.0.0/8", "10.0.0.0/24"},
		ExcludeHosts: []string{"127.0.0.1", "::ffff:10.0.0.9"},
	}
	if ScopeAllows(scope, "::ffff:127.0.0.1") {
		t.Fatal("IPv4-mapped loopback bypassed ExcludeHosts 127.0.0.1")
	}
	if ScopeAllows(scope, "::ffff:10.0.0.9") {
		t.Fatal("IPv4-mapped address bypassed ExcludeHosts")
	}
	if !ScopeAllows(workspace.Scope{Hosts: []string{"127.0.0.0/8"}}, "::ffff:127.0.0.5") {
		t.Fatal("IPv4-mapped allowed address not matched by IPv4 CIDR")
	}
	if ScopeAllows(workspace.Scope{Hosts: []string{"10.0.0.0/24"}, ExcludeHosts: []string{"127.0.0.1"}}, "::ffff:127.0.0.1") {
		t.Fatal("mapped loopback should be excluded")
	}
	// Zone identifiers are stripped before pattern matching.
	if !ScopeAllows(workspace.Scope{Hosts: []string{"fe80::1"}}, "fe80::1%eth0") {
		t.Fatal("zoned IPv6 target should match its address pattern")
	}
	g := &Gate{Resolver: &recordingResolver{}}
	ws := &workspace.Workspace{
		Kind: workspace.KindCase, Profile: string(ProfileLab),
		Scope: workspace.Scope{Hosts: []string{"127.0.0.0/8"}, ExcludeHosts: []string{"127.0.0.1"}},
	}
	if _, err := g.Authorize(Request{
		Capability: writeCap(), Workspace: ws, Authorized: true,
		Endpoints: []Endpoint{{Host: "::ffff:127.0.0.1", Port: 445}},
	}); err == nil || !IsDenial(err) {
		t.Fatalf("mapped excluded loopback should be denied by gate, got %v", err)
	}
}

func TestAuthorizationRequiresBoundedReference(t *testing.T) {
	now := time.Date(2026, 12, 20, 12, 0, 0, 0, time.UTC)
	scope := workspace.Scope{Hosts: []string{"127.0.0.1"}}
	valid := testAuthWS(scope)
	valid.Authorization = &workspace.Authorization{AuthorizedBy: "CISO", Reference: "ENG-PIN"}
	if _, err := (&Gate{}).Authorize(Request{
		Capability: writeCap(), Workspace: valid, Authorized: true,
		Endpoints: []Endpoint{{Host: "127.0.0.1", Port: 445}}, Now: now,
	}); err == nil || !IsDenial(err) {
		t.Fatalf("unbounded authorization must be denied, got %v", err)
	}
}

func TestAuthorizePortRevalidatesDynamicPortWithoutDNS(t *testing.T) {
	res := &recordingResolver{}
	g := &Gate{Resolver: res}
	ws := testAuthWS(workspace.Scope{Hosts: []string{"dc01.lab.local"}, Ports: []string{"135", "49152"}})
	approved := Endpoint{Host: "dc01.lab.local", Port: 135, Addr: netip.MustParseAddr("10.0.0.5")}
	got, err := g.AuthorizePort(ws, approved, 49152)
	if err != nil {
		t.Fatalf("allowed dynamic port: %v", err)
	}
	if got.Port != 49152 || got.DialAddress() != "10.0.0.5:49152" {
		t.Fatalf("reauthorized endpoint = %+v", got)
	}
	if _, err := g.AuthorizePort(ws, approved, 49153); err == nil || !IsDenial(err) {
		t.Fatalf("disallowed dynamic port must be denied, got %v", err)
	}
	if _, err := g.AuthorizePort(ws, approved, 0); err == nil || !IsDenial(err) {
		t.Fatalf("zero dynamic port must be denied, got %v", err)
	}
	ws.Scope.ExcludeHosts = []string{"10.0.0.5"}
	if _, err := g.AuthorizePort(ws, approved, 49152); err == nil || !IsDenial(err) {
		t.Fatalf("excluded resolved address must be denied, got %v", err)
	}
	if len(res.calls) != 0 {
		t.Fatalf("dynamic port revalidation performed DNS: %v", res.calls)
	}
}
