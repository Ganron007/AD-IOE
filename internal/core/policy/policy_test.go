package policy

import (
	"context"
	"fmt"
	"net"
	"strings"
	"testing"
	"time"

	"github.com/Ganron007/AD-IOE/internal/core/model"
	"github.com/Ganron007/AD-IOE/internal/core/workspace"
)

type fakeResolver map[string][]string

func (f fakeResolver) LookupIPAddr(_ context.Context, host string) ([]net.IPAddr, error) {
	host = strings.ToLower(strings.TrimSuffix(strings.TrimSpace(host), "."))
	raw, ok := f[host]
	if !ok {
		return nil, fmt.Errorf("fake resolver: no entry for %s", host)
	}
	out := make([]net.IPAddr, 0, len(raw))
	for _, s := range raw {
		out = append(out, net.IPAddr{IP: net.ParseIP(s)})
	}
	return out, nil
}

func testGate() *Gate {
	return &Gate{Resolver: fakeResolver{
		"dc01.lab.local":    {"10.0.0.5"},
		"dc02.other.local":  {"10.0.0.6"},
		"dc02.lab.local":    {"10.9.9.9"},
		"dc99.evil.local":   {"10.9.9.9"},
		"host.corp.example": {"192.168.1.10"},
	}}
}

func readCap() Capability {
	return Capability{
		ID:       "investigate.adforensics.triage",
		Tool:     "adioe-adforensics",
		Pillar:   PillarInvestigate,
		Summary:  "offline triage",
		Mutation: model.MutationRead,
		Risk:     "low",
	}
}

func scopedReadCap() Capability {
	c := readCap()
	c.ID = "investigate.netenum.smb.info"
	c.Tool = "adioe-netenum"
	c.RequiresScope = true
	return c
}

func writeCap() Capability {
	return Capability{
		ID:                 "operate.adops.dcsync",
		Tool:               "adioe-adops",
		Pillar:             PillarOperate,
		Summary:            "DCSync",
		Mutation:           model.MutationWrite,
		RequiresEngagement: true,
		RequiresScope:      true,
		Risk:               "high",
	}
}

func destructiveCap() Capability {
	c := writeCap()
	c.ID = "operate.winops.eventlog.clear"
	c.Tool = "adioe-winops"
	c.Mutation = model.MutationDestructive
	c.Risk = "critical"
	return c
}

func caseWS(profile Profile, scope workspace.Scope) *workspace.Workspace {
	return &workspace.Workspace{Kind: workspace.KindCase, Profile: string(profile), Scope: scope}
}

func engagementWS(scope workspace.Scope, from, until *time.Time) *workspace.Workspace {
	if from == nil || until == nil {
		f := time.Date(2026, 12, 1, 0, 0, 0, 0, time.UTC)
		u := time.Date(2026, 12, 31, 0, 0, 0, 0, time.UTC)
		from, until = &f, &u
	}
	return &workspace.Workspace{
		Kind:          workspace.KindEngagement,
		Profile:       string(ProfileOperate),
		Scope:         scope,
		Authorization: &workspace.Authorization{AuthorizedBy: "CISO", Reference: "ENG-1", ValidFrom: from, ValidUntil: until},
	}
}

func TestCapabilityValidate(t *testing.T) {
	if err := readCap().Validate(); err != nil {
		t.Fatalf("valid capability rejected: %v", err)
	}
	bad := readCap()
	bad.Pillar = "purple"
	if bad.Validate() == nil {
		t.Fatal("invalid pillar must fail")
	}
	bad = readCap()
	bad.Mutation = "nuke"
	if bad.Validate() == nil {
		t.Fatal("invalid mutation must fail")
	}
	bad = readCap()
	bad.Risk = "extreme"
	if bad.Validate() == nil {
		t.Fatal("invalid risk must fail")
	}
	bad = readCap()
	bad.ID = ""
	if bad.Validate() == nil {
		t.Fatal("missing id must fail")
	}
}

func TestInvestigateProfileIsReadOnly(t *testing.T) {
	g := testGate()
	ws := caseWS(ProfileInvestigate, workspace.Scope{})

	if err := g.Check(Request{Capability: readCap(), Workspace: ws}); err != nil {
		t.Fatalf("read capability must be allowed in investigate profile: %v", err)
	}
	for _, c := range []Capability{writeCap(), destructiveCap()} {
		err := g.Check(Request{Capability: c, Workspace: ws, Authorized: true, Confirmed: true, Targets: []string{"dc01.lab.local"}})
		if err == nil || !IsDenial(err) {
			t.Fatalf("%s must be denied in investigate profile, got %v", c.ID, err)
		}
	}
	readEng := readCap()
	readEng.RequiresEngagement = true
	if err := g.Check(Request{Capability: readEng, Workspace: ws}); err == nil || !IsDenial(err) {
		t.Fatalf("engagement-only capability must be denied in investigate profile, got %v", err)
	}
}

func TestInvestigateScopedRead(t *testing.T) {
	g := testGate()
	c := scopedReadCap()
	ws := caseWS(ProfileInvestigate, workspace.Scope{Hosts: []string{"dc01.lab.local", "10.0.0.0/24"}})

	if err := g.Check(Request{Capability: c, Workspace: ws, Targets: []string{"dc01.lab.local"}}); err != nil {
		t.Fatalf("in-scope target denied: %v", err)
	}
	if err := g.Check(Request{Capability: c, Workspace: ws, Targets: []string{"10.0.0.5"}}); err != nil {
		t.Fatalf("in-scope CIDR target denied: %v", err)
	}
	if err := g.Check(Request{Capability: c, Workspace: ws, Targets: []string{"dc02.lab.local"}}); err == nil || !IsDenial(err) {
		t.Fatalf("out-of-scope target must be denied, got %v", err)
	}
	if err := g.Check(Request{Capability: c, Workspace: ws}); err == nil || !IsDenial(err) {
		t.Fatalf("missing target must be denied for scoped capability, got %v", err)
	}
	if err := g.Check(Request{Capability: c, Workspace: caseWS(ProfileInvestigate, workspace.Scope{}), Targets: []string{"dc01.lab.local"}}); err == nil || !IsDenial(err) {
		t.Fatalf("empty scope must deny scoped capability, got %v", err)
	}
}

func TestOperateProfile(t *testing.T) {
	g := testGate()
	now := time.Date(2026, 12, 20, 12, 0, 0, 0, time.UTC)
	scope := workspace.Scope{
		Domains:      []string{"lab.local"},
		Hosts:        []string{"dc02.other.local", "10.0.0.0/24"},
		ExcludeHosts: []string{"10.0.0.99"},
	}
	ws := engagementWS(scope, nil, nil)
	cap := writeCap()

	okReq := Request{Capability: cap, Workspace: ws, Authorized: true, Targets: []string{"dc01.lab.local"}, Now: now}
	if err := g.Check(okReq); err != nil {
		t.Fatalf("valid operate request denied: %v", err)
	}

	// Missing --authorized.
	req := okReq
	req.Authorized = false
	if err := g.Check(req); err == nil || !IsDenial(err) {
		t.Fatalf("missing --authorized must be denied, got %v", err)
	}

	// Case workspace is refused even with flags.
	req = okReq
	req.Workspace = caseWS(ProfileOperate, scope)
	if err := g.Check(req); err == nil || !IsDenial(err) {
		t.Fatalf("case workspace must be denied in operate profile, got %v", err)
	}

	// Targets out of scope / excluded.
	for _, target := range []string{"dc09.evil.local", "192.168.1.5", "10.0.0.99"} {
		req = okReq
		req.Targets = []string{target}
		if err := g.Check(req); err == nil || !IsDenial(err) {
			t.Fatalf("target %q must be denied, got %v", target, err)
		}
	}

	// In-scope alternates.
	for _, target := range []string{"DC01.LAB.LOCAL", "dc01.lab.local.", "dc02.other.local", "10.0.0.5"} {
		req = okReq
		req.Targets = []string{target}
		if err := g.Check(req); err != nil {
			t.Fatalf("target %q should be allowed: %v", target, err)
		}
	}

	// Missing targets when the capability requires scope.
	req = okReq
	req.Targets = nil
	if err := g.Check(req); err == nil || !IsDenial(err) {
		t.Fatalf("missing targets must be denied, got %v", err)
	}

	// Destructive requires --confirm.
	dreq := Request{Capability: destructiveCap(), Workspace: ws, Authorized: true, Targets: []string{"dc01.lab.local"}, Now: now}
	if err := g.Check(dreq); err == nil || !IsDenial(err) {
		t.Fatalf("destructive without --confirm must be denied, got %v", err)
	}
	dreq.Confirmed = true
	if err := g.Check(dreq); err != nil {
		t.Fatalf("destructive with --confirm should be allowed: %v", err)
	}

	// Authorization window.
	from := now.Add(time.Hour)
	until := now.Add(2 * time.Hour)
	future := engagementWS(scope, &from, &until)
	req = okReq
	req.Workspace = future
	if err := g.Check(req); err == nil || !IsDenial(err) {
		t.Fatalf("not-yet-valid authorization must be denied, got %v", err)
	}
	pastFrom := now.Add(-2 * time.Hour)
	pastUntil := now.Add(-time.Hour)
	expired := engagementWS(scope, &pastFrom, &pastUntil)
	req.Workspace = expired
	if err := g.Check(req); err == nil || !IsDenial(err) {
		t.Fatalf("expired authorization must be denied, got %v", err)
	}
	req.Now = now.Add(90 * time.Minute)
	req.Workspace = future
	if err := g.Check(req); err != nil {
		t.Fatalf("request inside authorization window should be allowed: %v", err)
	}

	// Missing authorization block.
	noAuth := &workspace.Workspace{Kind: workspace.KindEngagement, Profile: string(ProfileOperate), Scope: scope}
	req = okReq
	req.Workspace = noAuth
	if err := g.Check(req); err == nil || !IsDenial(err) {
		t.Fatalf("missing authorization must be denied, got %v", err)
	}

	// Read capability without targets in operate workspace does not need --authorized.
	req = Request{Capability: readCap(), Workspace: ws, Now: now}
	if err := g.Check(req); err != nil {
		t.Fatalf("offline read capability should be allowed in operate workspace: %v", err)
	}
}

func TestLabProfile(t *testing.T) {
	g := testGate()
	now := time.Date(2026, 12, 20, 12, 0, 0, 0, time.UTC)
	ws := caseWS(ProfileLab, workspace.Scope{})
	cap := writeCap()
	if err := g.Check(Request{Capability: cap, Workspace: ws, Now: now}); err == nil || !IsDenial(err) {
		t.Fatalf("lab write without --authorized must be denied, got %v", err)
	}
	// Lab relaxation is for local fixtures: loopback works without scope.
	if err := g.Check(Request{Capability: cap, Workspace: ws, Authorized: true, Targets: []string{"127.0.0.1"}, Now: now}); err != nil {
		t.Fatalf("lab write against loopback should be allowed: %v", err)
	}
	// A non-loopback target needs a scope even in the lab profile.
	if err := g.Check(Request{Capability: cap, Workspace: ws, Authorized: true, Targets: []string{"dc01.lab.local"}, Now: now}); err == nil || !IsDenial(err) {
		t.Fatalf("lab non-loopback target without scope must be denied, got %v", err)
	}
	// ...and a mutating non-loopback target needs a real engagement.
	scoped := caseWS(ProfileLab, workspace.Scope{Hosts: []string{"dc01.lab.local"}})
	if err := g.Check(Request{Capability: cap, Workspace: scoped, Authorized: true, Targets: []string{"dc01.lab.local"}, Now: now}); err == nil || !IsDenial(err) {
		t.Fatalf("lab mutation against a remote host without engagement must be denied, got %v", err)
	}
	from, until := now.Add(-time.Hour), now.Add(time.Hour)
	eng := engagementWS(workspace.Scope{Hosts: []string{"dc01.lab.local"}}, &from, &until)
	eng.Profile = string(ProfileLab)
	if err := g.Check(Request{Capability: cap, Workspace: eng, Authorized: true, Targets: []string{"dc01.lab.local"}, Now: now}); err != nil {
		t.Fatalf("lab mutation with valid engagement should be allowed: %v", err)
	}
	d := destructiveCap()
	if err := g.Check(Request{Capability: d, Workspace: ws, Authorized: true, Targets: []string{"::1"}, Now: now}); err == nil || !IsDenial(err) {
		t.Fatalf("lab destructive without --confirm must be denied, got %v", err)
	}
	if err := g.Check(Request{Capability: d, Workspace: ws, Authorized: true, Confirmed: true, Targets: []string{"::1"}, Now: now}); err != nil {
		t.Fatalf("lab destructive loopback with confirm should be allowed: %v", err)
	}
	for target, want := range map[string]bool{"localhost": true, "127.0.0.5:445": true, "[::1]:80": true, "dc01.lab.local": false, "10.0.0.1": false} {
		if got := IsLoopbackTarget(target); got != want {
			t.Errorf("IsLoopbackTarget(%q)=%v want %v", target, got, want)
		}
	}
}

func TestUnknownProfileDenied(t *testing.T) {
	g := testGate()
	ws := caseWS(Profile("yolo"), workspace.Scope{})
	if err := g.Check(Request{Capability: readCap(), Workspace: ws}); err == nil || !IsDenial(err) {
		t.Fatalf("unknown profile must be denied, got %v", err)
	}
}

func TestScopeValidation(t *testing.T) {
	valid := workspace.Scope{
		Domains:      []string{"lab.local"},
		Hosts:        []string{"dc01.lab.local", "*.corp.local", "10.0.0.0/24", "192.168.1.10"},
		ExcludeHosts: []string{"10.0.0.99"},
		Ports:        []string{"445", "135"},
	}
	if err := ValidateScope(valid); err != nil {
		t.Fatalf("valid scope rejected: %v", err)
	}
	badScopes := []workspace.Scope{
		{Domains: []string{"bad domain"}},
		{Domains: []string{"lab.local/path"}},
		{Hosts: []string{"10.0.0.0/33"}},
		{Hosts: []string{"foo*bar.local"}},
		{Hosts: []string{""}},
		{Ports: []string{"70000"}},
		{Ports: []string{"abc"}},
	}
	for i, s := range badScopes {
		if err := ValidateScope(s); err == nil {
			t.Fatalf("bad scope case %d should fail", i)
		}
	}
}

func TestScopeAllows(t *testing.T) {
	scope := workspace.Scope{
		Domains:      []string{"lab.local"},
		Hosts:        []string{"*.corp.example", "10.0.0.0/24", "192.168.1.10"},
		ExcludeHosts: []string{"bad.lab.local", "10.0.0.99"},
	}
	allowed := []string{"lab.local", "dc01.lab.local", "DC01.LAB.LOCAL.", "host.corp.example", "a.b.corp.example", "10.0.0.5", "192.168.1.10"}
	for _, target := range allowed {
		if !ScopeAllows(scope, target) {
			t.Errorf("expected %q to be allowed", target)
		}
	}
	denied := []string{"", "evil.local", "corp.example", "lab.local.evil.com", "10.0.0.99", "10.0.1.5", "bad.lab.local", "192.168.1.11"}
	for _, target := range denied {
		if ScopeAllows(scope, target) {
			t.Errorf("expected %q to be denied", target)
		}
	}
}
