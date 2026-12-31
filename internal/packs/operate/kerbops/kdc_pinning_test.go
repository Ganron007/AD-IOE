package kerbops

import (
	"context"
	"net"
	"path/filepath"
	"strings"
	"testing"

	"github.com/Ganron007/AD-IOE/internal/cli"
	"github.com/Ganron007/AD-IOE/internal/core/policy"
	corews "github.com/Ganron007/AD-IOE/internal/core/workspace"
	"github.com/Ganron007/AD-IOE/internal/testutil"
)

type kerbopsKDCResolver map[string][]string

func (r kerbopsKDCResolver) LookupIPAddr(_ context.Context, host string) ([]net.IPAddr, error) {
	var out []net.IPAddr
	for _, raw := range r[host] {
		out = append(out, net.IPAddr{IP: net.ParseIP(raw)})
	}
	if len(out) == 0 {
		return nil, &net.DNSError{Err: "no such host", Name: host, IsNotFound: true}
	}
	return out, nil
}

func TestKerbopsInScopeRealmKDCIsPinnedAndResolved(t *testing.T) {
	ws := engagementWS(t, "dc01.lab.test", "dc02.other.test")
	auth := cli.AuthFlags{
		DC: "dc01.lab.test", Domain: "lab.local", User: "alice", Password: "pw",
		RealmKDCs: cli.RealmKDCList{"OTHER.LOCAL": "dc02.other.test"},
	}
	c := commonFlags{auth: auth}
	endpoints := policy.KerberosKDCEndpoints(strings.TrimSpace(c.auth.DC), authRealmKDCs(c.auth))
	if len(endpoints) != 2 || endpoints[0].Host != "dc01.lab.test" || endpoints[0].Port != 88 ||
		endpoints[1].Host != "dc02.other.test" || endpoints[1].Port != 88 {
		t.Fatalf("KDC endpoints = %+v", endpoints)
	}
	targets := kerberosTargets(&c, "dc01.lab.test")
	if !containsString(targets, "dc01.lab.test") || !containsString(targets, "dc02.other.test") {
		t.Fatalf("kerberos targets = %v", targets)
	}
	gate := &policy.Gate{Resolver: kerbopsKDCResolver{
		"dc01.lab.test":   {"10.0.0.10"},
		"dc02.other.test": {"10.0.0.20"},
	}}
	decision, err := gate.Authorize(policy.Request{
		Capability: capability("gettgt", "test", "medium"), Workspace: ws,
		Authorized: true, Endpoints: endpoints,
	})
	if err != nil {
		t.Fatalf("Authorize: %v", err)
	}
	opts := c.clientOptions()
	if err := pinKDC(&opts, decision.Endpoints, &c); err != nil {
		t.Fatalf("pinKDC: %v", err)
	}
	if opts.KDC != "10.0.0.10" {
		t.Fatalf("pinned home KDC = %q, want 10.0.0.10", opts.KDC)
	}
	if got := opts.RealmKDCs["OTHER.LOCAL"]; got != "10.0.0.20" {
		t.Fatalf("pinned RealmKDCs[OTHER.LOCAL] = %q, want 10.0.0.20", got)
	}
	if got, err := opts.KDCResolver("OTHER.LOCAL"); err != nil || got != "10.0.0.20" {
		t.Fatalf("KDCResolver(OTHER.LOCAL) = %q, %v; want pinned 10.0.0.20", got, err)
	}
	if got, err := opts.KDCResolver("LAB.LOCAL"); err != nil || got != "10.0.0.10" {
		t.Fatalf("KDCResolver(LAB.LOCAL) = %q, %v; want pinned 10.0.0.10", got, err)
	}
	if _, err := opts.KDCResolver("UNKNOWN.LOCAL"); err == nil {
		t.Fatal("KDCResolver must fail closed for unknown realms")
	}
	// Missing approved realm KDC endpoint must fail closed.
	opts = c.clientOptions()
	if err := pinKDC(&opts, decision.Endpoints[:1], &c); err == nil {
		t.Fatal("pinKDC must fail when a requested realm KDC was not approved")
	}
}

func TestKerbopsOutOfScopeRealmKDCIsDenied(t *testing.T) {
	old := newGate
	t.Cleanup(func() { newGate = old })
	newGate = func() *policy.Gate {
		return &policy.Gate{Resolver: kerbopsKDCResolver{
			"dc01.lab.test":   {"10.0.0.10"},
			"dc02.other.test": {"10.0.0.20"},
		}}
	}
	ws, err := corews.Init(filepath.Join(t.TempDir(), "eng.adioe"), corews.InitOptions{
		Name: "eng", Kind: corews.KindEngagement, Profile: "operate",
		Authorization: testutil.ValidAuthorization("ENG-KDC"),
		Scope: corews.Scope{
			Hosts:        []string{"dc01.lab.test", "*.other.test"},
			ExcludeHosts: []string{"10.0.0.20"},
		},
	})
	if err != nil {
		t.Fatal(err)
	}
	code, _, errOut := run(t, "gettgt", "-w", ws.Path(), "--authorized",
		"--dc", "dc01.lab.test", "--realm-kdc", "OTHER.LOCAL=dc02.other.test",
		"-u", "alice", "-p", "pw", "-d", "lab.local")
	if code != cli.ExitPolicyDenied {
		t.Fatalf("out-of-scope realm KDC exit=%d want %d err=%q", code, cli.ExitPolicyDenied, errOut)
	}
}

func containsString(values []string, want string) bool {
	for _, value := range values {
		if value == want {
			return true
		}
	}
	return false
}
