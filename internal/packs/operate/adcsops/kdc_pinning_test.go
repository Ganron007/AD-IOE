package adcsops

import (
	"context"
	"net"
	"testing"

	"github.com/Ganron007/AD-IOE/internal/adapters/rpc"
	"github.com/Ganron007/AD-IOE/internal/cli"
	"github.com/Ganron007/AD-IOE/internal/core/model"
	"github.com/Ganron007/AD-IOE/internal/core/policy"
	corews "github.com/Ganron007/AD-IOE/internal/core/workspace"
	"github.com/Ganron007/AD-IOE/internal/testutil"
)

type adcsopsKDCResolver map[string][]string

func (r adcsopsKDCResolver) LookupIPAddr(_ context.Context, host string) ([]net.IPAddr, error) {
	var out []net.IPAddr
	for _, raw := range r[host] {
		out = append(out, net.IPAddr{IP: net.ParseIP(raw)})
	}
	if len(out) == 0 {
		return nil, &net.DNSError{Err: "no such host", Name: host, IsNotFound: true}
	}
	return out, nil
}

func TestADCSOpsKerberosPinsKDCPort88AndPreservesSPNHost(t *testing.T) {
	ws, err := corews.Init(t.TempDir()+"/eng.adioe", corews.InitOptions{
		Name: "eng", Kind: corews.KindEngagement, Profile: "operate",
		Authorization: testutil.ValidAuthorization("ENG-ADCS-KDC"),
		Scope: corews.Scope{Hosts: []string{
			"dc01.lab.test", "dc02.other.test",
		}},
	})
	if err != nil {
		t.Fatal(err)
	}
	auth := cli.AuthFlags{
		Kerberos: true, User: "alice", Password: "pw", Domain: "lab.test", DC: "dc01.lab.test",
		RealmKDCs: cli.RealmKDCList{"OTHER.LOCAL": "dc02.other.test"},
	}
	extra := kerberosEndpointsFor(auth, "dc01.lab.test")
	if len(extra) != 2 || extra[0].Host != "dc01.lab.test" || extra[0].Port != 88 ||
		extra[1].Host != "dc02.other.test" || extra[1].Port != 88 {
		t.Fatalf("KDC endpoints = %+v", extra)
	}
	g := &policy.Gate{Resolver: adcsopsKDCResolver{
		"dc01.lab.test":   {"10.0.0.10"},
		"dc02.other.test": {"10.0.0.20"},
	}}
	reqEndpoints := append([]policy.Endpoint{tcpEndpoint("dc01.lab.test", 445, 445)}, extra...)
	decision, err := g.Authorize(policy.Request{
		Capability: capFor("operate.test.request", "test", "low", model.MutationRead),
		Workspace:  ws, Authorized: true, Endpoints: reqEndpoints,
	})
	if err != nil {
		t.Fatalf("Authorize request endpoints: %v", err)
	}
	opts := rpc.CertRequestOptions{Host: "dc01.lab.test", ServerName: "dc01.lab.test", Port: 445}
	if err := applyCertRequestPinning(&opts, auth, decision.Endpoints, "dc01.lab.test", 445); err != nil {
		t.Fatalf("applyCertRequestPinning: %v", err)
	}
	if opts.Host != "10.0.0.10" || opts.KDC != "10.0.0.10" ||
		opts.ServerName != "dc01.lab.test" || opts.RealmKDCs["OTHER.LOCAL"] != "10.0.0.20" {
		t.Fatalf("pinned CertRequestOptions = %+v", opts)
	}
	// Port-88 endpoint is required; approving only the target must fail closed.
	if err := applyCertRequestPinning(&opts, auth, decision.Endpoints[:1], "dc01.lab.test", 445); err == nil {
		t.Fatal("missing approved KDC port-88 endpoint must fail")
	}
}
