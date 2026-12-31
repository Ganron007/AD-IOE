package winops

import (
	"path/filepath"
	"testing"

	"github.com/Ganron007/AD-IOE/internal/cli"
	"github.com/Ganron007/AD-IOE/internal/core/model"
	"github.com/Ganron007/AD-IOE/internal/core/policy"
	corews "github.com/Ganron007/AD-IOE/internal/core/workspace"
	"github.com/Ganron007/AD-IOE/internal/testutil"
)

func TestWinopsKerberosPinsKDCPort88AndPreservesSPNHost(t *testing.T) {
	ws, err := corews.Init(filepath.Join(t.TempDir(), "eng.adioe"), corews.InitOptions{
		Name: "eng", Kind: corews.KindEngagement, Profile: "operate",
		Authorization: testutil.ValidAuthorization("ENG-KDC"),
		Scope: corews.Scope{Hosts: []string{
			"member.lab.test", "dc01.lab.test", "dc02.other.test",
		}},
	})
	if err != nil {
		t.Fatal(err)
	}
	auth := cli.AuthFlags{
		Kerberos: true, User: "alice", Password: "pw", Domain: "lab.test", DC: "dc01.lab.test",
		RealmKDCs: cli.RealmKDCList{"OTHER.LOCAL": "dc02.other.test"},
	}
	extra := kerberosPolicyEndpoints(auth, "member.lab.test")
	if len(extra) != 2 || extra[0].Host != "dc01.lab.test" || extra[0].Port != 88 ||
		extra[1].Host != "dc02.other.test" || extra[1].Port != 88 {
		t.Fatalf("KDC policy endpoints = %+v", extra)
	}
	c := hostCommon{auth: auth, target: "member.lab.test", port: 445}
	g := &policy.Gate{Resolver: pinFakeResolver{
		"member.lab.test": {"10.0.0.30"},
		"dc01.lab.test":   {"10.0.0.10"},
		"dc02.other.test": {"10.0.0.20"},
	}}
	decision, err := g.Authorize(policy.Request{
		Capability: c.capability("operate.test.read", "test read", model.MutationRead, "low"),
		Workspace:  ws, Authorized: true,
		Endpoints: append([]policy.Endpoint{c.targetEndpoint()}, extra...),
	})
	if err != nil {
		t.Fatalf("Authorize: %v", err)
	}
	opts, err := c.pinnedRPCOptions(decision.Endpoints, "10.0.0.30")
	if err != nil {
		t.Fatalf("pinnedRPCOptions: %v", err)
	}
	if opts.Host != "10.0.0.30" || opts.ServerName != "member.lab.test" ||
		opts.KDC != "10.0.0.10" || opts.RealmKDCs["OTHER.LOCAL"] != "10.0.0.20" {
		t.Fatalf("pinned RPC options = %+v", opts)
	}
	creds, err := c.pinnedSMBCredentials(decision.Endpoints)
	if err != nil {
		t.Fatalf("pinnedSMBCredentials: %v", err)
	}
	if creds.KDC != "10.0.0.10" || creds.ServerName != "member.lab.test" ||
		creds.RealmKDCs["OTHER.LOCAL"] != "10.0.0.20" {
		t.Fatalf("pinned SMB credentials = %+v", creds)
	}
}
