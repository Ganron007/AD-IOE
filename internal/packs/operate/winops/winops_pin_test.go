package winops

import (
	"context"
	"net"
	"path/filepath"
	"testing"

	"github.com/Ganron007/AD-IOE/internal/cli"
	"github.com/Ganron007/AD-IOE/internal/core/policy"
	corews "github.com/Ganron007/AD-IOE/internal/core/workspace"
	"github.com/Ganron007/AD-IOE/internal/testutil"
)

type pinFakeResolver map[string][]string

func (f pinFakeResolver) LookupIPAddr(_ context.Context, host string) ([]net.IPAddr, error) {
	var out []net.IPAddr
	for _, s := range f[host] {
		out = append(out, net.IPAddr{IP: net.ParseIP(s)})
	}
	if len(out) == 0 {
		return nil, &net.DNSError{Err: "no such host", Name: host, IsNotFound: true}
	}
	return out, nil
}

func TestAdminReadAuthorizesResolvedAddressBeforeDial(t *testing.T) {
	old := newAdminGate
	t.Cleanup(func() { newAdminGate = old })
	newAdminGate = func() *policy.Gate {
		return &policy.Gate{Resolver: pinFakeResolver{"dc01.lab.test": {"127.0.0.1"}}}
	}
	ws, err := corews.Init(filepath.Join(t.TempDir(), "pinned.adioe"), corews.InitOptions{
		Name: "pinned", Kind: corews.KindEngagement, Profile: "operate",
		Authorization: testutil.ValidAuthorization("ENG-PIN"),
		Scope:         corews.Scope{Hosts: []string{"dc01.lab.test"}, ExcludeHosts: []string{"127.0.0.1"}},
	})
	if err != nil {
		t.Fatal(err)
	}
	code, _, errOut := run(t,
		"admin", "dns", "-w", ws.Path(), "--authorized", "--target", "dc01.lab.test", "--zone", "lab.test",
		"-u", "alice", "-p", "pw", "-d", "LAB",
	)
	if code != cli.ExitPolicyDenied {
		t.Fatalf("excluded resolved operate target exit=%d want 3 err=%q", code, errOut)
	}
}
