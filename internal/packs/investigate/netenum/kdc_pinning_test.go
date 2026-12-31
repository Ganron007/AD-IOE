package netenum

import (
	"io"
	"path/filepath"
	"testing"

	"github.com/Ganron007/AD-IOE/internal/cli"
	"github.com/Ganron007/AD-IOE/internal/core/policy"
	corews "github.com/Ganron007/AD-IOE/internal/core/workspace"
)

func TestNeteumKerberosPinsKDCPort88AndPreservesSPNHost(t *testing.T) {
	old := newGate
	t.Cleanup(func() { newGate = old })
	newGate = func() *policy.Gate {
		return &policy.Gate{Resolver: fakeResolver{
			"member.lab.test": {"10.0.0.30"},
			"dc01.lab.test":   {"10.0.0.10"},
			"dc02.other.test": {"10.0.0.20"},
		}}
	}
	ws := scopedWS(t, "member.lab.test", "dc01.lab.test", "dc02.other.test")
	auth := cli.AuthFlags{
		Kerberos: true, User: "alice", Password: "pw", Domain: "lab.test", DC: "dc01.lab.test",
		RealmKDCs: cli.RealmKDCList{"OTHER.LOCAL": "dc02.other.test"},
	}
	_, pinned, pinnedAuth, code := gate("shares", ws.Path(), "member.lab.test", 445, auth, nil, io.Discard)
	if code != cli.ExitOK {
		t.Fatalf("gate exit=%d want %d", code, cli.ExitOK)
	}
	if pinned.Host != "member.lab.test" || pinned.Port != 445 || pinned.DialHost() != "10.0.0.30" {
		t.Fatalf("pinned target = %+v", pinned)
	}
	if pinnedAuth.DC != "10.0.0.10" {
		t.Fatalf("pinned KDC = %q, want 10.0.0.10", pinnedAuth.DC)
	}
	if got := pinnedAuth.RealmKDCs["OTHER.LOCAL"]; got != "10.0.0.20" {
		t.Fatalf("pinned RealmKDCs[OTHER.LOCAL] = %q, want 10.0.0.20", got)
	}
	creds := smbCredentials(pinnedAuth, "member.lab.test")
	if creds.KDC != "10.0.0.10" || creds.ServerName != "member.lab.test" || creds.SPN != "" {
		t.Fatalf("SMB credentials = %+v", creds)
	}
	if got := creds.RealmKDCs["OTHER.LOCAL"]; got != "10.0.0.20" {
		t.Fatalf("SMB RealmKDCs = %+v", creds.RealmKDCs)
	}
	hostOpts := hostOpsOptions(pinnedAuth, pinned.DialHost(), "member.lab.test", 445)
	if hostOpts.Host != "10.0.0.30" || hostOpts.ServerName != "member.lab.test" ||
		hostOpts.KDC != "10.0.0.10" || hostOpts.RealmKDCs["OTHER.LOCAL"] != "10.0.0.20" {
		t.Fatalf("RPC host options = %+v", hostOpts)
	}
}

func TestNeteumKerberosKDCFallbackToTarget(t *testing.T) {
	old := newGate
	t.Cleanup(func() { newGate = old })
	newGate = func() *policy.Gate {
		return &policy.Gate{Resolver: fakeResolver{"member.lab.test": {"10.0.0.30"}}}
	}
	ws := scopedWS(t, "member.lab.test")
	auth := cli.AuthFlags{Kerberos: true, User: "alice", Password: "pw", Domain: "lab.test"}
	_, _, pinnedAuth, code := gate("shares", ws.Path(), "member.lab.test", 445, auth, nil, io.Discard)
	if code != cli.ExitOK {
		t.Fatalf("gate exit=%d want %d", code, cli.ExitOK)
	}
	if pinnedAuth.DC != "10.0.0.30" {
		t.Fatalf("fallback pinned KDC = %q, want target IP 10.0.0.30", pinnedAuth.DC)
	}
}

func TestNeteumKerberosRequiresPort88Scope(t *testing.T) {
	old := newGate
	t.Cleanup(func() { newGate = old })
	newGate = func() *policy.Gate {
		return &policy.Gate{Resolver: fakeResolver{
			"member.lab.test": {"10.0.0.30"},
			"dc01.lab.test":   {"10.0.0.10"},
		}}
	}
	ws, err := corews.Init(filepath.Join(t.TempDir(), "ports.adioe"), corews.InitOptions{
		Name: "ports", Scope: corews.Scope{
			Hosts: []string{"member.lab.test", "dc01.lab.test"}, Ports: []string{"445"},
		},
	})
	if err != nil {
		t.Fatal(err)
	}
	auth := cli.AuthFlags{Kerberos: true, User: "alice", Password: "pw", Domain: "lab.test", DC: "dc01.lab.test"}
	// Target port 445 is allowed, but KDC port 88 is not in Scope.Ports.
	_, _, _, code := gate("shares", ws.Path(), "member.lab.test", 445, auth, nil, io.Discard)
	if code != cli.ExitPolicyDenied {
		t.Fatalf("gate with KDC port 88 outside scope exit=%d want %d", code, cli.ExitPolicyDenied)
	}
}
