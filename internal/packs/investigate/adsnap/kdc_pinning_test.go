package adsnap

import (
	"context"
	"errors"
	"net"
	"testing"

	directory "github.com/Ganron007/AD-IOE/internal/adapters/directory/read"
	"github.com/Ganron007/AD-IOE/internal/cli"
	"github.com/Ganron007/AD-IOE/internal/core/policy"
	corews "github.com/Ganron007/AD-IOE/internal/core/workspace"
)

type adsnapKDCResolver map[string][]string

func (r adsnapKDCResolver) LookupIPAddr(_ context.Context, host string) ([]net.IPAddr, error) {
	var out []net.IPAddr
	for _, raw := range r[host] {
		out = append(out, net.IPAddr{IP: net.ParseIP(raw)})
	}
	if len(out) == 0 {
		return nil, &net.DNSError{Err: "no such host", Name: host, IsNotFound: true}
	}
	return out, nil
}

func TestSnapshotKerberosPinsKDCAndPreservesLogicalHost(t *testing.T) {
	oldGate, oldConnect := newGate, connectDirectory
	t.Cleanup(func() { newGate, connectDirectory = oldGate, oldConnect })
	newGate = func() *policy.Gate {
		return &policy.Gate{Resolver: adsnapKDCResolver{
			"dc01.lab.test":   {"10.0.0.10"},
			"dc02.other.test": {"10.0.0.20"},
		}}
	}
	var captured *directory.ConnectOptions
	connectDirectory = func(opts directory.ConnectOptions) (*directory.Client, error) {
		cp := opts
		captured = &cp
		return nil, errors.New("stop after capturing options")
	}
	ws := testWS(t, "kdc", corews.Scope{Hosts: []string{"dc01.lab.test", "dc02.other.test"}})
	code, _, errOut := run(t, "snapshot", "--dc", "dc01.lab.test", "-w", ws.Path(),
		"-u", "alice", "-p", "pw", "-d", "lab.test", "-k",
		"--realm-kdc", "OTHER.LOCAL=dc02.other.test")
	if code != cli.ExitError {
		t.Fatalf("snapshot exit=%d want %d err=%q", code, cli.ExitError, errOut)
	}
	if captured == nil {
		t.Fatalf("directory.Connect was not called; err=%q", errOut)
	}
	if captured.Host != "dc01.lab.test" {
		t.Fatalf("logical LDAP Host = %q, want dc01.lab.test", captured.Host)
	}
	if captured.DialHost != "10.0.0.10" {
		t.Fatalf("pinned DialHost = %q, want 10.0.0.10", captured.DialHost)
	}
	if !captured.UseKerberos {
		t.Fatal("UseKerberos not set")
	}
	if captured.KDC != "10.0.0.10" {
		t.Fatalf("KDC = %q, want pinned 10.0.0.10", captured.KDC)
	}
	if got := captured.RealmKDCs["OTHER.LOCAL"]; got != "10.0.0.20" {
		t.Fatalf("RealmKDCs[OTHER.LOCAL] = %q, want pinned 10.0.0.20", got)
	}
	// The logical LDAP host must be preserved for SPN construction; it is
	// distinct from the pinned dial address only when TLS is not in use.
	if captured.Port != 389 {
		t.Fatalf("LDAP port = %d, want 389", captured.Port)
	}
}

func TestSnapshotKerberosRequiresPort88Scope(t *testing.T) {
	oldGate, oldConnect := newGate, connectDirectory
	t.Cleanup(func() { newGate, connectDirectory = oldGate, oldConnect })
	newGate = func() *policy.Gate {
		return &policy.Gate{Resolver: adsnapKDCResolver{"dc01.lab.test": {"10.0.0.10"}}}
	}
	connectDirectory = func(directory.ConnectOptions) (*directory.Client, error) {
		return nil, errors.New("connect must not be reached")
	}
	ws := testWS(t, "kdc-port-scope", corews.Scope{Hosts: []string{"dc01.lab.test"}, Ports: []string{"389"}})
	code, _, errOut := run(t, "snapshot", "--dc", "dc01.lab.test", "-w", ws.Path(),
		"-u", "alice", "-p", "pw", "-d", "lab.test", "-k")
	if code != cli.ExitPolicyDenied {
		t.Fatalf("snapshot with port-88 not in scope exit=%d want %d err=%q", code, cli.ExitPolicyDenied, errOut)
	}
}
