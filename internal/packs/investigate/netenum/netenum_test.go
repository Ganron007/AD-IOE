package netenum

import (
	"bytes"
	"context"
	"net"
	"path/filepath"
	"testing"

	"github.com/Ganron007/AD-IOE/internal/cli"
	"github.com/Ganron007/AD-IOE/internal/core/policy"
	corews "github.com/Ganron007/AD-IOE/internal/core/workspace"
)

type fakeResolver map[string][]string

func (f fakeResolver) LookupIPAddr(_ context.Context, host string) ([]net.IPAddr, error) {
	var out []net.IPAddr
	for _, s := range f[host] {
		out = append(out, net.IPAddr{IP: net.ParseIP(s)})
	}
	if len(out) == 0 {
		return nil, &net.DNSError{Err: "no such host", Name: host, IsNotFound: true}
	}
	return out, nil
}

func run(t *testing.T, args ...string) (int, string, string) {
	t.Helper()
	var out, errOut bytes.Buffer
	code := Run(args, &out, &errOut)
	return code, out.String(), errOut.String()
}

func scopedWS(t *testing.T, hosts ...string) *corews.Workspace {
	t.Helper()
	w, err := corews.Init(filepath.Join(t.TempDir(), "case.adioe"), corews.InitOptions{Name: "case", Scope: corews.Scope{Hosts: hosts}})
	if err != nil {
		t.Fatal(err)
	}
	return w
}

func TestNeteumResolvesPinsAndEnforcesPorts(t *testing.T) {
	old := newGate
	t.Cleanup(func() { newGate = old })
	newGate = func() *policy.Gate {
		return &policy.Gate{Resolver: fakeResolver{"pinned.ioe.test": {"127.0.0.1"}}}
	}
	ws, err := corews.Init(filepath.Join(t.TempDir(), "resolved.adioe"), corews.InitOptions{
		Name: "resolved", Scope: corews.Scope{Hosts: []string{"pinned.ioe.test"}},
	})
	if err != nil {
		t.Fatal(err)
	}
	// The name resolves to loopback and is pinned; port 1 is reachable in the
	// sense of policy, so the command reaches the dial and fails at runtime.
	code, _, errOut := run(t, "smb", "info", "-w", ws.Path(), "--port", "1", "--timeout", "200ms", "pinned.ioe.test")
	if code != cli.ExitError {
		t.Fatalf("resolved in-scope name exit=%d want 1 err=%q", code, errOut)
	}

	// A resolved address matching an exclusion must be denied before dialing.
	excluded, err := corews.Init(filepath.Join(t.TempDir(), "excluded.adioe"), corews.InitOptions{
		Name: "excluded", Scope: corews.Scope{Hosts: []string{"pinned.ioe.test"}, ExcludeHosts: []string{"127.0.0.1"}},
	})
	if err != nil {
		t.Fatal(err)
	}
	code, _, errOut = run(t, "smb", "info", "-w", excluded.Path(), "--port", "1", "--timeout", "200ms", "pinned.ioe.test")
	if code != cli.ExitPolicyDenied {
		t.Fatalf("excluded resolved address exit=%d want 3 err=%q", code, errOut)
	}

	// Port restrictions are enforced with the actual port supplied by the CLI.
	portWS, err := corews.Init(filepath.Join(t.TempDir(), "ports.adioe"), corews.InitOptions{
		Name: "ports", Scope: corews.Scope{Hosts: []string{"127.0.0.1"}, Ports: []string{"445"}},
	})
	if err != nil {
		t.Fatal(err)
	}
	code, _, errOut = run(t, "smb", "info", "-w", portWS.Path(), "--port", "1", "--timeout", "200ms", "127.0.0.1")
	if code != cli.ExitPolicyDenied {
		t.Fatalf("disallowed port exit=%d want 3 err=%q", code, errOut)
	}
}

func TestSMBInfoGateAndUsage(t *testing.T) {
	ws := scopedWS(t, "127.0.0.1")
	// Out of scope → policy denied (exit 3) before connecting.
	code, _, errOut := run(t, "smb", "info", "-w", ws.Path(), "--port", "1", "--timeout", "200ms", "10.9.9.9")
	if code != cli.ExitPolicyDenied {
		t.Fatalf("out-of-scope exit=%d want 3 err=%q", code, errOut)
	}
	// Missing workspace → usage.
	if code, _, _ := run(t, "smb", "info", "127.0.0.1"); code != cli.ExitUsage {
		t.Fatalf("missing workspace exit=%d", code)
	}
	// In scope but nothing listening on port 1 → runtime error (exit 1).
	code, _, _ = run(t, "smb", "info", "-w", ws.Path(), "--port", "1", "--timeout", "200ms", "127.0.0.1")
	if code != cli.ExitError {
		t.Fatalf("unreachable exit=%d want 1", code)
	}
	// Shares/ls/get gate denials + usage validation.
	if code, _, _ := run(t, "smb", "shares", "-w", ws.Path(), "10.9.9.9"); code != cli.ExitPolicyDenied {
		t.Fatalf("shares out-of-scope exit=%d", code)
	}
	if code, _, _ := run(t, "smb", "shares", "-w", ws.Path()); code != cli.ExitUsage {
		t.Fatalf("shares missing host exit=%d", code)
	}
	if code, _, _ := run(t, "smb", "ls", "-w", ws.Path(), "127.0.0.1"); code != cli.ExitUsage {
		t.Fatalf("ls missing share exit=%d", code)
	}
	if code, _, _ := run(t, "smb", "get", "-w", ws.Path(), "127.0.0.1", "C$", "x.txt"); code != cli.ExitUsage {
		t.Fatalf("get missing out exit=%d", code)
	}
	if code, _, _ := run(t); code != cli.ExitUsage {
		t.Fatalf("no args exit=%d", code)
	}
	if code, _, _ := run(t, "smb", "bogus"); code != cli.ExitUsage {
		t.Fatalf("bogus subcommand exit=%d", code)
	}
	if code, _, _ := run(t, "version"); code != cli.ExitOK {
		t.Fatalf("version exit=%d", code)
	}
	if code, _, _ := run(t, "help"); code != cli.ExitOK {
		t.Fatalf("help exit=%d", code)
	}
}
