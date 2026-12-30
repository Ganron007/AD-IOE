package oprun

import (
	"bytes"
	"context"
	"errors"
	"io"
	"net"
	"path/filepath"
	"testing"

	"github.com/Ganron007/AD-IOE/internal/cli"
	"github.com/Ganron007/AD-IOE/internal/core/model"
	"github.com/Ganron007/AD-IOE/internal/core/policy"
	corews "github.com/Ganron007/AD-IOE/internal/core/workspace"
	"github.com/Ganron007/AD-IOE/internal/testutil"
)

type mustNotResolve struct{}

func (mustNotResolve) LookupIPAddr(context.Context, string) ([]net.IPAddr, error) {
	return nil, errors.New("dry-run must not resolve")
}

func testWorkspace(t *testing.T) *corews.Workspace {
	t.Helper()
	w, err := corews.Init(filepath.Join(t.TempDir(), "eng.adioe"), corews.InitOptions{
		Name: "eng", Kind: corews.KindEngagement, Profile: "operate",
		Authorization: testutil.ValidAuthorization("ENG-OPRUN"),
		Scope:         corews.Scope{Hosts: []string{"127.0.0.1", "dc01.lab.local"}, Ports: []string{"445"}},
	})
	if err != nil {
		t.Fatal(err)
	}
	return w
}

func testCapability() policy.Capability {
	return policy.Capability{
		ID: "operate.test.read", Tool: "adioe-test", Pillar: policy.PillarOperate,
		Summary: "test operate read", Mutation: model.MutationRead,
		TargetKinds: []string{"smb"}, RequiresEngagement: true, RequiresScope: true, Risk: "low",
	}
}

func TestExecutePinnedPassesResolvedEndpointAndAudits(t *testing.T) {
	w := testWorkspace(t)
	var called bool
	var approved []policy.Endpoint
	var errOut bytes.Buffer
	code := ExecutePinned(Spec{
		Capability: testCapability(), WorkspaceDir: w.Path(), Authorized: true,
		Targets:   []string{"127.0.0.1"},
		Endpoints: []policy.Endpoint{{Host: "127.0.0.1", Port: 445}},
	}, io.Discard, &errOut, func(_ *corews.Workspace, endpoints []policy.Endpoint) (string, []string, error) {
		called = true
		approved = endpoints
		return "ok", nil, nil
	})
	if code != cli.ExitOK || !called {
		t.Fatalf("ExecutePinned exit=%d called=%v stderr=%q", code, called, errOut.String())
	}
	if len(approved) != 1 || approved[0].DialAddress() != "127.0.0.1:445" {
		t.Fatalf("approved endpoints = %+v", approved)
	}
	audit, err := w.AuditEntries()
	if err != nil || len(audit) != 2 || audit[0].Result != "started" || audit[1].Result != "ok" {
		t.Fatalf("audit = %+v err=%v", audit, err)
	}
	if len(audit[0].PinnedEndpoints) != 1 || audit[0].PinnedEndpoints[0] != "127.0.0.1:445" {
		t.Fatalf("started pinned endpoints = %+v", audit[0].PinnedEndpoints)
	}
	if len(audit[1].PinnedEndpoints) != 1 || audit[1].PinnedEndpoints[0] != "127.0.0.1:445" {
		t.Fatalf("final pinned endpoints = %+v", audit[1].PinnedEndpoints)
	}
	if res, err := w.Verify(); err != nil || !res.OK {
		t.Fatalf("verify after pinned audit: res=%+v err=%v", res, err)
	}
}

func TestExecutePinnedRecoversPanicIntoAudit(t *testing.T) {
	w := testWorkspace(t)
	var errOut bytes.Buffer
	code := ExecutePinned(Spec{
		Capability: testCapability(), WorkspaceDir: w.Path(), Authorized: true,
		Endpoints: []policy.Endpoint{{Host: "127.0.0.1", Port: 445}},
	}, io.Discard, &errOut, func(*corews.Workspace, []policy.Endpoint) (string, []string, error) {
		panic("boom")
	})
	if code != cli.ExitError {
		t.Fatalf("panic callback exit=%d want %d", code, cli.ExitError)
	}
	if !bytes.Contains(errOut.Bytes(), []byte("panic")) {
		t.Fatalf("panic not reported to stderr: %q", errOut.String())
	}
	audit, err := w.AuditEntries()
	if err != nil || len(audit) != 2 {
		t.Fatalf("audit entries=%+v err=%v", audit, err)
	}
	if audit[0].Result != "started" || audit[1].Result != "panic" {
		t.Fatalf("panic audit results = %q, %q", audit[0].Result, audit[1].Result)
	}
	if len(audit[1].PinnedEndpoints) != 1 || audit[1].PinnedEndpoints[0] != "127.0.0.1:445" {
		t.Fatalf("panic audit pinned endpoints = %+v", audit[1].PinnedEndpoints)
	}
	if res, err := w.Verify(); err != nil || !res.OK {
		t.Fatalf("verify after panic record: res=%+v err=%v", res, err)
	}
}

func TestExecutePinnedDryRunSkipsResolution(t *testing.T) {
	w := testWorkspace(t)
	var out, errOut bytes.Buffer
	code := ExecutePinned(Spec{
		Capability: testCapability(), WorkspaceDir: w.Path(), Authorized: true,
		Endpoints: []policy.Endpoint{{Host: "dc01.lab.local", Port: 445}},
		Gate:      &policy.Gate{Resolver: mustNotResolve{}},
		DryRun:    true,
	}, &out, &errOut, func(*corews.Workspace, []policy.Endpoint) (string, []string, error) {
		t.Fatal("dry-run must not execute the operation")
		return "", nil, nil
	})
	if code != cli.ExitOK {
		t.Fatalf("dry-run exit=%d stderr=%q", code, errOut.String())
	}
	audit, err := w.AuditEntries()
	if err != nil || len(audit) != 1 || audit[0].Result != "dry-run" {
		t.Fatalf("audit = %+v err=%v", audit, err)
	}
}

func TestExecutePinnedMapsCallbackPolicyDenial(t *testing.T) {
	w := testWorkspace(t)
	var errOut bytes.Buffer
	code := ExecutePinned(Spec{
		Capability: testCapability(), WorkspaceDir: w.Path(), Authorized: true,
		Endpoints: []policy.Endpoint{{Host: "127.0.0.1", Port: 445}},
	}, io.Discard, &errOut, func(*corews.Workspace, []policy.Endpoint) (string, []string, error) {
		return "", nil, &policy.DenialError{Reason: "dynamic port outside scope"}
	})
	if code != cli.ExitPolicyDenied {
		t.Fatalf("callback policy denial exit=%d want 3 stderr=%q", code, errOut.String())
	}
	audit, err := w.AuditEntries()
	if err != nil || len(audit) != 2 || audit[0].Result != "started" || audit[1].Result != "error" {
		t.Fatalf("audit = %+v err=%v", audit, err)
	}
}
