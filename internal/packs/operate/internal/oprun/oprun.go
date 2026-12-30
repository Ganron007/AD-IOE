// Package oprun is the shared policy-gate and audit runner for operate tools.
// Every operate capability must go through Execute: it opens the engagement
// workspace, evaluates the policy gate, refuses on denial (exit 3), supports a
// policy-checked --dry-run mode, and writes a hash-chained started/final audit
// pair around execution.
package oprun

import (
	"fmt"
	"io"
	"net"
	"strconv"
	"strings"
	"time"

	"github.com/Ganron007/AD-IOE/internal/cli"
	"github.com/Ganron007/AD-IOE/internal/core/policy"
	corews "github.com/Ganron007/AD-IOE/internal/core/workspace"
)

// Spec describes one operate invocation.
type Spec struct {
	Capability   policy.Capability
	WorkspaceDir string
	Authorized   bool
	Confirmed    bool
	Targets      []string
	// Endpoints optionally carries structured host/port targets. Live
	// execution resolves and pins them through the policy gate.
	Endpoints []policy.Endpoint
	// Gate optionally supplies a policy gate (custom resolver/clock); nil uses
	// the default gate.
	Gate   *policy.Gate
	DryRun bool
	Args   []string
}

// Execute runs the full operate envelope around fn. Callers that perform live
// network I/O should use ExecutePinned and dial only the approved endpoints.
func Execute(spec Spec, stdout, stderr io.Writer, fn func(w *corews.Workspace) (result string, artifacts []string, err error)) int {
	return ExecutePinned(spec, stdout, stderr, func(w *corews.Workspace, _ []policy.Endpoint) (string, []string, error) {
		return fn(w)
	})
}

// ExecutePinned is Execute with the approved, resolved endpoints passed to the
// operation callback. On a live run fn must dial only those pinned endpoints;
// on --dry-run fn is never called and no DNS lookup or target I/O occurs.
func ExecutePinned(spec Spec, stdout, stderr io.Writer, fn func(w *corews.Workspace, approved []policy.Endpoint) (result string, artifacts []string, err error)) int {
	if strings.TrimSpace(spec.WorkspaceDir) == "" {
		fmt.Fprintln(stderr, "error: -w/--workspace <engagement workspace> is required")
		return cli.ExitUsage
	}
	if spec.Capability.ID == "" {
		fmt.Fprintln(stderr, "error: internal: capability id missing")
		return cli.ExitError
	}
	w, err := corews.Open(spec.WorkspaceDir)
	if err != nil {
		fmt.Fprintf(stderr, "error: %v\n", err)
		return cli.ExitError
	}
	gate := spec.Gate
	if gate == nil {
		gate = &policy.Gate{}
	}
	req := policy.Request{
		Capability: spec.Capability,
		Workspace:  w,
		Authorized: spec.Authorized,
		Confirmed:  spec.Confirmed,
		Targets:    spec.Targets,
		Endpoints:  spec.Endpoints,
	}
	var decision policy.Decision
	if spec.DryRun {
		// Preflight is lexical only: no DNS and no target I/O.
		decision, err = gate.Preview(req)
	} else {
		decision, err = gate.Authorize(req)
	}
	if err != nil {
		fmt.Fprintf(stderr, "error: %v\n", err)
		if policy.IsDenial(err) {
			return cli.ExitPolicyDenied
		}
		return cli.ExitError
	}
	recordTargets := append([]string(nil), spec.Targets...)
	if len(recordTargets) == 0 {
		for _, ep := range spec.Endpoints {
			recordTargets = append(recordTargets, ep.Host)
		}
	}
	var pinnedEndpoints []string
	if !spec.DryRun {
		pinnedEndpoints = pinnedEndpointStrings(decision.Endpoints)
	}
	record := corews.AuditRecord{
		CapabilityID:    spec.Capability.ID,
		Mutation:        string(spec.Capability.Mutation),
		Profile:         w.Profile,
		Targets:         recordTargets,
		PinnedEndpoints: pinnedEndpoints,
		ArgsRedacted:    cli.RedactArgs(spec.Args),
		Actor:           w.CreatedBy,
	}
	if w.Authorization != nil {
		record.AuthorizationRef = w.Authorization.Reference
	}
	if spec.DryRun {
		record.Result = "dry-run"
		if _, err := w.AppendAudit(record); err != nil {
			fmt.Fprintf(stderr, "error: audit: %v\n", err)
			return cli.ExitError
		}
		cli.Statusf(stdout, "dry-run: policy allowed %s\n", spec.Capability.ID)
		return cli.ExitOK
	}
	cli.Debugf(stderr, "oprun %s approved endpoints=%d targets=%d", spec.Capability.ID, len(decision.Endpoints), len(recordTargets))

	// A started record is committed before any target-side effect. If the
	// audit chain cannot be extended the operation is not allowed to proceed.
	started := time.Now().UTC()
	record.Result = "started"
	if _, err := w.AppendAudit(record); err != nil {
		fmt.Fprintf(stderr, "error: audit: %v\n", err)
		return cli.ExitError
	}
	var (
		result    string
		artifacts []string
		runErr    error
		panicked  bool
		panicVal  any
	)
	func() {
		defer func() {
			if r := recover(); r != nil {
				panicked = true
				panicVal = r
			}
		}()
		result, artifacts, runErr = fn(w, decision.Endpoints)
	}()
	record.DurationMS = time.Since(started).Milliseconds()
	record.Artifacts = append([]string(nil), artifacts...)
	if panicked {
		record.Result = "panic"
		if _, auditErr := w.AppendAudit(record); auditErr != nil {
			fmt.Fprintf(stderr, "error: panic: %v (audit append also failed: %v)\n", panicVal, auditErr)
			return cli.ExitError
		}
		fmt.Fprintf(stderr, "error: panic: %v\n", panicVal)
		return cli.ExitError
	}
	if runErr != nil {
		record.Result = "error"
		if _, auditErr := w.AppendAudit(record); auditErr != nil {
			fmt.Fprintf(stderr, "error: %v (audit append also failed: %v)\n", runErr, auditErr)
			return cli.ExitError
		}
		fmt.Fprintf(stderr, "error: %v\n", runErr)
		if policy.IsDenial(runErr) {
			return cli.ExitPolicyDenied
		}
		return cli.ExitError
	}
	record.Result = result
	if _, err := w.AppendAudit(record); err != nil {
		fmt.Fprintf(stderr, "error: audit: %v\n", err)
		return cli.ExitError
	}
	// Status is machine-output-safe: primary command output stays on stdout,
	// while the envelope summary goes to stderr.
	if result != "" {
		cli.Statusf(stderr, "%s\n", result)
	}
	return cli.ExitOK
}

func pinnedEndpointStrings(endpoints []policy.Endpoint) []string {
	if len(endpoints) == 0 {
		return nil
	}
	out := make([]string, 0, len(endpoints))
	seen := make(map[string]bool, len(endpoints))
	for _, ep := range endpoints {
		host := ep.DialHost()
		if host == "" {
			continue
		}
		value := host
		if ep.Port > 0 {
			value = net.JoinHostPort(host, strconv.Itoa(ep.Port))
		}
		if !seen[value] {
			seen[value] = true
			out = append(out, value)
		}
	}
	return out
}
