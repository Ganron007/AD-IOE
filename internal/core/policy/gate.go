package policy

import (
	"errors"
	"fmt"
	"net"
	"strings"
	"time"

	"github.com/Ganron007/AD-IOE/internal/core/model"
	"github.com/Ganron007/AD-IOE/internal/core/workspace"
)

// DenialError is returned when the policy gate refuses a capability. CLI
// callers map it to exit code 3.
type DenialError struct {
	Reason string
}

func (e *DenialError) Error() string { return "policy denied: " + e.Reason }

// IsDenial reports whether err is (or wraps) a DenialError.
func IsDenial(err error) bool {
	var d *DenialError
	return errors.As(err, &d)
}

func deny(format string, args ...any) error {
	return &DenialError{Reason: fmt.Sprintf(format, args...)}
}

// Request is one capability invocation presented to the policy gate.
type Request struct {
	Capability Capability
	Workspace  *workspace.Workspace
	// Authorized corresponds to the explicit --authorized flag.
	Authorized bool
	// Confirmed corresponds to the explicit --confirm flag.
	Confirmed bool
	// Targets are the hostnames/IPs the capability will touch. They are
	// converted to Endpoints without an explicit port.
	Targets []string
	// Endpoints are structured targets with optional ports. Live execution
	// resolves and pins them; use Gate.Authorize to obtain approved endpoints.
	Endpoints []Endpoint
	// Now optionally overrides the clock in tests.
	Now time.Time
}

// Gate evaluates Requests. A nil Gate is valid and uses the wall clock and the
// system resolver for live authorization.
type Gate struct {
	Now func() time.Time
	// Resolver overrides DNS resolution for scope checks; nil means
	// net.DefaultResolver.
	Resolver Resolver
	// LookupTimeout bounds each hostname resolution; zero means 5 seconds.
	LookupTimeout time.Duration
}

func (g *Gate) now(req Request) time.Time {
	if !req.Now.IsZero() {
		return req.Now.UTC()
	}
	if g != nil && g.Now != nil {
		return g.Now().UTC()
	}
	return time.Now().UTC()
}

// Check authorizes a live request, including DNS resolution and resolved
// address/port scope checks. It returns nil if allowed or a *DenialError.
func (g *Gate) Check(req Request) error {
	_, err := g.Authorize(req)
	return err
}

// Authorize validates a live request and returns pinned endpoints suitable for
// dialing. Every resolved A/AAAA address is checked against exclusions and the
// scope; when Scope.Ports is set, the endpoint must carry an allowed port.
func (g *Gate) Authorize(req Request) (Decision, error) {
	return g.authorize(req, true)
}

// Preview validates the lexical parts of a request without DNS or target I/O.
// It is intended for --dry-run preflight only; live execution must call
// Authorize again and use the pinned endpoints it returns.
func (g *Gate) Preview(req Request) (Decision, error) {
	return g.authorize(req, false)
}

func (g *Gate) authorize(req Request, resolve bool) (Decision, error) {
	cap := req.Capability
	if err := cap.Validate(); err != nil {
		return Decision{}, deny("invalid capability: %v", err)
	}
	if req.Workspace == nil {
		return Decision{}, deny("workspace is required")
	}
	profile, err := ParseProfile(req.Workspace.Profile)
	if err != nil {
		return Decision{}, deny("workspace profile: %v", err)
	}
	endpoints := requestEndpoints(req)

	switch profile {
	case ProfileInvestigate:
		if cap.Mutation != model.MutationRead {
			return Decision{}, deny("profile %q is read-only; capability %s has mutation %q", profile, cap.ID, cap.Mutation)
		}
		if cap.RequiresEngagement {
			return Decision{}, deny("capability %s is only available in an engagement workspace", cap.ID)
		}
		if cap.RequiresScope || len(endpoints) > 0 {
			return g.checkScopeEndpoints(req.Workspace, cap, endpoints, true, resolve)
		}
		return Decision{}, nil

	case ProfileOperate:
		if req.Workspace.Kind != workspace.KindEngagement {
			return Decision{}, deny("profile %q requires an engagement workspace (kind=engagement), got %q", profile, req.Workspace.Kind)
		}
		if err := g.requireEngagementAuthorization(req); err != nil {
			return Decision{}, err
		}
		if cap.IsMutating() || cap.RequiresEngagement {
			if !req.Authorized {
				return Decision{}, deny("capability %s requires --authorized", cap.ID)
			}
			if cap.IsDestructive() && !req.Confirmed {
				return Decision{}, deny("destructive capability %s requires --confirm", cap.ID)
			}
		}
		if cap.RequiresScope || len(endpoints) > 0 {
			return g.checkScopeEndpoints(req.Workspace, cap, endpoints, false, resolve)
		}
		return Decision{}, nil

	case ProfileLab:
		mutating := cap.IsMutating() || cap.RequiresEngagement
		if mutating {
			if !req.Authorized {
				return Decision{}, deny("capability %s requires --authorized", cap.ID)
			}
			if cap.IsDestructive() && !req.Confirmed {
				return Decision{}, deny("destructive capability %s requires --confirm", cap.ID)
			}
		}
		if cap.RequiresScope && len(endpoints) == 0 {
			return Decision{}, deny("capability %s requires at least one scoped target", cap.ID)
		}
		var decision Decision
		for _, ep := range endpoints {
			host := strings.Trim(strings.TrimSpace(ep.Host), "[]")
			if host == "" {
				return Decision{}, deny("empty target is not allowed")
			}
			if ep.Port < 0 || ep.Port > 65535 {
				return Decision{}, deny("target port %d is outside 1-65535", ep.Port)
			}
			if err := checkPort(req.Workspace.Scope, host, ep.Port); err != nil {
				return Decision{}, err
			}
			// D-027: literal loopback and localhost are permitted lab fixtures
			// without an engagement. Every other mutating target must prove
			// authorization before any DNS resolution can occur.
			loopbackTarget := IsLoopbackTarget(host)
			if mutating && !loopbackTarget {
				if err := g.requireEngagementAuthorization(req); err != nil {
					return Decision{}, err
				}
			}
			addrs, allLoopback, err := g.endpointAddresses(host, resolve)
			if err != nil {
				return Decision{}, err
			}
			if loopbackTarget && resolve && !allLoopback {
				return Decision{}, deny("loopback target %q resolved to a non-loopback address", host)
			}
			// If a scope is present, its exclusions still apply to loopback or
			// resolved addresses. An empty scope is allowed only for loopback.
			if !req.Workspace.Scope.IsEmpty() {
				for _, addr := range addrs {
					if addr.IsValid() && matchesAnyPattern(req.Workspace.Scope.ExcludeHosts, addr.String()) {
						return Decision{}, deny("resolved address %s of target %q is excluded by workspace scope", addr.String(), host)
					}
				}
			}
			if allLoopback {
				if len(addrs) == 1 && !addrs[0].IsValid() {
					decision.Endpoints = append(decision.Endpoints, Endpoint{Host: host, Port: ep.Port})
				} else {
					for _, addr := range addrs {
						decision.Endpoints = append(decision.Endpoints, Endpoint{Host: host, Port: ep.Port, Addr: addr})
					}
				}
				continue
			}
			if req.Workspace.Scope.IsEmpty() {
				return Decision{}, deny("lab profile permits non-loopback target %q only with a workspace scope", host)
			}
			pinned, _, serr := g.resolveEndpoint(req.Workspace.Scope, ep, resolve)
			if serr != nil {
				return Decision{}, serr
			}
			decision.Endpoints = append(decision.Endpoints, pinned...)
		}
		return decision, nil

	default:
		return Decision{}, deny("unsupported profile %q", profile)
	}
}

// IsLoopbackTarget reports whether target names the local machine
// (localhost, 127.0.0.0/8, ::1). It accepts an optional port.
func IsLoopbackTarget(target string) bool {
	t := strings.TrimSpace(strings.ToLower(target))
	if t == "" {
		return false
	}
	if h, _, err := net.SplitHostPort(t); err == nil {
		t = h
	}
	t = strings.Trim(t, "[]")
	if t == "localhost" || strings.HasSuffix(t, ".localhost") {
		return true
	}
	addr, ok := parseScopedAddr(t)
	return ok && addr.IsLoopback()
}

func (g *Gate) requireEngagementAuthorization(req Request) error {
	if req.Workspace == nil || req.Workspace.Kind != workspace.KindEngagement {
		return deny("live lab operation requires an engagement workspace (kind=engagement)")
	}
	if err := req.Workspace.Authorization.Validate(); err != nil {
		return deny("engagement authorization: %v", err)
	}
	now := g.now(req)
	if req.Workspace.Authorization.ValidFrom != nil && now.Before(*req.Workspace.Authorization.ValidFrom) {
		return deny("engagement authorization is not valid yet (valid_from %s)", req.Workspace.Authorization.ValidFrom.Format(time.RFC3339))
	}
	if req.Workspace.Authorization.ValidUntil != nil && now.After(*req.Workspace.Authorization.ValidUntil) {
		return deny("engagement authorization expired (valid_until %s)", req.Workspace.Authorization.ValidUntil.Format(time.RFC3339))
	}
	return nil
}

func (g *Gate) checkScopeEndpoints(ws *workspace.Workspace, cap Capability, endpoints []Endpoint, requireWorkspaceScope bool, resolve bool) (Decision, error) {
	if ws.Scope.IsEmpty() {
		if requireWorkspaceScope {
			return Decision{}, deny("capability %s requires a workspace scope, but the scope is empty", cap.ID)
		}
		return Decision{}, deny("engagement scope is empty")
	}
	if cap.RequiresScope && len(endpoints) == 0 {
		return Decision{}, deny("capability %s requires at least one scoped target", cap.ID)
	}
	var decision Decision
	for _, ep := range endpoints {
		pinned, _, err := g.resolveEndpoint(ws.Scope, ep, resolve)
		if err != nil {
			return Decision{}, err
		}
		decision.Endpoints = append(decision.Endpoints, pinned...)
	}
	return decision, nil
}
