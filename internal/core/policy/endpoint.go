package policy

import (
	"context"
	"net"
	"net/netip"
	"strconv"
	"strings"
	"time"

	"github.com/Ganron007/AD-IOE/internal/core/workspace"
)

// Resolver is the subset of net.Resolver used by the policy scope guard. Tests
// inject a fake implementation so default unit tests never perform DNS I/O.
type Resolver interface {
	LookupIPAddr(ctx context.Context, host string) ([]net.IPAddr, error)
}

// Endpoint is a structured network target. Port is required when the active
// scope restricts ports. In an approved Decision, Addr is a validated resolved
// address and DialHost returns the pinned address for the connection.
type Endpoint struct {
	Host string     `json:"host"`
	Port int        `json:"port,omitempty"`
	Addr netip.Addr `json:"addr,omitempty"`
}

// DialHost returns the pinned resolved address when present, otherwise the
// original host. Callers must use an Endpoint returned by Gate.Authorize for
// live network calls; the original Host may resolve differently later.
func (e Endpoint) DialHost() string {
	if e.Addr.IsValid() {
		return normalizeAddr(e.Addr).String()
	}
	return strings.Trim(strings.TrimSpace(e.Host), "[]")
}

// DialAddress returns host:port suitable for net.Dial, using the pinned
// resolved address when available.
func (e Endpoint) DialAddress() string {
	port := e.Port
	if port == 0 {
		return e.DialHost()
	}
	return net.JoinHostPort(e.DialHost(), strconv.Itoa(port))
}

// AuthorizePort revalidates a dynamically selected port for an endpoint that
// was already approved by Gate.Authorize. It performs no DNS or target I/O;
// it reapplies workspace port restrictions and exclusions to the approved
// host/address and returns the endpoint with the new port.
func (g *Gate) AuthorizePort(ws *workspace.Workspace, approved Endpoint, port int) (Endpoint, error) {
	if ws == nil {
		return Endpoint{}, deny("workspace is required")
	}
	if strings.TrimSpace(approved.Host) == "" {
		return Endpoint{}, deny("approved target host is required")
	}
	if port < 1 || port > 65535 {
		return Endpoint{}, deny("target port %d is outside 1-65535", port)
	}
	if ws.Scope.IsEmpty() {
		return Endpoint{}, deny("workspace scope is empty")
	}
	if err := checkPort(ws.Scope, approved.DialHost(), port); err != nil {
		return Endpoint{}, err
	}
	for _, target := range []string{approved.Host, approved.DialHost()} {
		if matchesAnyPattern(ws.Scope.ExcludeHosts, target) {
			return Endpoint{}, deny("target %q is excluded by workspace scope", target)
		}
	}
	if approved.Addr.IsValid() && matchesAnyPattern(ws.Scope.ExcludeHosts, normalizeAddr(approved.Addr).String()) {
		return Endpoint{}, deny("resolved address %s is excluded by workspace scope", normalizeAddr(approved.Addr))
	}
	approved.Port = port
	return approved, nil
}

// Decision is the result of an authorized policy request. Endpoints contains
// one or more pinned endpoints per requested target (one per resolved address).
type Decision struct {
	Endpoints []Endpoint `json:"endpoints,omitempty"`
}

// First returns the first pinned endpoint, if any.
func (d Decision) First() (Endpoint, bool) {
	if len(d.Endpoints) == 0 {
		return Endpoint{}, false
	}
	return d.Endpoints[0], true
}

func (g *Gate) resolver() Resolver {
	if g != nil && g.Resolver != nil {
		return g.Resolver
	}
	return net.DefaultResolver
}

func (g *Gate) lookupTimeout() time.Duration {
	if g != nil && g.LookupTimeout > 0 {
		return g.LookupTimeout
	}
	return 5 * time.Second
}

func requestEndpoints(req Request) []Endpoint {
	if len(req.Endpoints) > 0 {
		return append([]Endpoint(nil), req.Endpoints...)
	}
	out := make([]Endpoint, 0, len(req.Targets))
	for _, raw := range req.Targets {
		host, port := splitTarget(raw)
		if host != "" {
			out = append(out, Endpoint{Host: host, Port: port})
		}
	}
	return out
}

func splitTarget(raw string) (string, int) {
	t := strings.TrimSpace(raw)
	if t == "" {
		return "", 0
	}
	if host, portText, err := net.SplitHostPort(t); err == nil {
		if port, err := strconv.Atoi(portText); err == nil {
			return host, port
		}
		return host, 0
	}
	return strings.Trim(t, "[]"), 0
}

func (g *Gate) endpointAddresses(host string, resolve bool) ([]netip.Addr, bool, error) {
	host = strings.Trim(strings.TrimSpace(host), "[]")
	if host == "" {
		return nil, false, deny("empty target is not allowed")
	}
	if addr, ok := parseScopedAddr(host); ok {
		return []netip.Addr{addr}, addr.IsLoopback(), nil
	}
	if !resolve {
		return []netip.Addr{{}}, IsLoopbackTarget(host), nil
	}
	ctx, cancel := context.WithTimeout(context.Background(), g.lookupTimeout())
	defer cancel()
	ips, err := g.resolver().LookupIPAddr(ctx, host)
	if err != nil {
		return nil, false, deny("resolve target %q: %v", host, err)
	}
	seen := map[netip.Addr]bool{}
	var addrs []netip.Addr
	allLoopback := true
	for _, ip := range ips {
		addr, ok := netip.AddrFromSlice(ip.IP)
		if !ok {
			continue
		}
		addr = normalizeAddr(addr)
		if seen[addr] {
			continue
		}
		seen[addr] = true
		addrs = append(addrs, addr)
		if !addr.IsLoopback() {
			allLoopback = false
		}
	}
	if len(addrs) == 0 {
		return nil, false, deny("target %q resolved to no addresses", host)
	}
	return addrs, allLoopback, nil
}

// resolveEndpoint validates one endpoint against scope and returns all pinned
// forms. When resolve is false, hostname resolution is skipped (dry-run
// preview only) and no pinned address is produced.
func (g *Gate) resolveEndpoint(scope workspace.Scope, ep Endpoint, resolve bool) ([]Endpoint, bool, error) {
	host := strings.TrimSpace(ep.Host)
	if host == "" {
		return nil, false, deny("empty target is not allowed")
	}
	if ep.Port < 0 || ep.Port > 65535 {
		return nil, false, deny("target port %d is outside 1-65535", ep.Port)
	}
	if err := checkPort(scope, host, ep.Port); err != nil {
		return nil, false, err
	}
	if matchesAnyPattern(scope.ExcludeHosts, host) {
		return nil, false, deny("target %q is excluded by workspace scope", host)
	}
	hostAllowed := ScopeAllows(scope, host)
	if !hostAllowed && !scopeHasIPPatterns(scope.Hosts) {
		// No IP/CIDR pattern can make this hostname eligible, so deny before
		// performing any DNS lookup.
		return nil, false, deny("target %q is outside the workspace scope", host)
	}
	addrs, allLoopback, err := g.endpointAddresses(host, resolve)
	if err != nil {
		return nil, false, err
	}

	for _, addr := range addrs {
		if addr.IsValid() {
			if ip := addr.String(); matchesAnyPattern(scope.ExcludeHosts, ip) {
				return nil, false, deny("resolved address %s of target %q is excluded by workspace scope", ip, host)
			}
		}
	}

	// A hostname may be allowed directly (exact host/domain) or indirectly by
	// an IP/CIDR scope. Exclusions have already been applied to every resolved
	// address above.
	if !hostAllowed {
		if !resolve {
			if _, literal := netip.ParseAddr(host); literal == nil {
				return nil, false, deny("target %q is outside the workspace scope", host)
			}
			// Preview cannot prove a hostname maps into an IP/CIDR scope;
			// provisionally allow it for dry-run. Live Authorize re-resolves
			// and enforces every address.
			return []Endpoint{{Host: host, Port: ep.Port}}, allLoopback, nil
		}
		for _, addr := range addrs {
			if !ScopeAllows(scope, addr.String()) {
				return nil, false, deny("target %q resolves to out-of-scope address %s", host, addr.String())
			}
		}
	}

	if len(addrs) == 1 && !addrs[0].IsValid() {
		return []Endpoint{{Host: host, Port: ep.Port}}, allLoopback, nil
	}
	pinned := make([]Endpoint, 0, len(addrs))
	for _, addr := range addrs {
		pinned = append(pinned, Endpoint{Host: host, Port: ep.Port, Addr: addr})
	}
	return pinned, allLoopback, nil
}

func checkPort(scope workspace.Scope, host string, port int) error {
	if len(scope.Ports) == 0 {
		return nil
	}
	if port == 0 {
		return deny("target %q must specify a port because the workspace scope restricts ports", host)
	}
	for _, p := range scope.Ports {
		if n, err := strconv.Atoi(strings.TrimSpace(p)); err == nil && n == port {
			return nil
		}
	}
	return deny("port %d for target %q is outside the workspace scope", port, host)
}

func scopeHasIPPatterns(patterns []string) bool {
	for _, p := range patterns {
		s := normalizeHost(p)
		if _, err := netip.ParseAddr(strings.Trim(s, "[]")); err == nil {
			return true
		}
		if _, err := netip.ParsePrefix(s); err == nil {
			return true
		}
	}
	return false
}

func matchesAnyPattern(patterns []string, target string) bool {
	for _, p := range patterns {
		if matchesHostPattern(p, normalizeHost(target)) {
			return true
		}
	}
	return false
}
