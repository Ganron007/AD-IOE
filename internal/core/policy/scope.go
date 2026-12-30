package policy

import (
	"fmt"
	"net/netip"
	"strconv"
	"strings"

	"github.com/Ganron007/AD-IOE/internal/core/workspace"
)

// ValidateScope performs structural validation of a workspace scope: entries
// are non-empty, host patterns are exact hosts, "*.suffix" wildcards or CIDR
// prefixes, domains are plain domain names and ports are 1-65535.
func ValidateScope(scope workspace.Scope) error {
	for i, d := range scope.Domains {
		if err := validateDomain(d); err != nil {
			return fmt.Errorf("scope.domains[%d]: %w", i, err)
		}
	}
	for i, h := range scope.Hosts {
		if err := validateHostPattern(h); err != nil {
			return fmt.Errorf("scope.hosts[%d]: %w", i, err)
		}
	}
	for i, h := range scope.ExcludeHosts {
		if err := validateHostPattern(h); err != nil {
			return fmt.Errorf("scope.exclude_hosts[%d]: %w", i, err)
		}
	}
	for i, p := range scope.Ports {
		n, err := strconv.Atoi(strings.TrimSpace(p))
		if err != nil || n < 1 || n > 65535 {
			return fmt.Errorf("scope.ports[%d]: invalid port %q", i, p)
		}
	}
	return nil
}

func validateDomain(entry string) error {
	e := normalizeHost(entry)
	if e == "" {
		return fmt.Errorf("empty domain")
	}
	if strings.ContainsAny(e, " \t\r\n/*:") {
		return fmt.Errorf("invalid domain %q", entry)
	}
	return nil
}

func validateHostPattern(entry string) error {
	e := normalizeHost(entry)
	if e == "" {
		return fmt.Errorf("empty host pattern")
	}
	if strings.ContainsAny(e, " \t\r\n") {
		return fmt.Errorf("host pattern contains whitespace: %q", entry)
	}
	if strings.Contains(e, "/") {
		if _, err := netip.ParsePrefix(e); err != nil {
			return fmt.Errorf("invalid CIDR %q: %w", entry, err)
		}
		return nil
	}
	if strings.Contains(e, "*") {
		if !strings.HasPrefix(e, "*.") || len(e) <= 2 || strings.Contains(e[2:], "*") {
			return fmt.Errorf("invalid wildcard pattern %q (only *.suffix is supported)", entry)
		}
		return nil
	}
	return nil
}

// ScopeAllows reports whether target is permitted by scope. Targets are
// evaluated against ExcludeHosts first (any match denies), then Domains (the
// domain itself or any subdomain) and Hosts (exact host/IP, *.suffix wildcard
// or CIDR prefix).
//
// This is the Phase 0 host-level evaluation; adapters will additionally resolve
// hostnames and check every resolved IP, redirect target and port.
func ScopeAllows(scope workspace.Scope, target string) bool {
	t := normalizeHost(target)
	if t == "" {
		return false
	}
	for _, ex := range scope.ExcludeHosts {
		if matchesHostPattern(ex, t) {
			return false
		}
	}
	for _, d := range scope.Domains {
		if matchesDomain(d, t) {
			return true
		}
	}
	for _, h := range scope.Hosts {
		if matchesHostPattern(h, t) {
			return true
		}
	}
	return false
}

func normalizeHost(s string) string {
	return strings.TrimSuffix(strings.ToLower(strings.TrimSpace(s)), ".")
}

// parseScopedAddr parses an IP literal without an IPv6 zone identifier and
// converts IPv4-mapped IPv6 addresses to their canonical IPv4 form.
func normalizeAddr(addr netip.Addr) netip.Addr {
	if addr.Zone() != "" {
		addr = addr.WithZone("")
	}
	return addr.Unmap()
}

func parseScopedAddr(s string) (netip.Addr, bool) {
	s = strings.Trim(strings.TrimSpace(s), "[]")
	addr, err := netip.ParseAddr(s)
	if err != nil {
		return netip.Addr{}, false
	}
	return normalizeAddr(addr), true
}

func normalizePrefix(prefix netip.Prefix) (netip.Prefix, bool) {
	if !prefix.IsValid() {
		return netip.Prefix{}, false
	}
	if prefix.Addr().Is4In6() {
		bits := prefix.Bits() - 96
		if bits < 0 {
			return netip.Prefix{}, false
		}
		prefix = netip.PrefixFrom(prefix.Addr().Unmap(), bits)
	}
	return prefix.Masked(), true
}

func matchesDomain(domain, target string) bool {
	d := normalizeHost(domain)
	if d == "" {
		return false
	}
	return target == d || strings.HasSuffix(target, "."+d)
}

func matchesHostPattern(pattern, target string) bool {
	p := normalizeHost(pattern)
	if p == "" {
		return false
	}
	if strings.Contains(p, "/") {
		prefix, err := netip.ParsePrefix(p)
		if err != nil {
			return false
		}
		prefix, ok := normalizePrefix(prefix)
		if !ok {
			return false
		}
		addr, ok := parseScopedAddr(target)
		if !ok {
			return false
		}
		return prefix.Contains(addr)
	}
	if strings.HasPrefix(p, "*.") {
		suffix := p[1:] // ".example.com"
		return len(target) > len(suffix) && strings.HasSuffix(target, suffix)
	}
	if p == target {
		return true
	}
	if pAddr, ok := parseScopedAddr(p); ok {
		if tAddr, ok := parseScopedAddr(target); ok {
			return pAddr == tAddr
		}
	}
	return false
}
