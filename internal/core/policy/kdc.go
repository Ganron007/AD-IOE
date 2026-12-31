package policy

import (
	"fmt"
	"sort"
	"strings"
)

// KerberosKDCBinding holds the policy-pinned dial addresses resolved for a
// home KDC and any explicit cross-realm KDC hosts.
type KerberosKDCBinding struct {
	Home   string
	Realms map[string]string
}

// KerberosKDCEndpoints returns the TCP/88 endpoints required for a Kerberos
// home KDC and any explicit --realm-kdc hosts. Hosts are trimmed and deduped
// case-insensitively so the gate resolves each KDC host once per request.
func KerberosKDCEndpoints(homeKDC string, realmKDCs map[string]string) []Endpoint {
	seen := map[string]bool{}
	var endpoints []Endpoint
	add := func(host string) {
		h := strings.TrimSpace(host)
		if h == "" {
			return
		}
		key := strings.ToLower(h)
		if seen[key] {
			return
		}
		seen[key] = true
		endpoints = append(endpoints, Endpoint{Host: h, Port: 88})
	}
	add(homeKDC)
	realms := make([]string, 0, len(realmKDCs))
	for realm := range realmKDCs {
		realms = append(realms, realm)
	}
	sort.Strings(realms)
	for _, realm := range realms {
		add(realmKDCs[realm])
	}
	return endpoints
}

// FirstApprovedEndpoint returns the first approved endpoint matching the
// logical host and port (case-insensitive host comparison). It is used to
// select the target or KDC endpoint from a multi-endpoint approval decision.
func FirstApprovedEndpoint(approved []Endpoint, host string, port int) (Endpoint, bool) {
	want := strings.ToLower(strings.TrimSpace(host))
	if want == "" {
		return Endpoint{}, false
	}
	for _, ep := range approved {
		if strings.ToLower(strings.TrimSpace(ep.Host)) == want && ep.Port == port {
			return ep, true
		}
	}
	return Endpoint{}, false
}

// PinKerberosKDC maps approved port-88 endpoints back to the logical home and
// cross-realm KDC hosts. It fails closed if any requested KDC endpoint was not
// authorized/pinned, so callers cannot silently fall back to DNS resolution.
func PinKerberosKDC(approved []Endpoint, homeKDC string, realmKDCs map[string]string) (KerberosKDCBinding, error) {
	pin := func(host string) (string, error) {
		h := strings.TrimSpace(host)
		ep, ok := FirstApprovedEndpoint(approved, h, 88)
		if !ok {
			return "", fmt.Errorf("policy: approved KDC endpoint %q:88 is missing", h)
		}
		return ep.DialHost(), nil
	}
	home := strings.TrimSpace(homeKDC)
	if home == "" {
		return KerberosKDCBinding{}, fmt.Errorf("policy: KDC host is required")
	}
	pinnedHome, err := pin(home)
	if err != nil {
		return KerberosKDCBinding{}, err
	}
	binding := KerberosKDCBinding{Home: pinnedHome}
	if len(realmKDCs) > 0 {
		realms := make([]string, 0, len(realmKDCs))
		for realm := range realmKDCs {
			realms = append(realms, realm)
		}
		sort.Strings(realms)
		binding.Realms = make(map[string]string, len(realms))
		for _, realm := range realms {
			host := strings.TrimSpace(realmKDCs[realm])
			r := strings.ToUpper(strings.TrimSpace(realm))
			if r == "" || host == "" {
				return KerberosKDCBinding{}, fmt.Errorf("policy: invalid realm KDC mapping %q=%q", realm, realmKDCs[realm])
			}
			pinned, err := pin(host)
			if err != nil {
				return KerberosKDCBinding{}, err
			}
			binding.Realms[r] = pinned
		}
	}
	return binding, nil
}
