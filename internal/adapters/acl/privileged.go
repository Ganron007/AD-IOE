package acl

import "strings"

// Well-known SIDs/RIDs that are considered privileged by the ACL rules.
var privilegedSIDs = map[string]bool{
	"S-1-5-18":     true, // SYSTEM
	"S-1-5-32-544": true, // Administrators
	"S-1-5-32-548": true, // Account Operators
	"S-1-5-32-549": true, // Server Operators
	"S-1-5-32-550": true, // Print Operators
	"S-1-5-32-551": true, // Backup Operators
	"S-1-5-32-552": true, // Replicators
	"S-1-5-9":      true, // Enterprise Domain Controllers
	"S-1-5-32-557": true, // Incoming Forest Trust Builders
	"S-1-5-32-560": true, // Windows Authorization Access Group
	"S-1-5-32-562": true, // Distributed COM Users
	"S-1-5-32-556": true, // Network Configuration Operators
	"S-1-5-11":     false,
	"S-1-1-0":      false,
	"S-1-5-7":      false,
	"S-1-5-32-545": false,
	"S-1-5-32-555": false,
}

// IsPrivilegedTrustee reports whether an ACE trustee is a tier-0 / administrative
// principal that legitimately holds broad rights.
func IsPrivilegedTrustee(a ACE) bool {
	sid := strings.TrimSpace(a.TrusteeSID)
	if sid == "" {
		return false
	}
	if v, ok := privilegedSIDs[sid]; ok {
		return v
	}
	parts := strings.Split(sid, "-")
	if len(parts) >= 4 && strings.HasPrefix(sid, "S-1-5-21-") {
		switch parts[len(parts)-1] {
		case "500", "512", "516", "518", "519", "520", "521", "526", "527":
			return true
		}
	}
	switch strings.ToLower(strings.TrimSpace(a.TrusteeName)) {
	case "domain admins", "enterprise admins", "schema admins", "administrators",
		"enterprise domain controllers", "account operators", "server operators",
		"backup operators", "print operators", "nt authority\\system", "system",
		"group policy creator owners", "read-only domain controllers":
		return true
	}
	return false
}
