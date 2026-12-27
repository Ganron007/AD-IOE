// Package policy implements the ADIOE capability manifest, policy profiles,
// scope evaluation and the fail-closed policy gate. It must not import
// Manticore or adapters.
package policy

import (
	"fmt"
	"strings"
)

// Profile selects the allowed capability envelope for a workspace.
type Profile string

const (
	// ProfileInvestigate is the default read-only profile.
	ProfileInvestigate Profile = "investigate"
	// ProfileOperate allows authorized mutating capabilities in an engagement workspace.
	ProfileOperate Profile = "operate"
	// ProfileLab relaxes scope rules for local fixtures; mutating capabilities
	// still require explicit authorization.
	ProfileLab Profile = "lab"
)

// Valid reports whether p is a known profile.
func (p Profile) Valid() bool {
	switch p {
	case ProfileInvestigate, ProfileOperate, ProfileLab:
		return true
	}
	return false
}

// ParseProfile parses a profile name.
func ParseProfile(s string) (Profile, error) {
	p := Profile(strings.ToLower(strings.TrimSpace(s)))
	if !p.Valid() {
		return "", fmt.Errorf("unknown profile %q (valid: investigate, operate, lab)", s)
	}
	return p, nil
}
