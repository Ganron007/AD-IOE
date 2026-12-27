package testutil

import (
	"time"

	"github.com/Ganron007/AD-IOE/internal/core/workspace"
)

// ValidAuthorization returns a bounded engagement authorization suitable for
// tests. Tests that need to exercise invalid windows should construct their
// own authorization directly.
func ValidAuthorization(reference string) *workspace.Authorization {
	from := time.Date(2026, 1, 1, 0, 0, 0, 0, time.UTC)
	until := time.Date(2030, 1, 1, 0, 0, 0, 0, time.UTC)
	return &workspace.Authorization{
		AuthorizedBy: "CISO",
		Reference:    reference,
		ValidFrom:    &from,
		ValidUntil:   &until,
	}
}
