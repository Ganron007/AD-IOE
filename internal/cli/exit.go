// Package cli holds the shared command-line conventions for ADIOE binaries:
// exit codes, version, common auth/global flags, argument redaction and output
// helpers.
package cli

// Process exit codes shared by every ADIOE binary.
const (
	ExitOK                 = 0
	ExitError              = 1
	ExitUsage              = 2
	ExitPolicyDenied       = 3
	ExitVerificationFailed = 4
	ExitFindingsThreshold  = 10
)
