package rules

import (
	"fmt"
	"strings"
	"time"

	"github.com/Ganron007/AD-IOE/internal/core/model"
)

const (
	// DefaultStalePrivilegedAge is the age after which a privileged account's
	// password is considered stale.
	DefaultStalePrivilegedAge = 180 * 24 * time.Hour
	// DefaultKrbtgtAge is the age after which a krbtgt password should be rotated.
	DefaultKrbtgtAge = 180 * 24 * time.Hour
	// DefaultPasswordMaxAge flags enabled user accounts with older passwords.
	DefaultPasswordMaxAge = 365 * 24 * time.Hour
)

const (
	uacAccountDisable             = 0x00000002
	uacDontRequirePreAuth         = 0x00400000
	uacTrustedForDelegation       = 0x00080000
	uacTrustedToAuthForDelegation = 0x01000000
)

// ExposureRules returns the offline/live AD exposure rules.
func ExposureRules() []Rule {
	return []Rule{
		NewRule(RuleSpec{
			ID:              "AD-EXP-001",
			Title:           "Kerberoastable user account",
			Description:     "An enabled non-machine account has a servicePrincipalName, allowing an attacker to request a crackable service ticket.",
			AttackTechnique: "T1558.003",
			Remediation:     "Remove unnecessary SPNs, use gMSA for services, and set long random passwords for service accounts.",
			Severity:        model.SeverityHigh,
			Check: func(ctx Context) []Hit {
				var hits []Hit
				for _, e := range entitiesOfType(ctx, "account") {
					if !accountEnabled(e) || accountIsMachine(e) || strings.EqualFold(accountName(e), "krbtgt") {
						continue
					}
					spns := stringSliceField(e, "spns")
					if len(spns) == 0 {
						continue
					}
					hits = append(hits, Hit{Subject: e, Details: map[string]any{"sam_account_name": accountName(e), "spns": spns}})
				}
				return hits
			},
		}),
		NewRule(RuleSpec{
			ID:              "AD-EXP-002",
			Title:           "AS-REP roastable account",
			Description:     "An enabled account has DONT_REQUIRE_PREAUTH set, allowing offline cracking of an AS-REP response.",
			AttackTechnique: "T1558.004",
			Remediation:     "Require Kerberos pre-authentication for the account.",
			Severity:        model.SeverityHigh,
			Check: func(ctx Context) []Hit {
				var hits []Hit
				for _, e := range entitiesOfType(ctx, "account") {
					if !accountEnabled(e) {
						continue
					}
					uac, ok := numericField(e, "user_account_control")
					if !ok || uac&uacDontRequirePreAuth == 0 {
						continue
					}
					hits = append(hits, Hit{Subject: e, Details: map[string]any{
						"sam_account_name":     accountName(e),
						"user_account_control": fmt.Sprintf("0x%08x", uac),
					}})
				}
				return hits
			},
		}),
		NewRule(RuleSpec{
			ID:          "AD-EXP-004",
			Title:       "Stale privileged account",
			Description: "An enabled privileged account (RID 500 or adminCount > 0) has not changed its password within the configured threshold.",
			Remediation: "Rotate the password of stale privileged accounts or disable them if unused.",
			Severity:    model.SeverityMedium,
			Check: func(ctx Context) []Hit {
				now := ctxNow(ctx)
				var hits []Hit
				for _, e := range entitiesOfType(ctx, "account") {
					if !accountEnabled(e) {
						continue
					}
					adminCount, _ := numericField(e, "admin_count")
					rid, _ := numericField(e, "rid")
					if adminCount == 0 && rid != 500 {
						continue
					}
					ts := timeField(e, "pwd_last_set")
					if ts.IsZero() || now.Sub(ts) < DefaultStalePrivilegedAge {
						continue
					}
					hits = append(hits, Hit{Subject: e, Details: map[string]any{
						"sam_account_name": accountName(e),
						"pwd_last_set":     ts.Format(time.RFC3339),
						"age_days":         int(now.Sub(ts).Hours() / 24),
					}})
				}
				return hits
			},
		}),
		NewRule(RuleSpec{
			ID:              "AD-EXP-005",
			Title:           "krbtgt password age above threshold",
			Description:     "The krbtgt account password is older than the threshold; a stolen krbtgt key enables Golden Tickets until rotated twice.",
			AttackTechnique: "T1558.001",
			Remediation:     "Rotate the krbtgt password twice with replication in between according to incident procedures.",
			Severity:        model.SeverityMedium,
			Check: func(ctx Context) []Hit {
				now := ctxNow(ctx)
				var hits []Hit
				for _, e := range entitiesOfType(ctx, "account") {
					if !strings.EqualFold(accountName(e), "krbtgt") {
						continue
					}
					ts := timeField(e, "pwd_last_set")
					if ts.IsZero() || now.Sub(ts) < DefaultKrbtgtAge {
						continue
					}
					hits = append(hits, Hit{Subject: e, Details: map[string]any{
						"pwd_last_set": ts.Format(time.RFC3339),
						"age_days":     int(now.Sub(ts).Hours() / 24),
					}})
				}
				return hits
			},
		}),
		NewRule(RuleSpec{
			ID:          "AD-EXP-006",
			Title:       "Unconstrained Kerberos delegation",
			Description: "An enabled account is trusted for unconstrained delegation and can capture TGTs of authenticating users.",
			Remediation: "Remove unconstrained delegation or restrict it to Tier-0 hosts; protect with Protected Users / sensitive-account flags.",
			Severity:    model.SeverityHigh,
			Check: func(ctx Context) []Hit {
				return uacFlagHits(ctx, uacTrustedForDelegation, "delegation", "unconstrained")
			},
		}),
		NewRule(RuleSpec{
			ID:          "AD-EXP-007",
			Title:       "Constrained delegation with protocol transition",
			Description: "An enabled account is trusted to authenticate for delegation (protocol transition), enabling S4U2Self abuse.",
			Remediation: "Remove TRUSTED_TO_AUTH_FOR_DELEGATION where not required or limit delegated targets.",
			Severity:    model.SeverityMedium,
			Check: func(ctx Context) []Hit {
				return uacFlagHits(ctx, uacTrustedToAuthForDelegation, "delegation", "protocol-transition")
			},
		}),
		NewRule(RuleSpec{
			ID:          "AD-EXP-008",
			Title:       "Existing resource-based constrained delegation (RBCD)",
			Description: "An object has msDS-AllowedToActOnBehalfOfOtherIdentity entries configured.",
			Remediation: "Review and remove unintended RBCD entries; restrict who can write msDS-AllowedToActOnBehalfOfOtherIdentity.",
			Severity:    model.SeverityMedium,
			Check: func(ctx Context) []Hit {
				return fieldPresentHits(ctx, "rbcd_targets", "rbcd_targets")
			},
		}),
		NewRule(RuleSpec{
			ID:              "AD-EXP-009",
			Title:           "DCSync rights held by a principal",
			Description:     "A principal holds directory replication rights (DS-Replication-Get-Changes / Get-Changes-All) that allow credential dumping via DCSync.",
			AttackTechnique: "T1003.006",
			Remediation:     "Remove unnecessary replication rights and restrict them to domain controllers and approved tier-0 accounts.",
			Severity:        model.SeverityHigh,
			Check: func(ctx Context) []Hit {
				hits := fieldPresentHits(ctx, "dcsync_rights", "dcsync_rights")
				// ACE-derived DCSync rights: a non-privileged trustee holding
				// replication extended rights (or GenericAll) on a domain object.
				for _, e := range ctx.Entities {
					if e.Type != "ace" {
						continue
					}
					dcsync, _ := boolField(e, "dcsync")
					if !dcsync || !aceAllowType(e) {
						continue
					}
					if v, ok := boolField(e, "inherit_only"); ok && v {
						continue
					}
					if isPrivilegedTrusteeEntity(e) {
						continue
					}
					ot := strings.ToLower(strField(e, "object_type"))
					if ot != "domain" {
						// GenericAll / AllExtendedRights on a user, OU, computer,
						// template or CA is not DCSync. Require an explicit
						// domain-object projection.
						continue
					}
					details := map[string]any{
						"entity":       entityLabel(e),
						"trustee_sid":  strField(e, "trustee_sid"),
						"trustee_name": strField(e, "trustee_name"),
						"object_dn":    strField(e, "object_dn"),
						"reasons":      stringSliceField(e, "dangerous_reasons"),
					}
					hits = append(hits, Hit{Subject: e, Details: details})
				}
				return hits
			},
		}),
		NewRule(RuleSpec{
			ID:          "AD-EXP-011",
			Title:       "Readable gMSA managed password",
			Description: "An attacker-controlled principal can read msDS-ManagedPassword of a group Managed Service Account.",
			Remediation: "Restrict read access to msDS-ManagedPassword to the gMSA host accounts that need it.",
			Severity:    model.SeverityHigh,
			Check: func(ctx Context) []Hit {
				var hits []Hit
				for _, e := range ctx.Entities {
					if v, ok := boolField(e, "gmsa_readable"); ok && v {
						hits = append(hits, Hit{Subject: e, Details: map[string]any{"principal": entityLabel(e)}})
					}
				}
				return hits
			},
		}),
		NewRule(RuleSpec{
			ID:          "AD-EXP-012",
			Title:       "sIDHistory present on principal",
			Description: "A principal carries sIDHistory entries that can grant access from historical SIDs.",
			Remediation: "Audit and clear sIDHistory entries after migrations; restrict who can write sIDHistory.",
			Severity:    model.SeverityMedium,
			Check: func(ctx Context) []Hit {
				var hits []Hit
				for _, e := range entitiesOfType(ctx, "account") {
					if v, ok := boolField(e, "sid_history"); ok && v {
						hits = append(hits, Hit{Subject: e, Details: map[string]any{"sam_account_name": accountName(e)}})
					}
				}
				return hits
			},
		}),
		NewRule(RuleSpec{
			ID:          "AD-EXP-013",
			Title:       "MachineAccountQuota greater than zero",
			Description: "The domain allows unprivileged users to join machine accounts (ms-DS-MachineAccountQuota > 0).",
			Remediation: "Set ms-DS-MachineAccountQuota to 0 unless delegated machine-join is explicitly required.",
			Severity:    model.SeverityMedium,
			Check: func(ctx Context) []Hit {
				var hits []Hit
				for _, e := range ctx.Entities {
					if e.Type != "domain" && e.Type != "domain_policy" {
						continue
					}
					q, ok := numericField(e, "machine_account_quota")
					if !ok || q <= 0 {
						continue
					}
					hits = append(hits, Hit{Subject: e, Details: map[string]any{"machine_account_quota": q}})
				}
				return hits
			},
		}),
		NewRule(RuleSpec{
			ID:          "AD-EXP-014",
			Title:       "User password older than threshold",
			Description: "An enabled user account has not changed its password within the configured threshold.",
			Remediation: "Rotate the password or disable the account if unused.",
			Severity:    model.SeverityLow,
			Check: func(ctx Context) []Hit {
				now := ctxNow(ctx)
				var hits []Hit
				for _, e := range entitiesOfType(ctx, "account") {
					if !accountEnabled(e) || accountIsMachine(e) || strings.EqualFold(accountName(e), "krbtgt") {
						continue
					}
					ts := timeField(e, "pwd_last_set")
					if ts.IsZero() || now.Sub(ts) < DefaultPasswordMaxAge {
						continue
					}
					hits = append(hits, Hit{Subject: e, Details: map[string]any{
						"sam_account_name": accountName(e),
						"pwd_last_set":     ts.Format(time.RFC3339),
						"age_days":         int(now.Sub(ts).Hours() / 24),
					}})
				}
				return hits
			},
		}),
	}
}

func ctxNow(ctx Context) time.Time {
	if ctx.Now.IsZero() {
		return time.Now().UTC()
	}
	return ctx.Now
}

func accountName(e model.Entity) string {
	if n := strField(e, "sam_account_name"); n != "" {
		return n
	}
	return e.Name
}

func entityLabel(e model.Entity) string {
	if e.Name != "" {
		return e.Name
	}
	if n := accountName(e); n != "" {
		return n
	}
	return e.Key
}

func accountEnabled(e model.Entity) bool {
	if v, ok := boolField(e, "enabled"); ok {
		return v
	}
	if uac, ok := numericField(e, "user_account_control"); ok {
		return uac&uacAccountDisable == 0
	}
	return true
}

func accountIsMachine(e model.Entity) bool {
	if strField(e, "account_type") == "machine" {
		return true
	}
	return strings.HasSuffix(strings.TrimSpace(accountName(e)), "$")
}

func uacFlagHits(ctx Context, flag int64, kind, subkind string) []Hit {
	var hits []Hit
	for _, e := range entitiesOfType(ctx, "account") {
		if !accountEnabled(e) {
			continue
		}
		uac, ok := numericField(e, "user_account_control")
		if !ok || uac&flag == 0 {
			continue
		}
		hits = append(hits, Hit{Subject: e, Details: map[string]any{
			"sam_account_name":     accountName(e),
			"user_account_control": fmt.Sprintf("0x%08x", uac),
			"delegation_kind":      kind,
			"delegation_subkind":   subkind,
		}})
	}
	return hits
}

func fieldPresentHits(ctx Context, field, detailKey string) []Hit {
	var hits []Hit
	for _, e := range ctx.Entities {
		if v, ok := nonEmptyField(e, field); ok {
			hits = append(hits, Hit{Subject: e, Details: map[string]any{
				"entity":  entityLabel(e),
				detailKey: v,
			}})
		}
	}
	return hits
}
