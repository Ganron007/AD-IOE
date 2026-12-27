package rules

import (
	"crypto/sha256"
	"encoding/hex"
	"fmt"
	"sort"
	"strings"

	"github.com/Ganron007/AD-IOE/internal/core/model"
)

// Empty-password NT/LM hash SHA-256 fingerprints. Raw hashes never enter the
// model; offline adapters emit SHA-256 fingerprints of the NT/LM hashes
// (matching offline.HashFingerprint).
var (
	emptyNTHashFingerprint string
	emptyLMHashFingerprint string
)

func init() {
	nt, _ := hex.DecodeString("31d6cfe0d16ae931b73c59d7e0c089c0")
	lm, _ := hex.DecodeString("aad3b435b51404eeaad3b435b51404ee")
	n := sha256.Sum256(nt)
	l := sha256.Sum256(lm)
	emptyNTHashFingerprint = hex.EncodeToString(n[:])
	emptyLMHashFingerprint = hex.EncodeToString(l[:])
}

// Data-driven ADCS ESC9/10/11 flags.
const (
	CAEditFlagAttributeSubjectAltName2 = 0x00040000
	esc9NoSecurityExtensionFlag        = 0x00080000
)

// AdditionalExposureRules returns AD exposure rules that depend on the G7 ACL
// engine, KeyCredentialLink parsing, trust attributes and LAPS fields.
func AdditionalExposureRules() []Rule {
	return []Rule{
		NewRule(RuleSpec{
			ID:              "AD-EXP-003",
			Title:           "Duplicate NT/LM hash or empty-password hash across accounts",
			Description:     "Two or more accounts share the same NT/LM hash fingerprint (password reuse), or an account uses the well-known empty-password NT hash.",
			AttackTechnique: "T1078",
			Remediation:     "Force unique passwords for every account, remove accounts with empty passwords, and rotate shared credentials.",
			Severity:        model.SeverityMedium,
			Check: func(ctx Context) []Hit {
				type ref struct {
					e    model.Entity
					name string
				}
				nt := map[string][]ref{}
				lm := map[string][]ref{}
				var hits []Hit
				for _, e := range entitiesOfType(ctx, "account") {
					if accountIsMachine(e) || strings.EqualFold(accountName(e), "krbtgt") {
						continue
					}
					name := accountName(e)
					if fp := strings.ToLower(strings.TrimSpace(strField(e, "nt_hash_fingerprint"))); fp != "" {
						if fp == emptyNTHashFingerprint {
							hits = append(hits, Hit{Subject: e, Details: map[string]any{
								"sam_account_name": name, "reason": "empty-password-nt-hash",
							}})
						} else {
							nt[fp] = append(nt[fp], ref{e: e, name: name})
						}
					}
					if fp := strings.ToLower(strings.TrimSpace(strField(e, "lm_hash_fingerprint"))); fp != "" {
						if fp == emptyLMHashFingerprint {
							// The well-known empty LM hash is present on most
							// modern accounts; only NT emptiness is meaningful,
							// so ignore it here.
						} else {
							lm[fp] = append(lm[fp], ref{e: e, name: name})
						}
					}
				}
				emit := func(kind string, groups map[string][]ref) {
					keys := make([]string, 0, len(groups))
					for k := range groups {
						keys = append(keys, k)
					}
					sort.Strings(keys)
					for _, fp := range keys {
						refs := groups[fp]
						if len(refs) < 2 {
							continue
						}
						names := make([]string, 0, len(refs))
						for _, r := range refs {
							names = append(names, r.name)
						}
						sort.Strings(names)
						for _, r := range refs {
							hits = append(hits, Hit{Subject: r.e, Details: map[string]any{
								"sam_account_name":   r.name,
								"reason":             "duplicate-" + kind + "-hash",
								"hash_type":          kind,
								"hash_fingerprint":   fp,
								"duplicate_accounts": names,
							}})
						}
					}
				}
				emit("nt", nt)
				emit("lm", lm)
				return hits
			},
		}),
		NewRule(RuleSpec{
			ID:              "AD-EXP-010",
			Title:           "AdminSDHolder / privileged group anomalies",
			Description:     "An account's adminCount flag disagrees with its actual privileged-group membership (stale adminCount or protected member with adminCount=0), or a privileged group has no members.",
			AttackTechnique: "T1098",
			Remediation:     "Run SDProp with a clean AdminSDHolder ACL, remove stale adminCount values from accounts no longer in protected groups, and review privileged group membership.",
			Severity:        model.SeverityMedium,
			Check: func(ctx Context) []Hit {
				var hits []Hit
				for _, e := range entitiesOfType(ctx, "account") {
					adminCount, hasAC := numericField(e, "admin_count")
					priv, hasPriv := boolField(e, "privileged_member")
					if !hasPriv {
						continue
					}
					if (hasAC && adminCount > 0 && !priv) || (!hasAC || adminCount == 0) && priv {
						hits = append(hits, Hit{Subject: e, Details: map[string]any{
							"sam_account_name":  accountName(e),
							"admin_count":       adminCount,
							"privileged_member": priv,
							"reason":            "adminCount mismatch",
						}})
					}
				}
				for _, g := range entitiesOfType(ctx, "group") {
					priv, _ := boolField(g, "privileged_group")
					if !priv {
						continue
					}
					if mc, ok := numericField(g, "member_count"); ok && mc == 0 {
						hits = append(hits, Hit{Subject: g, Details: map[string]any{
							"group":  entityLabel(g),
							"reason": "privileged group has no members",
						}})
					}
				}
				return hits
			},
		}),
		NewRule(RuleSpec{
			ID:              "AD-EXP-015",
			Title:           "Trust hygiene — SID filtering or quarantine disabled",
			Description:     "An inbound or bidirectional external/forest trust does not have quarantine (SID filtering) enabled.",
			AttackTechnique: "T1134.005",
			Remediation:     "Enable SID filtering (quarantine) on external and forest trusts, or limit trust direction to outbound only.",
			Severity:        model.SeverityMedium,
			Check: func(ctx Context) []Hit {
				var hits []Hit
				for _, e := range entitiesOfType(ctx, "trust") {
					if v, ok := boolField(e, "sid_filtering_enabled"); ok {
						if !v {
							hits = append(hits, Hit{Subject: e, Details: map[string]any{
								"trust_partner": strField(e, "trust_partner"),
								"reason":        "sid filtering disabled",
							}})
						}
						continue
					}
					attrs, hasAttrs := numericField(e, "trust_attributes")
					dir, _ := numericField(e, "trust_direction")
					if !hasAttrs || (dir != 2 && dir != 3) {
						continue
					}
					const (
						trustQuarantined  = 0x00000004
						trustWithinForest = 0x00000020
						trustTreatAsExt   = 0x00000040
					)
					if attrs&trustQuarantined == 0 && attrs&trustWithinForest == 0 {
						hits = append(hits, Hit{Subject: e, Details: map[string]any{
							"trust_partner":    strField(e, "trust_partner"),
							"trust_direction":  dir,
							"trust_attributes": fmt.Sprintf("0x%08x", attrs),
							"reason":           "quarantine (SID filtering) not set on inbound trust",
						}})
					}
					_ = trustTreatAsExt
				}
				return hits
			},
		}),
		NewRule(RuleSpec{
			ID:              "AD-EXP-016",
			Title:           "LAPS not deployed or LAPS password readable",
			Description:     "Windows LAPS is not marked as deployed in the domain, or an unprivileged principal can read a LAPS password attribute.",
			AttackTechnique: "T1555",
			Remediation:     "Deploy Windows LAPS, restrict read access to ms-Mcs-AdmPwd/msLAPS-Password to authorized administrators, and rotate local administrator passwords.",
			Severity:        model.SeverityLow,
			Check: func(ctx Context) []Hit {
				var hits []Hit
				for _, e := range entitiesOfType(ctx, "domain") {
					if v, ok := boolField(e, "laps_deployed"); ok && !v {
						hits = append(hits, Hit{Subject: e, Details: map[string]any{
							"domain": entityLabel(e), "reason": "LAPS not deployed",
						}})
					}
				}
				for _, e := range entitiesOfType(ctx, "account") {
					if v, ok := boolField(e, "laps_password_readable"); ok && v {
						hits = append(hits, Hit{Subject: e, Details: map[string]any{
							"sam_account_name": accountName(e), "reason": "LAPS password attribute readable",
						}})
					}
				}
				return hits
			},
		}),
	}
}

// PersistenceADRulerules returns the AD persistence/baseline rules (AD-PER-*).
func PersistenceADRules() []Rule {
	return []Rule{
		NewRule(RuleSpec{
			ID:              "AD-PER-001",
			Title:           "Suspicious KeyCredentialLink entry",
			Description:     "An object carries a msDS-KeyCredentialLink entry with anomaly indicators (AdminKey usage, invalid integrity, AzureAD key source on an AD object, missing device ID or future creation time), a persistence vector for shadow credentials.",
			AttackTechnique: "T1098.005",
			Remediation:     "Review msDS-KeyCredentialLink entries against known devices; remove unknown entries and restrict who may write the attribute.",
			Severity:        model.SeverityHigh,
			Check: func(ctx Context) []Hit {
				var hits []Hit
				for _, e := range entitiesOfType(ctx, "key_credential") {
					anomalous, _ := boolField(e, "anomalous")
					if !anomalous {
						continue
					}
					integrityValid, _ := boolField(e, "integrity_valid")
					hits = append(hits, Hit{Subject: e, Details: map[string]any{
						"owner":           strField(e, "owner_name"),
						"owner_dn":        strField(e, "owner_dn"),
						"identifier":      strField(e, "identifier"),
						"usage":           strField(e, "usage"),
						"source":          strField(e, "source"),
						"anomaly_reasons": stringSliceField(e, "anomaly_reasons"),
						"integrity_valid": integrityValid,
					}})
				}
				return hits
			},
		}),
		NewRule(RuleSpec{
			ID:          "AD-PER-002",
			Title:       "New dangerous ACE compared with baseline",
			Description: "A dangerous allow ACE on an AD object was not present in the baseline snapshot (flagged baseline_new during snapshot diff).",
			Remediation: "Review the new ACE, confirm it was authorized, and remove it if it was added maliciously or by misconfiguration.",
			Severity:    model.SeverityHigh,
			Check: func(ctx Context) []Hit {
				return baselineACEDangerHits(ctx, nil)
			},
		}),
		NewRule(RuleSpec{
			ID:              "AD-PER-003",
			Title:           "AdminSDHolder ACL differs from default",
			Description:     "The AdminSDHolder object grants dangerous rights to a non-privileged trustee; SDProp propagates these rights to all protected accounts and groups.",
			AttackTechnique: "T1098",
			Remediation:     "Restore the default AdminSDHolder DACL, remove unexpected ACEs, and trigger SDProp to propagate the clean ACL.",
			Severity:        model.SeverityHigh,
			Check: func(ctx Context) []Hit {
				return baselineACEDangerHits(ctx, func(ace model.Entity) bool {
					ot := strings.ToLower(strings.TrimSpace(strField(ace, "object_type")))
					name := strings.ToLower(strings.TrimSpace(strField(ace, "object_name")))
					dn := strings.ToLower(strings.TrimSpace(strField(ace, "object_dn")))
					return ot == "adminsdholder" || name == "adminsdholder" || strings.HasPrefix(dn, "cn=adminsdholder,")
				})
			},
		}),
		NewRule(RuleSpec{
			ID:          "AD-PER-004",
			Title:       "Trust, SIDHistory or RBCD changed compared with baseline",
			Description: "A trust, sIDHistory setting or RBCD configuration was added or changed relative to the baseline snapshot.",
			Remediation: "Verify the change was authorized; revert unexpected trusts, sIDHistory values or RBCD entries.",
			Severity:    model.SeverityHigh,
			Check: func(ctx Context) []Hit {
				var hits []Hit
				for _, e := range ctx.Entities {
					newFlag, _ := boolField(e, "baseline_new")
					changedFlag, _ := boolField(e, "baseline_changed")
					if !newFlag && !changedFlag {
						continue
					}
					change := "added"
					if changedFlag && !newFlag {
						change = "changed"
					}
					switch e.Type {
					case "trust":
						hits = append(hits, Hit{Subject: e, Details: map[string]any{
							"change": change, "entity_type": "trust", "trust_partner": strField(e, "trust_partner"),
						}})
					case "account":
						sidHist, _ := boolField(e, "sid_history")
						rbcd := stringSliceField(e, "rbcd_targets")
						if sidHist || len(rbcd) > 0 {
							hits = append(hits, Hit{Subject: e, Details: map[string]any{
								"change": change, "entity_type": "account", "account": accountName(e),
								"sid_history": sidHist, "rbcd_targets": rbcd,
							}})
						}
					}
				}
				return hits
			},
		}),
	}
}

func baselineACEDangerHits(ctx Context, filter func(model.Entity) bool) []Hit {
	var hits []Hit
	for _, e := range entitiesOfType(ctx, "ace") {
		if filter != nil && !filter(e) {
			continue
		}
		dangerous, _ := boolField(e, "dangerous")
		if !dangerous {
			continue
		}
		if !aceAllowType(e) {
			continue
		}
		if filter == nil {
			newFlag, _ := boolField(e, "baseline_new")
			if !newFlag {
				continue
			}
		}
		if isPrivilegedTrusteeEntity(e) {
			continue
		}
		details := map[string]any{
			"object_dn":    strField(e, "object_dn"),
			"object_name":  strField(e, "object_name"),
			"object_type":  strField(e, "object_type"),
			"trustee_sid":  strField(e, "trustee_sid"),
			"trustee_name": strField(e, "trustee_name"),
			"rights":       stringSliceField(e, "rights"),
			"reasons":      stringSliceField(e, "dangerous_reasons"),
		}
		if mask, ok := numericField(e, "mask"); ok {
			details["mask"] = mask
		}
		hits = append(hits, Hit{Subject: e, Details: details})
	}
	return hits
}

func aceAllowType(e model.Entity) bool {
	if t, ok := numericField(e, "type_value"); ok {
		switch t {
		case 0x00, 0x05, 0x06, 0x09, 0x0A: // allow, allow-compound, allow-object, allow-callback, allow-callback-object
			return true
		}
		return false
	}
	return strings.Contains(strings.ToUpper(strField(e, "type")), "ALLOWED")
}

// isPrivilegedTrusteeEntity reports whether the ACE's trustee is a tier-0 /
// administrative principal that legitimately holds broad rights.
func isPrivilegedTrusteeEntity(e model.Entity) bool {
	sid := strings.TrimSpace(strField(e, "trustee_sid"))
	if sid != "" {
		switch sid {
		case "S-1-5-18", "S-1-5-32-544", "S-1-5-32-548", "S-1-5-32-549",
			"S-1-5-32-550", "S-1-5-32-551", "S-1-5-32-552", "S-1-5-9",
			"S-1-5-32-557", "S-1-5-32-560", "S-1-5-32-562", "S-1-5-32-556":
			return true
		}
		if strings.HasPrefix(sid, "S-1-5-21-") {
			parts := strings.Split(sid, "-")
			switch parts[len(parts)-1] {
			case "500", "512", "516", "518", "519", "520", "521", "526", "527":
				return true
			}
		}
	}
	switch strings.ToLower(strings.TrimSpace(strField(e, "trustee_name"))) {
	case "domain admins", "enterprise admins", "schema admins", "administrators",
		"enterprise domain controllers", "account operators", "server operators",
		"backup operators", "print operators", "nt authority\\system", "system",
		"group policy creator owners", "read-only domain controllers":
		return true
	}
	return false
}
