package rules

import (
	"strings"

	"github.com/Ganron007/AD-IOE/internal/core/model"
)

// ActivityRules returns the capture/sensor/live activity detections (ACT-*).
func ActivityRules() []Rule {
	return []Rule{
		NewRule(RuleSpec{
			ID: "ACT-001", Title: "DCSync / DRSUAPI GetNCChanges observed", Severity: model.SeverityHigh, AttackTechnique: "T1003.006",
			Description: "A DRSUAPI GetNCChanges operation or DCSync-marked activity event was observed.", Remediation: "Investigate the source host and account; restrict DS-Replication-Get-Changes rights and rotate affected credentials.",
			Check: func(ctx Context) []Hit {
				var hits []Hit
				for _, e := range entitiesOfType(ctx, "activity_event") {
					if !strings.EqualFold(strField(e, "protocol"), "dcerpc") && !boolTrue(e, "dcsync") {
						continue
					}
					op, _ := numericField(e, "opnum")
					uuid := strings.ToLower(strField(e, "interface_uuid"))
					if boolTrue(e, "dcsync") || (uuid == "e3514235-4b06-11d1-ab04-00c04fc2dcd2" && op == 3) || strings.Contains(strings.ToLower(strField(e, "summary")), "getncchanges") {
						hits = append(hits, Hit{Subject: e, Details: map[string]any{"source": strField(e, "source"), "dest": strField(e, "dest"), "opnum": op, "interface_uuid": uuid}})
					}
				}
				return hits
			},
		}),
		NewRule(RuleSpec{
			ID: "ACT-002", Title: "Remote service creation/start observed", Severity: model.SeverityHigh, AttackTechnique: "T1543.003",
			Description: "A service-control create/start operation was observed over RPC or reported by a sensor.", Remediation: "Review the service name, binary path and initiating account; remove unauthorized services.",
			Check: func(ctx Context) []Hit {
				var hits []Hit
				for _, e := range entitiesOfType(ctx, "activity_event") {
					if boolTrue(e, "service_created") || boolTrue(e, "service_started") {
						hits = append(hits, activityHit(e, "service control mutation"))
						continue
					}
					if !strings.EqualFold(strField(e, "protocol"), "dcerpc") || !strings.EqualFold(strField(e, "interface_uuid"), "367abb81-9844-35f1-ad32-98f038001003") {
						continue
					}
					op, _ := numericField(e, "opnum")
					if op == 12 || op == 19 { // RCreateServiceW / RStartServiceW
						hits = append(hits, activityHit(e, "svcctl create/start"))
					}
				}
				return hits
			},
		}),
		NewRule(RuleSpec{
			ID: "ACT-003", Title: "Remote scheduled task registration observed", Severity: model.SeverityHigh, AttackTechnique: "T1053.005",
			Description: "A Task Scheduler register operation was observed over RPC or reported by a sensor.", Remediation: "Inspect the task XML, principal and action; delete unauthorized tasks.",
			Check: func(ctx Context) []Hit {
				var hits []Hit
				for _, e := range entitiesOfType(ctx, "activity_event") {
					if boolTrue(e, "task_registered") || (strings.EqualFold(strField(e, "protocol"), "dcerpc") && strings.EqualFold(strField(e, "interface_uuid"), "86d35949-83c9-4044-b424-db363231fd0c") && numericIs(e, "opnum", 1)) {
						hits = append(hits, activityHit(e, "schrpc task registration"))
					}
				}
				return hits
			},
		}),
		NewRule(RuleSpec{
			ID: "ACT-004", Title: "SMB share/file activity anomaly", Severity: model.SeverityMedium,
			Description: "An SMB write/create targeted a sensitive share or path, or was explicitly marked anomalous.", Remediation: "Validate the file operation against approved administration and investigate the source account.",
			Check: func(ctx Context) []Hit {
				var hits []Hit
				for _, e := range entitiesOfType(ctx, "activity_event") {
					if boolTrue(e, "smb_anomaly") || boolTrue(e, "sensitive_path") {
						hits = append(hits, activityHit(e, "sensitive SMB file activity"))
						continue
					}
					protocol := strings.ToLower(strField(e, "protocol"))
					typ := strings.ToLower(strField(e, "type"))
					if (protocol == "smb" || protocol == "smb2") && (typ == "write" || typ == "create") {
						share := strings.ToLower(strField(e, "share"))
						if share == "c$" || share == "admin$" || strings.Contains(share, "sysvol") {
							hits = append(hits, activityHit(e, "write/create on administrative share"))
						}
					}
				}
				return hits
			},
		}),
		NewRule(RuleSpec{
			ID: "ACT-005", Title: "NTLM relay indicators", Severity: model.SeverityHigh,
			Description: "NTLM authentication was marked relayed, unsigned or otherwise inconsistent with the observed flow.", Remediation: "Enable SMB/LDAP signing and channel binding, isolate the source, and rotate credentials that may have been relayed.",
			Check: func(ctx Context) []Hit {
				var hits []Hit
				for _, e := range entitiesOfType(ctx, "activity_event") {
					if strings.EqualFold(strField(e, "protocol"), "ntlm") && strings.EqualFold(strField(e, "type"), "authenticate") {
						if boolTrue(e, "relayed") || boolTrue(e, "unsigned") || boolTrue(e, "relay_indicator") {
							hits = append(hits, activityHit(e, "relayed/unsigned NTLM authentication"))
						}
					}
				}
				return hits
			},
		}),
		NewRule(RuleSpec{
			ID: "ACT-006", Title: "LLMNR/NBNS poisoning observed", Severity: model.SeverityMedium, AttackTechnique: "T1557.001",
			Description: "A name-service response containing answers was observed, indicating possible LLMNR/NBNS poisoning.", Remediation: "Disable LLMNR/NBNS where unnecessary, enforce network segmentation, and investigate unsolicited name responses.",
			Check: func(ctx Context) []Hit {
				var hits []Hit
				for _, e := range entitiesOfType(ctx, "activity_event") {
					protocol := strings.ToLower(strField(e, "protocol"))
					if protocol != "llmnr" && protocol != "nbns" {
						continue
					}
					answers, _ := numericField(e, "answers")
					if boolTrue(e, "poisoned") || answers > 0 {
						hits = append(hits, activityHit(e, "name-service response/answers"))
					}
				}
				return hits
			},
		}),
		NewRule(RuleSpec{
			ID: "ACT-007", Title: "Kerberos anomaly (RC4 downgrade / roast pattern)", Severity: model.SeverityMedium, AttackTechnique: "T1558",
			Description: "A Kerberos request selected RC4 or exhibited a roast-like service-ticket pattern.", Remediation: "Prefer AES Kerberos encryption, rotate weak service-account keys, and investigate the requesting host.",
			Check: func(ctx Context) []Hit {
				var hits []Hit
				for _, e := range entitiesOfType(ctx, "activity_event") {
					if !strings.EqualFold(strField(e, "protocol"), "kerberos") {
						continue
					}
					if boolTrue(e, "roast_pattern") || numericSliceContains(e.Data["etype"], 23) || strings.Contains(strings.ToLower(strField(e, "summary")), "rc4") {
						hits = append(hits, activityHit(e, "RC4/roast Kerberos pattern"))
					}
				}
				return hits
			},
		}),
		NewRule(RuleSpec{
			ID: "ACT-008", Title: "Remote registry persistence write", Severity: model.SeverityMedium, AttackTechnique: "T1112",
			Description: "A remote registry create/set/delete operation was observed.", Remediation: "Compare the key/value with approved persistence locations and revert unauthorized changes.",
			Check: func(ctx Context) []Hit {
				var hits []Hit
				for _, e := range entitiesOfType(ctx, "activity_event") {
					if boolTrue(e, "registry_write") || (strings.EqualFold(strField(e, "protocol"), "dcerpc") && strings.EqualFold(strField(e, "interface_uuid"), "338cd001-2244-31f1-aaaa-900038001003") && numericIn(e, "opnum", 6, 7, 8, 22, 35)) {
						hits = append(hits, activityHit(e, "remote registry mutation"))
					}
				}
				return hits
			},
		}),
		NewRule(RuleSpec{
			ID: "ACT-009", Title: "Event log clearing observed", Severity: model.SeverityHigh, AttackTechnique: "T1070.001",
			Description: "An event-log clear/backup-delete operation was observed.", Remediation: "Preserve remaining logs, investigate the initiating account/host, and restore centralized logging.",
			Check: func(ctx Context) []Hit {
				var hits []Hit
				for _, e := range entitiesOfType(ctx, "activity_event") {
					if boolTrue(e, "eventlog_cleared") || strings.Contains(strings.ToLower(strField(e, "summary")), "clear") && strings.Contains(strings.ToLower(strField(e, "protocol")), "event") {
						hits = append(hits, activityHit(e, "event log clearing"))
					} else if strings.EqualFold(strField(e, "protocol"), "dcerpc") && strings.EqualFold(strField(e, "interface_uuid"), "82273fdc-e32a-18c3-3f78-827929dc23ea") && numericIs(e, "opnum", 0) {
						hits = append(hits, activityHit(e, "classic event log clear RPC"))
					}
				}
				return hits
			},
		}),
	}
}

func boolTrue(e model.Entity, key string) bool {
	v, _ := boolField(e, key)
	return v
}

func activityHit(e model.Entity, summary string) Hit {
	return Hit{Subject: e, Details: map[string]any{
		"protocol": strField(e, "protocol"), "event_type": strField(e, "type"),
		"source": strField(e, "source"), "dest": strField(e, "dest"), "summary": summary,
	}}
}

func numericIs(e model.Entity, key string, want uint32) bool {
	v, ok := numericField(e, key)
	return ok && uint32(v) == want
}

func numericIn(e model.Entity, key string, want ...uint32) bool {
	v, ok := numericField(e, key)
	if !ok {
		return false
	}
	for _, n := range want {
		if uint32(v) == n {
			return true
		}
	}
	return false
}

func numericSliceContains(v any, want uint32) bool {
	switch values := v.(type) {
	case []any:
		for _, item := range values {
			if n, ok := item.(float64); ok && uint32(n) == want {
				return true
			}
		}
	case []int:
		for _, n := range values {
			if uint32(n) == want {
				return true
			}
		}
	case []uint32:
		for _, n := range values {
			if n == want {
				return true
			}
		}
	}
	return false
}
