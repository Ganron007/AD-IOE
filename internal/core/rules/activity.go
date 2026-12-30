package rules

import (
	"sort"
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
			Description: "Conflicting or explicitly poisoned LLMNR/NBNS answers were observed for the same query, indicating possible name-resolution poisoning.", Remediation: "Disable LLMNR/NBNS where unnecessary, enforce network segmentation, and investigate unsolicited or conflicting name responses.",
			Check: func(ctx Context) []Hit {
				// A normal network has a single answer per (name, transaction_id).
				// Correlate responses for the same question and flag only
				// explicitly poisoned events or conflicting responders/answers.
				type group struct {
					protocol      string
					name          string
					transactionID string
					events        []model.Entity
					sources       map[string]bool
					answerSets    map[string]bool
					answerIPs     map[string]bool
				}
				groups := map[string]*group{}
				var order []string
				var hits []Hit
				for _, e := range entitiesOfType(ctx, "activity_event") {
					protocol := strings.ToLower(strField(e, "protocol"))
					if protocol != "llmnr" && protocol != "nbns" {
						continue
					}
					if boolTrue(e, "poisoned") {
						hit := activityHit(e, "explicitly poisoned name-service response")
						if hit.Details != nil {
							hit.Details["protocol"] = protocol
							hit.Details["name"] = eventName(e)
							hit.Details["transaction_id"] = numericString(e, "transaction_id")
						}
						hits = append(hits, hit)
						continue
					}
					if resp, ok := boolField(e, "response"); ok && !resp {
						continue
					}
					answers, hasAnswerCount := numericField(e, "answers")
					ips := eventAnswerIPs(e)
					if (!hasAnswerCount || answers <= 0) && len(ips) == 0 {
						continue
					}
					name := strings.ToLower(strings.TrimSpace(eventName(e)))
					tx := numericString(e, "transaction_id")
					key := protocol + "\x00" + name + "\x00" + tx
					g := groups[key]
					if g == nil {
						g = &group{
							protocol: protocol, name: name, transactionID: tx,
							sources: map[string]bool{}, answerSets: map[string]bool{}, answerIPs: map[string]bool{},
						}
						groups[key] = g
						order = append(order, key)
					}
					g.events = append(g.events, e)
					if source := strings.TrimSpace(strField(e, "source")); source != "" {
						g.sources[source] = true
					}
					normalized := make([]string, 0, len(ips))
					for _, ip := range ips {
						if ip = strings.TrimSpace(ip); ip != "" {
							g.answerIPs[ip] = true
							normalized = append(normalized, ip)
						}
					}
					if len(normalized) > 0 {
						sort.Strings(normalized)
						g.answerSets[strings.Join(normalized, ",")] = true
					}
				}
				for _, key := range order {
					g := groups[key]
					if len(g.events) < 2 {
						continue
					}
					conflict := len(g.sources) > 1 || len(g.answerIPs) > 1 || len(g.answerSets) > 1
					if !conflict {
						continue
					}
					subject := g.events[0]
					hits = append(hits, Hit{Subject: subject, Details: map[string]any{
						"protocol":       g.protocol,
						"name":           g.name,
						"transaction_id": g.transactionID,
						"responders":     sortedMapKeys(g.sources),
						"answer_ips":     sortedMapKeys(g.answerIPs),
						"responses":      len(g.events),
						"summary":        "conflicting LLMNR/NBNS answers for the same query",
					}})
				}
				return hits
			},
		}),
		NewRule(RuleSpec{
			ID: "ACT-007", Title: "Kerberos anomaly (RC4 downgrade / roast pattern)", Severity: model.SeverityMedium, AttackTechnique: "T1558",
			Description: "The KDC issued an RC4 ticket or a Kerberos exchange exhibited a roast-like service-ticket pattern.", Remediation: "Prefer AES Kerberos encryption, rotate weak service-account keys, and investigate the requesting host.",
			Check: func(ctx Context) []Hit {
				var hits []Hit
				for _, e := range entitiesOfType(ctx, "activity_event") {
					if !strings.EqualFold(strField(e, "protocol"), "kerberos") {
						continue
					}
					// Only the etype the KDC actually issued (AS-REP/TGS-REP
					// ticket enc-part) is authoritative; client-offered AS-REQ
					// and TGS-REQ etype lists routinely include RC4 alongside AES.
					typ := strings.ToLower(strField(e, "type"))
					issued := numericIs(e, "ticket_etype", 23) || numericSliceContains(e.Data["ticket_etype"], 23) || numericIs(e, "selected_etype", 23)
					if typ == "as_rep" || typ == "tgs_rep" || typ == "as-rep" || typ == "tgs-rep" {
						issued = issued || numericIs(e, "etype", 23)
					}
					if boolTrue(e, "roast_pattern") || issued || strings.Contains(strings.ToLower(strField(e, "summary")), "rc4") {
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
					} else if strings.EqualFold(strField(e, "protocol"), "dcerpc") && strings.EqualFold(strField(e, "interface_uuid"), "f6beaff7-1e19-4fbb-9f8f-b89e2018337c") && numericIs(e, "opnum", 6) {
						hits = append(hits, activityHit(e, "MS-EVEN6 EvtRpcClearLog RPC"))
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

func eventName(e model.Entity) string {
	if name := strings.TrimSpace(strField(e, "name")); name != "" {
		return name
	}
	if name := strings.TrimSpace(strField(e, "query")); name != "" {
		return name
	}
	return strings.TrimSpace(e.Name)
}

func eventAnswerIPs(e model.Entity) []string {
	if e.Data == nil {
		return nil
	}
	for _, key := range []string{"answer_ips", "ips", "answer"} {
		if v, ok := e.Data[key]; ok {
			if ips := stringSliceField(model.Entity{Data: map[string]any{key: v}}, key); len(ips) > 0 {
				return ips
			}
			if s, ok := v.(string); ok && strings.TrimSpace(s) != "" {
				return []string{strings.TrimSpace(s)}
			}
		}
	}
	return nil
}

func numericString(e model.Entity, key string) string {
	if e.Data == nil {
		return ""
	}
	v := e.Data[key]
	switch n := v.(type) {
	case string:
		return strings.TrimSpace(n)
	default:
		if v, ok := numericField(e, key); ok {
			return fmtInt(v)
		}
	}
	return ""
}

func fmtInt(v int64) string {
	if v == 0 {
		return "0"
	}
	neg := v < 0
	if neg {
		v = -v
	}
	var buf [20]byte
	i := len(buf)
	for v > 0 {
		i--
		buf[i] = byte('0' + v%10)
		v /= 10
	}
	if neg {
		i--
		buf[i] = '-'
	}
	return string(buf[i:])
}

func anySlice(v any) []any {
	switch s := v.(type) {
	case []any:
		return s
	case []string:
		out := make([]any, len(s))
		for i := range s {
			out[i] = s[i]
		}
		return out
	default:
		return nil
	}
}

func sortedMapKeys(m map[string]bool) []string {
	out := make([]string, 0, len(m))
	for k := range m {
		out = append(out, k)
	}
	sort.Strings(out)
	return out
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
