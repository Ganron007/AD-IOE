package rules

import (
	"crypto/sha256"
	"encoding/hex"
	"testing"

	"github.com/Ganron007/AD-IOE/internal/core/model"
)

func mkEntity(typ, key string, data map[string]any) model.Entity {
	return model.Entity{Type: typ, Key: key, Name: key, Data: data, EvidenceRefs: ev(typ + ":" + key)}
}

func TestAdditionalExposureRules(t *testing.T) {
	ntEmpty, _ := hex.DecodeString("31d6cfe0d16ae931b73c59d7e0c089c0")
	emptyFP := sha256.Sum256(ntEmpty)
	emptyFingerprint := hex.EncodeToString(emptyFP[:])

	cases := []struct {
		name  string
		rule  string
		ents  []model.Entity
		count int
	}{
		{"duplicate nt hash", "AD-EXP-003", []model.Entity{
			account("rid:1001", map[string]any{"sam_account_name": "alice", "nt_hash_fingerprint": "aa11"}),
			account("rid:1002", map[string]any{"sam_account_name": "bob", "nt_hash_fingerprint": "aa11"}),
		}, 2},
		{"unique nt hash", "AD-EXP-003", []model.Entity{
			account("rid:1001", map[string]any{"sam_account_name": "alice", "nt_hash_fingerprint": "aa11"}),
			account("rid:1002", map[string]any{"sam_account_name": "bob", "nt_hash_fingerprint": "bb22"}),
		}, 0},
		{"empty password nt hash", "AD-EXP-003", []model.Entity{
			account("rid:1003", map[string]any{"sam_account_name": "carol", "nt_hash_fingerprint": emptyFingerprint}),
		}, 1},
		{"adminCount mismatch privileged", "AD-EXP-010", []model.Entity{
			account("rid:1100", map[string]any{"sam_account_name": "admin1", "admin_count": uint32(0), "privileged_member": true}),
		}, 1},
		{"adminCount mismatch stale", "AD-EXP-010", []model.Entity{
			account("rid:1101", map[string]any{"sam_account_name": "oldadmin", "admin_count": uint32(1), "privileged_member": false}),
		}, 1},
		{"adminCount consistent", "AD-EXP-010", []model.Entity{
			account("rid:1102", map[string]any{"sam_account_name": "da", "admin_count": uint32(1), "privileged_member": true}),
		}, 0},
		{"privileged group empty", "AD-EXP-010", []model.Entity{
			mkEntity("group", "S-1-5-21-1-2-3-512", map[string]any{"sam_account_name": "Domain Admins", "privileged_group": true, "member_count": 0}),
		}, 1},
		{"trust quarantine disabled", "AD-EXP-015", []model.Entity{
			mkEntity("trust", "CN=ext", map[string]any{"trust_partner": "ext.local", "trust_attributes": uint32(0), "trust_direction": uint32(2)}),
		}, 1},
		{"trust quarantine enabled", "AD-EXP-015", []model.Entity{
			mkEntity("trust", "CN=ext", map[string]any{"trust_partner": "ext.local", "trust_attributes": uint32(0x4), "trust_direction": uint32(2)}),
		}, 0},
		{"trust outbound only", "AD-EXP-015", []model.Entity{
			mkEntity("trust", "CN=ext", map[string]any{"trust_partner": "ext.local", "trust_attributes": uint32(0), "trust_direction": uint32(1)}),
		}, 0},
		{"laps not deployed", "AD-EXP-016", []model.Entity{
			mkEntity("domain", "lab.local", map[string]any{"laps_deployed": false}),
		}, 1},
		{"laps password readable", "AD-EXP-016", []model.Entity{
			account("rid:1200", map[string]any{"sam_account_name": "ws01$", "laps_password_readable": true}),
		}, 1},
		{"laps deployed and unreadable", "AD-EXP-016", []model.Entity{
			mkEntity("domain", "lab.local", map[string]any{"laps_deployed": true}),
			account("rid:1201", map[string]any{"sam_account_name": "ws02$", "laps_password_readable": false}),
		}, 0},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			got := evalRule(t, tc.rule, tc.ents)
			if len(got) != tc.count {
				t.Fatalf("%s: got %d findings, want %d: %+v", tc.rule, len(got), tc.count, got)
			}
		})
	}
}

func TestDCSyncRuleFromACE(t *testing.T) {
	ace := mkEntity("ace", "ace:1", map[string]any{
		"object_type": "domain", "object_dn": "DC=lab,DC=local", "type_value": uint8(5),
		"trustee_sid": "S-1-5-21-1-2-3-1105", "trustee_name": "alice", "dcsync": true,
		"dangerous_reasons": []string{"DS-Replication-Get-Changes"},
	})
	if got := evalRule(t, "AD-EXP-009", []model.Entity{ace}); len(got) != 1 {
		t.Fatalf("expected ACE-derived AD-EXP-009 finding, got %+v", got)
	}
	priv := ace
	priv.Data = map[string]any{
		"object_type": "domain", "object_dn": "DC=lab,DC=local", "type_value": uint8(5),
		"trustee_sid": "S-1-5-21-1-2-3-512", "trustee_name": "Domain Admins", "dcsync": true,
	}
	if got := evalRule(t, "AD-EXP-009", []model.Entity{priv}); len(got) != 0 {
		t.Fatalf("privileged trustee should not trigger AD-EXP-009: %+v", got)
	}
	inheritOnly := ace
	inheritOnly.Data = map[string]any{
		"object_type": "domain", "object_dn": "DC=lab,DC=local", "type_value": uint8(5),
		"trustee_sid": "S-1-5-21-1-2-3-1105", "dcsync": true, "inherit_only": true,
	}
	if got := evalRule(t, "AD-EXP-009", []model.Entity{inheritOnly}); len(got) != 0 {
		t.Fatalf("inherit-only ACE should not trigger AD-EXP-009: %+v", got)
	}
}

func TestADPersistenceRules(t *testing.T) {
	kc := mkEntity("key_credential", "keycred:1", map[string]any{
		"owner_name": "WS01$", "identifier": "id-1", "usage": "AdminKey", "source": "AzureAD",
		"anomalous": true, "anomaly_reasons": []string{"admin-key", "azuread-source"},
		"integrity_valid": false,
	})
	if got := evalRule(t, "AD-PER-001", []model.Entity{kc}); len(got) != 1 {
		t.Fatalf("AD-PER-001 expected 1, got %+v", got)
	}
	cleanKC := kc
	cleanKC.Data = map[string]any{"anomalous": false, "usage": "NGC", "integrity_valid": true}
	if got := evalRule(t, "AD-PER-001", []model.Entity{cleanKC}); len(got) != 0 {
		t.Fatalf("clean keycred triggered AD-PER-001: %+v", got)
	}

	ace := mkEntity("ace", "ace:new", map[string]any{
		"object_type": "account", "object_dn": "CN=alice,DC=lab,DC=local", "object_name": "alice",
		"trustee_sid": "S-1-5-21-1-2-3-1105", "trustee_name": "alice", "type_value": uint8(0),
		"dangerous": true, "dangerous_reasons": []string{"GenericAll"}, "baseline_new": true, "rights": []string{"GenericAll"},
	})
	if got := evalRule(t, "AD-PER-002", []model.Entity{ace}); len(got) != 1 {
		t.Fatalf("AD-PER-002 expected 1, got %+v", got)
	}
	notNew := ace
	notNew.Data = cloneData(ace.Data)
	delete(notNew.Data, "baseline_new")
	notNew.Data["baseline_new"] = false
	if got := evalRule(t, "AD-PER-002", []model.Entity{notNew}); len(got) != 0 {
		t.Fatalf("non-new ACE triggered AD-PER-002: %+v", got)
	}
	privACE := mkEntity("ace", "ace:priv", map[string]any{
		"object_type": "account", "trustee_sid": "S-1-5-21-1-2-3-512", "trustee_name": "Domain Admins",
		"type_value": uint8(0), "dangerous": true, "baseline_new": true,
	})
	if got := evalRule(t, "AD-PER-002", []model.Entity{privACE}); len(got) != 0 {
		t.Fatalf("privileged trustee triggered AD-PER-002: %+v", got)
	}

	adminACE := mkEntity("ace", "ace:admin", map[string]any{
		"object_type": "adminsdholder", "object_dn": "CN=AdminSDHolder,CN=System,DC=lab,DC=local",
		"object_name": "AdminSDHolder", "trustee_sid": "S-1-5-21-1-2-3-1105", "trustee_name": "alice",
		"type_value": uint8(0), "dangerous": true, "dangerous_reasons": []string{"WriteDACL"}, "baseline_new": false,
	})
	if got := evalRule(t, "AD-PER-003", []model.Entity{adminACE}); len(got) != 1 {
		t.Fatalf("AD-PER-003 expected 1, got %+v", got)
	}
	otherACE := adminACE
	otherACE.Data = cloneData(adminACE.Data)
	otherACE.Data["object_type"] = "group"
	otherACE.Data["object_dn"] = "CN=Domain Admins,CN=Users,DC=lab,DC=local"
	otherACE.Data["object_name"] = "Domain Admins"
	if got := evalRule(t, "AD-PER-003", []model.Entity{otherACE}); len(got) != 0 {
		t.Fatalf("non-AdminSDHolder ACE triggered AD-PER-003: %+v", got)
	}

	trust := mkEntity("trust", "CN=newtrust", map[string]any{
		"trust_partner": "evil.local", "baseline_new": true,
	})
	if got := evalRule(t, "AD-PER-004", []model.Entity{trust}); len(got) != 1 {
		t.Fatalf("AD-PER-004 trust expected 1, got %+v", got)
	}
	acct := account("rid:1300", map[string]any{
		"sam_account_name": "alice", "sid_history": true, "rbcd_targets": []string{"WS01$"}, "baseline_changed": true,
	})
	if got := evalRule(t, "AD-PER-004", []model.Entity{acct}); len(got) != 1 {
		t.Fatalf("AD-PER-004 account expected 1, got %+v", got)
	}
}

func TestADCSAdvancedRules(t *testing.T) {
	tplACE := mkEntity("ace", "ace:tpl", map[string]any{
		"object_type": "certificate_template", "object_name": "Vuln", "trustee_sid": "S-1-5-21-1-2-3-1105",
		"trustee_name": "alice", "type_value": uint8(0), "dangerous": true, "dangerous_reasons": []string{"GenericAll"},
	})
	if got := evalRule(t, "ADCS-004", []model.Entity{tplACE}); len(got) != 1 {
		t.Fatalf("ADCS-004 expected 1, got %+v", got)
	}
	pkiACE := mkEntity("ace", "ace:pki", map[string]any{
		"object_type": "pki_container", "object_name": "NTAuthCertificates", "trustee_sid": "S-1-5-21-1-2-3-1105",
		"trustee_name": "alice", "type_value": uint8(0), "dangerous": true, "dangerous_reasons": []string{"GenericAll"},
	})
	if got := evalRule(t, "ADCS-005", []model.Entity{tplACE, pkiACE}); len(got) != 1 {
		t.Fatalf("ADCS-005 expected 1 (pki container only), got %+v", got)
	}
	ca := mkEntity("ca", "CN=LAB-CA", map[string]any{
		"name": "LAB-CA", "edit_flags": uint32(0x00040000),
		"manage_ca_principals": []string{"alice (S-1-5-21-1-2-3-1105)"},
		"http_enrollment":      true,
	})
	if got := evalRule(t, "ADCS-006", []model.Entity{ca}); len(got) != 1 {
		t.Fatalf("ADCS-006 expected 1, got %+v", got)
	}
	cleanCA := ca
	cleanCA.Data = cloneData(ca.Data)
	cleanCA.Data["edit_flags"] = uint32(0x00000004)
	if got := evalRule(t, "ADCS-006", []model.Entity{cleanCA}); len(got) != 0 {
		t.Fatalf("ADCS-006 clean CA flagged: %+v", got)
	}
	if got := evalRule(t, "ADCS-007", []model.Entity{ca}); len(got) != 1 {
		t.Fatalf("ADCS-007 expected 1, got %+v", got)
	}
	caACE := mkEntity("ace", "ace:ca", map[string]any{
		"object_type": "ca", "object_name": "LAB-CA", "trustee_sid": "S-1-5-21-1-2-3-1105",
		"trustee_name": "alice", "type_value": uint8(0), "ca_manage_certificates": true,
	})
	if got := evalRule(t, "ADCS-007", []model.Entity{caACE}); len(got) != 1 {
		t.Fatalf("ADCS-007 CA ACE expected 1, got %+v", got)
	}
	if got := evalRule(t, "ADCS-008", []model.Entity{ca}); len(got) != 1 {
		t.Fatalf("ADCS-008 expected 1, got %+v", got)
	}

	esc9 := mkEntity("certificate_template", "CN=Esc9", map[string]any{
		"name": "Esc9", "enrollee_supplies_subject": true, "no_security_extension": true, "client_auth": true,
	})
	esc10 := mkEntity("adcs_config", "adcs_config", map[string]any{
		"strong_certificate_binding_enforcement": uint32(1), "icpr_encryption_required": false,
	})
	got := evalRule(t, "ADCS-009", []model.Entity{esc9, esc10})
	variants := map[string]int{}
	for _, f := range got {
		if v, ok := f.Details["variant"].(string); ok {
			variants[v]++
		}
	}
	if variants["ESC9"] != 1 || variants["ESC10"] != 1 || variants["ESC11"] != 1 {
		t.Fatalf("ADCS-009 variants = %+v findings=%+v", variants, got)
	}
	goodCfg := mkEntity("adcs_config", "adcs_config", map[string]any{
		"strong_certificate_binding_enforcement": uint32(2), "icpr_encryption_required": true,
	})
	if got := evalRule(t, "ADCS-009", []model.Entity{goodCfg}); len(got) != 0 {
		t.Fatalf("clean adcs_config triggered ADCS-009: %+v", got)
	}
}

func TestTaskCacheRule(t *testing.T) {
	suspicious := regValue("task:1", map[string]any{
		"key_path":     `HKLM\SOFTWARE\Microsoft\Windows NT\CurrentVersion\Schedule\TaskCache\Tasks\{1111}`,
		"value_name":   "Path",
		"value_string": `\Users\Public\update.ps1`,
	})
	if got := evalRule(t, "REG-PER-009", []model.Entity{suspicious}); len(got) != 1 {
		t.Fatalf("REG-PER-009 expected 1, got %+v", got)
	}
	benign := regValue("task:2", map[string]any{
		"key_path":     `HKLM\SOFTWARE\Microsoft\Windows NT\CurrentVersion\Schedule\TaskCache\Tasks\{2222}`,
		"value_name":   "Path",
		"value_string": `\Microsoft\Windows\Defrag\ScheduledDefrag`,
	})
	if got := evalRule(t, "REG-PER-009", []model.Entity{benign}); len(got) != 0 {
		t.Fatalf("benign task triggered REG-PER-009: %+v", got)
	}
	deleted := regValue("task:3", map[string]any{
		"key_path":     `HKLM\SOFTWARE\Microsoft\Windows NT\CurrentVersion\Schedule\TaskCache\Tasks\{3333}`,
		"value_string": `C:\Temp\evil.exe`, "deleted": true,
	})
	if got := evalRule(t, "REG-PER-009", []model.Entity{deleted}); len(got) != 0 {
		t.Fatalf("deleted task value should be skipped: %+v", got)
	}
}

func cloneData(in map[string]any) map[string]any {
	out := make(map[string]any, len(in))
	for k, v := range in {
		out[k] = v
	}
	return out
}
