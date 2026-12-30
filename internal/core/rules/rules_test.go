package rules

import (
	"testing"
	"time"

	"github.com/Ganron007/AD-IOE/internal/core/model"
)

var testNow = time.Date(2026, 12, 20, 12, 0, 0, 0, time.UTC)

func ev(key string) []model.EvidenceRef {
	return []model.EvidenceRef{{ArtifactID: "art-1", Locator: "loc:" + key}}
}

func account(key string, data map[string]any) model.Entity {
	return model.Entity{Type: "account", Key: key, Name: key, Data: data, EvidenceRefs: ev(key)}
}

func regValue(key string, data map[string]any) model.Entity {
	return model.Entity{Type: "registry_value", Key: key, Name: "v", Data: data, EvidenceRefs: ev(key)}
}

func evalRule(t *testing.T, ruleID string, entities []model.Entity) []model.Finding {
	t.Helper()
	reg := DefaultRegistry()
	rule, ok := reg.Rule(ruleID)
	if !ok {
		t.Fatalf("rule %s not registered", ruleID)
	}
	findings := rule.Evaluate(Context{Entities: entities, Now: testNow})
	for _, f := range findings {
		if err := f.Validate(); err != nil {
			t.Fatalf("rule %s emitted invalid finding: %v", ruleID, err)
		}
		if f.RuleID != ruleID {
			t.Fatalf("rule %s emitted finding with rule %s", ruleID, f.RuleID)
		}
	}
	return findings
}

func TestExposureRules(t *testing.T) {
	old := testNow.Add(-200 * 24 * time.Hour).Format(time.RFC3339)
	veryOld := testNow.Add(-400 * 24 * time.Hour).Format(time.RFC3339)
	recent := testNow.Add(-10 * 24 * time.Hour).Format(time.RFC3339)

	cases := []struct {
		name     string
		ruleID   string
		entities []model.Entity
		want     int
	}{
		{"karberoastable user", "AD-EXP-001", []model.Entity{account("rid:1001", map[string]any{"sam_account_name": "svc_sql", "enabled": true, "account_type": "user", "spns": []string{"MSSQLSvc/sql.lab.local:1433"}})}, 1},
		{"machine excluded from kerberoast", "AD-EXP-001", []model.Entity{account("rid:2001", map[string]any{"sam_account_name": "WEB01$", "enabled": true, "account_type": "machine", "spns": []string{"HTTP/web01"}})}, 0},
		{"disabled excluded from kerberoast", "AD-EXP-001", []model.Entity{account("rid:1002", map[string]any{"enabled": false, "spns": []string{"HTTP/x"}})}, 0},
		{"asrep roastable", "AD-EXP-002", []model.Entity{account("rid:1003", map[string]any{"enabled": true, "user_account_control": uint32(0x00000000 | 0x00400000)})}, 1},
		{"asrep not roastable", "AD-EXP-002", []model.Entity{account("rid:1004", map[string]any{"enabled": true, "user_account_control": uint32(0x00000200)})}, 0},
		{"stale rid500 admin", "AD-EXP-004", []model.Entity{account("rid:500", map[string]any{"sam_account_name": "Administrator", "enabled": true, "rid": uint32(500), "pwd_last_set": old})}, 1},
		{"adminCount stale", "AD-EXP-004", []model.Entity{account("rid:1005", map[string]any{"sam_account_name": "da1", "enabled": true, "admin_count": uint32(1), "pwd_last_set": old})}, 1},
		{"normal old account not privileged", "AD-EXP-004", []model.Entity{account("rid:1006", map[string]any{"enabled": true, "admin_count": uint32(0), "pwd_last_set": old})}, 0},
		{"admin fresh password", "AD-EXP-004", []model.Entity{account("rid:1007", map[string]any{"enabled": true, "admin_count": uint32(1), "pwd_last_set": recent})}, 0},
		{"krbtgt old", "AD-EXP-005", []model.Entity{account("rid:502", map[string]any{"sam_account_name": "krbtgt", "enabled": false, "pwd_last_set": old})}, 1},
		{"krbtgt recent", "AD-EXP-005", []model.Entity{account("rid:502", map[string]any{"sam_account_name": "krbtgt", "enabled": false, "pwd_last_set": recent})}, 0},
		{"unconstrained delegation", "AD-EXP-006", []model.Entity{account("rid:1008", map[string]any{"enabled": true, "user_account_control": uint32(0x00080000)})}, 1},
		{"unconstrained disabled", "AD-EXP-006", []model.Entity{account("rid:1009", map[string]any{"enabled": false, "user_account_control": uint32(0x00080000)})}, 0},
		{"constrained protocol transition", "AD-EXP-007", []model.Entity{account("rid:1010", map[string]any{"enabled": true, "user_account_control": uint32(0x01000000)})}, 1},
		{"rbcd configured", "AD-EXP-008", []model.Entity{account("rid:2002", map[string]any{"rbcd_targets": []string{"S-1-5-21-1-2-3-1000"}})}, 1},
		{"rbcd empty", "AD-EXP-008", []model.Entity{account("rid:2003", map[string]any{"rbcd_targets": []string{}})}, 0},
		{"dcsync rights", "AD-EXP-009", []model.Entity{account("rid:1011", map[string]any{"dcsync_rights": []string{"DS-Replication-Get-Changes-All"}})}, 1},
		{"no dcsync rights", "AD-EXP-009", []model.Entity{account("rid:1012", map[string]any{"dcsync_rights": false})}, 0},
		{"readable gmsa", "AD-EXP-011", []model.Entity{account("rid:1013", map[string]any{"gmsa_readable": true})}, 1},
		{"gmsa not readable", "AD-EXP-011", []model.Entity{account("rid:1014", map[string]any{"gmsa_readable": false})}, 0},
		{"sid history present", "AD-EXP-012", []model.Entity{account("rid:1015", map[string]any{"enabled": true, "sid_history": true})}, 1},
		{"sid history absent", "AD-EXP-012", []model.Entity{account("rid:1016", map[string]any{"enabled": true, "sid_history": false})}, 0},
		{"machine account quota", "AD-EXP-013", []model.Entity{{Type: "domain", Key: "lab.local", Data: map[string]any{"machine_account_quota": uint32(10)}, EvidenceRefs: ev("domain")}}, 1},
		{"machine account quota zero", "AD-EXP-013", []model.Entity{{Type: "domain", Key: "lab.local", Data: map[string]any{"machine_account_quota": uint32(0)}, EvidenceRefs: ev("domain")}}, 0},
		{"user password very old", "AD-EXP-014", []model.Entity{account("rid:1017", map[string]any{"enabled": true, "account_type": "user", "pwd_last_set": veryOld})}, 1},
		{"machine old password ignored", "AD-EXP-014", []model.Entity{account("rid:2004", map[string]any{"enabled": true, "account_type": "machine", "pwd_last_set": veryOld})}, 0},
		{"recent password", "AD-EXP-014", []model.Entity{account("rid:1018", map[string]any{"enabled": true, "account_type": "user", "pwd_last_set": recent})}, 0},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			got := evalRule(t, tc.ruleID, tc.entities)
			if len(got) != tc.want {
				t.Fatalf("got %d findings, want %d: %+v", len(got), tc.want, got)
			}
		})
	}
}

func TestRegistryRules(t *testing.T) {
	val := func(keyPath, name string, extra map[string]any) model.Entity {
		data := map[string]any{"hive": "NTUSER.DAT", "key_path": keyPath, "value_name": name}
		for k, v := range extra {
			data[k] = v
		}
		return regValue(keyPath+"::"+name, data)
	}
	cases := []struct {
		name     string
		ruleID   string
		entities []model.Entity
		want     int
	}{
		{"run key", "REG-PER-001", []model.Entity{val(`NTUSER.DAT\Software\Microsoft\Windows\CurrentVersion\Run`, "Updater", map[string]any{"value_string": `C:\Users\alice\app.exe`})}, 1},
		{"runonce key", "REG-PER-001", []model.Entity{val(`SOFTWARE\Microsoft\Windows\CurrentVersion\RunOnce`, "Once", map[string]any{"value_string": "cmd /c x"})}, 1},
		{"non run key", "REG-PER-001", []model.Entity{val(`NTUSER.DAT\Software\Vendor\Settings`, "Updater", map[string]any{"value_string": "x"})}, 0},
		{"suspicious service", "REG-PER-002", []model.Entity{val(`SYSTEM\ControlSet001\Services\EvilSvc`, "ImagePath", map[string]any{"value_string": `C:\Users\Public\evil.exe`})}, 1},
		{"legit service", "REG-PER-002", []model.Entity{val(`SYSTEM\ControlSet001\Services\Spooler`, "ImagePath", map[string]any{"value_string": `C:\Windows\System32\spoolsv.exe`})}, 0},
		{"ifeo debugger", "REG-PER-003", []model.Entity{val(`SOFTWARE\Microsoft\Windows NT\CurrentVersion\Image File Execution Options\sethc.exe`, "Debugger", map[string]any{"value_string": `C:\Windows\System32\cmd.exe`})}, 1},
		{"appinit", "REG-PER-004", []model.Entity{val(`SOFTWARE\Microsoft\Windows NT\CurrentVersion\Windows`, "AppInit_DLLs", map[string]any{"value_string": `C:\temp\evil.dll`})}, 1},
		{"appinit empty", "REG-PER-004", []model.Entity{val(`SOFTWARE\Microsoft\Windows NT\CurrentVersion\Windows`, "AppInit_DLLs", map[string]any{"value_string": ""})}, 0},
		{"winlogon shell default", "REG-PER-005", []model.Entity{val(`SOFTWARE\Microsoft\Windows NT\CurrentVersion\Winlogon`, "Shell", map[string]any{"value_string": "explorer.exe"})}, 0},
		{"winlogon shell modified", "REG-PER-005", []model.Entity{val(`SOFTWARE\Microsoft\Windows NT\CurrentVersion\Winlogon`, "Shell", map[string]any{"value_string": "cmd.exe"})}, 1},
		{"winlogon userinit default", "REG-PER-005", []model.Entity{val(`SOFTWARE\Microsoft\Windows NT\CurrentVersion\Winlogon`, "Userinit", map[string]any{"value_string": `C:\Windows\system32\userinit.exe,`})}, 0},
		{"winlogon userinit modified", "REG-PER-005", []model.Entity{val(`SOFTWARE\Microsoft\Windows NT\CurrentVersion\Winlogon`, "Userinit", map[string]any{"value_string": `C:\Windows\system32\userinit.exe,C:\temp\x.exe`})}, 1},
		{"wdigest enabled", "REG-PER-006", []model.Entity{val(`SYSTEM\ControlSet001\Control\SecurityProviders\WDigest`, "UseLogonCredential", map[string]any{"value_dword": uint32(1)})}, 1},
		{"wdigest disabled", "REG-PER-006", []model.Entity{val(`SYSTEM\ControlSet001\Control\SecurityProviders\WDigest`, "UseLogonCredential", map[string]any{"value_dword": uint32(0)})}, 0},
		{"lsa packages standard", "REG-PER-007", []model.Entity{val(`SYSTEM\ControlSet001\Control\Lsa`, "Security Packages", map[string]any{"value_multi": []string{"kerberos", "msv1_0", "schannel"}})}, 0},
		{"lsa packages evil", "REG-PER-007", []model.Entity{val(`SYSTEM\ControlSet001\Control\Lsa`, "Security Packages", map[string]any{"value_multi": []string{"kerberos", "evilpkg"}})}, 1},
		{"defender exclusion", "REG-PER-008", []model.Entity{val(`SOFTWARE\Microsoft\Windows Defender\Exclusions\Paths`, `C:\Temp`, map[string]any{})}, 1},
		{"defender normal key", "REG-PER-008", []model.Entity{val(`SOFTWARE\Microsoft\Windows Defender\Policy`, "DisableAntiSpyware", map[string]any{"value_dword": uint32(1)})}, 0},
		{"com hijack candidate", "REG-PER-010", []model.Entity{val(`SOFTWARE\Classes\CLSID\{11111111-1111-1111-1111-111111111111}\InprocServer32`, "", map[string]any{"value_string": `C:\Users\alice\AppData\Local\evil.dll`})}, 1},
		{"com legit", "REG-PER-010", []model.Entity{val(`SOFTWARE\Classes\CLSID\{22222222-2222-2222-2222-222222222222}\InprocServer32`, "", map[string]any{"value_string": `C:\Windows\System32\ole32.dll`})}, 0},
		{"recovered deleted key", "REG-REC-001", []model.Entity{{Type: "registry_key", Key: "NTUSER.DAT\\Run::deleted", Name: "Run", Data: map[string]any{"deleted": true, "hive": "NTUSER.DAT"}, EvidenceRefs: ev("k")}}, 1},
		{"live key not recovered", "REG-REC-001", []model.Entity{{Type: "registry_key", Key: "k", Name: "k", Data: map[string]any{"deleted": false}, EvidenceRefs: ev("k")}}, 0},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			got := evalRule(t, tc.ruleID, tc.entities)
			if len(got) != tc.want {
				t.Fatalf("got %d findings, want %d: %+v", len(got), tc.want, got)
			}
		})
	}
}

func TestRegistryRuleSkipsDeletedValuesForLiveRules(t *testing.T) {
	ent := regValue("x", map[string]any{"hive": "NTUSER.DAT", "key_path": `NTUSER.DAT\Software\Microsoft\Windows\CurrentVersion\Run`, "value_name": "X", "value_string": `C:\temp\x.exe`, "deleted": true})
	if got := evalRule(t, "REG-PER-001", []model.Entity{ent}); len(got) != 0 {
		t.Fatalf("deleted value should not trigger live Run rule, got %d", len(got))
	}
}

func TestADCSRules(t *testing.T) {
	tpl := func(key string, data map[string]any) model.Entity {
		return model.Entity{Type: "certificate_template", Key: key, Name: key, Data: data, EvidenceRefs: ev(key)}
	}
	esc1 := evalRule(t, "ADCS-001", []model.Entity{tpl("tmpl1", map[string]any{"name": "VulnTemplate", "enrollee_supplies_subject": true, "client_auth": true})})
	if len(esc1) != 1 {
		t.Fatalf("ESC1 positive: got %d findings", len(esc1))
	}
	if got := evalRule(t, "ADCS-001", []model.Entity{tpl("tmpl2", map[string]any{"enrollee_supplies_subject": false, "client_auth": true})}); len(got) != 0 {
		t.Fatalf("ESC1 negative: got %d findings", len(got))
	}
	if got := evalRule(t, "ADCS-002", []model.Entity{tpl("tmpl3", map[string]any{"any_purpose": true})}); len(got) != 1 {
		t.Fatalf("ESC2 positive: got %d findings", len(got))
	}
	if got := evalRule(t, "ADCS-002", []model.Entity{tpl("tmpl4", map[string]any{"any_purpose": false})}); len(got) != 0 {
		t.Fatalf("ESC2 negative: got %d findings", len(got))
	}

	// Enrollment ACL data: admin-only enrollment must not fire ESC1/ESC2.
	if got := evalRule(t, "ADCS-001", []model.Entity{tpl("tmpl-admin", map[string]any{
		"enrollee_supplies_subject": true, "client_auth": true, "low_priv_enrollment": false,
	})}); len(got) != 0 {
		t.Fatalf("admin-only ESC1 template fired: %+v", got)
	}
	if got := evalRule(t, "ADCS-002", []model.Entity{tpl("tmpl-admin2", map[string]any{
		"any_purpose": true, "low_priv_enrollment": false,
	})}); len(got) != 0 {
		t.Fatalf("admin-only ESC2 template fired: %+v", got)
	}
	// Manager approval or required RA signatures downgrade to Low, not High.
	for _, tc := range []struct {
		id   string
		data map[string]any
	}{
		{"ADCS-001", map[string]any{"enrollee_supplies_subject": true, "client_auth": true, "low_priv_enrollment": true, "manager_approval": true}},
		{"ADCS-001", map[string]any{"enrollee_supplies_subject": true, "client_auth": true, "low_priv_enrollment": true, "ra_signatures": uint32(1)}},
		{"ADCS-002", map[string]any{"any_purpose": true, "low_priv_enrollment": true, "manager_approval": true}},
		{"ADCS-002", map[string]any{"any_purpose": true, "low_priv_enrollment": true, "ra_signatures": uint32(2)}},
	} {
		got := evalRule(t, tc.id, []model.Entity{tpl("tmpl-gated", tc.data)})
		if len(got) != 1 || got[0].Severity != model.SeverityLow {
			t.Fatalf("%s gated finding = %+v, want 1 Low", tc.id, got)
		}
		if got[0].Details["gated"] != true {
			t.Fatalf("%s gated detail missing: %+v", tc.id, got[0].Details)
		}
	}
}

func TestFindingRequiresEvidence(t *testing.T) {
	ent := account("rid:1", map[string]any{"enabled": true, "spns": []string{"HTTP/x"}})
	ent.EvidenceRefs = nil
	if got := evalRule(t, "AD-EXP-001", []model.Entity{ent}); len(got) != 0 {
		t.Fatalf("finding without evidence must not be emitted: %+v", got)
	}
}

func TestDefaultRegistryEvaluateSortsBySeverity(t *testing.T) {
	entities := []model.Entity{
		regValue("run", map[string]any{"hive": "NTUSER.DAT", "key_path": `NTUSER.DAT\Software\Microsoft\Windows\CurrentVersion\Run`, "value_name": "X", "value_string": "x.exe"}),
		account("rid:1001", map[string]any{"sam_account_name": "svc", "enabled": true, "spns": []string{"HTTP/svc"}}),
	}
	reg := DefaultRegistry()
	got := reg.Evaluate(Context{Entities: entities, Now: testNow})
	if len(got) != 2 {
		t.Fatalf("expected 2 findings, got %d: %+v", len(got), got)
	}
	if got[0].Severity.Rank() < got[1].Severity.Rank() {
		t.Fatalf("findings not sorted by severity desc: %v then %v", got[0].Severity, got[1].Severity)
	}
	ids := RuleIDs(reg)
	if len(ids) == 0 {
		t.Fatal("expected registered rules")
	}
}
