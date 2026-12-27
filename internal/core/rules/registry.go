package rules

import (
	"strings"

	"github.com/Ganron007/AD-IOE/internal/core/model"
)

// RegistryRules returns the registry persistence rules (Phase 1).
func RegistryRules() []Rule {
	return []Rule{
		NewRule(RuleSpec{
			ID:              "REG-PER-001",
			Title:           "Run/RunOnce autostart value",
			Description:     "A registry value under a Run/RunOnce key executes code at user logon.",
			AttackTechnique: "T1547.001",
			Remediation:     "Review autostart entries and remove anything not explicitly approved; prefer signed binaries in protected paths.",
			Severity:        model.SeverityMedium,
			Check: func(ctx Context) []Hit {
				var hits []Hit
				for _, e := range registryValues(ctx) {
					keyPath := strings.ToLower(strField(e, "key_path"))
					if !isRunKey(keyPath) {
						continue
					}
					cmd := strField(e, "value_string")
					if strings.TrimSpace(cmd) == "" {
						continue
					}
					if isTrustedAutostart(cmd) {
						continue
					}
					hits = append(hits, Hit{Subject: e, Details: map[string]any{
						"key_path":   strField(e, "key_path"),
						"value_name": strField(e, "value_name"),
						"command":    commandHint(cmd),
					}})
				}
				return hits
			},
		}),
		NewRule(RuleSpec{
			ID:              "REG-PER-002",
			Title:           "Suspicious service ImagePath",
			Description:     "A Windows service ImagePath points to a user-writable location or a script/interpreter.",
			AttackTechnique: "T1543.003",
			Remediation:     "Verify the service binary, its signer and its path; remove unauthorized services.",
			Severity:        model.SeverityMedium,
			Check: func(ctx Context) []Hit {
				var hits []Hit
				for _, e := range registryValues(ctx) {
					keyPath := strings.ToLower(strField(e, "key_path"))
					if !strings.Contains(keyPath, `\services\`) || !strings.EqualFold(strField(e, "value_name"), "ImagePath") {
						continue
					}
					cmd := strField(e, "value_string")
					if !suspiciousCommandPath(cmd) {
						continue
					}
					hits = append(hits, Hit{Subject: e, Details: map[string]any{
						"key_path":   strField(e, "key_path"),
						"image_path": commandHint(cmd),
					}})
				}
				return hits
			},
		}),
		NewRule(RuleSpec{
			ID:              "REG-PER-003",
			Title:           "Image File Execution Options debugger set",
			Description:     "A Debugger value under Image File Execution Options can redirect execution of a target executable.",
			AttackTechnique: "T1546.012",
			Remediation:     "Remove the IFEO Debugger value unless a debugger is explicitly configured by IT.",
			Severity:        model.SeverityHigh,
			Check: func(ctx Context) []Hit {
				return registryValueRule(ctx, func(e model.Entity, keyPathLower string) (map[string]any, bool) {
					if !strings.Contains(keyPathLower, `\image file execution options\`) || !strings.EqualFold(strField(e, "value_name"), "Debugger") {
						return nil, false
					}
					cmd := strField(e, "value_string")
					if strings.TrimSpace(cmd) == "" {
						return nil, false
					}
					return map[string]any{"key_path": strField(e, "key_path"), "debugger": commandHint(cmd)}, true
				})
			},
		}),
		NewRule(RuleSpec{
			ID:              "REG-PER-004",
			Title:           "AppInit_DLLs configured",
			Description:     "AppInit_DLLs loads a DLL into processes that load user32.dll.",
			AttackTechnique: "T1546.010",
			Remediation:     "Clear AppInit_DLLs unless a vetted application requires it.",
			Severity:        model.SeverityHigh,
			Check: func(ctx Context) []Hit {
				return registryValueRule(ctx, func(e model.Entity, keyPathLower string) (map[string]any, bool) {
					if !strings.HasSuffix(keyPathLower, `\windows nt\currentversion\windows`) || !strings.EqualFold(strField(e, "value_name"), "AppInit_DLLs") {
						return nil, false
					}
					val := strings.TrimSpace(strField(e, "value_string"))
					if val == "" {
						return nil, false
					}
					return map[string]any{"key_path": strField(e, "key_path"), "appinit_dlls": commandHint(val)}, true
				})
			},
		}),
		NewRule(RuleSpec{
			ID:              "REG-PER-005",
			Title:           "Winlogon Shell/Userinit modified",
			Description:     "The Winlogon Shell or Userinit value differs from the Windows default, a classic logon persistence location.",
			AttackTechnique: "T1547.004",
			Remediation:     "Restore the default Shell (explorer.exe) and Userinit (C:\\Windows\\System32\\userinit.exe,) values.",
			Severity:        model.SeverityHigh,
			Check: func(ctx Context) []Hit {
				return registryValueRule(ctx, func(e model.Entity, keyPathLower string) (map[string]any, bool) {
					if !strings.HasSuffix(keyPathLower, `\windows nt\currentversion\winlogon`) {
						return nil, false
					}
					name := strings.ToLower(strField(e, "value_name"))
					val := strings.TrimSpace(strField(e, "value_string"))
					if val == "" {
						return nil, false
					}
					norm := strings.ToLower(strings.TrimSpace(val))
					switch name {
					case "shell":
						if norm == "explorer.exe" {
							return nil, false
						}
					case "userinit":
						if norm == `c:\windows\system32\userinit.exe,` || norm == `c:\windows\system32\userinit.exe` || norm == `%systemroot%\system32\userinit.exe,` {
							return nil, false
						}
					default:
						return nil, false
					}
					return map[string]any{"key_path": strField(e, "key_path"), "value_name": strField(e, "value_name"), "value": commandHint(val)}, true
				})
			},
		}),
		NewRule(RuleSpec{
			ID:              "REG-PER-006",
			Title:           "WDigest UseLogonCredential enabled",
			Description:     "WDigest UseLogonCredential = 1 enables storing plaintext credentials in memory for later credential theft.",
			AttackTechnique: "T1112",
			Remediation:     "Remove the UseLogonCredential value or set it to 0.",
			Severity:        model.SeverityMedium,
			Check: func(ctx Context) []Hit {
				var hits []Hit
				for _, e := range registryValues(ctx) {
					keyPath := strings.ToLower(strField(e, "key_path"))
					if !strings.HasSuffix(keyPath, `\control\securityproviders\wdigest`) || !strings.EqualFold(strField(e, "value_name"), "UseLogonCredential") {
						continue
					}
					if v, ok := numericField(e, "value_dword"); ok && v == 1 {
						hits = append(hits, Hit{Subject: e, Details: map[string]any{"key_path": strField(e, "key_path"), "UseLogonCredential": 1}})
					}
				}
				return hits
			},
		}),
		NewRule(RuleSpec{
			ID:              "REG-PER-007",
			Title:           "Non-standard LSA security package",
			Description:     "The LSA Security Packages list contains an entry outside the standard Windows packages.",
			AttackTechnique: "T1547.005",
			Remediation:     "Remove unauthorized security packages from the LSA Security Packages list.",
			Severity:        model.SeverityHigh,
			Check: func(ctx Context) []Hit {
				allowed := map[string]bool{
					"": true, "kerberos": true, "msv1_0": true, "schannel": true, "wdigest": true,
					"tspkg": true, "pku2u": true, "cloudap": true, "negotiate": true,
				}
				var hits []Hit
				for _, e := range registryValues(ctx) {
					keyPath := strings.ToLower(strField(e, "key_path"))
					if !strings.HasSuffix(keyPath, `\control\lsa`) || !strings.EqualFold(strField(e, "value_name"), "Security Packages") {
						continue
					}
					items := stringSliceField(e, "value_multi")
					var unexpected []string
					for _, item := range items {
						clean := strings.ToLower(strings.TrimSpace(strings.TrimRight(item, "\x00")))
						if !allowed[clean] {
							unexpected = append(unexpected, item)
						}
					}
					if len(unexpected) > 0 {
						hits = append(hits, Hit{Subject: e, Details: map[string]any{
							"key_path":            strField(e, "key_path"),
							"unexpected_packages": unexpected,
						}})
					}
				}
				return hits
			},
		}),
		NewRule(RuleSpec{
			ID:              "REG-PER-008",
			Title:           "Windows Defender exclusion configured",
			Description:     "A path, extension, process or IP exclusion is configured under Windows Defender Exclusions.",
			AttackTechnique: "T1562.001",
			Remediation:     "Review Defender exclusions and remove any that were not approved by security.",
			Severity:        model.SeverityMedium,
			Check: func(ctx Context) []Hit {
				var hits []Hit
				for _, e := range registryValues(ctx) {
					keyPath := strings.ToLower(strField(e, "key_path"))
					if !strings.Contains(keyPath, `\windows defender\exclusions\`) {
						continue
					}
					name := strField(e, "value_name")
					if strings.TrimSpace(name) == "" {
						continue
					}
					hits = append(hits, Hit{Subject: e, Details: map[string]any{
						"key_path":        strField(e, "key_path"),
						"exclusion_value": name,
					}})
				}
				return hits
			},
		}),
		NewRule(RuleSpec{
			ID:              "REG-PER-009",
			Title:           "TaskCache scheduled task anomaly",
			Description:     "A scheduled task registered in TaskCache references a user-writable path or script interpreter, or carries suspicious hidden/exported actions.",
			AttackTechnique: "T1053.005",
			Remediation:     "Review the scheduled task definition (actions, triggers, principal) and remove or restrict anything not explicitly approved.",
			Severity:        model.SeverityMedium,
			Check: func(ctx Context) []Hit {
				var hits []Hit
				seen := map[string]bool{}
				for _, e := range ctx.Entities {
					if e.Type != "registry_value" && e.Type != "registry_key" {
						continue
					}
					if v, ok := boolField(e, "deleted"); ok && v {
						continue
					}
					keyPath := strings.ToLower(strField(e, "key_path"))
					if !strings.Contains(keyPath, `\taskcache\`) {
						continue
					}
					var suspicious []string
					if hidden, _ := boolField(e, "hidden"); hidden {
						suspicious = append(suspicious, "hidden task")
					}
					cmd := strField(e, "value_string")
					if cmd == "" {
						cmd = strField(e, "value_data")
					}
					if cmd != "" && suspiciousCommandPath(cmd) {
						suspicious = append(suspicious, "suspicious action/path")
					}
					// A task whose path is not under \Microsoft\Windows\ is a
					// non-standard registration worth reviewing when a
					// suspicious action is present.
					if taskPath := strField(e, "task_path"); taskPath != "" && !strings.HasPrefix(strings.ToLower(taskPath), `\microsoft\windows\`) && suspiciousCommandPath(strField(e, "actions")) {
						suspicious = append(suspicious, "non-Microsoft task path with suspicious action")
					}
					if len(suspicious) == 0 {
						continue
					}
					if seen[e.Key] {
						continue
					}
					seen[e.Key] = true
					hits = append(hits, Hit{Subject: e, Details: map[string]any{
						"key_path":   strField(e, "key_path"),
						"value_name": strField(e, "value_name"),
						"reasons":    suspicious,
					}})
				}
				return hits
			},
		}),
		NewRule(RuleSpec{
			ID:              "REG-PER-010",
			Title:           "Suspicious COM hijack candidate",
			Description:     "A COM CLSID InprocServer32/LocalServer32 value points to a user-writable location or interpreter.",
			AttackTechnique: "T1546.015",
			Remediation:     "Verify the COM server registration and restore the legitimate DLL/EXE path.",
			Severity:        model.SeverityMedium,
			Check: func(ctx Context) []Hit {
				return registryValueRule(ctx, func(e model.Entity, keyPathLower string) (map[string]any, bool) {
					if !strings.Contains(keyPathLower, `\classes\clsid\`) || !(strings.HasSuffix(keyPathLower, `\inprocserver32`) || strings.HasSuffix(keyPathLower, `\localserver32`)) {
						return nil, false
					}
					name := strings.ToLower(strField(e, "value_name"))
					if name != "" && name != "inprocserver32" {
						return nil, false
					}
					val := strField(e, "value_string")
					if !suspiciousCommandPath(val) {
						return nil, false
					}
					return map[string]any{"key_path": strField(e, "key_path"), "com_server": commandHint(val)}, true
				})
			},
		}),
		NewRule(RuleSpec{
			ID:              "REG-REC-001",
			Title:           "Recovered deleted registry item",
			Description:     "A deleted registry key or value was recovered from unallocated hive cells; deleted autostart/persistence keys are a common anti-forensics artifact.",
			AttackTechnique: "T1112",
			Remediation:     "Correlate the recovered item with the hive timeline and other evidence to determine what was removed and why.",
			Severity:        model.SeverityMedium,
			Check: func(ctx Context) []Hit {
				var hits []Hit
				for _, e := range ctx.Entities {
					if e.Type != "registry_key" && e.Type != "registry_value" {
						continue
					}
					if v, ok := boolField(e, "deleted"); !ok || !v {
						continue
					}
					keyPath := strings.ToLower(strField(e, "key_path") + " " + e.Name + " " + e.Key)
					if !isPersistenceKey(keyPath) && !suspiciousCommandPath(strField(e, "value_string")) && !suspiciousCommandPath(strField(e, "value_data")) {
						// A deleted inventory value is not a persistence finding.
						continue
					}
					hits = append(hits, Hit{Subject: e, Details: map[string]any{
						"entity_type": e.Type,
						"name":        e.Name,
						"hive":        strField(e, "hive"),
						"recovered":   true,
					}})
				}
				return hits
			},
		}),
	}
}

func registryValues(ctx Context) []model.Entity {
	var out []model.Entity
	for _, e := range ctx.Entities {
		if e.Type != "registry_value" {
			continue
		}
		if v, ok := boolField(e, "deleted"); ok && v {
			continue
		}
		out = append(out, e)
	}
	return out
}

func registryValueRule(ctx Context, f func(e model.Entity, keyPathLower string) (map[string]any, bool)) []Hit {
	var hits []Hit
	for _, e := range registryValues(ctx) {
		keyPath := strings.ToLower(strField(e, "key_path"))
		if details, ok := f(e, keyPath); ok {
			hits = append(hits, Hit{Subject: e, Details: details})
		}
	}
	return hits
}

// commandHint keeps the executable (or leading path) and drops arguments,
// which may contain passwords, tokens or encoded payloads. Finding details and
// reports must never carry raw registry command lines.
func commandHint(cmd string) string {
	c := strings.TrimSpace(cmd)
	if c == "" {
		return ""
	}
	if strings.HasPrefix(c, `"`) {
		if end := strings.Index(c[1:], `"`); end >= 0 {
			exe := c[:end+2]
			if strings.TrimSpace(c[end+2:]) != "" {
				return exe + " [arguments redacted]"
			}
			return exe
		}
	}
	if i := strings.IndexAny(c, " \t"); i > 0 {
		return c[:i] + " [arguments redacted]"
	}
	return c
}

// isTrustedAutostart suppresses inventory noise for well-known signed
// locations when no interpreter or user-writable path is involved.
func isTrustedAutostart(cmd string) bool {
	c := strings.ToLower(strings.TrimSpace(cmd))
	if c == "" || suspiciousCommandPath(c) {
		return false
	}
	return strings.Contains(c, `\windows\system32\`) ||
		strings.Contains(c, `\program files\`) ||
		strings.Contains(c, `\program files (x86)\`)
}

// isPersistenceKey reports whether a registry path is a known autostart,
// service, credential or hijack location worth a recovered-item finding.
func isPersistenceKey(keyPathLower string) bool {
	for _, marker := range []string{
		`\currentversion\run`, `\currentversion\runonce`, `\currentversion\winlogon`,
		`\currentversion\explorer\`, `\image file execution options\`, `\services\`,
		`\control\lsa`, `\control\securityproviders`, `\taskcache\`, `\classes\clsid\`,
		`\windows defender\exclusions`, `\policies\system\`, `\currentversion\windows`,
		`\run::`, `\runonce::`, ` run`, ` runonce`,
	} {
		if strings.Contains(keyPathLower, marker) {
			return true
		}
	}
	return false
}

func isRunKey(keyPathLower string) bool {
	suffixes := []string{
		`\currentversion\run`,
		`\currentversion\runonce`,
		`\currentversion\policies\explorer\run`,
		`\currentversion\runonceex`,
	}
	for _, s := range suffixes {
		if strings.HasSuffix(keyPathLower, s) {
			return true
		}
	}
	return false
}

func suspiciousCommandPath(cmd string) bool {
	c := strings.ToLower(strings.TrimSpace(cmd))
	if c == "" {
		return false
	}
	tokens := []string{
		`\users\`, `\temp\`, `\appdata\`, `\programdata\`, `\public\`, `%temp%`, `%appdata%`, `%public%`,
		"powershell", "pwsh", "cmd.exe", "mshta", "wscript", "cscript", "rundll32", "regsvr32", "certutil",
	}
	for _, t := range tokens {
		if strings.Contains(c, t) {
			return true
		}
	}
	return false
}
