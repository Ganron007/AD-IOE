package cli

import "strings"

// sensitiveFlags lists flag names whose values must never be written to audit
// logs. The list is deliberately conservative: arbitrary command/data/stub
// payloads are treated as secret because they may embed credentials.
var sensitiveFlags = map[string]bool{
	"p":            true,
	"password":     true,
	"h":            true, // -H/--hashes
	"hashes":       true,
	"aes-key":      true,
	"pkinit-key":   true,
	"key":          true, // forging key or private-key path
	"bootkey":      true,
	"pfx-password": true,
	"nt-hash":      true,
	"sha1-hash":    true,
	"data":         true, // registry value data
	"command":      true, // remote command line
	"stub":         true, // opaque RPC stub
	"response-hex": true,
	"binpath":      true,
	"ccache":       true,
	"kirbi":        true,
	"keytab":       true,
	"masterkey":    true,
	"backup-key":   true,
	"cpassword":    true,
}

func isSensitiveFlag(name string) bool {
	name = strings.ToLower(strings.TrimSpace(name))
	if sensitiveFlags[name] {
		return true
	}
	// Match semantic families while avoiding broad "key" matching, which would
	// misclassify boolean flags such as --include-keycred.
	for _, fragment := range []string{"password", "passphrase", "secret", "token", "credential", "hash", "cpassword", "stub"} {
		if strings.Contains(name, fragment) {
			return true
		}
	}
	return strings.HasSuffix(name, "-key") || name == "masterkey" || name == "bootkey"
}

// RedactArgs returns a copy of args with values of sensitive flags replaced by
// "***". It handles both "--flag value" and "--flag=value" forms (single or
// double dash) and leaves the input slice untouched.
func RedactArgs(args []string) []string {
	out := make([]string, len(args))
	copy(out, args)
	for i := 0; i < len(out); i++ {
		arg := out[i]
		if arg == "--" {
			break
		}
		if !strings.HasPrefix(arg, "-") || arg == "-" {
			continue
		}
		trimmed := strings.TrimLeft(arg, "-")
		if trimmed == "" {
			continue
		}
		if eq := strings.IndexByte(trimmed, '='); eq >= 0 {
			name := strings.ToLower(trimmed[:eq])
			if isSensitiveFlag(name) {
				prefixLen := len(arg) - len(trimmed) + eq + 1
				out[i] = arg[:prefixLen] + "***"
			}
			continue
		}
		if isSensitiveFlag(strings.ToLower(trimmed)) && i+1 < len(out) {
			out[i+1] = "***"
			i++
		}
	}
	return out
}
