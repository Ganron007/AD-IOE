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

// nonSensitiveFlags is an explicit allowlist for public flag names that happen
// to contain a secret-looking substring or take no secret value. Boolean input
// switches must never swallow the following argument.
var nonSensitiveFlags = map[string]bool{
	"include-keycred": true,
	"include-history": true,
	"save-secrets":    true,
	"password-env":    true, // env var name, not the value
	"password-stdin":  true,
	"password-prompt": true,
	"no-color":        true,
	"dry-run":         true,
	"authorized":      true,
	"confirm":         true,
	"json":            true,
	"quiet":           true,
	"debug":           true,
	"ldaps":           true,
	"starttls":        true,
	"insecure":        true,
	"insecure-pkinit": true,
	"kerberos":        true,
	"pkinit-cert":     true, // certificate path is public, private key is sensitive
	"pkinit-kdc-cert": true,
	"pkinit-ca":       true,
}

// booleanFlags records known boolean switch names so RedactArgs never treats
// the token after them as a flag value. Unknown sensitive flags still default
// to consuming a value.
var booleanFlags = map[string]bool{
	"all":             true,
	"authorized":      true,
	"confirm":         true,
	"debug":           true,
	"dry-run":         true,
	"help":            true,
	"include-history": true,
	"include-keycred": true,
	"insecure":        true,
	"insecure-pkinit": true,
	"json":            true,
	"k":               true,
	"kerberos":        true,
	"ldaps":           true,
	"no-color":        true,
	"no-pac":          true,
	"password-prompt": true,
	"password-stdin":  true,
	"prefer-rc4":      true,
	"quiet":           true,
	"save-secrets":    true,
	"starttls":        true,
	"stdin":           true,
}

func isSensitiveFlag(name string) bool {
	name = strings.ToLower(strings.TrimSpace(name))
	if nonSensitiveFlags[name] || booleanFlags[name] {
		return false
	}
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
// double dash), preserves boolean flags and their following arguments, redacts
// known positional-secret commands, and leaves the input slice untouched.
func RedactArgs(args []string) []string {
	out := make([]string, len(args))
	copy(out, args)
	var positional []int
	for i := 0; i < len(out); i++ {
		arg := out[i]
		if arg == "--" {
			for j := i + 1; j < len(out); j++ {
				positional = append(positional, j)
			}
			break
		}
		if !strings.HasPrefix(arg, "-") || arg == "-" {
			positional = append(positional, i)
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
		name := strings.ToLower(trimmed)
		if isSensitiveFlag(name) && i+1 < len(out) {
			out[i+1] = "***"
			i++
		}
	}
	redactPositionalSecrets(out, positional)
	return out
}

// redactPositionalSecrets masks positional secret operands for commands that
// historically accepted them (ticketkit gpp decrypt <cpassword> and
// ticketkit hash <password>) so legacy audit records cannot leak them.
func redactPositionalSecrets(args []string, positional []int) {
	for j := 0; j < len(positional); j++ {
		tok := strings.ToLower(args[positional[j]])
		if tok == "gpp" && j+1 < len(positional) && strings.ToLower(args[positional[j+1]]) == "decrypt" {
			if j+2 < len(positional) {
				args[positional[j+2]] = "***"
			}
			return
		}
		if tok == "hash" {
			// Do not mask the "hash" subcommand itself, only its operand.
			if j+1 < len(positional) {
				args[positional[j+1]] = "***"
			}
			return
		}
	}
}
