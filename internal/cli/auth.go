package cli

import (
	"flag"
	"fmt"
	"io"
	"os"
	"strconv"
	"strings"

	"golang.org/x/term"
)

// AuthFlags holds the standard authentication flags shared by network-facing
// ADIOE tools. Tools register them with Register; credentials are never logged
// and must be redacted with RedactArgs when building audit records.
//
// Passwords may be supplied directly with -p/--password, read from an
// environment variable with --password-env NAME, streamed from stdin with
// --password-stdin, or entered at a hidden terminal prompt with
// --password-prompt. The hidden prompt uses x/term.ReadPassword and is used
// only for credential material (and vault passphrases in callers); destructive
// confirmation remains a plain boolean flag.
type AuthFlags struct {
	User     string
	Password string
	Domain   string
	Hashes   string // LM:NT
	AESKey   string

	Kerberos bool
	CCache   string
	Kirbi    string
	Keytab   string

	PKINITCert string
	PKINITKey  string
	// PKINITKDCCert pins the KDC PKINIT signing certificate. PKINITCAs supplies
	// trust anchors for the KDC signing chain. PKINITInsecure is an explicit
	// lab-only opt-out of KDC signature verification.
	PKINITKDCCert  string
	PKINITCAs      StringList
	PKINITInsecure bool

	// RealmKDCs maps cross-realm target realms to pinned KDC hosts
	// (--realm-kdc REALM=HOST, repeatable).
	RealmKDCs RealmKDCList

	DC  string
	SPN string

	LDAPS    bool
	StartTLS bool
	Insecure bool
}

var (
	authStdin        io.Reader = os.Stdin
	authIsTerminal             = func() bool { return term.IsTerminal(int(os.Stdin.Fd())) }
	authReadPassword           = func() ([]byte, error) { return term.ReadPassword(int(os.Stdin.Fd())) }
	authPromptOutput io.Writer = os.Stderr
	maxAuthSecret              = 1024 * 1024
)

// ReadHiddenPassword shows prompt on stderr (when non-nil) and reads a secret
// from the terminal without echo. It is intended only for credential and vault
// passphrase prompts, never for confirmation prompts.
func ReadHiddenPassword(prompt string, stderr io.Writer) (string, error) {
	if !authIsTerminal() {
		return "", fmt.Errorf("hidden password prompt requires an interactive terminal")
	}
	w := stderr
	if w == nil {
		w = authPromptOutput
	}
	if prompt != "" && w != nil {
		fmt.Fprint(w, prompt)
	}
	secret, err := authReadPassword()
	if w != nil {
		fmt.Fprintln(w)
	}
	if err != nil {
		return "", fmt.Errorf("read hidden password: %w", err)
	}
	return string(secret), nil
}

type passwordFlagValue struct{ a *AuthFlags }

func (v passwordFlagValue) String() string { return "" }
func (v passwordFlagValue) Set(s string) error {
	v.a.Password = s
	return nil
}

type passwordEnvValue struct{ a *AuthFlags }

func (v passwordEnvValue) String() string { return "" }
func (v passwordEnvValue) Set(name string) error {
	name = strings.TrimSpace(name)
	if name == "" {
		return fmt.Errorf("environment variable name is required")
	}
	value, ok := os.LookupEnv(name)
	if !ok || value == "" {
		return fmt.Errorf("environment variable %q is unset or empty", name)
	}
	v.a.Password = value
	return nil
}

type passwordStdinValue struct{ a *AuthFlags }

func (v passwordStdinValue) String() string { return "false" }
func (v passwordStdinValue) IsBoolFlag() bool {
	return true
}
func (v passwordStdinValue) Set(s string) error {
	on, err := strconv.ParseBool(s)
	if err != nil {
		return err
	}
	if !on {
		return nil
	}
	if authStdin == nil {
		return fmt.Errorf("stdin is unavailable")
	}
	data, err := io.ReadAll(io.LimitReader(authStdin, int64(maxAuthSecret)+1))
	if err != nil {
		return fmt.Errorf("read password from stdin: %w", err)
	}
	if len(data) > maxAuthSecret {
		return fmt.Errorf("password from stdin exceeds %d bytes", maxAuthSecret)
	}
	v.a.Password = strings.TrimRight(string(data), "\r\n")
	return nil
}

type passwordPromptValue struct{ a *AuthFlags }

func (v passwordPromptValue) String() string { return "false" }
func (v passwordPromptValue) IsBoolFlag() bool {
	return true
}
func (v passwordPromptValue) Set(s string) error {
	on, err := strconv.ParseBool(s)
	if err != nil {
		return err
	}
	if !on {
		return nil
	}
	secret, err := ReadHiddenPassword("Password: ", nil)
	if err != nil {
		return err
	}
	v.a.Password = secret
	return nil
}

// RealmKDCList is a flag.Value accumulating REALM=HOST cross-realm KDC maps.
type RealmKDCList map[string]string

func (r *RealmKDCList) String() string {
	if r == nil || len(*r) == 0 {
		return ""
	}
	parts := make([]string, 0, len(*r))
	for realm, host := range *r {
		parts = append(parts, realm+"="+host)
	}
	return strings.Join(parts, ",")
}

func (r *RealmKDCList) Set(value string) error {
	realm, host, ok := strings.Cut(strings.TrimSpace(value), "=")
	realm = strings.ToUpper(strings.TrimSpace(realm))
	host = strings.TrimSpace(host)
	if !ok || realm == "" || host == "" {
		return fmt.Errorf("expected REALM=HOST")
	}
	if strings.ContainsAny(host, " \t\r\n") {
		return fmt.Errorf("KDC host must not contain whitespace")
	}
	if *r == nil {
		*r = RealmKDCList{}
	}
	(*r)[realm] = host
	return nil
}

// Register adds the standard auth flags and short aliases to fs.
func (a *AuthFlags) Register(fs *flag.FlagSet) {
	stringAlias(fs, "u", "username", &a.User)
	stringAlias(fs, "user", "username", &a.User)
	pw := passwordFlagValue{a: a}
	fs.Var(pw, "p", "password (sensitive)")
	fs.Var(pw, "password", "password (sensitive)")
	fs.Var(passwordEnvValue{a: a}, "password-env", "read password from this environment variable")
	fs.Var(passwordStdinValue{a: a}, "password-stdin", "read password from stdin")
	fs.Var(passwordPromptValue{a: a}, "password-prompt", "prompt for password on an interactive terminal without echo")
	stringAlias(fs, "d", "domain (FQDN)", &a.Domain)
	stringAlias(fs, "domain", "domain (FQDN)", &a.Domain)
	stringAlias(fs, "H", "LM:NT hashes (sensitive)", &a.Hashes)
	stringAlias(fs, "hashes", "LM:NT hashes (sensitive)", &a.Hashes)
	stringAlias(fs, "aes-key", "Kerberos AES key hex (sensitive)", &a.AESKey)

	boolAlias(fs, "k", "use Kerberos authentication", &a.Kerberos)
	boolAlias(fs, "kerberos", "use Kerberos authentication", &a.Kerberos)

	stringAlias(fs, "ccache", "ccache file", &a.CCache)
	stringAlias(fs, "kirbi", "kirbi ticket file", &a.Kirbi)
	stringAlias(fs, "keytab", "keytab file", &a.Keytab)
	stringAlias(fs, "pkinit-cert", "PKINIT certificate file", &a.PKINITCert)
	stringAlias(fs, "pkinit-key", "PKINIT private key file (sensitive)", &a.PKINITKey)
	stringAlias(fs, "pkinit-kdc-cert", "pin the KDC PKINIT signing certificate", &a.PKINITKDCCert)
	fs.Var(&a.PKINITCAs, "pkinit-ca", "trusted CA certificate for PKINIT KDC verification (repeatable)")
	boolAlias(fs, "insecure-pkinit", "skip PKINIT KDC signature verification (explicit, unsafe)", &a.PKINITInsecure)
	fs.Var(&a.RealmKDCs, "realm-kdc", "map cross-realm KDC as REALM=HOST (repeatable)")
	stringAlias(fs, "dc", "domain controller host override", &a.DC)
	stringAlias(fs, "spn", "service principal name override", &a.SPN)

	boolAlias(fs, "ldaps", "use LDAPS", &a.LDAPS)
	boolAlias(fs, "starttls", "use StartTLS", &a.StartTLS)
	boolAlias(fs, "insecure", "skip TLS certificate verification (explicit, unsafe)", &a.Insecure)
}
