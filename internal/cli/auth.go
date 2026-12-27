package cli

import "flag"

// AuthFlags holds the standard authentication flags shared by network-facing
// ADIOE tools. Tools register them with Register; credentials are never logged
// and must be redacted with RedactArgs when building audit records.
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

	DC  string
	SPN string

	LDAPS    bool
	StartTLS bool
	Insecure bool
}

// Register adds the standard auth flags and short aliases to fs.
func (a *AuthFlags) Register(fs *flag.FlagSet) {
	stringAlias(fs, "u", "username", &a.User)
	stringAlias(fs, "user", "username", &a.User)
	stringAlias(fs, "p", "password (sensitive)", &a.Password)
	stringAlias(fs, "password", "password (sensitive)", &a.Password)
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
	stringAlias(fs, "dc", "domain controller host override", &a.DC)
	stringAlias(fs, "spn", "service principal name override", &a.SPN)

	boolAlias(fs, "ldaps", "use LDAPS", &a.LDAPS)
	boolAlias(fs, "starttls", "use StartTLS", &a.StartTLS)
	boolAlias(fs, "insecure", "skip TLS certificate verification (explicit, unsafe)", &a.Insecure)
}
