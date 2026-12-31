// Package ldapcore contains the shared LDAP session setup used by both the
// read-only and mutating directory adapters. It stays under internal/adapters so
// the provider import boundary (D-012) and read/write package split (D-024)
// remain intact.
package ldapcore

import (
	"fmt"
	"strings"

	mldap "github.com/TheManticoreProject/Manticore/network/ldap"
	"github.com/TheManticoreProject/Manticore/windows/credentials"

	adkerb "github.com/Ganron007/AD-IOE/internal/adapters/kerberos/auth"
)

// ConnectOptions configures a live LDAP connection.
type ConnectOptions struct {
	Host string
	// DialHost optionally overrides the socket address while Host remains the
	// logical name used for Kerberos and NTLM SPN/target-name construction.
	DialHost           string
	Port               int
	Domain             string
	User               string
	Password           string
	Hashes             string // LM:NT
	UseLDAPS           bool
	UseKerberos        bool
	StartTLS           bool
	InsecureSkipVerify bool
	PageSize           uint32
	// Kerberos credential material and cross-realm KDC map propagated to the
	// caller-owned client handed to Manticore's SetKerberosClient hook.
	KDC       string
	Realm     string
	CCache    string
	Kirbi     string
	Keytab    string
	AESKey    string
	RealmKDCs map[string]string
}

func kerberosOptions(opts ConnectOptions, host string) adkerb.ClientOptions {
	realm := strings.ToUpper(strings.TrimSpace(opts.Realm))
	if realm == "" {
		realm = strings.ToUpper(strings.TrimSpace(opts.Domain))
	}
	kdc := strings.TrimSpace(opts.KDC)
	if kdc == "" {
		kdc = host
	}
	return adkerb.ClientOptions{
		Username: opts.User, Realm: realm, KDC: kdc,
		Password: opts.Password, NTHashHex: opts.Hashes, AESKeyHex: opts.AESKey,
		KeytabPath: opts.Keytab, CCachePath: opts.CCache, KirbiPath: opts.Kirbi,
		RealmKDCs:   opts.RealmKDCs,
		KDCResolver: adkerb.PinnedKDCResolver(realm, kdc, opts.RealmKDCs),
	}
}

type sessionConfigurer interface {
	SetKerberosSPNHostname(string)
	SetNTLMSealing()
	SetStartTLS(bool)
	SetTLSSkipVerify(bool)
	SetPageSize(uint32)
}

func configureSession(sess sessionConfigurer, opts ConnectOptions, host, dialHost string) {
	// Manticore uses kerberosSPNHostname() both for Kerberos SPNs and for the
	// NTLM TargetName in ntlm_sasl.go; apply the logical hostname whenever the
	// socket address is pinned, regardless of the selected auth mechanism.
	if opts.DialHost != "" && opts.DialHost != opts.Host {
		sess.SetKerberosSPNHostname(host)
	}
	if !opts.UseLDAPS && !opts.StartTLS && !opts.UseKerberos &&
		strings.TrimSpace(opts.User) != "" && (opts.Password != "" || opts.Hashes != "") {
		sess.SetNTLMSealing()
	}
	if opts.StartTLS {
		sess.SetStartTLS(true)
	}
	if opts.InsecureSkipVerify {
		sess.SetTLSSkipVerify(true)
	}
	if opts.PageSize > 0 {
		sess.SetPageSize(opts.PageSize)
	}
}

// Connect opens and binds an LDAP session. Plain-TCP NTLM binds with
// non-anonymous credentials enable Manticore's NTLM sealing; TLS and Kerberos
// modes retain their native transport/security defaults.
func Connect(opts ConnectOptions) (*mldap.Session, string, error) {
	host := strings.TrimSpace(opts.Host)
	if host == "" {
		return nil, "", fmt.Errorf("directory: host is required")
	}
	port := opts.Port
	if port == 0 {
		if opts.UseLDAPS {
			port = 636
		} else {
			port = 389
		}
	}
	creds, err := credentials.NewCredentials(opts.Domain, opts.User, opts.Password, opts.Hashes)
	if err != nil {
		return nil, "", fmt.Errorf("directory: credentials: %w", err)
	}
	dialHost := strings.TrimSpace(opts.DialHost)
	if dialHost == "" {
		dialHost = host
	}
	sess, err := mldap.NewSession(dialHost, port, creds, opts.UseLDAPS, opts.UseKerberos)
	if err != nil {
		return nil, "", fmt.Errorf("directory: create LDAP session: %w", err)
	}
	configureSession(sess, opts, host, dialHost)
	if opts.UseKerberos {
		kc, kerr := adkerb.BuildClient(kerberosOptions(opts, host))
		if kerr != nil {
			return nil, "", fmt.Errorf("directory: kerberos client: %w", kerr)
		}
		if err := sess.SetKerberosClient(kc); err != nil {
			return nil, "", fmt.Errorf("directory: configure kerberos client: %w", err)
		}
	}
	ok, err := sess.Connect()
	if err != nil {
		return nil, "", fmt.Errorf("directory: LDAP connect/bind: %w", err)
	}
	if !ok {
		return nil, "", fmt.Errorf("directory: LDAP bind rejected")
	}
	return sess, host, nil
}
