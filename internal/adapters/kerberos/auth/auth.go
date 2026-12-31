// Package auth contains the read-only Kerberos client authentication setup
// shared by ADIOE adapters: client construction, KDC/SPN pinning hooks,
// credential-source validation, KRB5CCNAME fallback, and PKINIT trust policy.
//
// It contains no ticket forging, roasting, S4U, or UnPAC operations.
package auth

import (
	"crypto/rsa"
	"crypto/x509"
	"encoding/pem"
	"fmt"
	"os"
	"strings"
	"time"

	mkerberos "github.com/TheManticoreProject/Manticore/network/kerberos/v5"
)

// ClientOptions configures a Kerberos client built from CLI auth material.
type ClientOptions struct {
	Username   string
	Realm      string
	KDC        string
	Password   string
	NTHashHex  string
	AESKeyHex  string
	KeytabPath string
	CCachePath string
	KirbiPath  string
	PreferRC4  bool
	// PKINIT enables certificate-based pre-authentication with the configured
	// certificate/key pair and KDC trust policy (same semantics as PKINITOptions).
	PKINITCertPath    string
	PKINITKeyPath     string
	PKINITKDCCertPath string
	PKINITAnchorPaths []string
	PKINITInsecure    bool
	// RealmKDCs maps cross-realm target realms to explicit KDC hosts.
	RealmKDCs map[string]string
	// KDCResolver, when set, resolves a realm to a KDC host during cross-realm
	// referral chasing (WithKDCResolver). Packs wire this to their pinned policy
	// resolver so unknown realms cannot trigger unpinned DNS SRV lookups.
	KDCResolver func(realm string) (string, error)
	// FAST enables Kerberos armoring. FASTArmorCCache optionally selects a
	// separate TGT as armor; otherwise the client's own credential material is
	// used to obtain the armor TGT first.
	FAST            bool
	FASTArmorCCache string
	// Postdate requests a postdated TGT starting at this time.
	Postdate time.Time
	// NoPAC requests service tickets without a PAC (GetTGS includePAC=false).
	NoPAC bool
}

// PKINITTrustOptions configures KDC signature verification for PKINIT.
// Secure callers must pin the KDC certificate or supply at least one trusted CA
// anchor. InsecureSkipKDCVerification is an explicit lab-only opt-out and
// cannot be combined with trust anchors.
type PKINITTrustOptions struct {
	KDCCertPath                 string
	KDCAnchorPaths              []string
	InsecureSkipKDCVerification bool
}

// BuildClient builds a configured Kerberos client. Manticore types remain
// inside the adapters layer; callers outside adapters must not use this.
func BuildClient(opts ClientOptions) (*mkerberos.KerberosClient, error) {
	return buildClient(opts)
}

// PinnedKDCResolver returns a WithKDCResolver callback limited to the pinned
// home KDC and explicit --realm-kdc mappings. Unknown realms return an error
// instead of falling back to unpinned DNS SRV discovery.
func PinnedKDCResolver(homeRealm, homeKDC string, realmKDCs map[string]string) func(realm string) (string, error) {
	normalized := make(map[string]string, len(realmKDCs))
	for realm, host := range realmKDCs {
		r := strings.ToUpper(strings.TrimSpace(realm))
		h := strings.TrimSpace(host)
		if r != "" && h != "" {
			normalized[r] = h
		}
	}
	homeRealm = strings.ToUpper(strings.TrimSpace(homeRealm))
	homeKDC = strings.TrimSpace(homeKDC)
	return func(realm string) (string, error) {
		r := strings.ToUpper(strings.TrimSpace(realm))
		if r == "" {
			return "", fmt.Errorf("kerberos: empty realm")
		}
		if host := normalized[r]; host != "" {
			return host, nil
		}
		if r == homeRealm && homeKDC != "" {
			return homeKDC, nil
		}
		return "", fmt.Errorf("kerberos: realm %q has no pinned KDC; supply --realm-kdc %s=<host>", r, r)
	}
}

func credentialSources(opts ClientOptions) ([]string, error) {
	var sources []string
	add := func(name, value string) {
		if strings.TrimSpace(value) != "" {
			sources = append(sources, name)
		}
	}
	add("keytab", opts.KeytabPath)
	add("password", opts.Password)
	add("NT hash", opts.NTHashHex)
	add("AES key", opts.AESKeyHex)
	add("ccache", opts.CCachePath)
	add("kirbi", opts.KirbiPath)
	hasCert := strings.TrimSpace(opts.PKINITCertPath) != ""
	hasKey := strings.TrimSpace(opts.PKINITKeyPath) != ""
	if hasCert != hasKey {
		return nil, fmt.Errorf("kerberos: PKINIT requires both a certificate and a private key")
	}
	if hasCert {
		sources = append(sources, "PKINIT certificate")
	}
	return sources, nil
}

func buildClient(opts ClientOptions) (*mkerberos.KerberosClient, error) {
	username := strings.TrimSpace(opts.Username)
	realm := strings.ToUpper(strings.TrimSpace(opts.Realm))
	kdc := strings.TrimSpace(opts.KDC)
	if kdc == "" {
		return nil, fmt.Errorf("kerberos: KDC is required")
	}
	sources, err := credentialSources(opts)
	if err != nil {
		return nil, err
	}
	if len(sources) > 1 {
		return nil, fmt.Errorf("kerberos: conflicting credential material supplied (%s); choose exactly one", strings.Join(sources, ", "))
	}
	ticketOnly := len(sources) == 1 && (sources[0] == "ccache" || sources[0] == "kirbi")
	envFallback := len(sources) == 0 && strings.TrimSpace(os.Getenv("KRB5CCNAME")) != ""
	if !ticketOnly && !envFallback && (username == "" || realm == "") {
		return nil, fmt.Errorf("kerberos: username, realm and KDC are required")
	}

	kc := mkerberos.NewClient(username, realm, kdc)
	configured := false
	switch {
	case len(sources) == 0 && envFallback:
		if err := kc.LoadTGTFromCCacheEnv(); err != nil {
			return nil, fmt.Errorf("kerberos: KRB5CCNAME ccache: %w", err)
		}
		configured = true
	case strings.TrimSpace(opts.KeytabPath) != "":
		if err := kc.WithKeytabFile(opts.KeytabPath); err != nil {
			return nil, fmt.Errorf("kerberos: keytab: %w", err)
		}
		configured = true
	case strings.TrimSpace(opts.Password) != "":
		kc.WithPassword(opts.Password)
		configured = true
	case strings.TrimSpace(opts.NTHashHex) != "":
		if err := kc.WithNTHash(opts.NTHashHex); err != nil {
			return nil, fmt.Errorf("kerberos: NT hash: %w", err)
		}
		configured = true
	case strings.TrimSpace(opts.AESKeyHex) != "":
		if err := kc.WithAESKey(opts.AESKeyHex); err != nil {
			return nil, fmt.Errorf("kerberos: AES key: %w", err)
		}
		configured = true
	case strings.TrimSpace(opts.CCachePath) != "":
		if err := kc.LoadTGTFromCCacheFile(opts.CCachePath); err != nil {
			return nil, fmt.Errorf("kerberos: ccache: %w", err)
		}
		configured = true
	case strings.TrimSpace(opts.KirbiPath) != "":
		if err := kc.LoadTGTFromKirbiFile(opts.KirbiPath); err != nil {
			return nil, fmt.Errorf("kerberos: kirbi: %w", err)
		}
		configured = true
	case strings.TrimSpace(opts.PKINITCertPath) != "" && strings.TrimSpace(opts.PKINITKeyPath) != "":
		certDER, key, cerr := LoadCertAndKey(opts.PKINITCertPath, opts.PKINITKeyPath)
		if cerr != nil {
			return nil, cerr
		}
		kc.WithPKINIT(key, certDER)
		if terr := ConfigurePKINITTrust(kc, PKINITTrustOptions{
			KDCCertPath: opts.PKINITKDCCertPath, KDCAnchorPaths: opts.PKINITAnchorPaths,
			InsecureSkipKDCVerification: opts.PKINITInsecure,
		}); terr != nil {
			return nil, terr
		}
		configured = true
	}
	if !configured {
		return nil, fmt.Errorf("kerberos: no credential material supplied (password, hash, AES key, keytab, ccache, kirbi, PKINIT or KRB5CCNAME)")
	}
	for r, host := range opts.RealmKDCs {
		rr := strings.ToUpper(strings.TrimSpace(r))
		hh := strings.TrimSpace(host)
		if rr == "" || hh == "" {
			return nil, fmt.Errorf("kerberos: invalid realm KDC mapping %q=%q", r, host)
		}
		kc.WithRealmKDC(rr, hh)
	}
	if opts.KDCResolver != nil {
		kc.WithKDCResolver(opts.KDCResolver)
	}
	if opts.PreferRC4 {
		kc.PreferRC4ServiceTicket()
	}
	if !opts.Postdate.IsZero() {
		kc.WithPostdate(opts.Postdate)
	}
	if opts.FAST {
		armorOpts := ClientOptions{
			Username: username, Realm: realm, KDC: kdc,
			Password: opts.Password, NTHashHex: opts.NTHashHex, AESKeyHex: opts.AESKeyHex,
			KeytabPath: opts.KeytabPath, CCachePath: opts.CCachePath, KirbiPath: opts.KirbiPath,
			PKINITCertPath: opts.PKINITCertPath, PKINITKeyPath: opts.PKINITKeyPath,
			PKINITKDCCertPath: opts.PKINITKDCCertPath, PKINITAnchorPaths: opts.PKINITAnchorPaths,
			PKINITInsecure: opts.PKINITInsecure, RealmKDCs: opts.RealmKDCs, KDCResolver: opts.KDCResolver,
		}
		if strings.TrimSpace(opts.FASTArmorCCache) != "" {
			armorOpts = ClientOptions{Username: username, Realm: realm, KDC: kdc, CCachePath: opts.FASTArmorCCache}
		}
		armor, err := buildClient(armorOpts)
		if err != nil {
			return nil, fmt.Errorf("kerberos: FAST armor client: %w", err)
		}
		if err := ensureTGT(armor); err != nil {
			return nil, fmt.Errorf("kerberos: FAST armor TGT: %w", err)
		}
		kc.WithFASTArmorFromClient(armor)
	}
	return kc, nil
}

func ensureTGT(kc *mkerberos.KerberosClient) error {
	if kc.HasTGT() {
		return nil
	}
	if err := kc.GetTGT(); err != nil {
		return fmt.Errorf("kerberos: get TGT: %w", err)
	}
	return nil
}

// LoadCertAndKey loads a PEM certificate and RSA private key (PKCS#1 or
// PKCS#8) for PKINIT authentication.
func LoadCertAndKey(certPath, keyPath string) ([]byte, *rsa.PrivateKey, error) {
	if strings.TrimSpace(certPath) == "" || strings.TrimSpace(keyPath) == "" {
		return nil, nil, fmt.Errorf("kerberos: certificate and key paths are required")
	}
	certPEM, err := os.ReadFile(certPath)
	if err != nil {
		return nil, nil, fmt.Errorf("kerberos: read certificate: %w", err)
	}
	block, _ := pem.Decode(certPEM)
	if block == nil {
		return nil, nil, fmt.Errorf("kerberos: certificate PEM decode failed")
	}
	cert, err := x509.ParseCertificate(block.Bytes)
	if err != nil {
		return nil, nil, fmt.Errorf("kerberos: parse certificate: %w", err)
	}
	keyPEM, err := os.ReadFile(keyPath)
	if err != nil {
		return nil, nil, fmt.Errorf("kerberos: read private key: %w", err)
	}
	kb, _ := pem.Decode(keyPEM)
	if kb == nil {
		return nil, nil, fmt.Errorf("kerberos: private key PEM decode failed")
	}
	var key *rsa.PrivateKey
	if k, err := x509.ParsePKCS1PrivateKey(kb.Bytes); err == nil {
		key = k
	} else if k2, err2 := x509.ParsePKCS8PrivateKey(kb.Bytes); err2 == nil {
		rk, ok := k2.(*rsa.PrivateKey)
		if !ok {
			return nil, nil, fmt.Errorf("kerberos: private key is not RSA")
		}
		key = rk
	} else {
		return nil, nil, fmt.Errorf("kerberos: parse private key: %w", err)
	}
	return cert.Raw, key, nil
}

// ConfigurePKINITTrust applies strict KDC signature verification policy to a
// PKINIT client: exactly one pinned KDC certificate or CA trust anchors, or an
// explicit lab-only insecure opt-out.
func ConfigurePKINITTrust(kc *mkerberos.KerberosClient, opts PKINITTrustOptions) error {
	if kc == nil {
		return fmt.Errorf("kerberos: PKINIT client is required")
	}
	if opts.InsecureSkipKDCVerification && (strings.TrimSpace(opts.KDCCertPath) != "" || len(opts.KDCAnchorPaths) > 0) {
		return fmt.Errorf("kerberos: --insecure-pkinit cannot be combined with PKINIT KDC trust anchors")
	}
	hasTrustAnchor := false
	if strings.TrimSpace(opts.KDCCertPath) != "" {
		certs, err := loadPEMCertificates(opts.KDCCertPath)
		if err != nil {
			return fmt.Errorf("kerberos: load PKINIT KDC certificate: %w", err)
		}
		if len(certs) != 1 {
			return fmt.Errorf("kerberos: PKINIT KDC certificate file must contain exactly one certificate")
		}
		kc.WithPKINITKDCCert(certs[0].Raw)
		hasTrustAnchor = true
	}
	for _, path := range opts.KDCAnchorPaths {
		certs, err := loadPEMCertificates(path)
		if err != nil {
			return fmt.Errorf("kerberos: load PKINIT CA certificate: %w", err)
		}
		kc.WithPKINITAnchors(certs...)
		hasTrustAnchor = true
	}
	if opts.InsecureSkipKDCVerification {
		kc.InsecureSkipPKINITKDCSignatureCheck()
		return nil
	}
	if !hasTrustAnchor {
		return fmt.Errorf("kerberos: PKINIT requires --pkinit-kdc-cert, --pkinit-ca, or explicit --insecure-pkinit")
	}
	return nil
}

func loadPEMCertificates(path string) ([]*x509.Certificate, error) {
	data, err := os.ReadFile(path)
	if err != nil {
		return nil, err
	}
	var certs []*x509.Certificate
	for len(data) > 0 {
		block, rest := pem.Decode(data)
		if block == nil {
			break
		}
		data = rest
		if block.Type != "CERTIFICATE" {
			continue
		}
		cert, err := x509.ParseCertificate(block.Bytes)
		if err != nil {
			return nil, err
		}
		certs = append(certs, cert)
	}
	if len(certs) == 0 {
		return nil, fmt.Errorf("no PEM certificates found")
	}
	return certs, nil
}
