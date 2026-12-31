package smb

import (
	"fmt"
	"strings"
	"time"

	adkerb "github.com/Ganron007/AD-IOE/internal/adapters/kerberos/auth"
	smbclient "github.com/TheManticoreProject/Manticore/network/smb/client"
	"github.com/TheManticoreProject/Manticore/windows/credentials"
)

// Credentials is the auth input shared by SMB write helpers.
type Credentials struct {
	Domain   string
	User     string
	Password string
	Hashes   string

	// Kerberos selects SPNEGO Kerberos authentication instead of NTLM.
	Kerberos   bool
	KDC        string
	Realm      string
	CCache     string
	Kirbi      string
	Keytab     string
	AESKey     string
	SPN        string
	ServerName string
	RealmKDCs  map[string]string
}

func (c Credentials) build() (*credentials.Credentials, error) {
	creds, err := credentials.NewCredentials(c.Domain, c.User, c.Password, c.Hashes)
	if err != nil {
		return nil, fmt.Errorf("smb: credentials: %w", err)
	}
	return creds, nil
}

func (c Credentials) kerberosOptions(host string) adkerb.ClientOptions {
	realm := strings.ToUpper(strings.TrimSpace(c.Realm))
	if realm == "" {
		realm = strings.ToUpper(strings.TrimSpace(c.Domain))
	}
	kdc := strings.TrimSpace(c.KDC)
	if kdc == "" {
		if strings.TrimSpace(c.ServerName) != "" {
			kdc = strings.TrimSpace(c.ServerName)
		} else {
			kdc = host
		}
	}
	return adkerb.ClientOptions{
		Username: c.User, Realm: realm, KDC: kdc,
		Password: c.Password, NTHashHex: c.Hashes, AESKeyHex: c.AESKey,
		KeytabPath: c.Keytab, CCachePath: c.CCache, KirbiPath: c.Kirbi,
		RealmKDCs:   c.RealmKDCs,
		KDCResolver: adkerb.PinnedKDCResolver(realm, kdc, c.RealmKDCs),
	}
}

func dialAuthed(host string, port int, creds Credentials, timeout time.Duration) (*smbclient.Client, error) {
	if port == 0 {
		port = 445
	}
	c, err := smbclient.Dial(host, port, smbclient.Options{DialTimeout: timeout})
	if err != nil {
		return nil, fmt.Errorf("smb: %w", err)
	}
	if creds.Kerberos {
		kc, kerr := adkerb.BuildClient(creds.kerberosOptions(host))
		if kerr != nil {
			_ = c.Disconnect()
			return nil, fmt.Errorf("smb: kerberos: %w", kerr)
		}
		spn := strings.TrimSpace(creds.SPN)
		if spn == "" && strings.TrimSpace(creds.ServerName) != "" {
			spn = "cifs/" + strings.TrimSpace(creds.ServerName)
		}
		if err := c.LoginKerberosWithClient(kc, spn); err != nil {
			_ = c.Disconnect()
			return nil, fmt.Errorf("smb: kerberos login: %w", err)
		}
		return c, nil
	}
	cr, err := creds.build()
	if err != nil {
		_ = c.Disconnect()
		return nil, err
	}
	if err := c.Login(cr); err != nil {
		_ = c.Disconnect()
		return nil, fmt.Errorf("smb: login: %w", err)
	}
	return c, nil
}
