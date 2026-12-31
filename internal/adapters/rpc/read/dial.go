package read

import (
	"fmt"
	"strings"

	adkerb "github.com/Ganron007/AD-IOE/internal/adapters/kerberos/auth"
	smbclient "github.com/TheManticoreProject/Manticore/network/smb/client"
	"github.com/TheManticoreProject/Manticore/windows/credentials"
)

// HostOpsOptions configures an authenticated SMB/RPC read operation.
type HostOpsOptions struct {
	Host     string
	Port     int
	Domain   string
	User     string
	Password string
	Hashes   string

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

func SMBIPCDial(opts HostOpsOptions) (*smbclient.Client, error) {
	if strings.TrimSpace(opts.Host) == "" {
		return nil, fmt.Errorf("rpc: host is required")
	}
	port := opts.Port
	if port == 0 {
		port = 445
	}
	c, err := smbclient.Dial(opts.Host, port, smbclient.Options{})
	if err != nil {
		return nil, fmt.Errorf("rpc: smb dial: %w", err)
	}
	if opts.Kerberos {
		realm := strings.ToUpper(strings.TrimSpace(opts.Realm))
		if realm == "" {
			realm = strings.ToUpper(strings.TrimSpace(opts.Domain))
		}
		kdc := strings.TrimSpace(opts.KDC)
		if kdc == "" {
			if strings.TrimSpace(opts.ServerName) != "" {
				kdc = strings.TrimSpace(opts.ServerName)
			} else {
				kdc = opts.Host
			}
		}
		kc, kerr := adkerb.BuildClient(adkerb.ClientOptions{
			Username: opts.User, Realm: realm, KDC: kdc,
			Password: opts.Password, NTHashHex: opts.Hashes, AESKeyHex: opts.AESKey,
			KeytabPath: opts.Keytab, CCachePath: opts.CCache, KirbiPath: opts.Kirbi,
			RealmKDCs:   opts.RealmKDCs,
			KDCResolver: adkerb.PinnedKDCResolver(realm, kdc, opts.RealmKDCs),
		})
		if kerr != nil {
			_ = c.Disconnect()
			return nil, fmt.Errorf("rpc: kerberos: %w", kerr)
		}
		spn := strings.TrimSpace(opts.SPN)
		if spn == "" && strings.TrimSpace(opts.ServerName) != "" {
			spn = "cifs/" + strings.TrimSpace(opts.ServerName)
		}
		if err := c.LoginKerberosWithClient(kc, spn); err != nil {
			_ = c.Disconnect()
			return nil, fmt.Errorf("rpc: smb kerberos login: %w", err)
		}
	} else {
		creds, err := credentials.NewCredentials(opts.Domain, opts.User, opts.Password, opts.Hashes)
		if err != nil {
			_ = c.Disconnect()
			return nil, fmt.Errorf("rpc: credentials: %w", err)
		}
		if err := c.Login(creds); err != nil {
			_ = c.Disconnect()
			return nil, fmt.Errorf("rpc: smb login: %w", err)
		}
	}
	if err := c.TreeConnect("IPC$"); err != nil {
		_ = c.Disconnect()
		return nil, fmt.Errorf("rpc: smb IPC$: %w", err)
	}
	return c, nil
}
