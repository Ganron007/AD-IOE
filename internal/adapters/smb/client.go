package smb

import (
	"fmt"
	"time"

	smbclient "github.com/TheManticoreProject/Manticore/network/smb/client"
	"github.com/TheManticoreProject/Manticore/windows/credentials"
)

// Credentials is the auth input shared by SMB write helpers.
type Credentials struct {
	Domain   string
	User     string
	Password string
	Hashes   string
}

func (c Credentials) build() (*credentials.Credentials, error) {
	creds, err := credentials.NewCredentials(c.Domain, c.User, c.Password, c.Hashes)
	if err != nil {
		return nil, fmt.Errorf("smb: credentials: %w", err)
	}
	return creds, nil
}

func dialAuthed(host string, port int, creds Credentials, timeout time.Duration) (*smbclient.Client, error) {
	if port == 0 {
		port = 445
	}
	c, err := smbclient.Dial(host, port, smbclient.Options{DialTimeout: timeout})
	if err != nil {
		return nil, fmt.Errorf("smb: %w", err)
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
