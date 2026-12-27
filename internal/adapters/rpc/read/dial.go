package read

import (
	"fmt"
	"strings"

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
}

func SMBIPCDial(opts HostOpsOptions) (*smbclient.Client, error) {
	if strings.TrimSpace(opts.Host) == "" {
		return nil, fmt.Errorf("rpc: host is required")
	}
	port := opts.Port
	if port == 0 {
		port = 445
	}
	creds, err := credentials.NewCredentials(opts.Domain, opts.User, opts.Password, opts.Hashes)
	if err != nil {
		return nil, fmt.Errorf("rpc: credentials: %w", err)
	}
	c, err := smbclient.Dial(opts.Host, port, smbclient.Options{})
	if err != nil {
		return nil, fmt.Errorf("rpc: smb dial: %w", err)
	}
	if err := c.Login(creds); err != nil {
		_ = c.Disconnect()
		return nil, fmt.Errorf("rpc: smb login: %w", err)
	}
	if err := c.TreeConnect("IPC$"); err != nil {
		_ = c.Disconnect()
		return nil, fmt.Errorf("rpc: smb IPC$: %w", err)
	}
	return c, nil
}
