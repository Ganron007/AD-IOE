package rpc

import (
	"fmt"

	ms_samr "github.com/TheManticoreProject/Manticore/network/dcerpc/ms-protocols/ms-samr"
)

// LocalAliasMembers enumerates the members of a Builtin-domain alias (RID 544
// is Administrators) on a remote host over SMB-authenticated SAMR.
func LocalAliasMembers(opts HostOpsOptions, aliasRID uint32) ([]string, error) {
	c, err := smbIPCDial(opts)
	if err != nil {
		return nil, err
	}
	defer c.TreeDisconnect()
	defer c.Disconnect()
	sam := ms_samr.New(c)
	if err := sam.Connect(); err != nil {
		return nil, fmt.Errorf("rpc: connect samr: %w", err)
	}
	defer sam.Close()
	sids, err := sam.LocalAliasMembers(aliasRID)
	if err != nil {
		return nil, fmt.Errorf("rpc: enumerate alias %d: %w", aliasRID, err)
	}
	return sids, nil
}
