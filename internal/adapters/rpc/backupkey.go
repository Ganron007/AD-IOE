package rpc

import (
	"fmt"

	backupkey "github.com/TheManticoreProject/Manticore/network/dcerpc/interfaces/3dde7c30-165d-11d1-ab8f-00805f14db40/1.0"
	backupkeyfunctions "github.com/TheManticoreProject/Manticore/network/dcerpc/interfaces/3dde7c30-165d-11d1-ab8f-00805f14db40/1.0/functions"
	"github.com/TheManticoreProject/Manticore/network/dcerpc/ms-protocols/msproto"
)

// RetrieveBackupKey calls MS-BKRP BackuprKey with
// BACKUPKEY_RETRIEVE_BACKUP_KEY_GUID and returns the raw pDataOut blob. The
// material is secret and must be treated as such by callers. The preferred
// \protected_storage pipe is attempted first, then \ntsvcs.
func RetrieveBackupKey(opts HostOpsOptions) ([]byte, error) {
	c, err := smbIPCDial(opts)
	if err != nil {
		return nil, err
	}
	defer c.TreeDisconnect()
	defer c.Disconnect()

	var lastErr error
	for _, pipe := range []string{backupkey.PipeName, backupkey.PipeNameFallback} {
		binder := msproto.NewPipeBinder(c, pipe)
		rpcClient, done, bindErr := binder.Bind(backupkey.SyntaxID())
		if bindErr != nil {
			lastErr = bindErr
			continue
		}
		out, _, callErr := backupkeyfunctions.BackuprKey(rpcClient, backupkey.BackupKeyRetrieveBackupKeyGUID, nil, 0, 0)
		_ = done()
		if callErr != nil {
			lastErr = callErr
			continue
		}
		if len(out) == 0 {
			lastErr = fmt.Errorf("backupkey: server returned an empty blob")
			continue
		}
		return out, nil
	}
	return nil, fmt.Errorf("rpc: retrieve backup key: %w", lastErr)
}
