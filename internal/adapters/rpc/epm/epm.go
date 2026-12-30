// Package epm resolves DCE/RPC abstract syntaxes through the endpoint mapper.
// It is adapter-local so callers can revalidate the selected dynamic port before
// opening the target-side connection.
package epm

import (
	"fmt"
	"time"

	eptiface "github.com/TheManticoreProject/Manticore/network/dcerpc/interfaces/e1af8308-5d1f-11c9-91a4-08002b14a0fa/3.0"
	eptfunctions "github.com/TheManticoreProject/Manticore/network/dcerpc/interfaces/e1af8308-5d1f-11c9-91a4-08002b14a0fa/3.0/functions"
	dcerpcclient "github.com/TheManticoreProject/Manticore/network/dcerpc/v5/client"
	"github.com/TheManticoreProject/Manticore/network/dcerpc/v5/transport/tcp"
	"github.com/TheManticoreProject/Manticore/windows/guid"
)

// EndpointMapperPort is the standard DCE/RPC endpoint-mapper TCP port.
const EndpointMapperPort = 135

// ResolveTCP returns the first TCP endpoint registered for uuid/version. A zero
// mapperPort selects EndpointMapperPort; a non-positive timeout selects 10s.
func ResolveTCP(host string, mapperPort int, uuid string, major, minor uint16, timeout time.Duration) (int, error) {
	if host == "" {
		return 0, fmt.Errorf("epm: host is required")
	}
	if mapperPort == 0 {
		mapperPort = EndpointMapperPort
	}
	if mapperPort < 1 || mapperPort > 65535 {
		return 0, fmt.Errorf("epm: invalid mapper port %d", mapperPort)
	}
	if timeout <= 0 {
		timeout = 10 * time.Second
	}
	g, err := guid.FromFormatD(uuid)
	if err != nil {
		return 0, fmt.Errorf("epm: invalid interface UUID: %w", err)
	}
	tr := tcp.New(host, mapperPort)
	tr.SetTimeout(timeout)
	rpc := dcerpcclient.NewClient(tr)
	defer rpc.Close()
	if err := rpc.Bind(eptiface.SyntaxID()); err != nil {
		return 0, fmt.Errorf("epm: bind endpoint mapper: %w", err)
	}
	entries, err := eptfunctions.Map(rpc, *g, major, minor)
	if err != nil {
		return 0, fmt.Errorf("epm: lookup interface: %w", err)
	}
	for _, entry := range entries {
		if entry.Port != 0 {
			return int(entry.Port), nil
		}
	}
	return 0, fmt.Errorf("epm: endpoint mapper returned no TCP endpoint")
}
