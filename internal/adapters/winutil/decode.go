package winutil

import (
	"fmt"

	"github.com/TheManticoreProject/Manticore/windows/guid"
	"github.com/TheManticoreProject/Manticore/windows/kerberos/serviceprincipalname"
)

// SPNInfo is the ADIOE-owned decoded view of a Kerberos SPN.
type SPNInfo struct {
	ServiceClass string `json:"service_class"`
	Hostname     string `json:"hostname"`
	Port         uint16 `json:"port,omitempty"`
	HasPort      bool   `json:"has_port"`
	InstanceName string `json:"instance_name,omitempty"`
	ServiceName  string `json:"service_name,omitempty"`
}

// DecodeSPN parses a Kerberos service principal name.
func DecodeSPN(value string) (SPNInfo, error) {
	spn, err := serviceprincipalname.FromString(value)
	if err != nil {
		return SPNInfo{}, err
	}
	return SPNInfo{ServiceClass: spn.ServiceClass, Hostname: spn.Hostname, Port: spn.Port, HasPort: spn.HasPort, InstanceName: spn.InstanceName, ServiceName: spn.ServiceName}, nil
}

// GUIDInfo is a canonical GUID representation.
type GUIDInfo struct {
	Value string `json:"value"`
}

// DecodeGUID validates and canonicalizes a GUID in any format accepted by
// Manticore's GUID parser.
func DecodeGUID(value string) (GUIDInfo, error) {
	g, err := guid.FromString(value)
	if err != nil {
		return GUIDInfo{}, fmt.Errorf("invalid GUID: %w", err)
	}
	return GUIDInfo{Value: g.ToFormatD()}, nil
}
