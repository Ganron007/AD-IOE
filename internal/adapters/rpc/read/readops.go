package read

import (
	"encoding/base64"
	"encoding/binary"
	"encoding/json"
	"fmt"
	"strings"
	"time"

	winspool "github.com/TheManticoreProject/Manticore/network/dcerpc/interfaces/12345678-1234-abcd-ef00-0123456789ab/1.0"
	winspoolfunctions "github.com/TheManticoreProject/Manticore/network/dcerpc/interfaces/12345678-1234-abcd-ef00-0123456789ab/1.0/functions"
	lsarpc "github.com/TheManticoreProject/Manticore/network/dcerpc/interfaces/12345778-1234-abcd-ef00-0123456789ab/0.0"
	lsafunctions "github.com/TheManticoreProject/Manticore/network/dcerpc/interfaces/12345778-1234-abcd-ef00-0123456789ab/0.0/functions"
	svcctl "github.com/TheManticoreProject/Manticore/network/dcerpc/interfaces/367abb81-9844-35f1-ad32-98f038001003/2.0"
	svcfunctions "github.com/TheManticoreProject/Manticore/network/dcerpc/interfaces/367abb81-9844-35f1-ad32-98f038001003/2.0/functions"
	dfsiface "github.com/TheManticoreProject/Manticore/network/dcerpc/interfaces/4fc742e0-4a10-11cf-8273-00aa004ae673/3.0"
	dfsfunctions "github.com/TheManticoreProject/Manticore/network/dcerpc/interfaces/4fc742e0-4a10-11cf-8273-00aa004ae673/3.0/functions"
	dnsiface "github.com/TheManticoreProject/Manticore/network/dcerpc/interfaces/50abc2a4-574d-40b3-9d66-ee4fd5fba076/5.0"
	dnsfunctions "github.com/TheManticoreProject/Manticore/network/dcerpc/interfaces/50abc2a4-574d-40b3-9d66-ee4fd5fba076/5.0/functions"
	dhcpiface "github.com/TheManticoreProject/Manticore/network/dcerpc/interfaces/5b821720-f63b-11d0-aad2-00c04fc324db/1.0"
	dhcpfunctions "github.com/TheManticoreProject/Manticore/network/dcerpc/interfaces/5b821720-f63b-11d0-aad2-00c04fc324db/1.0/functions"
	schrpc "github.com/TheManticoreProject/Manticore/network/dcerpc/interfaces/86d35949-83c9-4044-b424-db363231fd0c/1.0"
	schfunctions "github.com/TheManticoreProject/Manticore/network/dcerpc/interfaces/86d35949-83c9-4044-b424-db363231fd0c/1.0/functions"
	termsrv "github.com/TheManticoreProject/Manticore/network/dcerpc/interfaces/88143fd0-c28d-4b2b-8fef-8d882f6a9390/1.0"
	termsrvfunctions "github.com/TheManticoreProject/Manticore/network/dcerpc/interfaces/88143fd0-c28d-4b2b-8fef-8d882f6a9390/1.0/functions"
	vssiface "github.com/TheManticoreProject/Manticore/network/dcerpc/interfaces/a8e0653c-2744-4389-a61d-7373df8b2292/1.0"
	vssfunctions "github.com/TheManticoreProject/Manticore/network/dcerpc/interfaces/a8e0653c-2744-4389-a61d-7373df8b2292/1.0/functions"
	"github.com/TheManticoreProject/Manticore/network/dcerpc/interfaces/catalog"
	eptiface "github.com/TheManticoreProject/Manticore/network/dcerpc/interfaces/e1af8308-5d1f-11c9-91a4-08002b14a0fa/3.0"
	eptfunctions "github.com/TheManticoreProject/Manticore/network/dcerpc/interfaces/e1af8308-5d1f-11c9-91a4-08002b14a0fa/3.0/functions"
	even6 "github.com/TheManticoreProject/Manticore/network/dcerpc/interfaces/f6beaff7-1e19-4fbb-9f8f-b89e2018337c/1.0"
	even6functions "github.com/TheManticoreProject/Manticore/network/dcerpc/interfaces/f6beaff7-1e19-4fbb-9f8f-b89e2018337c/1.0/functions"
	ms_rrp "github.com/TheManticoreProject/Manticore/network/dcerpc/ms-protocols/ms-rrp"
	mssrvs "github.com/TheManticoreProject/Manticore/network/dcerpc/ms-protocols/ms-srvs"
	"github.com/TheManticoreProject/Manticore/network/dcerpc/ms-protocols/msproto"
	"github.com/TheManticoreProject/Manticore/network/dcerpc/ndr"
	"github.com/TheManticoreProject/Manticore/network/dcerpc/syntax"
	dcerpcclient "github.com/TheManticoreProject/Manticore/network/dcerpc/v5/client"
	"github.com/TheManticoreProject/Manticore/network/dcerpc/v5/transport/tcp"
	"github.com/TheManticoreProject/Manticore/windows/guid"
	msdtyp "github.com/TheManticoreProject/Manticore/windows/ms-dtyp"
	mseven6 "github.com/TheManticoreProject/Manticore/windows/protocols/ms-even6"
	mslsat "github.com/TheManticoreProject/Manticore/windows/protocols/ms-lsat"
	msscmr "github.com/TheManticoreProject/Manticore/windows/protocols/ms-scmr"
)

// EndpointInfo is one endpoint-mapper registration annotated with catalog
// metadata when the interface is known.
type EndpointInfo struct {
	UUID       string `json:"uuid"`
	Major      uint16 `json:"major_version"`
	Minor      uint16 `json:"minor_version"`
	Name       string `json:"name,omitempty"`
	Title      string `json:"title,omitempty"`
	Protocol   string `json:"protocol,omitempty"`
	Executable string `json:"executable,omitempty"`
	Binding    string `json:"binding"`
	Annotation string `json:"annotation,omitempty"`
}

// RPCDump enumerates the target's endpoint mapper (TCP/135 by default).
func RPCDump(host string, port int, timeout time.Duration) ([]EndpointInfo, error) {
	if port == 0 {
		port = 135
	}
	if timeout == 0 {
		timeout = 10 * time.Second
	}
	tr := tcp.New(host, port)
	tr.SetTimeout(timeout)
	rpc := dcerpcclient.NewClient(tr)
	defer rpc.Close()
	if err := rpc.Bind(eptiface.SyntaxID()); err != nil {
		return nil, fmt.Errorf("rpc: bind endpoint mapper: %w", err)
	}
	entries, err := eptfunctions.Lookup(rpc)
	if err != nil {
		return nil, fmt.Errorf("rpc: endpoint lookup: %w", err)
	}
	out := make([]EndpointInfo, 0, len(entries))
	for _, entry := range entries {
		tower, err := entry.DecodeTower()
		if err != nil {
			continue
		}
		binding, _ := tower.Binding()
		info := EndpointInfo{Binding: binding.String(), Annotation: string(entry.Annotation)}
		if len(tower.Floors) > 0 {
			lhs, rhs := tower.Floors[0].LHS, tower.Floors[0].RHS
			if len(lhs) >= 19 && lhs[0] == 0x0d {
				var g guid.GUID
				g.FromRawBytes(lhs[1:17])
				info.UUID = strings.ToLower(g.ToFormatD())
				info.Major = binary.LittleEndian.Uint16(lhs[17:19])
				if len(rhs) >= 2 {
					info.Minor = binary.LittleEndian.Uint16(rhs[:2])
				}
				if meta, ok := catalog.Lookup(g, info.Major, info.Minor); ok {
					info.Name, info.Title, info.Protocol, info.Executable = meta.Name, meta.Title, meta.Protocol, meta.Executable
				}
			}
		}
		out = append(out, info)
	}
	return out, nil
}

// CatalogInterface is the ADIOE-owned view of one well-known RPC interface.
type CatalogInterface struct {
	UUID       string   `json:"uuid"`
	Major      uint16   `json:"major_version"`
	Minor      uint16   `json:"minor_version"`
	Name       string   `json:"name"`
	Title      string   `json:"title,omitempty"`
	Protocol   string   `json:"protocol,omitempty"`
	Executable string   `json:"executable,omitempty"`
	Service    string   `json:"service,omitempty"`
	Pipes      []string `json:"pipes,omitempty"`
}

// CatalogInterfaces returns offline interface catalog entries, optionally
// filtered by a case-insensitive substring.
func CatalogInterfaces(query string) []CatalogInterface {
	query = strings.TrimSpace(query)
	var entries []catalog.Interface
	if query == "" {
		entries = catalog.All()
	} else {
		entries = catalog.Search(query)
	}
	out := make([]CatalogInterface, 0, len(entries))
	for _, e := range entries {
		out = append(out, CatalogInterface{
			UUID: strings.ToLower(e.UUID.ToFormatD()), Major: e.Version.Major, Minor: e.Version.Minor,
			Name: e.Name, Title: e.Title, Protocol: e.Protocol, Executable: e.Executable,
			Service: e.Service, Pipes: append([]string(nil), e.Pipes...),
		})
	}
	return out
}

// ServerInfoView is the ADIOE-owned view of NetrServerGetInfo(101).
type ServerInfoView struct {
	PlatformID   uint32 `json:"platform_id"`
	Name         string `json:"name"`
	VersionMajor uint32 `json:"version_major"`
	VersionMinor uint32 `json:"version_minor"`
	Type         uint32 `json:"type"`
	Comment      string `json:"comment"`
}

func ServerInfo(opts HostOpsOptions) (ServerInfoView, error) {
	var out ServerInfoView
	c, err := SMBIPCDial(opts)
	if err != nil {
		return out, err
	}
	defer c.TreeDisconnect()
	defer c.Disconnect()
	info, err := mssrvs.New(c).GetServerInfo()
	if err != nil {
		return out, fmt.Errorf("rpc: server info: %w", err)
	}
	return ServerInfoView{PlatformID: info.PlatformID, Name: info.Name, VersionMajor: info.VersionMajor, VersionMinor: info.VersionMinor, Type: info.Type, Comment: info.Comment}, nil
}

// SessionView is one active session returned by srvsvc.
type SessionView struct {
	ClientName string `json:"client_name"`
	UserName   string `json:"user_name"`
	ActiveSecs uint32 `json:"active_seconds"`
	IdleSecs   uint32 `json:"idle_seconds"`
}

func Sessions(opts HostOpsOptions) ([]SessionView, error) {
	c, err := SMBIPCDial(opts)
	if err != nil {
		return nil, err
	}
	defer c.TreeDisconnect()
	defer c.Disconnect()
	sessions, err := mssrvs.New(c).ListSessions()
	if err != nil {
		return nil, fmt.Errorf("rpc: sessions: %w", err)
	}
	out := make([]SessionView, 0, len(sessions))
	for _, s := range sessions {
		out = append(out, SessionView{ClientName: s.ClientName, UserName: s.UserName, ActiveSecs: s.ActiveSecs, IdleSecs: s.IdleSecs})
	}
	return out, nil
}

// RegistryValueView is a decoded remote registry value.
type RegistryValueView struct {
	Path       string `json:"path"`
	Name       string `json:"name"`
	Type       uint32 `json:"type"`
	String     string `json:"string,omitempty"`
	DWORD      uint32 `json:"dword,omitempty"`
	DataBase64 string `json:"data_base64,omitempty"`
}

func RegistryGet(opts HostOpsOptions, path, name string) (RegistryValueView, error) {
	c, err := SMBIPCDial(opts)
	if err != nil {
		return RegistryValueView{}, err
	}
	defer c.TreeDisconnect()
	defer c.Disconnect()
	reg := ms_rrp.New(c)
	if err := reg.Connect(); err != nil {
		return RegistryValueView{}, fmt.Errorf("rpc: connect winreg: %w", err)
	}
	defer reg.Close()
	value, err := reg.QueryValueByPath(path, name)
	if err != nil {
		return RegistryValueView{}, fmt.Errorf("rpc: query registry value: %w", err)
	}
	out := RegistryValueView{Path: path, Name: name, Type: value.Type, String: value.String(), DataBase64: base64.StdEncoding.EncodeToString(value.Data)}
	if v, ok := value.Uint32(); ok {
		out.DWORD = v
	}
	return out, nil
}

func RegistryEnum(opts HostOpsOptions, path string) (map[string]any, error) {
	c, err := SMBIPCDial(opts)
	if err != nil {
		return nil, err
	}
	defer c.TreeDisconnect()
	defer c.Disconnect()
	reg := ms_rrp.New(c)
	if err := reg.Connect(); err != nil {
		return nil, fmt.Errorf("rpc: connect winreg: %w", err)
	}
	defer reg.Close()
	keys, err := reg.EnumKeysByPath(path)
	if err != nil {
		return nil, fmt.Errorf("rpc: enumerate registry keys: %w", err)
	}
	values, err := reg.EnumValuesByPath(path)
	if err != nil {
		return nil, fmt.Errorf("rpc: enumerate registry values: %w", err)
	}
	return map[string]any{"path": path, "keys": keys, "values": toGeneric(values)}, nil
}

// TaskView is one scheduled task returned by schrpc.
type TaskView struct {
	Path           string `json:"path"`
	Name           string `json:"name"`
	XML            string `json:"xml,omitempty"`
	Enabled        uint32 `json:"enabled,omitempty"`
	State          uint32 `json:"state,omitempty"`
	LastRuntime    string `json:"last_runtime,omitempty"`
	LastReturnCode uint32 `json:"last_return_code,omitempty"`
}

func Tasks(opts HostOpsOptions, root string, limit int) ([]TaskView, error) {
	if root == "" {
		root = `\`
	}
	if limit <= 0 || limit > 256 {
		limit = 100
	}
	var out []TaskView
	err := withPipe(opts, schrpc.PipeName, schrpc.SyntaxID(), func(rpc ndr.Invoker) error {
		_, _, names, err := schfunctions.SchRpcEnumTasks(rpc, ndr.WSTR(root), 0, 0, uint32(limit))
		if err != nil {
			return err
		}
		for _, name := range names {
			if name == nil {
				continue
			}
			path := strings.TrimRight(root, `\`) + `\` + string(*name)
			view := TaskView{Path: path, Name: string(*name)}
			if xml, err := schfunctions.SchRpcRetrieveTask(rpc, ndr.WSTR(path), "", 0); err == nil && xml != nil {
				view.XML = string(*xml)
			}
			if enabled, state, err := schfunctions.SchRpcGetTaskInfo(rpc, ndr.WSTR(path), 0); err == nil {
				view.Enabled, view.State = uint32(enabled), uint32(state)
			}
			if last, code, err := schfunctions.SchRpcGetLastRunInfo(rpc, ndr.WSTR(path)); err == nil {
				view.LastRuntime = formatSystemTime(last)
				view.LastReturnCode = uint32(code)
			}
			out = append(out, view)
		}
		return nil
	})
	if err != nil {
		return nil, fmt.Errorf("rpc: tasks: %w", err)
	}
	return out, nil
}

// EventChannels lists Windows event channels via MS-EVEN6.
func EventChannels(opts HostOpsOptions) ([]string, error) {
	var channels []string
	err := withPipe(opts, even6.PipeName, even6.SyntaxID(), func(rpc ndr.Invoker) error {
		_, paths, err := even6functions.EvtRpcGetChannelList(rpc, 0)
		if err != nil {
			return err
		}
		for _, p := range paths {
			if p != nil {
				channels = append(channels, string(*p))
			}
		}
		return nil
	})
	if err != nil {
		return nil, fmt.Errorf("rpc: event channels: %w", err)
	}
	return channels, nil
}

// EventQueryResult is a raw MS-EVEN6 query result. Record bytes are the native
// binary event-rendering buffer returned by the server.
type EventQueryResult struct {
	Channel      string   `json:"channel"`
	Query        string   `json:"query,omitempty"`
	RecordCount  uint32   `json:"record_count"`
	DataIndices  []uint32 `json:"data_indices"`
	DataSizes    []uint32 `json:"data_sizes"`
	ResultSize   uint32   `json:"result_size"`
	ResultBase64 string   `json:"result_base64"`
}

func EventQuery(opts HostOpsOptions, channel, query string, limit uint32) (EventQueryResult, error) {
	if limit == 0 || limit > 1000 {
		limit = 100
	}
	var out EventQueryResult
	err := withPipe(opts, even6.PipeName, even6.SyntaxID(), func(rpc ndr.Invoker) error {
		ch, q := ndr.WSTR(channel), ndr.WSTR(query)
		handle, _, _, _, _, err := even6functions.EvtRpcRegisterLogQuery(rpc, &ch, q, 0)
		if err != nil {
			return err
		}
		defer even6functions.EvtRpcClose(rpc, mseven6.CONTEXT_HANDLE(handle))
		count, indices, sizes, size, buf, err := even6functions.EvtRpcQueryNext(rpc, handle, limit, 0, 0)
		if err != nil {
			return err
		}
		out = EventQueryResult{Channel: channel, Query: query, RecordCount: uint32(count), DataIndices: toUint32s(indices), DataSizes: toUint32s(sizes), ResultSize: uint32(size), ResultBase64: base64.StdEncoding.EncodeToString(buf)}
		return nil
	})
	if err != nil {
		return EventQueryResult{}, fmt.Errorf("rpc: event query: %w", err)
	}
	return out, nil
}

// LSAInfo returns policy, trusted-domain, privilege and account-rights views.
type LSAInfo struct {
	Policy         any `json:"policy"`
	TrustedDomains any `json:"trusted_domains,omitempty"`
	Privileges     any `json:"privileges,omitempty"`
	AccountRights  any `json:"account_rights,omitempty"`
}

func LSA(opts HostOpsOptions, sid string) (LSAInfo, error) {
	var out LSAInfo
	err := withPipe(opts, lsarpc.PipeName, lsarpc.SyntaxID(), func(rpc ndr.Invoker) error {
		handle, err := lsafunctions.LsarOpenPolicy(rpc, 0x1)
		if err != nil {
			return err
		}
		defer lsafunctions.LsarClose(rpc, handle)
		policy, err := lsafunctions.LsarQueryInformationPolicy(rpc, handle, 14) // PolicyLocalAccountDomainInformation
		if err == nil {
			out.Policy = toGeneric(policy)
		}
		_, domains, err := lsafunctions.LsarEnumerateTrustedDomains(rpc, handle, 0, 0xffffffff)
		if err == nil {
			out.TrustedDomains = toGeneric(domains)
		}
		_, privileges, err := lsafunctions.LsarEnumeratePrivileges(rpc, handle, 0, 0xffffffff)
		if err == nil {
			out.Privileges = toGeneric(privileges)
		}
		if strings.TrimSpace(sid) != "" {
			parsed, err := msdtyp.ParseSID(sid)
			if err != nil {
				return err
			}
			rights, err := lsafunctions.LsarEnumerateAccountRights(rpc, handle, &parsed)
			if err == nil {
				out.AccountRights = toGeneric(rights)
			}
		}
		return nil
	})
	if err != nil {
		return LSAInfo{}, fmt.Errorf("rpc: lsa: %w", err)
	}
	return out, nil
}

// LSALookup resolves an account name or SID through LSA.
func LSALookup(opts HostOpsOptions, value string) (any, error) {
	var out any
	err := withPipe(opts, lsarpc.PipeName, lsarpc.SyntaxID(), func(rpc ndr.Invoker) error {
		handle, err := lsafunctions.LsarOpenPolicy(rpc, 0x1)
		if err != nil {
			return err
		}
		defer lsafunctions.LsarClose(rpc, handle)
		if strings.HasPrefix(strings.ToUpper(strings.TrimSpace(value)), "S-") {
			sid, err := msdtyp.ParseSID(strings.TrimSpace(value))
			if err != nil {
				return err
			}
			buf := mslsat.LSAPR_SID_ENUM_BUFFER{Entries: 1, SidInfo: []mslsat.LSAPR_SID_INFORMATION{{Sid: &sid}}}
			domains, names, _, err := lsafunctions.LsarLookupSids(rpc, handle, buf, 0)
			if err != nil {
				return err
			}
			out = toGeneric(map[string]any{"domains": domains, "names": names})
			return nil
		}
		names := []msdtyp.RPC_UNICODE_STRING{msdtyp.NewUnicodeString(value + "\x00")}
		domains, sids, _, err := lsafunctions.LsarLookupNames(rpc, handle, names, 0)
		if err != nil {
			return err
		}
		out = toGeneric(map[string]any{"domains": domains, "sids": sids})
		return nil
	})
	if err != nil {
		return nil, fmt.Errorf("rpc: lsa lookup: %w", err)
	}
	return out, nil
}

// ServiceView is one service returned by svcctl.
type ServiceView struct {
	Name        string `json:"name"`
	DisplayName string `json:"display_name"`
	Type        uint32 `json:"type"`
	State       uint32 `json:"state"`
	Win32Exit   uint32 `json:"win32_exit_code"`
}

type serviceEnumBuffer struct {
	Count   uint32
	Entries []msscmr.ENUM_SERVICE_STATUSW `ndr:"ref,size_is=Count"`
}

func Services(opts HostOpsOptions) ([]ServiceView, error) {
	var out []ServiceView
	err := withPipe(opts, svcctl.PipeName, svcctl.SyntaxID(), func(rpc ndr.Invoker) error {
		handle, err := svcfunctions.ROpenSCManagerW(rpc, nil, nil, 0x4)
		if err != nil {
			return err
		}
		defer svcfunctions.RCloseServiceHandle(rpc, handle)
		buf, _, returned, _, err := svcfunctions.REnumServicesStatusW(rpc, handle, 0x300, 0x3, 0x40000, nil)
		if err != nil {
			return err
		}
		wrapper := serviceEnumBuffer{Count: uint32(returned)}
		wire := make([]byte, 4+len(buf))
		binary.LittleEndian.PutUint32(wire, wrapper.Count)
		copy(wire[4:], buf)
		if err := ndr.Unmarshal(wire, &wrapper); err != nil {
			return fmt.Errorf("decode service enumeration: %w", err)
		}
		for _, entry := range wrapper.Entries {
			name, display := "", ""
			if entry.LpServiceName != nil {
				name = string(*entry.LpServiceName)
			}
			if entry.LpDisplayName != nil {
				display = string(*entry.LpDisplayName)
			}
			out = append(out, ServiceView{Name: name, DisplayName: display, Type: uint32(entry.ServiceStatus.DwServiceType), State: uint32(entry.ServiceStatus.DwCurrentState), Win32Exit: uint32(entry.ServiceStatus.DwWin32ExitCode)})
		}
		return nil
	})
	if err != nil {
		return nil, fmt.Errorf("rpc: services: %w", err)
	}
	return out, nil
}

// ServiceConfigView is the ADIOE-owned view of RQueryServiceConfigW.
type ServiceConfigView struct {
	Name           string `json:"name"`
	Type           uint32 `json:"type"`
	StartType      uint32 `json:"start_type"`
	ErrorControl   uint32 `json:"error_control"`
	BinaryPathName string `json:"binary_path_name"`
	LoadOrderGroup string `json:"load_order_group,omitempty"`
	Dependencies   string `json:"dependencies,omitempty"`
	ServiceStart   string `json:"service_start_name,omitempty"`
	DisplayName    string `json:"display_name,omitempty"`
	State          uint32 `json:"state,omitempty"`
}

func ServiceConfig(opts HostOpsOptions, name string) (ServiceConfigView, error) {
	var out ServiceConfigView
	err := withPipe(opts, svcctl.PipeName, svcctl.SyntaxID(), func(rpc ndr.Invoker) error {
		manager, err := svcfunctions.ROpenSCManagerW(rpc, nil, nil, 0x1)
		if err != nil {
			return err
		}
		defer svcfunctions.RCloseServiceHandle(rpc, manager)
		service, err := svcfunctions.ROpenServiceW(rpc, manager, ndr.WSTR(name), 0x5)
		if err != nil {
			return err
		}
		defer svcfunctions.RCloseServiceHandle(rpc, service)
		cfg, _, err := svcfunctions.RQueryServiceConfigW(rpc, service, 0x4000)
		if err != nil {
			return err
		}
		out = ServiceConfigView{Name: name, Type: uint32(cfg.DwServiceType), StartType: uint32(cfg.DwStartType), ErrorControl: uint32(cfg.DwErrorControl)}
		if cfg.LpBinaryPathName != nil {
			out.BinaryPathName = string(*cfg.LpBinaryPathName)
		}
		if cfg.LpLoadOrderGroup != nil {
			out.LoadOrderGroup = string(*cfg.LpLoadOrderGroup)
		}
		if cfg.LpDependencies != nil {
			out.Dependencies = string(*cfg.LpDependencies)
		}
		if cfg.LpServiceStartName != nil {
			out.ServiceStart = string(*cfg.LpServiceStartName)
		}
		if cfg.LpDisplayName != nil {
			out.DisplayName = string(*cfg.LpDisplayName)
		}
		if status, err := svcfunctions.RQueryServiceStatus(rpc, service); err == nil {
			out.State = uint32(status.DwCurrentState)
		}
		return nil
	})
	if err != nil {
		return ServiceConfigView{}, fmt.Errorf("rpc: service config: %w", err)
	}
	return out, nil
}

// TermSessions enumerates Remote Desktop Services sessions via the
// TermSrvEnumeration interface.
func TermSessions(opts HostOpsOptions) ([]any, error) {
	var out []any
	err := withPipe(opts, termsrv.PipeName, termsrv.SyntaxID(), func(rpc ndr.Invoker) error {
		handle, err := termsrvfunctions.RpcOpenEnum(rpc)
		if err != nil {
			return err
		}
		defer termsrvfunctions.RpcCloseEnum(rpc, handle)
		sessions, _, err := termsrvfunctions.RpcGetEnumResult(rpc, handle, 1)
		if err != nil {
			return err
		}
		if generic, ok := toGeneric(sessions).([]any); ok {
			out = generic
		}
		return nil
	})
	if err != nil {
		return nil, fmt.Errorf("rpc: termsrv sessions: %w", err)
	}
	return out, nil
}

// PrinterEnum returns the raw winspool printer enumeration buffer plus counts.
type PrinterEnum struct {
	Returned   uint32 `json:"returned"`
	Needed     uint32 `json:"needed"`
	DataBase64 string `json:"data_base64"`
}

func Printers(opts HostOpsOptions) (PrinterEnum, error) {
	var out PrinterEnum
	err := withPipe(opts, winspool.PipeName, winspool.SyntaxID(), func(rpc ndr.Invoker) error {
		buf, needed, returned, err := winspoolfunctions.RpcEnumPrinters(rpc, 2, nil, 1, nil, 0)
		if err != nil {
			return err
		}
		out = PrinterEnum{Returned: uint32(returned), Needed: uint32(needed), DataBase64: base64.StdEncoding.EncodeToString(buf)}
		return nil
	})
	if err != nil {
		return PrinterEnum{}, fmt.Errorf("rpc: printers: %w", err)
	}
	return out, nil
}

// DNSEnum returns the raw DNS record enumeration buffer for a zone/node.
type DNSEnum struct {
	Zone       string `json:"zone"`
	Node       string `json:"node,omitempty"`
	BufferSize uint32 `json:"buffer_size"`
	DataBase64 string `json:"data_base64"`
}

func DNS(opts HostOpsOptions, zone, node string) (DNSEnum, error) {
	var out DNSEnum
	err := withPipe(opts, dnsiface.PipeName, dnsiface.SyntaxID(), func(rpc ndr.Invoker) error {
		server, z, n, start, filterStart, filterStop := ndr.WSTR(opts.Host), ndr.STR(zone), ndr.STR(node), ndr.STR(""), ndr.STR(""), ndr.STR("")
		size, buf, err := dnsfunctions.R_DnssrvEnumRecords4(rpc, 0xffffffff, 0, &server, nil, &z, nil, &n, &start, 255, 1, &filterStart, &filterStop)
		if err != nil {
			return err
		}
		out = DNSEnum{Zone: zone, Node: node, BufferSize: uint32(size), DataBase64: base64.StdEncoding.EncodeToString(buf)}
		return nil
	})
	if err != nil {
		return DNSEnum{}, fmt.Errorf("rpc: dns: %w", err)
	}
	return out, nil
}

// DHCPEnum returns DHCP options/classes/subnets as generic JSON-compatible data.
type DHCPEnum struct {
	Kind   string `json:"kind"`
	Resume uint32 `json:"resume_handle"`
	Read   uint32 `json:"read"`
	Total  uint32 `json:"total"`
	Data   any    `json:"data,omitempty"`
}

func DHCP(opts HostOpsOptions, kind string) (DHCPEnum, error) {
	var out DHCPEnum
	err := withPipe(opts, dhcpiface.PipeName, dhcpiface.SyntaxID(), func(rpc ndr.Invoker) error {
		server := ndr.WSTR(opts.Host)
		switch strings.ToLower(kind) {
		case "options":
			resume, data, read, total, err := dhcpfunctions.R_DhcpEnumOptionsV5(rpc, &server, 0, nil, nil, 0, 0xffffffff)
			if err != nil {
				return err
			}
			out = DHCPEnum{Kind: kind, Resume: uint32(resume), Read: uint32(read), Total: uint32(total), Data: toGeneric(data)}
		case "classes":
			resume, data, read, total, err := dhcpfunctions.R_DhcpEnumClasses(rpc, &server, 0, 0, 0xffffffff)
			if err != nil {
				return err
			}
			out = DHCPEnum{Kind: kind, Resume: uint32(resume), Read: uint32(read), Total: uint32(total), Data: toGeneric(data)}
		default:
			return fmt.Errorf("unsupported DHCP enumeration %q (valid: options, classes)", kind)
		}
		return nil
	})
	if err != nil {
		return DHCPEnum{}, fmt.Errorf("rpc: dhcp: %w", err)
	}
	return out, nil
}

// DFSInfo returns the raw DFS enumeration structure as generic data.
func DFS(opts HostOpsOptions, root string) (any, error) {
	var out any
	err := withPipe(opts, dfsiface.PipeName, dfsiface.SyntaxID(), func(rpc ndr.Invoker) error {
		level := uint32(1)
		info, _, err := dfsfunctions.NetrDfsEnum(rpc, level, 0xffffffff, nil, nil)
		if err != nil {
			return err
		}
		out = toGeneric(info)
		return nil
	})
	if err != nil {
		return nil, fmt.Errorf("rpc: dfs: %w", err)
	}
	return out, nil
}

// VSSInfo returns whether a share is supported/present for shadow copies and
// the supported FSS agent version range.
type VSSInfo struct {
	MinVersion    uint32 `json:"min_version"`
	MaxVersion    uint32 `json:"max_version"`
	PathSupported bool   `json:"path_supported"`
	OwnerMachine  string `json:"owner_machine,omitempty"`
	ShadowCopied  bool   `json:"shadow_copied"`
}

func VSS(opts HostOpsOptions, share string) (VSSInfo, error) {
	var out VSSInfo
	err := withPipe(opts, vssiface.PipeName, vssiface.SyntaxID(), func(rpc ndr.Invoker) error {
		min, max, err := vssfunctions.GetSupportedVersion(rpc)
		if err != nil {
			return err
		}
		out.MinVersion, out.MaxVersion = uint32(min), uint32(max)
		if share != "" {
			supported, owner, err := vssfunctions.IsPathSupported(rpc, ndr.WSTR(share))
			if err != nil {
				return err
			}
			out.PathSupported = supported != 0
			if owner != nil {
				out.OwnerMachine = string(*owner)
			}
			copied, _, err := vssfunctions.IsPathShadowCopied(rpc, ndr.WSTR(share))
			if err != nil {
				return err
			}
			out.ShadowCopied = copied != 0
		}
		return nil
	})
	if err != nil {
		return VSSInfo{}, fmt.Errorf("rpc: vss: %w", err)
	}
	return out, nil
}

func withPipe(opts HostOpsOptions, pipe string, sid syntax.SyntaxID, fn func(ndr.Invoker) error) error {
	c, err := SMBIPCDial(opts)
	if err != nil {
		return err
	}
	defer c.TreeDisconnect()
	defer c.Disconnect()
	rpc, done, err := msproto.NewPipeBinder(c, pipe).Bind(sid)
	if err != nil {
		return err
	}
	defer done()
	return fn(rpc)
}

func toGeneric(v any) any {
	if v == nil {
		return nil
	}
	b, err := json.Marshal(v)
	if err != nil {
		return fmt.Sprint(v)
	}
	var out any
	if err := json.Unmarshal(b, &out); err != nil {
		return fmt.Sprint(v)
	}
	return out
}

func toUint32s[T ~uint32 | ~int32](in []T) []uint32 {
	out := make([]uint32, 0, len(in))
	for _, v := range in {
		out = append(out, uint32(v))
	}
	return out
}

func formatSystemTime(t any) string {
	switch v := t.(type) {
	case interface{ GetTime() time.Time }:
		return v.GetTime().UTC().Format(time.RFC3339)
	case time.Time:
		return v.UTC().Format(time.RFC3339)
	}
	return ""
}
