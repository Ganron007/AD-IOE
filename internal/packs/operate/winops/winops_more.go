package winops

import (
	"encoding/binary"
	"encoding/hex"
	"flag"
	"fmt"
	"io"
	"strconv"
	"strings"
	"time"
	"unicode/utf16"

	"github.com/Ganron007/AD-IOE/internal/adapters/rpc"
	rpcread "github.com/Ganron007/AD-IOE/internal/adapters/rpc/read"
	"github.com/Ganron007/AD-IOE/internal/adapters/smb"
	"github.com/Ganron007/AD-IOE/internal/cli"
	"github.com/Ganron007/AD-IOE/internal/core/fsutil"
	"github.com/Ganron007/AD-IOE/internal/core/model"
	"github.com/Ganron007/AD-IOE/internal/core/policy"
	corews "github.com/Ganron007/AD-IOE/internal/core/workspace"
	"github.com/Ganron007/AD-IOE/internal/packs/operate/internal/oprun"
)

type hostCommon struct {
	auth       cli.AuthFlags
	wsDir      string
	authorized bool
	dryRun     bool
	confirmed  bool
	target     string
	port       int
}

// newAdminGate builds the policy gate for admin read wrappers; tests inject a
// fake resolver so default tests perform no DNS I/O.
var newAdminGate = func() *policy.Gate { return &policy.Gate{} }

func registerHostCommon(fs *flag.FlagSet, c *hostCommon) {
	c.auth.Register(fs)
	fs.StringVar(&c.wsDir, "workspace", "", "engagement workspace")
	fs.StringVar(&c.wsDir, "w", "", "engagement workspace (alias)")
	fs.BoolVar(&c.authorized, "authorized", false, "explicit authorization")
	fs.BoolVar(&c.dryRun, "dry-run", false, "policy gate + audit only")
	fs.BoolVar(&c.confirmed, "confirm", false, "confirm destructive action")
	fs.StringVar(&c.target, "target", "", "target host")
	fs.IntVar(&c.port, "port", 0, "SMB port")
}

func (c *hostCommon) capability(id, summary string, mutation model.Mutation, risk string) policy.Capability {
	return policy.Capability{ID: id, Tool: "adioe-winops", Pillar: policy.PillarOperate, Summary: summary, Mutation: mutation, TargetKinds: []string{"smb", "rpc"}, RequiresEngagement: true, RequiresScope: true, Risk: risk}
}

func (c *hostCommon) rpcOptions() rpc.HostOpsOptions {
	return c.rpcOptionsWithHost(strings.TrimSpace(c.target))
}

func authRealmKDCs(a cli.AuthFlags) map[string]string {
	if len(a.RealmKDCs) == 0 {
		return nil
	}
	out := make(map[string]string, len(a.RealmKDCs))
	for realm, kdc := range a.RealmKDCs {
		out[strings.ToUpper(strings.TrimSpace(realm))] = strings.TrimSpace(kdc)
	}
	return out
}

func logicalKDCHost(a cli.AuthFlags, targetHost string) string {
	if host := strings.TrimSpace(a.DC); host != "" {
		return host
	}
	return strings.TrimSpace(targetHost)
}

func kerberosPolicyEndpoints(a cli.AuthFlags, targetHost string) []policy.Endpoint {
	if !a.Kerberos {
		return nil
	}
	return policy.KerberosKDCEndpoints(logicalKDCHost(a, targetHost), authRealmKDCs(a))
}

func pinAuthKerberos(a cli.AuthFlags, approved []policy.Endpoint, targetHost string) (cli.AuthFlags, error) {
	if !a.Kerberos {
		return a, nil
	}
	binding, err := policy.PinKerberosKDC(approved, logicalKDCHost(a, targetHost), authRealmKDCs(a))
	if err != nil {
		return a, err
	}
	a.DC = binding.Home
	if binding.Realms != nil {
		a.RealmKDCs = cli.RealmKDCList(binding.Realms)
	} else {
		a.RealmKDCs = nil
	}
	return a, nil
}

func rpcOptionsFromAuth(a cli.AuthFlags, host, serverName string, port int) rpc.HostOpsOptions {
	return rpc.HostOpsOptions{
		Host: host, Port: port, Domain: a.Domain, User: a.User, Password: a.Password, Hashes: a.Hashes,
		Kerberos: a.Kerberos, KDC: a.DC, Realm: strings.ToUpper(strings.TrimSpace(a.Domain)),
		CCache: a.CCache, Kirbi: a.Kirbi, Keytab: a.Keytab, AESKey: a.AESKey, SPN: a.SPN,
		ServerName: serverName, RealmKDCs: authRealmKDCs(a),
	}
}

func (c *hostCommon) rpcOptionsWithHost(host string) rpc.HostOpsOptions {
	return rpcOptionsFromAuth(c.auth, host, strings.TrimSpace(c.target), c.port)
}

func (c *hostCommon) pinnedRPCOptions(approved []policy.Endpoint, pinnedHost string) (rpc.HostOpsOptions, error) {
	pinnedAuth, err := pinAuthKerberos(c.auth, approved, strings.TrimSpace(c.target))
	if err != nil {
		return rpc.HostOpsOptions{}, err
	}
	return rpcOptionsFromAuth(pinnedAuth, pinnedHost, strings.TrimSpace(c.target), c.port), nil
}

func (c *hostCommon) kerberosEndpoints() []policy.Endpoint {
	return kerberosPolicyEndpoints(c.auth, strings.TrimSpace(c.target))
}

func (c *hostCommon) targetEndpoint() policy.Endpoint {
	port := c.port
	if port == 0 {
		port = 445
	}
	return policy.Endpoint{Host: strings.TrimSpace(c.target), Port: port}
}

func pinnedFromApproved(approved []policy.Endpoint, host string, port int) (policy.Endpoint, error) {
	pinned, ok := policy.FirstApprovedEndpoint(approved, host, port)
	if !ok {
		return policy.Endpoint{}, fmt.Errorf("policy allowed target %s:%d but returned no matching pinned endpoint", host, port)
	}
	return pinned, nil
}

func coercionCallbackEndpoint(unc string) (policy.Endpoint, error) {
	raw := strings.TrimSpace(unc)
	if !strings.HasPrefix(raw, `\\`) {
		return policy.Endpoint{}, fmt.Errorf("UNC path must start with \\\\host\\share")
	}
	rest := strings.TrimPrefix(raw, `\\`)
	if i := strings.IndexAny(rest, `\/`); i >= 0 {
		rest = rest[:i]
	}
	host := strings.TrimSpace(rest)
	if host == "" {
		return policy.Endpoint{}, fmt.Errorf("UNC path has no host")
	}
	return policy.Endpoint{Host: host, Port: 445}, nil
}

func smbCredentialsFromAuth(a cli.AuthFlags, serverName string) smb.Credentials {
	return smb.Credentials{
		Domain: a.Domain, User: a.User, Password: a.Password, Hashes: a.Hashes,
		Kerberos: a.Kerberos, KDC: a.DC, Realm: strings.ToUpper(strings.TrimSpace(a.Domain)),
		CCache: a.CCache, Kirbi: a.Kirbi, Keytab: a.Keytab, AESKey: a.AESKey,
		SPN: a.SPN, ServerName: serverName, RealmKDCs: authRealmKDCs(a),
	}
}

func (c *hostCommon) smbCredentials() smb.Credentials {
	return smbCredentialsFromAuth(c.auth, strings.TrimSpace(c.target))
}

func (c *hostCommon) pinnedSMBCredentials(approved []policy.Endpoint) (smb.Credentials, error) {
	pinnedAuth, err := pinAuthKerberos(c.auth, approved, strings.TrimSpace(c.target))
	if err != nil {
		return smb.Credentials{}, err
	}
	return smbCredentialsFromAuth(pinnedAuth, strings.TrimSpace(c.target)), nil
}

func runReg(args []string, stdout, stderr io.Writer) int {
	if len(args) == 0 {
		fmt.Fprintln(stderr, "error: reg requires set, delete or create")
		return cli.ExitUsage
	}
	action := strings.ToLower(args[0])
	switch action {
	case "set", "delete", "create":
	default:
		fmt.Fprintf(stderr, "error: unknown reg action %q (valid: set, delete, create)\n", args[0])
		return cli.ExitUsage
	}
	fs := newFlagSet("reg "+action, "usage: adioe-winops reg set|delete|create [flags] --target <host> --path <key> [--name <value>]", stderr)
	var c hostCommon
	registerHostCommon(fs, &c)
	path := fs.String("path", "", "registry key path")
	name := fs.String("name", "", "registry value name")
	valueType := fs.String("type", "sz", "value type: sz, expand-sz, binary, dword, qword")
	data := fs.String("data", "", "value data (hex for binary/dword/qword)")
	if err := cli.ParseInterspersed(fs, args[1:]); err != nil {
		return cli.ExitUsage
	}
	if fs.NArg() != 0 || strings.TrimSpace(c.target) == "" || strings.TrimSpace(*path) == "" {
		fmt.Fprintln(stderr, "error: --target and --path are required")
		return cli.ExitUsage
	}
	if action == "set" && strings.TrimSpace(*name) == "" {
		fmt.Fprintln(stderr, "error: --name is required for reg set")
		return cli.ExitUsage
	}
	mutation, risk := model.MutationWrite, "high"
	if action == "delete" {
		mutation, risk = model.MutationDestructive, "high"
	}
	keyPath, valueName := *path, *name
	var raw []byte
	var regType uint32
	if action == "set" {
		var err error
		regType, raw, err = encodeRegistryValue(*valueType, *data)
		if err != nil {
			fmt.Fprintf(stderr, "error: %v\n", err)
			return cli.ExitUsage
		}
	}
	targetEP := c.targetEndpoint()
	endpoints := []policy.Endpoint{targetEP}
	endpoints = append(endpoints, c.kerberosEndpoints()...)
	return oprun.ExecutePinned(oprun.Spec{
		Capability:   c.capability("operate.winops.reg."+action, "Remote registry "+action, mutation, risk),
		WorkspaceDir: c.wsDir, Authorized: c.authorized, DryRun: c.dryRun, Confirmed: c.confirmed,
		Targets: []string{strings.TrimSpace(c.target)}, Endpoints: endpoints, Args: args,
	}, stdout, stderr, func(w *corews.Workspace, approved []policy.Endpoint) (string, []string, error) {
		pinned, perr := pinnedFromApproved(approved, targetEP.Host, targetEP.Port)
		if perr != nil {
			return "", nil, perr
		}
		opts, oerr := c.pinnedRPCOptions(approved, pinned.DialHost())
		if oerr != nil {
			return "", nil, oerr
		}
		var err error
		switch action {
		case "set":
			err = rpc.RegistrySet(opts, keyPath, valueName, regType, raw)
		case "create":
			err = rpc.RegistryCreateKey(opts, keyPath)
		case "delete":
			if valueName != "" {
				err = rpc.RegistryDeleteValue(opts, keyPath, valueName)
			} else {
				err = rpc.RegistryDeleteKey(opts, keyPath)
			}
		}
		if err != nil {
			return "", nil, err
		}
		return fmt.Sprintf("registry %s completed for %s", action, keyPath), nil, nil
	})
}

func runFile(args []string, stdout, stderr io.Writer) int {
	if len(args) == 0 {
		fmt.Fprintln(stderr, "error: file requires put, rm, mv or mkdir")
		return cli.ExitUsage
	}
	action := strings.ToLower(args[0])
	switch action {
	case "put", "rm", "mv", "mkdir":
	default:
		fmt.Fprintf(stderr, "error: unknown file action %q (valid: put, rm, mv, mkdir)\n", args[0])
		return cli.ExitUsage
	}
	fs := newFlagSet("file "+action, "usage: adioe-winops file put|rm|mv|mkdir [flags] --target <host> --share <share>", stderr)
	var c hostCommon
	registerHostCommon(fs, &c)
	share := fs.String("share", "", "SMB share")
	remote := fs.String("remote", "", "remote path")
	local := fs.String("local", "", "local file (put)")
	newPath := fs.String("new", "", "new remote path (mv)")
	timeout := fs.Duration("timeout", 10*time.Second, "SMB operation timeout")
	if err := cli.ParseInterspersed(fs, args[1:]); err != nil {
		return cli.ExitUsage
	}
	if fs.NArg() != 0 || strings.TrimSpace(c.target) == "" || strings.TrimSpace(*share) == "" {
		fmt.Fprintln(stderr, "error: --target and --share are required")
		return cli.ExitUsage
	}
	if action != "mv" && strings.TrimSpace(*remote) == "" {
		fmt.Fprintln(stderr, "error: --remote is required")
		return cli.ExitUsage
	}
	if action == "put" && strings.TrimSpace(*local) == "" {
		fmt.Fprintln(stderr, "error: --local is required for file put")
		return cli.ExitUsage
	}
	if action == "mv" && (strings.TrimSpace(*remote) == "" || strings.TrimSpace(*newPath) == "") {
		fmt.Fprintln(stderr, "error: --remote and --new are required for file mv")
		return cli.ExitUsage
	}
	mutation, risk := model.MutationWrite, "high"
	if action == "rm" {
		mutation, risk = model.MutationDestructive, "high"
	}
	shareV, remoteV, localV, newV := *share, *remote, *local, *newPath
	targetEP := c.targetEndpoint()
	endpoints := []policy.Endpoint{targetEP}
	endpoints = append(endpoints, c.kerberosEndpoints()...)
	return oprun.ExecutePinned(oprun.Spec{
		Capability:   c.capability("operate.winops.file."+action, "Remote file "+action, mutation, risk),
		WorkspaceDir: c.wsDir, Authorized: c.authorized, DryRun: c.dryRun, Confirmed: c.confirmed,
		Targets: []string{strings.TrimSpace(c.target)}, Endpoints: endpoints, Args: args,
	}, stdout, stderr, func(w *corews.Workspace, approved []policy.Endpoint) (string, []string, error) {
		pinned, perr := pinnedFromApproved(approved, targetEP.Host, targetEP.Port)
		if perr != nil {
			return "", nil, perr
		}
		host := pinned.DialHost()
		creds, cerr := c.pinnedSMBCredentials(approved)
		if cerr != nil {
			return "", nil, cerr
		}
		var err error
		switch action {
		case "put":
			var n int64
			n, err = smb.PutFile(host, c.port, creds, shareV, remoteV, localV, *timeout)
			if err == nil {
				return fmt.Sprintf("uploaded %d bytes to %s:%s", n, shareV, remoteV), nil, nil
			}
		case "rm":
			err = smb.DeleteFile(host, c.port, creds, shareV, remoteV, *timeout)
		case "mv":
			err = smb.RenameFile(host, c.port, creds, shareV, remoteV, newV, *timeout)
		case "mkdir":
			err = smb.CreateDirectory(host, c.port, creds, shareV, remoteV, *timeout)
		}
		if err != nil {
			return "", nil, err
		}
		return fmt.Sprintf("file %s completed for %s:%s", action, shareV, remoteV), nil, nil
	})
}

func runCoerce(args []string, stdout, stderr io.Writer) int {
	fs := newFlagSet("coerce", "usage: adioe-winops coerce [flags] --target <host> --method efsr|spoolss --path <UNC>", stderr)
	var c hostCommon
	registerHostCommon(fs, &c)
	method := fs.String("method", "efsr", "coercion method: efsr or spoolss")
	path := fs.String("path", "", "UNC path to the attacker listener")
	if err := cli.ParseInterspersed(fs, args); err != nil {
		return cli.ExitUsage
	}
	if fs.NArg() != 0 || strings.TrimSpace(c.target) == "" || strings.TrimSpace(*path) == "" {
		fmt.Fprintln(stderr, "error: --target and --path are required")
		return cli.ExitUsage
	}
	m := strings.ToLower(strings.TrimSpace(*method))
	if m != "efsr" && m != "spoolss" {
		fmt.Fprintf(stderr, "error: invalid --method %q (valid: efsr, spoolss)\n", *method)
		return cli.ExitUsage
	}
	unc := *path
	callback, uncErr := coercionCallbackEndpoint(unc)
	if uncErr != nil {
		fmt.Fprintf(stderr, "error: invalid --path: %v\n", uncErr)
		return cli.ExitUsage
	}
	targetEP := c.targetEndpoint()
	endpoints := []policy.Endpoint{targetEP, callback}
	endpoints = append(endpoints, c.kerberosEndpoints()...)
	return oprun.ExecutePinned(oprun.Spec{
		Capability:   c.capability("operate.winops.coerce."+m, "Remote authentication coercion via "+strings.ToUpper(m), model.MutationWrite, "high"),
		WorkspaceDir: c.wsDir, Authorized: c.authorized, DryRun: c.dryRun,
		Targets: []string{strings.TrimSpace(c.target), callback.Host}, Endpoints: endpoints, Args: args,
	}, stdout, stderr, func(w *corews.Workspace, approved []policy.Endpoint) (string, []string, error) {
		pinned, perr := pinnedFromApproved(approved, targetEP.Host, targetEP.Port)
		if perr != nil {
			return "", nil, perr
		}
		opts, oerr := c.pinnedRPCOptions(approved, pinned.DialHost())
		if oerr != nil {
			return "", nil, oerr
		}
		var err error
		if m == "efsr" {
			err = rpc.CoerceEFS(opts, unc)
		} else {
			err = rpc.CoerceSpoolss(opts, unc)
		}
		if err != nil {
			return "", nil, err
		}
		return fmt.Sprintf("coercion request sent via %s to %s", strings.ToUpper(m), unc), nil, nil
	})
}

func runEventLog(args []string, stdout, stderr io.Writer) int {
	if len(args) == 0 || strings.ToLower(args[0]) != "clear" {
		fmt.Fprintln(stderr, "error: usage: adioe-winops eventlog clear [flags] --target <host> --channel <name>")
		return cli.ExitUsage
	}
	fs := newFlagSet("eventlog clear", "usage: adioe-winops eventlog clear [flags] --target <host> --channel <name>", stderr)
	var c hostCommon
	registerHostCommon(fs, &c)
	channel := fs.String("channel", "", "event channel")
	backup := fs.String("backup", "", "optional backup file path on target")
	if err := cli.ParseInterspersed(fs, args[1:]); err != nil {
		return cli.ExitUsage
	}
	if fs.NArg() != 0 || strings.TrimSpace(c.target) == "" || strings.TrimSpace(*channel) == "" {
		fmt.Fprintln(stderr, "error: --target and --channel are required")
		return cli.ExitUsage
	}
	ch, backupV := *channel, *backup
	targetEP := c.targetEndpoint()
	endpoints := []policy.Endpoint{targetEP}
	endpoints = append(endpoints, c.kerberosEndpoints()...)
	return oprun.ExecutePinned(oprun.Spec{
		Capability:   c.capability("operate.winops.eventlog.clear", "Clear a Windows event log", model.MutationDestructive, "high"),
		WorkspaceDir: c.wsDir, Authorized: c.authorized, DryRun: c.dryRun, Confirmed: c.confirmed,
		Targets: []string{strings.TrimSpace(c.target)}, Endpoints: endpoints, Args: args,
	}, stdout, stderr, func(w *corews.Workspace, approved []policy.Endpoint) (string, []string, error) {
		pinned, perr := pinnedFromApproved(approved, targetEP.Host, targetEP.Port)
		if perr != nil {
			return "", nil, perr
		}
		opts, oerr := c.pinnedRPCOptions(approved, pinned.DialHost())
		if oerr != nil {
			return "", nil, oerr
		}
		if err := rpc.ClearEventLog(opts, ch, backupV); err != nil {
			return "", nil, err
		}
		return fmt.Sprintf("event log %q cleared", ch), nil, nil
	})
}

func runRPCCall(args []string, stdout, stderr io.Writer) int {
	fs := newFlagSet("rpc call", "usage: adioe-winops rpc call [flags] --target <host> --uuid <UUID> [--transport smb --pipe <pipe> | --transport tcp --port <tcp-port>] --opnum <n> --stub <hex>", stderr)
	var c hostCommon
	registerHostCommon(fs, &c)
	uuid := fs.String("uuid", "", "interface UUID")
	major := fs.Uint("major", 1, "interface major version")
	minor := fs.Uint("minor", 0, "interface minor version")
	transport := fs.String("transport", "smb", "RPC transport: smb (named pipe) or tcp (ncacn_ip_tcp)")
	pipe := fs.String("pipe", "", "IPC$ named pipe (smb transport)")
	opnum := fs.Uint("opnum", 0, "opnum")
	stub := fs.String("stub", "", "NDR stub in hex")
	out := fs.String("out", "", "write raw response to file")
	if err := cli.ParseInterspersed(fs, args); err != nil {
		return cli.ExitUsage
	}
	tr := strings.ToLower(strings.TrimSpace(*transport))
	if tr != "smb" && tr != "tcp" {
		fmt.Fprintf(stderr, "error: invalid --transport %q (valid: smb, tcp)\n", *transport)
		return cli.ExitUsage
	}
	if fs.NArg() != 0 || strings.TrimSpace(c.target) == "" || strings.TrimSpace(*uuid) == "" {
		fmt.Fprintln(stderr, "error: --target and --uuid are required")
		return cli.ExitUsage
	}
	if tr == "smb" && strings.TrimSpace(*pipe) == "" {
		fmt.Fprintln(stderr, "error: --pipe is required for --transport smb")
		return cli.ExitUsage
	}
	if tr == "tcp" && (c.port <= 0 || c.port > 65535) {
		fmt.Fprintln(stderr, "error: --transport tcp requires an explicit --port <1-65535>")
		return cli.ExitUsage
	}
	if *major > 0xffff || *minor > 0xffff || *opnum > 0xffff {
		fmt.Fprintln(stderr, "error: --major, --minor and --opnum must fit in 16 bits")
		return cli.ExitUsage
	}
	stubBytes, err := hex.DecodeString(strings.TrimSpace(*stub))
	if err != nil {
		fmt.Fprintf(stderr, "error: invalid --stub hex: %v\n", err)
		return cli.ExitUsage
	}
	uuidV, pipeV, outV, transportV := *uuid, *pipe, *out, tr
	majorV, minorV, opnumV := uint16(*major), uint16(*minor), uint16(*opnum)
	endpoint := c.targetEndpoint()
	if tr == "tcp" {
		endpoint = policy.Endpoint{Host: strings.TrimSpace(c.target), Port: c.port}
	}
	endpoints := []policy.Endpoint{endpoint}
	endpoints = append(endpoints, c.kerberosEndpoints()...)
	return oprun.ExecutePinned(oprun.Spec{
		Capability:   c.capability("operate.winops.rpc.call", "Expert raw DCE/RPC invocation", model.MutationDestructive, "critical"),
		WorkspaceDir: c.wsDir, Authorized: c.authorized, Confirmed: c.confirmed, DryRun: c.dryRun,
		Targets: []string{strings.TrimSpace(c.target)}, Endpoints: endpoints, Args: args,
	}, stdout, stderr, func(w *corews.Workspace, approved []policy.Endpoint) (string, []string, error) {
		pinned, perr := pinnedFromApproved(approved, endpoint.Host, endpoint.Port)
		if perr != nil {
			return "", nil, perr
		}
		opts, oerr := c.pinnedRPCOptions(approved, pinned.DialHost())
		if oerr != nil {
			return "", nil, oerr
		}
		if tr == "tcp" {
			opts.Port = pinned.Port
		}
		resp, err := rpc.InvokeRawTransport(opts, transportV, uuidV, majorV, minorV, pipeV, opnumV, stubBytes)
		if err != nil {
			return "", nil, err
		}
		if outV != "" {
			if err := fsutil.WriteFileAtomic0600(outV, resp); err != nil {
				return "", nil, err
			}
			return fmt.Sprintf("RPC response (%d bytes) written to %s", len(resp), outV), []string{outV}, nil
		}
		fmt.Fprintf(stdout, "rpc_response_hex: %x\n", resp)
		return fmt.Sprintf("RPC opnum %d completed (%d response bytes)", opnumV, len(resp)), nil, nil
	})
}

func runAdmin(args []string, stdout, stderr io.Writer) int {
	if len(args) == 0 {
		fmt.Fprintln(stderr, "error: admin requires dns, dhcp, termsrv, printers, eventlog, catalog or rpc")
		return cli.ExitUsage
	}
	kind := strings.ToLower(args[0])
	switch kind {
	case "catalog":
		return runRPCCatalog(args[1:], stdout, stderr)
	case "dns", "dhcp", "termsrv", "printers", "eventlog":
		return runAdminRead(kind, args[1:], stdout, stderr)
	case "rpc":
		return runAdminRPC(args[1:], stdout, stderr)
	default:
		fmt.Fprintf(stderr, "error: unknown admin interface %q\n", args[0])
		return cli.ExitUsage
	}
}

func runAdminRead(kind string, args []string, stdout, stderr io.Writer) int {
	fs := newFlagSet("admin "+kind, "usage: adioe-winops admin "+kind+" [flags] --target <host>", stderr)
	var c hostCommon
	registerHostCommon(fs, &c)
	zone := fs.String("zone", "", "DNS zone")
	node := fs.String("node", "", "DNS node")
	dhcpKind := fs.String("kind", "options", "DHCP enumeration kind")
	channel := fs.String("channel", "", "event channel")
	if err := cli.ParseInterspersed(fs, args); err != nil {
		return cli.ExitUsage
	}
	if fs.NArg() != 0 || strings.TrimSpace(c.target) == "" {
		fmt.Fprintln(stderr, "error: --target is required")
		return cli.ExitUsage
	}
	zoneV, nodeV, kindV, channelV := *zone, *node, *dhcpKind, *channel
	targetHost := strings.TrimSpace(c.target)
	targetPort := c.port
	if targetPort == 0 {
		targetPort = 445
	}
	endpoints := []policy.Endpoint{{Host: targetHost, Port: targetPort}}
	endpoints = append(endpoints, kerberosPolicyEndpoints(c.auth, targetHost)...)
	return oprun.ExecutePinned(oprun.Spec{
		Capability:   c.capability("operate.winops.admin."+kind, "Admin RPC read wrapper: "+kind, model.MutationRead, "medium"),
		WorkspaceDir: c.wsDir, Authorized: c.authorized, DryRun: c.dryRun,
		Targets:   []string{targetHost},
		Endpoints: endpoints,
		Gate:      newAdminGate(),
		Args:      args,
	}, stdout, stderr, func(w *corews.Workspace, approved []policy.Endpoint) (string, []string, error) {
		pinned, ok := policy.FirstApprovedEndpoint(approved, targetHost, targetPort)
		if !ok {
			return "", nil, fmt.Errorf("policy allowed target but returned no pinned endpoint")
		}
		hostOpts, oerr := c.pinnedRPCOptions(approved, pinned.DialHost())
		if oerr != nil {
			return "", nil, oerr
		}
		ropts := rpcread.HostOpsOptions(hostOpts)
		var value any
		var err error
		switch kind {
		case "dns":
			value, err = rpcread.DNS(ropts, zoneV, nodeV)
		case "dhcp":
			value, err = rpcread.DHCP(ropts, kindV)
		case "termsrv":
			value, err = rpcread.TermSessions(ropts)
		case "printers":
			value, err = rpcread.Printers(ropts)
		case "eventlog":
			value, err = rpcread.EventChannels(ropts)
			if err == nil && channelV != "" {
				value, err = rpcread.EventQuery(ropts, channelV, "", 100)
			}
		}
		if err != nil {
			return "", nil, err
		}
		_ = cli.WriteJSON(stdout, value)
		return fmt.Sprintf("admin %s read completed", kind), nil, nil
	})
}

func runAdminRPC(args []string, stdout, stderr io.Writer) int {
	fs := newFlagSet("admin rpc", "usage: adioe-winops admin rpc [flags] --target <host> --interface <name> --opnum <n> --stub <hex>", stderr)
	var c hostCommon
	registerHostCommon(fs, &c)
	iface := fs.String("interface", "", "catalog interface name")
	opnum := fs.Uint("opnum", 0, "opnum")
	stub := fs.String("stub", "", "NDR stub hex")
	if err := cli.ParseInterspersed(fs, args); err != nil {
		return cli.ExitUsage
	}
	if fs.NArg() != 0 || strings.TrimSpace(c.target) == "" || strings.TrimSpace(*iface) == "" {
		fmt.Fprintln(stderr, "error: --target and --interface are required")
		return cli.ExitUsage
	}
	if *opnum > 0xffff {
		fmt.Fprintln(stderr, "error: --opnum must fit in 16 bits")
		return cli.ExitUsage
	}
	matches := rpcread.CatalogInterfaces(*iface)
	if len(matches) == 0 {
		fmt.Fprintf(stderr, "error: interface %q not found in catalog\n", *iface)
		return cli.ExitUsage
	}
	meta := matches[0]
	if len(meta.Pipes) == 0 {
		fmt.Fprintf(stderr, "error: interface %q has no named pipe; use `rpc call` with an explicit transport wrapper\n", *iface)
		return cli.ExitUsage
	}
	stubBytes, err := hex.DecodeString(strings.TrimSpace(*stub))
	if err != nil {
		fmt.Fprintf(stderr, "error: invalid --stub hex: %v\n", err)
		return cli.ExitUsage
	}
	pipe, opnumV := meta.Pipes[0], uint16(*opnum)
	targetEP := c.targetEndpoint()
	endpoints := []policy.Endpoint{targetEP}
	endpoints = append(endpoints, c.kerberosEndpoints()...)
	return oprun.ExecutePinned(oprun.Spec{
		Capability:   c.capability("operate.winops.admin.rpc", "Admin interface raw invocation: "+meta.Name, model.MutationDestructive, "critical"),
		WorkspaceDir: c.wsDir, Authorized: c.authorized, Confirmed: c.confirmed, DryRun: c.dryRun,
		Targets: []string{strings.TrimSpace(c.target)}, Endpoints: endpoints, Args: args,
	}, stdout, stderr, func(w *corews.Workspace, approved []policy.Endpoint) (string, []string, error) {
		pinned, perr := pinnedFromApproved(approved, targetEP.Host, targetEP.Port)
		if perr != nil {
			return "", nil, perr
		}
		opts, oerr := c.pinnedRPCOptions(approved, pinned.DialHost())
		if oerr != nil {
			return "", nil, oerr
		}
		resp, err := rpc.InvokeRaw(opts, meta.UUID, meta.Major, meta.Minor, pipe, opnumV, stubBytes)
		if err != nil {
			return "", nil, err
		}
		fmt.Fprintf(stdout, "rpc_response_hex: %x\n", resp)
		return fmt.Sprintf("admin %s opnum %d completed", meta.Name, opnumV), nil, nil
	})
}

func runRPCCatalog(args []string, stdout, stderr io.Writer) int {
	fs := newFlagSet("admin catalog", "usage: adioe-winops admin catalog [query]", stderr)
	if err := cli.ParseInterspersed(fs, args); err != nil {
		return cli.ExitUsage
	}
	if fs.NArg() > 1 {
		fmt.Fprintln(stderr, "error: at most one query is allowed")
		return cli.ExitUsage
	}
	query := ""
	if fs.NArg() == 1 {
		query = fs.Arg(0)
	}
	_ = cli.WriteJSON(stdout, rpcread.CatalogInterfaces(query))
	return cli.ExitOK
}

func encodeRegistryValue(kind, value string) (uint32, []byte, error) {
	switch strings.ToLower(strings.TrimSpace(kind)) {
	case "sz":
		return 1, utf16LE(value), nil
	case "expand-sz":
		return 2, utf16LE(value), nil
	case "binary":
		b, err := hex.DecodeString(strings.TrimSpace(value))
		return 3, b, err
	case "dword":
		n, err := parseUint(value, 32)
		if err != nil {
			return 0, nil, err
		}
		b := make([]byte, 4)
		binary.LittleEndian.PutUint32(b, uint32(n))
		return 4, b, nil
	case "qword":
		n, err := parseUint(value, 64)
		if err != nil {
			return 0, nil, err
		}
		b := make([]byte, 8)
		binary.LittleEndian.PutUint64(b, n)
		return 11, b, nil
	default:
		return 0, nil, fmt.Errorf("unknown registry type %q", kind)
	}
}

func utf16LE(value string) []byte {
	units := utf16.Encode([]rune(value))
	units = append(units, 0)
	out := make([]byte, len(units)*2)
	for i, u := range units {
		binary.LittleEndian.PutUint16(out[i*2:], u)
	}
	return out
}

func parseUint(value string, bits int) (uint64, error) {
	value = strings.TrimSpace(value)
	var n uint64
	var err error
	if strings.HasPrefix(strings.ToLower(value), "0x") {
		n, err = strconv.ParseUint(value[2:], 16, bits)
	} else {
		n, err = strconv.ParseUint(value, 10, bits)
	}
	if err != nil {
		return 0, fmt.Errorf("invalid integer %q", value)
	}
	return n, nil
}
