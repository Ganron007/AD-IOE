package netenum

import (
	"encoding/json"
	"fmt"
	"io"
	"strings"
	"time"

	rpc "github.com/Ganron007/AD-IOE/internal/adapters/rpc/read"
	smb "github.com/Ganron007/AD-IOE/internal/adapters/smb/read"
	"github.com/Ganron007/AD-IOE/internal/cli"
	"github.com/Ganron007/AD-IOE/internal/core/fsutil"
)

func runSMBSessions(args []string, stdout, stderr io.Writer) int {
	fs := newFlagSet("smb sessions", "usage: adioe-netenum smb sessions [flags] <host>", stderr)
	var wsDir string
	workspaceFlag(fs, &wsDir)
	var auth cli.AuthFlags
	auth.Register(fs)
	port := fs.Int("port", 445, "SMB port")
	var timeout time.Duration
	timeoutFlag(fs, &timeout)
	asJSON := fs.Bool("json", false, "output JSON")
	if err := cli.ParseInterspersed(fs, args); err != nil {
		return cli.ExitUsage
	}
	if fs.NArg() != 1 {
		fmt.Fprintln(stderr, "error: exactly one host argument is required")
		return cli.ExitUsage
	}
	host := fs.Arg(0)
	w, pinned, code := gate("sessions", wsDir, host, *port, args, stderr)
	if code != cli.ExitOK {
		return code
	}
	sessions, err := smb.ListSessions(pinned.DialHost(), *port, smb.Credentials{Domain: auth.Domain, User: auth.User, Password: auth.Password, Hashes: auth.Hashes}, timeout)
	if err != nil {
		auditReadResult(w, "sessions", host, args, "error")
		fmt.Fprintf(stderr, "error: %v\n", err)
		return cli.ExitError
	}
	auditRead(w, "sessions", host, args)
	if *asJSON {
		_ = cli.WriteJSON(stdout, sessions)
		return cli.ExitOK
	}
	for _, s := range sessions {
		fmt.Fprintf(stdout, "%s %s active=%ds idle=%ds\n", s.ClientName, s.UserName, s.ActiveSecs, s.IdleSecs)
	}
	return cli.ExitOK
}

func runSMBStat(args []string, stdout, stderr io.Writer) int {
	fs := newFlagSet("smb stat", "usage: adioe-netenum smb stat [flags] <host> <share> <remote-path>", stderr)
	var wsDir string
	workspaceFlag(fs, &wsDir)
	var auth cli.AuthFlags
	auth.Register(fs)
	port := fs.Int("port", 445, "SMB port")
	var timeout time.Duration
	timeoutFlag(fs, &timeout)
	asJSON := fs.Bool("json", false, "output JSON")
	if err := cli.ParseInterspersed(fs, args); err != nil {
		return cli.ExitUsage
	}
	if fs.NArg() != 3 {
		fmt.Fprintln(stderr, "error: usage: smb stat [flags] <host> <share> <remote-path>")
		return cli.ExitUsage
	}
	host, share, remote := fs.Arg(0), fs.Arg(1), fs.Arg(2)
	w, pinned, code := gate("stat", wsDir, host, *port, args, stderr)
	if code != cli.ExitOK {
		return code
	}
	info, err := smb.StatFile(pinned.DialHost(), *port, smb.Credentials{Domain: auth.Domain, User: auth.User, Password: auth.Password, Hashes: auth.Hashes}, share, remote, timeout)
	if err != nil {
		auditReadResult(w, "stat", host, args, "error")
		fmt.Fprintf(stderr, "error: %v\n", err)
		return cli.ExitError
	}
	auditRead(w, "stat", host, args)
	if *asJSON {
		_ = cli.WriteJSON(stdout, info)
		return cli.ExitOK
	}
	fmt.Fprintf(stdout, "path=%s size=%d allocation=%d dir=%t attributes=0x%08x\n", info.Path, info.Size, info.AllocationSize, info.IsDir, info.Attributes)
	fmt.Fprintf(stdout, "created=%s modified=%s changed=%s\n", info.CreationTime.Format(time.RFC3339), info.LastWriteTime.Format(time.RFC3339), info.LastChangeTime.Format(time.RFC3339))
	return cli.ExitOK
}

type rpcReadOptions struct {
	Host    string
	Auth    cli.AuthFlags
	Port    int
	Timeout time.Duration
	AsJSON  bool
	Out     string
	Query   string
	Root    string
	Zone    string
	Node    string
	Kind    string
	Share   string
	SID     string
	Limit   uint
}

func runRPC(args []string, stdout, stderr io.Writer) int {
	if len(args) == 0 {
		fmt.Fprintln(stderr, "error: rpc requires a subcommand (try `adioe-netenum help`)")
		return cli.ExitUsage
	}
	sub := strings.ToLower(args[0])
	switch sub {
	case "catalog":
		return runRPCCatalog(args[1:], stdout, stderr)
	case "rpcdump":
		return runRPCRead(args[1:], "rpcdump", "usage: adioe-netenum rpc rpcdump [flags] <host>", 1, 1, stdout, stderr, func(o rpcReadOptions, pos []string) (any, error) {
			return rpc.RPCDump(o.Host, o.Port, o.Timeout)
		})
	case "shares":
		return runRPCRead(args[1:], "shares", "usage: adioe-netenum rpc shares [flags] <host>", 1, 1, stdout, stderr, func(o rpcReadOptions, pos []string) (any, error) {
			return smb.ListShares(o.Host, o.Port, smb.Credentials{Domain: o.Auth.Domain, User: o.Auth.User, Password: o.Auth.Password, Hashes: o.Auth.Hashes}, o.Timeout)
		})
	case "sessions":
		return runRPCRead(args[1:], "sessions", "usage: adioe-netenum rpc sessions [flags] <host>", 1, 1, stdout, stderr, func(o rpcReadOptions, pos []string) (any, error) {
			if o.Share == "termsrv" {
				return rpc.TermSessions(rpc.HostOpsOptions{Host: o.Host, Port: o.Port, Domain: o.Auth.Domain, User: o.Auth.User, Password: o.Auth.Password, Hashes: o.Auth.Hashes})
			}
			return rpc.Sessions(rpc.HostOpsOptions{Host: o.Host, Port: o.Port, Domain: o.Auth.Domain, User: o.Auth.User, Password: o.Auth.Password, Hashes: o.Auth.Hashes})
		})
	case "termsessions":
		return runRPCRead(args[1:], "termsessions", "usage: adioe-netenum rpc termsessions [flags] <host>", 1, 1, stdout, stderr, func(o rpcReadOptions, pos []string) (any, error) {
			return rpc.TermSessions(rpc.HostOpsOptions{Host: o.Host, Port: o.Port, Domain: o.Auth.Domain, User: o.Auth.User, Password: o.Auth.Password, Hashes: o.Auth.Hashes})
		})
	case "info":
		return runRPCRead(args[1:], "info", "usage: adioe-netenum rpc info [flags] <host>", 1, 1, stdout, stderr, func(o rpcReadOptions, pos []string) (any, error) {
			return rpc.ServerInfo(rpc.HostOpsOptions{Host: o.Host, Port: o.Port, Domain: o.Auth.Domain, User: o.Auth.User, Password: o.Auth.Password, Hashes: o.Auth.Hashes})
		})
	case "services":
		return runRPCRead(args[1:], "services", "usage: adioe-netenum rpc services [flags] <host>", 1, 1, stdout, stderr, func(o rpcReadOptions, pos []string) (any, error) {
			return rpc.Services(rpc.HostOpsOptions{Host: o.Host, Port: o.Port, Domain: o.Auth.Domain, User: o.Auth.User, Password: o.Auth.Password, Hashes: o.Auth.Hashes})
		})
	case "service":
		return runRPCRead(args[1:], "service", "usage: adioe-netenum rpc service [flags] <host> <name>", 2, 2, stdout, stderr, func(o rpcReadOptions, pos []string) (any, error) {
			return rpc.ServiceConfig(rpc.HostOpsOptions{Host: o.Host, Port: o.Port, Domain: o.Auth.Domain, User: o.Auth.User, Password: o.Auth.Password, Hashes: o.Auth.Hashes}, pos[1])
		})
	case "tasks":
		return runRPCRead(args[1:], "tasks", "usage: adioe-netenum rpc tasks [flags] <host> [root]", 1, 2, stdout, stderr, func(o rpcReadOptions, pos []string) (any, error) {
			root := o.Root
			if len(pos) == 2 {
				root = pos[1]
			}
			return rpc.Tasks(rpc.HostOpsOptions{Host: o.Host, Port: o.Port, Domain: o.Auth.Domain, User: o.Auth.User, Password: o.Auth.Password, Hashes: o.Auth.Hashes}, root, int(o.Limit))
		})
	case "registry":
		return runRPCRegistry(args[1:], stdout, stderr)
	case "eventlog":
		return runRPCEventLog(args[1:], stdout, stderr)
	case "lsa":
		return runRPCLSA(args[1:], stdout, stderr)
	case "printers":
		return runRPCRead(args[1:], "printers", "usage: adioe-netenum rpc printers [flags] <host>", 1, 1, stdout, stderr, func(o rpcReadOptions, pos []string) (any, error) {
			return rpc.Printers(rpc.HostOpsOptions{Host: o.Host, Port: o.Port, Domain: o.Auth.Domain, User: o.Auth.User, Password: o.Auth.Password, Hashes: o.Auth.Hashes})
		})
	case "dns":
		return runRPCRead(args[1:], "dns", "usage: adioe-netenum rpc dns [flags] <host> --zone <zone> [--node <node>]", 1, 1, stdout, stderr, func(o rpcReadOptions, pos []string) (any, error) {
			return rpc.DNS(rpc.HostOpsOptions{Host: o.Host, Port: o.Port, Domain: o.Auth.Domain, User: o.Auth.User, Password: o.Auth.Password, Hashes: o.Auth.Hashes}, o.Zone, o.Node)
		})
	case "dhcp":
		return runRPCRead(args[1:], "dhcp", "usage: adioe-netenum rpc dhcp [flags] <host> [--kind options|classes]", 1, 1, stdout, stderr, func(o rpcReadOptions, pos []string) (any, error) {
			kind := o.Kind
			if kind == "" {
				kind = "options"
			}
			return rpc.DHCP(rpc.HostOpsOptions{Host: o.Host, Port: o.Port, Domain: o.Auth.Domain, User: o.Auth.User, Password: o.Auth.Password, Hashes: o.Auth.Hashes}, kind)
		})
	case "dfs":
		return runRPCRead(args[1:], "dfs", "usage: adioe-netenum rpc dfs [flags] <host>", 1, 1, stdout, stderr, func(o rpcReadOptions, pos []string) (any, error) {
			return rpc.DFS(rpc.HostOpsOptions{Host: o.Host, Port: o.Port, Domain: o.Auth.Domain, User: o.Auth.User, Password: o.Auth.Password, Hashes: o.Auth.Hashes}, o.Root)
		})
	case "vss":
		return runRPCRead(args[1:], "vss", "usage: adioe-netenum rpc vss [flags] <host> [--share <share>]", 1, 1, stdout, stderr, func(o rpcReadOptions, pos []string) (any, error) {
			return rpc.VSS(rpc.HostOpsOptions{Host: o.Host, Port: o.Port, Domain: o.Auth.Domain, User: o.Auth.User, Password: o.Auth.Password, Hashes: o.Auth.Hashes}, o.Share)
		})
	default:
		fmt.Fprintf(stderr, "error: unknown rpc subcommand %q\n", args[0])
		return cli.ExitUsage
	}
}

func runRPCRead(args []string, cmd, usageLine string, minArgs, maxArgs int, stdout, stderr io.Writer, fn func(rpcReadOptions, []string) (any, error)) int {
	fs := newFlagSet("rpc "+cmd, usageLine, stderr)
	var wsDir string
	workspaceFlag(fs, &wsDir)
	var auth cli.AuthFlags
	auth.Register(fs)
	port := fs.Int("port", 445, "SMB port (rpcdump defaults to 135)")
	if cmd == "rpcdump" {
		*port = 135
	}
	var timeout time.Duration
	timeoutFlag(fs, &timeout)
	asJSON := fs.Bool("json", false, "output JSON")
	out := fs.String("out", "", "write JSON result to file")
	query := fs.String("query", "", "event query / filter")
	root := fs.String("root", `\`, "task or DFS root")
	zone := fs.String("zone", "", "DNS zone")
	node := fs.String("node", "", "DNS node")
	kind := fs.String("kind", "", "DHCP enumeration kind")
	share := fs.String("share", "", "VSS share or termsrv selector")
	sid := fs.String("sid", "", "account SID for LSA rights")
	limit := fs.Uint("limit", 100, "maximum records")
	if err := cli.ParseInterspersed(fs, args); err != nil {
		return cli.ExitUsage
	}
	if fs.NArg() < minArgs || fs.NArg() > maxArgs {
		fmt.Fprintln(stderr, "error: "+usageLine)
		return cli.ExitUsage
	}
	if cmd == "registry export" && strings.TrimSpace(*out) == "" {
		fmt.Fprintln(stderr, "error: --out is required for registry export")
		return cli.ExitUsage
	}
	host := fs.Arg(0)
	w, pinned, code := gate("rpc."+cmd, wsDir, host, *port, args, stderr)
	if code != cli.ExitOK {
		return code
	}
	opts := rpcReadOptions{Host: pinned.DialHost(), Auth: auth, Port: *port, Timeout: timeout, AsJSON: *asJSON, Out: *out, Query: *query, Root: *root, Zone: *zone, Node: *node, Kind: *kind, Share: *share, SID: *sid, Limit: *limit}
	value, err := fn(opts, fs.Args())
	if err != nil {
		auditReadResult(w, "rpc."+cmd, host, args, "error")
		fmt.Fprintf(stderr, "error: %v\n", err)
		return cli.ExitError
	}
	auditRead(w, "rpc."+cmd, host, args)
	if *out != "" {
		data, err := json.MarshalIndent(value, "", "  ")
		if err != nil {
			fmt.Fprintf(stderr, "error: %v\n", err)
			return cli.ExitError
		}
		if err := fsutil.WriteFileAtomic0600(*out, append(data, '\n')); err != nil {
			fmt.Fprintf(stderr, "error: write output: %v\n", err)
			return cli.ExitError
		}
		fmt.Fprintf(stdout, "result written to %s\n", *out)
		return cli.ExitOK
	}
	_ = cli.WriteJSON(stdout, value)
	return cli.ExitOK
}

func runRPCCatalog(args []string, stdout, stderr io.Writer) int {
	fs := newFlagSet("rpc catalog", "usage: adioe-netenum rpc catalog [query]", stderr)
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
	_ = cli.WriteJSON(stdout, rpc.CatalogInterfaces(query))
	return cli.ExitOK
}

func runRPCRegistry(args []string, stdout, stderr io.Writer) int {
	if len(args) == 0 {
		fmt.Fprintln(stderr, "error: registry requires get, enum or export")
		return cli.ExitUsage
	}
	action := strings.ToLower(args[0])
	switch action {
	case "get":
		return runRPCRead(args[1:], "registry get", "usage: adioe-netenum rpc registry get [flags] <host> <key> <value>", 3, 3, stdout, stderr, func(o rpcReadOptions, pos []string) (any, error) {
			return rpc.RegistryGet(rpc.HostOpsOptions{Host: o.Host, Port: o.Port, Domain: o.Auth.Domain, User: o.Auth.User, Password: o.Auth.Password, Hashes: o.Auth.Hashes}, pos[1], pos[2])
		})
	case "enum":
		return runRPCRead(args[1:], "registry enum", "usage: adioe-netenum rpc registry enum [flags] <host> <key>", 2, 2, stdout, stderr, func(o rpcReadOptions, pos []string) (any, error) {
			return rpc.RegistryEnum(rpc.HostOpsOptions{Host: o.Host, Port: o.Port, Domain: o.Auth.Domain, User: o.Auth.User, Password: o.Auth.Password, Hashes: o.Auth.Hashes}, pos[1])
		})
	case "export":
		return runRPCRead(args[1:], "registry export", "usage: adioe-netenum rpc registry export [flags] <host> <key> --out <file>", 2, 2, stdout, stderr, func(o rpcReadOptions, pos []string) (any, error) {
			return rpc.RegistryEnum(rpc.HostOpsOptions{Host: o.Host, Port: o.Port, Domain: o.Auth.Domain, User: o.Auth.User, Password: o.Auth.Password, Hashes: o.Auth.Hashes}, pos[1])
		})
	default:
		fmt.Fprintf(stderr, "error: unknown registry action %q\n", args[0])
		return cli.ExitUsage
	}
}

func runRPCEventLog(args []string, stdout, stderr io.Writer) int {
	if len(args) == 0 {
		fmt.Fprintln(stderr, "error: eventlog requires list or query")
		return cli.ExitUsage
	}
	switch strings.ToLower(args[0]) {
	case "list":
		return runRPCRead(args[1:], "eventlog list", "usage: adioe-netenum rpc eventlog list [flags] <host>", 1, 1, stdout, stderr, func(o rpcReadOptions, pos []string) (any, error) {
			return rpc.EventChannels(rpc.HostOpsOptions{Host: o.Host, Port: o.Port, Domain: o.Auth.Domain, User: o.Auth.User, Password: o.Auth.Password, Hashes: o.Auth.Hashes})
		})
	case "query":
		return runRPCRead(args[1:], "eventlog query", "usage: adioe-netenum rpc eventlog query [flags] <host> <channel> [--query <xpath>]", 2, 2, stdout, stderr, func(o rpcReadOptions, pos []string) (any, error) {
			return rpc.EventQuery(rpc.HostOpsOptions{Host: o.Host, Port: o.Port, Domain: o.Auth.Domain, User: o.Auth.User, Password: o.Auth.Password, Hashes: o.Auth.Hashes}, pos[1], o.Query, uint32(o.Limit))
		})
	default:
		fmt.Fprintf(stderr, "error: unknown eventlog action %q\n", args[0])
		return cli.ExitUsage
	}
}

func runRPCLSA(args []string, stdout, stderr io.Writer) int {
	if len(args) == 0 {
		fmt.Fprintln(stderr, "error: lsa requires info, rights or trusts")
		return cli.ExitUsage
	}
	action := strings.ToLower(args[0])
	switch action {
	case "info", "rights", "trusts", "lookup":
		return runRPCRead(args[1:], "lsa "+action, "usage: adioe-netenum rpc lsa "+action+" [flags] <host> [sid]", 1, 2, stdout, stderr, func(o rpcReadOptions, pos []string) (any, error) {
			if action == "lookup" {
				if len(pos) != 2 {
					return nil, fmt.Errorf("lsa lookup requires a name or SID")
				}
				return rpc.LSALookup(rpc.HostOpsOptions{Host: o.Host, Port: o.Port, Domain: o.Auth.Domain, User: o.Auth.User, Password: o.Auth.Password, Hashes: o.Auth.Hashes}, pos[1])
			}
			sid := o.SID
			if len(pos) == 2 {
				sid = pos[1]
			}
			info, err := rpc.LSA(rpc.HostOpsOptions{Host: o.Host, Port: o.Port, Domain: o.Auth.Domain, User: o.Auth.User, Password: o.Auth.Password, Hashes: o.Auth.Hashes}, sid)
			if err != nil {
				return nil, err
			}
			switch action {
			case "rights":
				return info.AccountRights, nil
			case "trusts":
				return info.TrustedDomains, nil
			default:
				return info, nil
			}
		})
	default:
		fmt.Fprintf(stderr, "error: unknown lsa action %q\n", args[0])
		return cli.ExitUsage
	}
}
