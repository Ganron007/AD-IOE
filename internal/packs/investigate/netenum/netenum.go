// Package netenum implements the adioe-netenum CLI: read-only remote
// enumeration over SMB/RPC (SMB posture probe, share listing, directory
// listing, file download). Live operations require a scoped workspace and go
// through the policy gate; every successful call is audited.
package netenum

import (
	"flag"
	"fmt"
	"io"
	"strings"
	"time"

	smb "github.com/Ganron007/AD-IOE/internal/adapters/smb/read"
	"github.com/Ganron007/AD-IOE/internal/cli"
	"github.com/Ganron007/AD-IOE/internal/core/model"
	"github.com/Ganron007/AD-IOE/internal/core/policy"
	corews "github.com/Ganron007/AD-IOE/internal/core/workspace"
)

// Run executes the adioe-netenum CLI.
func Run(args []string, stdout, stderr io.Writer) int {
	rest, ok := cli.PrepareGlobalArgs(args, stderr)
	if !ok {
		return cli.ExitUsage
	}
	args = rest
	if len(args) == 0 {
		usage(stderr)
		return cli.ExitUsage
	}
	if args[0] == "rpc" {
		return runRPC(args[1:], stdout, stderr)
	}
	if args[0] != "smb" {
		switch args[0] {
		case "version", "--version", "-v":
			fmt.Fprintf(stdout, "adioe-netenum %s\n", cli.Version)
			return cli.ExitOK
		case "help", "-h", "--help":
			usage(stdout)
			return cli.ExitOK
		default:
			fmt.Fprintf(stderr, "unknown command %q\n\n", args[0])
			usage(stderr)
			return cli.ExitUsage
		}
	}
	if len(args) < 2 {
		usage(stderr)
		return cli.ExitUsage
	}
	switch args[1] {
	case "info":
		return runSMBInfo(args[2:], stdout, stderr)
	case "shares":
		return runSMBShares(args[2:], stdout, stderr)
	case "sessions":
		return runSMBSessions(args[2:], stdout, stderr)
	case "stat":
		return runSMBStat(args[2:], stdout, stderr)
	case "ls":
		return runSMBLs(args[2:], stdout, stderr)
	case "get":
		return runSMBGet(args[2:], stdout, stderr)
	default:
		fmt.Fprintf(stderr, "unknown smb subcommand %q\n\n", args[1])
		usage(stderr)
		return cli.ExitUsage
	}
}

func usage(w io.Writer) {
	fmt.Fprint(w, `adioe-netenum — read-only remote enumeration (SMB)

Usage:
  adioe-netenum smb info   [flags] <host>
  adioe-netenum smb shares [flags] <host>
  adioe-netenum smb sessions [flags] <host>
  adioe-netenum smb stat   [flags] <host> <share> <remote-path>
  adioe-netenum smb ls     [flags] <host> <share> [path]
  adioe-netenum smb get    [flags] <host> <share> <remote-path>
  adioe-netenum rpc rpcdump [flags] <host>
  adioe-netenum rpc shares|sessions|termsessions|info|services [flags] <host>
  adioe-netenum rpc service [flags] <host> <name>
  adioe-netenum rpc tasks [flags] <host> [root]
  adioe-netenum rpc registry get|enum [flags] <host> <key> [value]
  adioe-netenum rpc registry export [flags] <host> <key> --out <file>
  adioe-netenum rpc eventlog list [flags] <host>
  adioe-netenum rpc eventlog query [flags] <host> <channel> [--query <xpath>]
  adioe-netenum rpc lsa info|rights|trusts|lookup [flags] <host> [sid]
  adioe-netenum rpc printers|dns|dhcp|dfs|vss [flags] <host> [args]
  adioe-netenum rpc catalog [query]
  adioe-netenum version

Common flags:
  -w, --workspace <dir>   Scoped workspace (required; host must be in scope)
  --port <n>              SMB port (default 445)
  --timeout <duration>    Dial/operation timeout (default 5s)
  --json                  JSON output
Auth flags: -u/--user, -p/--password, -d/--domain, -H/--hashes.
smb get flags: --out/-o <file> (required).

Exit codes: 0 ok, 1 error, 2 usage, 3 policy denied, 4 verification failed.
`)
}

func newFlagSet(name, usageLine string, stderr io.Writer) *flag.FlagSet {
	fs := flag.NewFlagSet(name, flag.ContinueOnError)
	fs.SetOutput(stderr)
	fs.Usage = func() { fmt.Fprintln(stderr, usageLine) }
	return fs
}

func workspaceFlag(fs *flag.FlagSet, dst *string) {
	fs.StringVar(dst, "workspace", "", "scoped workspace directory")
	fs.StringVar(dst, "w", "", "scoped workspace directory (alias)")
}

func readCapability(cmd string, targetKinds []string) policy.Capability {
	if strings.HasPrefix(cmd, "rpc.") {
		return policy.Capability{ID: "investigate.netenum." + cmd, Tool: "adioe-netenum", Pillar: policy.PillarInvestigate, Summary: "Read-only RPC enumeration: " + cmd, Mutation: model.MutationRead, TargetKinds: targetKinds, RequiresScope: true, Risk: "low"}
	}
	switch cmd {
	case "info":
		return policy.Capability{ID: "investigate.netenum.smb.info", Tool: "adioe-netenum", Pillar: policy.PillarInvestigate, Summary: "SMB negotiate/posture probe", Mutation: model.MutationRead, TargetKinds: targetKinds, RequiresScope: true, Risk: "low"}
	case "shares":
		return policy.Capability{ID: "investigate.netenum.smb.shares", Tool: "adioe-netenum", Pillar: policy.PillarInvestigate, Summary: "List SMB shares", Mutation: model.MutationRead, TargetKinds: targetKinds, RequiresScope: true, Risk: "low"}
	case "sessions":
		return policy.Capability{ID: "investigate.netenum.smb.sessions", Tool: "adioe-netenum", Pillar: policy.PillarInvestigate, Summary: "List SMB sessions", Mutation: model.MutationRead, TargetKinds: targetKinds, RequiresScope: true, Risk: "low"}
	case "stat":
		return policy.Capability{ID: "investigate.netenum.smb.stat", Tool: "adioe-netenum", Pillar: policy.PillarInvestigate, Summary: "Query SMB file metadata", Mutation: model.MutationRead, TargetKinds: targetKinds, RequiresScope: true, Risk: "low"}
	case "ls":
		return policy.Capability{ID: "investigate.netenum.smb.ls", Tool: "adioe-netenum", Pillar: policy.PillarInvestigate, Summary: "List share directory", Mutation: model.MutationRead, TargetKinds: targetKinds, RequiresScope: true, Risk: "low"}
	default:
		return policy.Capability{ID: "investigate.netenum.smb.get", Tool: "adioe-netenum", Pillar: policy.PillarInvestigate, Summary: "Download file from share", Mutation: model.MutationRead, TargetKinds: targetKinds, RequiresScope: true, Risk: "medium"}
	}
}

// newGate builds the policy gate used by netenum; tests replace it with a fake
// resolver so default tests perform no DNS I/O.
var newGate = func() *policy.Gate { return &policy.Gate{} }

func logicalKDCHost(a cli.AuthFlags, targetHost string) string {
	if host := strings.TrimSpace(a.DC); host != "" {
		return host
	}
	return strings.TrimSpace(targetHost)
}

func kerberosEndpoints(a cli.AuthFlags, targetHost string) []policy.Endpoint {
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

// gate opens the workspace, authorizes the target host/port and (for -k) the
// KDC port-88 endpoints, resolves and pins addresses, and returns the approved
// target endpoint plus auth material with pinned KDC IPs.
func gate(cmd, wsDir, host string, port int, auth cli.AuthFlags, _ []string, stderr io.Writer) (*corews.Workspace, policy.Endpoint, cli.AuthFlags, int) {
	if strings.TrimSpace(wsDir) == "" {
		fmt.Fprintln(stderr, "error: -w/--workspace <dir> is required")
		return nil, policy.Endpoint{}, cli.AuthFlags{}, cli.ExitUsage
	}
	w, err := corews.Open(wsDir)
	if err != nil {
		fmt.Fprintf(stderr, "error: %v\n", err)
		return nil, policy.Endpoint{}, cli.AuthFlags{}, cli.ExitError
	}
	cap := readCapability(cmd, capabilityTargetKinds(cmd))
	endpoints := []policy.Endpoint{{Host: host, Port: port}}
	endpoints = append(endpoints, kerberosEndpoints(auth, host)...)
	decision, err := newGate().Authorize(policy.Request{
		Capability: cap, Workspace: w,
		Endpoints: endpoints,
	})
	if err != nil {
		fmt.Fprintf(stderr, "error: %v\n", err)
		if policy.IsDenial(err) {
			return nil, policy.Endpoint{}, cli.AuthFlags{}, cli.ExitPolicyDenied
		}
		return nil, policy.Endpoint{}, cli.AuthFlags{}, cli.ExitError
	}
	pinned, ok := policy.FirstApprovedEndpoint(decision.Endpoints, host, port)
	if !ok {
		fmt.Fprintln(stderr, "error: policy allowed target but returned no pinned endpoint")
		return nil, policy.Endpoint{}, cli.AuthFlags{}, cli.ExitError
	}
	pinnedAuth, pinErr := pinAuthKerberos(auth, decision.Endpoints, host)
	if pinErr != nil {
		fmt.Fprintf(stderr, "error: %v\n", pinErr)
		return nil, policy.Endpoint{}, cli.AuthFlags{}, cli.ExitError
	}
	return w, pinned, pinnedAuth, cli.ExitOK
}

func capabilityTargetKinds(cmd string) []string {
	if strings.HasPrefix(cmd, "rpc.") {
		return []string{"rpc"}
	}
	return []string{"smb"}
}

func auditReadResult(w *corews.Workspace, cmd, host string, args []string, result string) error {
	cap := readCapability(cmd, capabilityTargetKinds(cmd))
	rec := corews.AuditRecord{
		CapabilityID: cap.ID, Mutation: string(cap.Mutation), Profile: w.Profile,
		Targets: []string{host}, ArgsRedacted: cli.RedactArgs(args), Result: result,
	}
	if w.Authorization != nil {
		rec.AuthorizationRef = w.Authorization.Reference
	}
	if _, err := w.AppendAudit(rec); err != nil {
		return fmt.Errorf("audit: %w", err)
	}
	return nil
}

func auditRead(w *corews.Workspace, cmd, host string, args []string, stderr io.Writer) error {
	if err := auditReadResult(w, cmd, host, args, "ok"); err != nil {
		fmt.Fprintf(stderr, "error: %v\n", err)
		return err
	}
	return nil
}

func auditReadFailure(w *corews.Workspace, cmd, host string, args []string, stderr io.Writer) {
	if err := auditReadResult(w, cmd, host, args, "error"); err != nil {
		fmt.Fprintf(stderr, "error: %v\n", err)
	}
}

func timeoutFlag(fs *flag.FlagSet, dst *time.Duration) {
	fs.DurationVar(dst, "timeout", 5*time.Second, "dial/operation timeout")
}

func runSMBInfo(args []string, stdout, stderr io.Writer) int {
	fs := newFlagSet("smb info", "usage: adioe-netenum smb info [flags] <host>", stderr)
	var wsDir string
	workspaceFlag(fs, &wsDir)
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
	w, pinned, _, code := gate("info", wsDir, host, *port, cli.AuthFlags{}, args, stderr)
	if code != cli.ExitOK {
		return code
	}
	info, err := smb.Probe(pinned.DialHost(), *port, timeout)
	if err != nil {
		auditReadFailure(w, "info", host, args, stderr)
		fmt.Fprintf(stderr, "error: %v\n", err)
		return cli.ExitError
	}
	if aerr := auditRead(w, "info", host, args, stderr); aerr != nil {
		return cli.ExitError
	}
	if *asJSON {
		_ = cli.WriteJSON(stdout, info)
		return cli.ExitOK
	}
	fmt.Fprintf(stdout, "host            : %s:%d\n", info.Host, info.Port)
	fmt.Fprintf(stdout, "dialect         : %s\n", info.Dialect)
	fmt.Fprintf(stdout, "signing required: %v\n", info.SigningRequired)
	fmt.Fprintf(stdout, "supports NTLMv2 : %v\n", info.SupportsNTLMv2)
	fmt.Fprintf(stdout, "max read/write  : %d / %d\n", info.MaxReadSize, info.MaxWriteSize)
	return cli.ExitOK
}

func runSMBShares(args []string, stdout, stderr io.Writer) int {
	fs := newFlagSet("smb shares", "usage: adioe-netenum smb shares [flags] <host>", stderr)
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
	w, pinned, pinnedAuth, code := gate("shares", wsDir, host, *port, auth, args, stderr)
	if code != cli.ExitOK {
		return code
	}
	shares, err := smb.ListShares(pinned.DialHost(), *port, smbCredentials(pinnedAuth, host), timeout)
	if err != nil {
		auditReadFailure(w, "shares", host, args, stderr)
		fmt.Fprintf(stderr, "error: %v\n", err)
		return cli.ExitError
	}
	if aerr := auditRead(w, "shares", host, args, stderr); aerr != nil {
		return cli.ExitError
	}
	if *asJSON {
		_ = cli.WriteJSON(stdout, shares)
		return cli.ExitOK
	}
	for _, s := range shares {
		fmt.Fprintf(stdout, "%-24s 0x%08x %s\n", s.Name, s.Type, s.Comment)
	}
	return cli.ExitOK
}

func runSMBLs(args []string, stdout, stderr io.Writer) int {
	fs := newFlagSet("smb ls", "usage: adioe-netenum smb ls [flags] <host> <share> [path]", stderr)
	var wsDir string
	workspaceFlag(fs, &wsDir)
	var auth cli.AuthFlags
	auth.Register(fs)
	port := fs.Int("port", 445, "SMB port")
	var timeout time.Duration
	timeoutFlag(fs, &timeout)
	pattern := fs.String("pattern", "*", "search pattern")
	asJSON := fs.Bool("json", false, "output JSON")
	if err := cli.ParseInterspersed(fs, args); err != nil {
		return cli.ExitUsage
	}
	if fs.NArg() < 2 || fs.NArg() > 3 {
		fmt.Fprintln(stderr, "error: usage: smb ls [flags] <host> <share> [path]")
		return cli.ExitUsage
	}
	host, share := fs.Arg(0), fs.Arg(1)
	path := ""
	if fs.NArg() == 3 {
		path = fs.Arg(2)
	}
	w, pinned, pinnedAuth, code := gate("ls", wsDir, host, *port, auth, args, stderr)
	if code != cli.ExitOK {
		return code
	}
	entries, err := smb.ListDir(pinned.DialHost(), *port, smbCredentials(pinnedAuth, host), share, path, *pattern, timeout)
	if err != nil {
		auditReadFailure(w, "ls", host, args, stderr)
		fmt.Fprintf(stderr, "error: %v\n", err)
		return cli.ExitError
	}
	if aerr := auditRead(w, "ls", host, args, stderr); aerr != nil {
		return cli.ExitError
	}
	if *asJSON {
		_ = cli.WriteJSON(stdout, entries)
		return cli.ExitOK
	}
	for _, e := range entries {
		kind := "FILE"
		if e.IsDir {
			kind = "DIR "
		}
		fmt.Fprintf(stdout, "%s %10d %s\n", kind, e.Size, e.Name)
	}
	return cli.ExitOK
}

func runSMBGet(args []string, stdout, stderr io.Writer) int {
	fs := newFlagSet("smb get", "usage: adioe-netenum smb get [flags] <host> <share> <remote-path>", stderr)
	var wsDir string
	workspaceFlag(fs, &wsDir)
	var auth cli.AuthFlags
	auth.Register(fs)
	port := fs.Int("port", 445, "SMB port")
	var timeout time.Duration
	timeoutFlag(fs, &timeout)
	out := fs.String("out", "", "local destination file (required)")
	fs.StringVar(out, "o", "", "local destination file (alias)")
	if err := cli.ParseInterspersed(fs, args); err != nil {
		return cli.ExitUsage
	}
	if fs.NArg() != 3 || strings.TrimSpace(*out) == "" {
		fmt.Fprintln(stderr, "error: usage: smb get [flags] --out <file> <host> <share> <remote-path>")
		return cli.ExitUsage
	}
	host, share, remote := fs.Arg(0), fs.Arg(1), fs.Arg(2)
	w, pinned, pinnedAuth, code := gate("get", wsDir, host, *port, auth, args, stderr)
	if code != cli.ExitOK {
		return code
	}
	n, err := smb.GetFile(pinned.DialHost(), *port, smbCredentials(pinnedAuth, host), share, remote, *out, timeout)
	if err != nil {
		auditReadFailure(w, "get", host, args, stderr)
		fmt.Fprintf(stderr, "error: %v\n", err)
		return cli.ExitError
	}
	if aerr := auditRead(w, "get", host, args, stderr); aerr != nil {
		return cli.ExitError
	}
	fmt.Fprintf(stdout, "downloaded %d bytes to %s\n", n, *out)
	return cli.ExitOK
}
