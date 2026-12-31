// Package winops implements the adioe-winops CLI: authorized remote host
// operations. Every capability runs through the operate policy/audit envelope.
package winops

import (
	"flag"
	"fmt"
	"io"
	"strings"

	"github.com/Ganron007/AD-IOE/internal/adapters/rpc"
	"github.com/Ganron007/AD-IOE/internal/cli"
	"github.com/Ganron007/AD-IOE/internal/core/model"
	"github.com/Ganron007/AD-IOE/internal/core/policy"
	corews "github.com/Ganron007/AD-IOE/internal/core/workspace"
	"github.com/Ganron007/AD-IOE/internal/packs/operate/internal/oprun"
)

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
	switch args[0] {
	case "exec":
		return runExec(args[1:], stdout, stderr)
	case "service":
		return runService(args[1:], stdout, stderr)
	case "task":
		return runTask(args[1:], stdout, stderr)
	case "reg":
		return runReg(args[1:], stdout, stderr)
	case "file":
		return runFile(args[1:], stdout, stderr)
	case "coerce":
		return runCoerce(args[1:], stdout, stderr)
	case "eventlog":
		return runEventLog(args[1:], stdout, stderr)
	case "rpc":
		if len(args) < 2 || strings.ToLower(args[1]) != "call" {
			fmt.Fprintln(stderr, "error: usage: adioe-winops rpc call [flags]")
			return cli.ExitUsage
		}
		return runRPCCall(args[2:], stdout, stderr)
	case "admin":
		return runAdmin(args[1:], stdout, stderr)
	case "version", "--version", "-v":
		fmt.Fprintf(stdout, "adioe-winops %s\n", cli.Version)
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

func usage(w io.Writer) {
	fmt.Fprint(w, `adioe-winops — authorized Windows host operations (operate; engagement workspace required)

Usage:
  adioe-winops exec [flags] --target <host> --name <service-or-task-name> --command <cmd>
  adioe-winops service create --name <n> --binpath <path> [--display <d>] --target <host> [flags]
  adioe-winops service start|stop|delete --name <n> --target <host> [flags]
  adioe-winops task register --name <path> --command <cmd> --target <host> [flags]
  adioe-winops task run|delete --name <path> --target <host> [flags]
  adioe-winops reg set|delete|create --path <key> [--name <value>] --target <host> [flags]
  adioe-winops file put|rm|mv|mkdir --share <share> --remote <path> --target <host> [flags]
  adioe-winops coerce --method efsr|spoolss --path <UNC> --target <host> [flags]
  adioe-winops eventlog clear --channel <name> --target <host> [flags]
  adioe-winops rpc call --uuid <UUID> --pipe <pipe> --opnum <n> --stub <hex> --target <host> [flags]
  adioe-winops admin dns|dhcp|termsrv|printers|eventlog|catalog|rpc [flags]
  adioe-winops version

exec flags:
  --method scmr|tsch   Remote execution method (default scmr)
  --target <host>      Target host (required; must be in scope)
  --name <name>        Service name (scmr) or task path (tsch)
  --command <cmd>      Command to execute
  -w/--workspace <dir> Engagement workspace (required)
  --authorized         Explicit authorization (required)
  --dry-run            Policy gate + audit only, no network I/O
  -u/-p/-d/-H          Auth flags (domain, user, password, LM:NT hashes)
  --port <n>           SMB port (default 445)

Exit codes: 0 ok, 1 error, 2 usage, 3 policy denied, 4 verification failed.
`)
}

func newFlagSet(name, usageLine string, stderr io.Writer) *flag.FlagSet {
	fs := flag.NewFlagSet(name, flag.ContinueOnError)
	fs.SetOutput(stderr)
	fs.Usage = func() { fmt.Fprintln(stderr, usageLine) }
	return fs
}

func runService(args []string, stdout, stderr io.Writer) int {
	if len(args) == 0 {
		fmt.Fprintln(stderr, "usage: adioe-winops service create|start|stop|delete [flags]")
		return cli.ExitUsage
	}
	action := strings.ToLower(args[0])
	switch action {
	case "create", "start", "stop", "delete":
	default:
		fmt.Fprintf(stderr, "error: unknown service action %q (valid: create, start, stop, delete)\n", args[0])
		return cli.ExitUsage
	}
	fs := newFlagSet("service "+action, "usage: adioe-winops service create|start|stop|delete [flags] --target <host> --name <n>", stderr)
	var auth cli.AuthFlags
	auth.Register(fs)
	wsDir := fs.String("workspace", "", "engagement workspace")
	fs.StringVar(wsDir, "w", "", "engagement workspace (alias)")
	authorized := fs.Bool("authorized", false, "explicit authorization")
	dryRun := fs.Bool("dry-run", false, "policy gate + audit only")
	confirmed := fs.Bool("confirm", false, "confirm destructive action")
	target := fs.String("target", "", "target host")
	name := fs.String("name", "", "service name")
	display := fs.String("display", "", "service display name")
	binPath := fs.String("binpath", "", "service binary path")
	port := fs.Int("port", 0, "SMB port")
	if err := cli.ParseInterspersed(fs, args[1:]); err != nil {
		return cli.ExitUsage
	}
	if fs.NArg() != 0 || strings.TrimSpace(*target) == "" || strings.TrimSpace(*name) == "" || (action == "create" && strings.TrimSpace(*binPath) == "") {
		fmt.Fprintln(stderr, "error: --target and --name are required (and --binpath for create)")
		return cli.ExitUsage
	}
	targetHost := strings.TrimSpace(*target)
	targetPort := *port
	if targetPort == 0 {
		targetPort = 445
	}
	mutation := model.MutationWrite
	risk := "high"
	if action == "delete" {
		mutation = model.MutationDestructive
	}
	capability := policy.Capability{ID: "operate.winops.service." + action, Tool: "adioe-winops", Pillar: policy.PillarOperate, Summary: "Service " + action, Mutation: mutation, TargetKinds: []string{"smb", "rpc"}, RequiresEngagement: true, RequiresScope: true, Risk: risk}
	nameV, dispV, binV := *name, *display, *binPath
	endpoints := []policy.Endpoint{{Host: targetHost, Port: targetPort}}
	endpoints = append(endpoints, kerberosPolicyEndpoints(auth, targetHost)...)
	return oprun.ExecutePinned(oprun.Spec{Capability: capability, WorkspaceDir: *wsDir, Authorized: *authorized, DryRun: *dryRun, Confirmed: *confirmed, Targets: []string{targetHost}, Endpoints: endpoints, Args: args}, stdout, stderr, func(w *corews.Workspace, approved []policy.Endpoint) (string, []string, error) {
		pinned, perr := pinnedFromApproved(approved, targetHost, targetPort)
		if perr != nil {
			return "", nil, perr
		}
		pinnedAuth, kerr := pinAuthKerberos(auth, approved, targetHost)
		if kerr != nil {
			return "", nil, kerr
		}
		opts := rpcOptionsFromAuth(pinnedAuth, pinned.DialHost(), targetHost, *port)
		var (
			msg string
			err error
		)
		if action == "create" {
			msg, err = rpc.ServiceCreate(opts, nameV, dispV, binV)
		} else {
			msg, err = rpc.ServiceControl(opts, action, nameV)
		}
		if err != nil {
			return "", nil, err
		}
		return msg, nil, nil
	})
}

func runTask(args []string, stdout, stderr io.Writer) int {
	if len(args) == 0 {
		fmt.Fprintln(stderr, "usage: adioe-winops task register|run|delete [flags]")
		return cli.ExitUsage
	}
	action := strings.ToLower(args[0])
	switch action {
	case "register", "run", "delete":
	default:
		fmt.Fprintf(stderr, "error: unknown task action %q (valid: register, run, delete)\n", args[0])
		return cli.ExitUsage
	}
	fs := newFlagSet("task "+action, "usage: adioe-winops task register|run|delete [flags] --target <host> --name <path>", stderr)
	var auth cli.AuthFlags
	auth.Register(fs)
	wsDir := fs.String("workspace", "", "engagement workspace")
	fs.StringVar(wsDir, "w", "", "engagement workspace (alias)")
	authorized := fs.Bool("authorized", false, "explicit authorization")
	dryRun := fs.Bool("dry-run", false, "policy gate + audit only")
	confirmed := fs.Bool("confirm", false, "confirm destructive action")
	target := fs.String("target", "", "target host")
	name := fs.String("name", "", "task path, e.g. \\AdioeTask")
	command := fs.String("command", "", "command to run")
	port := fs.Int("port", 0, "SMB port")
	if err := cli.ParseInterspersed(fs, args[1:]); err != nil {
		return cli.ExitUsage
	}
	if fs.NArg() != 0 || strings.TrimSpace(*target) == "" || strings.TrimSpace(*name) == "" || (action == "register" && strings.TrimSpace(*command) == "") {
		fmt.Fprintln(stderr, "error: --target and --name are required (and --command for register)")
		return cli.ExitUsage
	}
	targetHost := strings.TrimSpace(*target)
	targetPort := *port
	if targetPort == 0 {
		targetPort = 445
	}
	mutation := model.MutationWrite
	if action == "delete" {
		mutation = model.MutationDestructive
	}
	capability := policy.Capability{ID: "operate.winops.task." + action, Tool: "adioe-winops", Pillar: policy.PillarOperate, Summary: "Scheduled task " + action, Mutation: mutation, TargetKinds: []string{"smb", "rpc"}, RequiresEngagement: true, RequiresScope: true, Risk: "high"}
	nameV, cmdV := *name, *command
	endpoints := []policy.Endpoint{{Host: targetHost, Port: targetPort}}
	endpoints = append(endpoints, kerberosPolicyEndpoints(auth, targetHost)...)
	return oprun.ExecutePinned(oprun.Spec{Capability: capability, WorkspaceDir: *wsDir, Authorized: *authorized, DryRun: *dryRun, Confirmed: *confirmed, Targets: []string{targetHost}, Endpoints: endpoints, Args: args}, stdout, stderr, func(w *corews.Workspace, approved []policy.Endpoint) (string, []string, error) {
		pinned, perr := pinnedFromApproved(approved, targetHost, targetPort)
		if perr != nil {
			return "", nil, perr
		}
		pinnedAuth, kerr := pinAuthKerberos(auth, approved, targetHost)
		if kerr != nil {
			return "", nil, kerr
		}
		opts := rpcOptionsFromAuth(pinnedAuth, pinned.DialHost(), targetHost, *port)
		var (
			msg string
			err error
		)
		if action == "register" {
			msg, err = rpc.TaskRegister(opts, nameV, cmdV)
		} else {
			msg, err = rpc.TaskControl(opts, action, nameV)
		}
		if err != nil {
			return "", nil, err
		}
		return msg, nil, nil
	})
}

func runExec(args []string, stdout, stderr io.Writer) int {
	fs := newFlagSet("exec", "usage: adioe-winops exec [flags] --target <host> --name <name> --command <cmd>", stderr)
	var auth cli.AuthFlags
	auth.Register(fs)
	wsDir := fs.String("workspace", "", "engagement workspace")
	fs.StringVar(wsDir, "w", "", "engagement workspace (alias)")
	authorized := fs.Bool("authorized", false, "explicit authorization")
	dryRun := fs.Bool("dry-run", false, "policy gate + audit only")
	method := fs.String("method", "scmr", "execution method: scmr or tsch")
	target := fs.String("target", "", "target host")
	name := fs.String("name", "", "service name or task path")
	command := fs.String("command", "", "command to execute")
	cleanup := fs.Bool("cleanup", true, "remove the temporary service after scmr execution")
	port := fs.Int("port", 0, "SMB port")
	if err := cli.ParseInterspersed(fs, args); err != nil {
		return cli.ExitUsage
	}
	if fs.NArg() != 0 {
		fmt.Fprintln(stderr, "error: unexpected positional arguments")
		return cli.ExitUsage
	}
	m := strings.ToLower(strings.TrimSpace(*method))
	if m != "scmr" && m != "tsch" {
		fmt.Fprintf(stderr, "error: invalid --method %q (valid: scmr, tsch)\n", *method)
		return cli.ExitUsage
	}
	if strings.TrimSpace(*target) == "" || strings.TrimSpace(*name) == "" || strings.TrimSpace(*command) == "" {
		fmt.Fprintln(stderr, "error: --target, --name and --command are required")
		return cli.ExitUsage
	}
	targetHost := strings.TrimSpace(*target)
	targetPort := *port
	if targetPort == 0 {
		targetPort = 445
	}
	nameV, cmdV := *name, *command
	capability := policy.Capability{
		ID: "operate.winops.exec." + m, Tool: "adioe-winops", Pillar: policy.PillarOperate,
		Summary: "Remote execution via " + strings.ToUpper(m), Mutation: model.MutationWrite,
		TargetKinds: []string{"smb", "rpc"}, RequiresEngagement: true, RequiresScope: true, Risk: "high",
	}
	endpoints := []policy.Endpoint{{Host: targetHost, Port: targetPort}}
	endpoints = append(endpoints, kerberosPolicyEndpoints(auth, targetHost)...)
	return oprun.ExecutePinned(oprun.Spec{
		Capability: capability, WorkspaceDir: *wsDir, Authorized: *authorized, DryRun: *dryRun,
		Targets: []string{targetHost}, Endpoints: endpoints, Args: args,
	}, stdout, stderr, func(w *corews.Workspace, approved []policy.Endpoint) (string, []string, error) {
		pinned, perr := pinnedFromApproved(approved, targetHost, targetPort)
		if perr != nil {
			return "", nil, perr
		}
		pinnedAuth, kerr := pinAuthKerberos(auth, approved, targetHost)
		if kerr != nil {
			return "", nil, kerr
		}
		opts := rpcOptionsFromAuth(pinnedAuth, pinned.DialHost(), targetHost, *port)
		var (
			msg string
			err error
		)
		if m == "scmr" {
			msg, err = rpc.ServiceExecWithOptions(opts, nameV, cmdV, *cleanup)
		} else {
			msg, err = rpc.TaskExec(opts, nameV, cmdV)
		}
		if err != nil {
			return "", nil, err
		}
		return msg, nil, nil
	})
}
