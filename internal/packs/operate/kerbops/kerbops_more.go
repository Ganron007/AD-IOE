package kerbops

import (
	"fmt"
	"io"
	"strings"

	"github.com/Ganron007/AD-IOE/internal/adapters/kerberos"
	"github.com/Ganron007/AD-IOE/internal/cli"
	"github.com/Ganron007/AD-IOE/internal/core/policy"
	corews "github.com/Ganron007/AD-IOE/internal/core/workspace"
	"github.com/Ganron007/AD-IOE/internal/packs/operate/internal/oprun"
)

func runU2U(args []string, stdout, stderr io.Writer) int {
	fs := newFlagSet("u2u", "usage: adioe-kerbops u2u [flags] --target-user <user> --target-tgt <file> --out <ticket>", stderr)
	var c commonFlags
	registerCommon(fs, &c)
	targetUser := fs.String("target-user", "", "user whose TGT is used for the U2U exchange")
	targetTGT := fs.String("target-tgt", "", "target user's raw TGT file")
	if err := cli.ParseInterspersed(fs, args); err != nil {
		return cli.ExitUsage
	}
	if fs.NArg() != 0 || !c.requireDC(stderr) || strings.TrimSpace(*targetUser) == "" || strings.TrimSpace(*targetTGT) == "" || strings.TrimSpace(c.out) == "" {
		fmt.Fprintln(stderr, "error: --dc, --target-user, --target-tgt and --out are required")
		return cli.ExitUsage
	}
	opts := c.clientOptions()
	return oprun.ExecutePinned(oprun.Spec{
		Capability:   capability("u2u", "Request a user-to-user Kerberos service ticket", "high"),
		WorkspaceDir: c.wsDir, Authorized: c.authorized, DryRun: c.dryRun, Gate: newGate(),
		Targets: kerberosTargets(&c, strings.TrimSpace(c.auth.DC)), Endpoints: policy.KerberosKDCEndpoints(strings.TrimSpace(c.auth.DC), authRealmKDCs(c.auth)), Args: args,
	}, stdout, stderr, func(w *corews.Workspace, approved []policy.Endpoint) (string, []string, error) {
		if err := pinKDC(&opts, approved, &c); err != nil {
			return "", nil, err
		}
		msg, err := kerberos.U2UTicket(opts, *targetUser, c.realmValue(), *targetTGT, c.out)
		if err != nil {
			return "", nil, err
		}
		vaultArtifacts, verr := saveKerbopsSecretFile(w, "kerbops/u2u", c.out, stderr)
		if verr != nil {
			return "", nil, verr
		}
		return msg, append([]string{c.out}, vaultArtifacts...), nil
	})
}

func runForward(args []string, stdout, stderr io.Writer) int {
	fs := newFlagSet("forward", "usage: adioe-kerbops forward [flags] [--address <ip>]... --out <ticket>", stderr)
	var c commonFlags
	registerCommon(fs, &c)
	var addresses cli.StringList
	fs.Var(&addresses, "address", "client address to include (repeatable)")
	if err := cli.ParseInterspersed(fs, args); err != nil {
		return cli.ExitUsage
	}
	if fs.NArg() != 0 || !c.requireDC(stderr) || strings.TrimSpace(c.out) == "" {
		fmt.Fprintln(stderr, "error: --dc and --out are required")
		return cli.ExitUsage
	}
	opts := c.clientOptions()
	return oprun.ExecutePinned(oprun.Spec{
		Capability:   capability("forward", "Request a forwarded Kerberos TGT", "high"),
		WorkspaceDir: c.wsDir, Authorized: c.authorized, DryRun: c.dryRun, Gate: newGate(),
		Targets: kerberosTargets(&c, strings.TrimSpace(c.auth.DC)), Endpoints: policy.KerberosKDCEndpoints(strings.TrimSpace(c.auth.DC), authRealmKDCs(c.auth)), Args: args,
	}, stdout, stderr, func(w *corews.Workspace, approved []policy.Endpoint) (string, []string, error) {
		if err := pinKDC(&opts, approved, &c); err != nil {
			return "", nil, err
		}
		msg, err := kerberos.ForwardedTGT(opts, []string(addresses), c.out)
		if err != nil {
			return "", nil, err
		}
		vaultArtifacts, verr := saveKerbopsSecretFile(w, "kerbops/forward", c.out, stderr)
		if verr != nil {
			return "", nil, verr
		}
		return msg, append([]string{c.out}, vaultArtifacts...), nil
	})
}

func runProxy(args []string, stdout, stderr io.Writer) int {
	fs := newFlagSet("proxy", "usage: adioe-kerbops proxy [flags] --spn <target-spn> [--address <ip>]... --out <ticket>", stderr)
	var c commonFlags
	registerCommon(fs, &c)
	var addresses cli.StringList
	fs.Var(&addresses, "address", "client address to include (repeatable)")
	if err := cli.ParseInterspersed(fs, args); err != nil {
		return cli.ExitUsage
	}
	if fs.NArg() != 0 || !c.requireDC(stderr) || strings.TrimSpace(c.auth.SPN) == "" || strings.TrimSpace(c.out) == "" {
		fmt.Fprintln(stderr, "error: --dc, --spn and --out are required")
		return cli.ExitUsage
	}
	opts := c.clientOptions()
	return oprun.ExecutePinned(oprun.Spec{
		Capability:   capability("proxy", "Request a proxy Kerberos service ticket", "high"),
		WorkspaceDir: c.wsDir, Authorized: c.authorized, DryRun: c.dryRun, Gate: newGate(),
		Targets: kerberosTargets(&c, strings.TrimSpace(c.auth.DC)), Endpoints: policy.KerberosKDCEndpoints(strings.TrimSpace(c.auth.DC), authRealmKDCs(c.auth)), Args: args,
	}, stdout, stderr, func(w *corews.Workspace, approved []policy.Endpoint) (string, []string, error) {
		if err := pinKDC(&opts, approved, &c); err != nil {
			return "", nil, err
		}
		msg, err := kerberos.ProxyTicket(opts, c.auth.SPN, []string(addresses), c.out)
		if err != nil {
			return "", nil, err
		}
		vaultArtifacts, verr := saveKerbopsSecretFile(w, "kerbops/proxy", c.out, stderr)
		if verr != nil {
			return "", nil, verr
		}
		return msg, append([]string{c.out}, vaultArtifacts...), nil
	})
}

func runUnPAC(args []string, stdout, stderr io.Writer) int {
	fs := newFlagSet("unpac", "usage: adioe-kerbops unpac [flags]", stderr)
	var c commonFlags
	registerCommon(fs, &c)
	if err := cli.ParseInterspersed(fs, args); err != nil {
		return cli.ExitUsage
	}
	if fs.NArg() != 0 || !c.requireDC(stderr) {
		fmt.Fprintln(stderr, "error: --dc is required")
		return cli.ExitUsage
	}
	opts := c.clientOptions()
	return oprun.ExecutePinned(oprun.Spec{
		Capability:   capability("unpac", "Run UnPAC-the-hash on a TGT", "high"),
		WorkspaceDir: c.wsDir, Authorized: c.authorized, DryRun: c.dryRun, Gate: newGate(),
		Targets: kerberosTargets(&c, strings.TrimSpace(c.auth.DC)), Endpoints: policy.KerberosKDCEndpoints(strings.TrimSpace(c.auth.DC), authRealmKDCs(c.auth)), Args: args,
	}, stdout, stderr, func(w *corews.Workspace, approved []policy.Endpoint) (string, []string, error) {
		if err := pinKDC(&opts, approved, &c); err != nil {
			return "", nil, err
		}
		hashes, err := kerberos.UnPAC(opts)
		if err != nil {
			return "", nil, err
		}
		fmt.Fprintln(stdout, hashes)
		vaultArtifacts, verr := saveKerbopsSecret(w, "kerbops/unpac", []byte(hashes+"\n"), stderr)
		if verr != nil {
			return "", nil, verr
		}
		return "UnPAC-the-hash completed (hashes printed to stdout)", vaultArtifacts, nil
	})
}
