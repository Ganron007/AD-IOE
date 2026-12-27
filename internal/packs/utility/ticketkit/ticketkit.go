// Package ticketkit implements the adioe-ticketkit utility CLI: ticket/cache
// inspection and conversion, hash helpers, GPP cpassword decryption and
// Windows error-code decoding. It is an offline utility with no network access.
package ticketkit

import (
	"flag"
	"fmt"
	"io"
	"strconv"
	"strings"

	kerberos "github.com/Ganron007/AD-IOE/internal/adapters/kerberos/ticket"
	"github.com/Ganron007/AD-IOE/internal/adapters/winutil"
	"github.com/Ganron007/AD-IOE/internal/cli"
)

// Run executes the adioe-ticketkit CLI.
func Run(args []string, stdout, stderr io.Writer) int {
	if len(args) == 0 {
		usage(stderr)
		return cli.ExitUsage
	}
	switch args[0] {
	case "inspect":
		return runInspect(args[1:], stdout, stderr)
	case "convert":
		return runConvert(args[1:], stdout, stderr)
	case "hash":
		return runHash(args[1:], stdout, stderr)
	case "gpp":
		return runGPP(args[1:], stdout, stderr)
	case "decode":
		return runDecode(args[1:], stdout, stderr)
	case "version", "--version", "-v":
		fmt.Fprintf(stdout, "adioe-ticketkit %s\n", cli.Version)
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
	fmt.Fprint(w, `adioe-ticketkit — offline ticket and credential utility

Usage:
  adioe-ticketkit inspect [--json] <file.ccache|file.kirbi|file.keytab>
  adioe-ticketkit convert [--out <file>] <file.ccache|file.kirbi>   (TGT conversion)
  adioe-ticketkit hash [--type nt|lm|dcc|dcc2] [--user <name>] [--rounds <n>] <password>
  adioe-ticketkit gpp decrypt <cpassword>
  adioe-ticketkit decode [--table ntstatus|hresult|win32] [--json] <code>
  adioe-ticketkit decode spn [--json] <service/host[:port]>
  adioe-ticketkit decode guid [--json] <uuid>
  adioe-ticketkit version

Exit codes: 0 ok, 1 error, 2 usage.
`)
}

func newFlagSet(name, usageLine string, stderr io.Writer) *flag.FlagSet {
	fs := flag.NewFlagSet(name, flag.ContinueOnError)
	fs.SetOutput(stderr)
	fs.Usage = func() { fmt.Fprintln(stderr, usageLine) }
	return fs
}

func runDecodeName(args []string, stdout, stderr io.Writer) int {
	kind := args[0]
	fs := newFlagSet("decode "+kind, "usage: adioe-ticketkit decode "+kind+" [--json] <value>", stderr)
	asJSON := fs.Bool("json", false, "output JSON")
	if err := cli.ParseInterspersed(fs, args[1:]); err != nil {
		return cli.ExitUsage
	}
	if fs.NArg() != 1 {
		fmt.Fprintln(stderr, "error: exactly one value is required")
		return cli.ExitUsage
	}
	if kind == "spn" {
		info, err := winutil.DecodeSPN(fs.Arg(0))
		if err != nil {
			fmt.Fprintf(stderr, "error: %v\n", err)
			return cli.ExitUsage
		}
		if *asJSON {
			_ = cli.WriteJSON(stdout, info)
		} else {
			fmt.Fprintf(stdout, "service=%s host=%s port=%d instance=%s service_name=%s\n", info.ServiceClass, info.Hostname, info.Port, info.InstanceName, info.ServiceName)
		}
		return cli.ExitOK
	}
	info, err := winutil.DecodeGUID(fs.Arg(0))
	if err != nil {
		fmt.Fprintf(stderr, "error: %v\n", err)
		return cli.ExitUsage
	}
	if *asJSON {
		_ = cli.WriteJSON(stdout, info)
	} else {
		fmt.Fprintln(stdout, info.Value)
	}
	return cli.ExitOK
}

func runInspect(args []string, stdout, stderr io.Writer) int {
	fs := newFlagSet("inspect", "usage: adioe-ticketkit inspect [--json] <file>", stderr)
	asJSON := fs.Bool("json", false, "output JSON")
	if err := cli.ParseInterspersed(fs, args); err != nil {
		return cli.ExitUsage
	}
	if fs.NArg() != 1 {
		fmt.Fprintln(stderr, "error: exactly one ticket file argument is required")
		return cli.ExitUsage
	}
	info, err := kerberos.InspectTicketFile(fs.Arg(0))
	if err != nil {
		fmt.Fprintf(stderr, "error: %v\n", err)
		return cli.ExitError
	}
	if *asJSON {
		_ = cli.WriteJSON(stdout, info)
		return cli.ExitOK
	}
	switch info.Format {
	case "ccache", "kirbi":
		fmt.Fprintf(stdout, "Format: %s\n", info.Format)
		if info.DefaultPrincipal != "" {
			fmt.Fprintf(stdout, "Default principal: %s\n", info.DefaultPrincipal)
		}
		fmt.Fprintf(stdout, "Tickets: %d\n", info.TicketCount)
		for _, c := range info.Credentials {
			fmt.Fprintf(stdout, "  %s -> %s (etype %d, %s .. %s)\n", c.Client, c.Server, c.EType, c.StartTime, c.EndTime)
		}
	case "keytab":
		fmt.Fprintf(stdout, "Format: keytab\nKeys: %d\n", len(info.Keys))
		for _, k := range info.Keys {
			fmt.Fprintf(stdout, "  %s (kvno %d, etype %d)\n", k.Principal, k.KVNO, k.EType)
		}
	}
	return cli.ExitOK
}

func runConvert(args []string, stdout, stderr io.Writer) int {
	fs := newFlagSet("convert", "usage: adioe-ticketkit convert [--out <file>] <file.ccache|file.kirbi>", stderr)
	out := fs.String("out", "", "output file")
	fs.StringVar(out, "o", "", "output file (alias)")
	if err := cli.ParseInterspersed(fs, args); err != nil {
		return cli.ExitUsage
	}
	if fs.NArg() != 1 || strings.TrimSpace(*out) == "" {
		fmt.Fprintln(stderr, "error: input file and --out <file> are required")
		return cli.ExitUsage
	}
	in := strings.ToLower(fs.Arg(0))
	switch {
	case strings.HasSuffix(in, ".ccache"):
		if err := kerberos.ConvertCCacheToKirbi(fs.Arg(0), *out); err != nil {
			fmt.Fprintf(stderr, "error: %v\n", err)
			return cli.ExitError
		}
	case strings.HasSuffix(in, ".kirbi"):
		if err := kerberos.ConvertKirbiToCCache(fs.Arg(0), *out); err != nil {
			fmt.Fprintf(stderr, "error: %v\n", err)
			return cli.ExitError
		}
	default:
		fmt.Fprintf(stderr, "error: unsupported input extension for %q (expected .ccache or .kirbi)\n", fs.Arg(0))
		return cli.ExitUsage
	}
	fmt.Fprintf(stdout, "wrote %s\n", *out)
	return cli.ExitOK
}

func runHash(args []string, stdout, stderr io.Writer) int {
	fs := newFlagSet("hash", "usage: adioe-ticketkit hash [--type nt|lm|dcc|dcc2] [--user <name>] [--rounds <n>] <password>", stderr)
	hashType := fs.String("type", "nt", "hash type: nt, lm, dcc, dcc2")
	user := fs.String("user", "", "username (required for dcc/dcc2)")
	rounds := fs.Int("rounds", 10240, "PBKDF2 rounds for dcc2")
	if err := cli.ParseInterspersed(fs, args); err != nil {
		return cli.ExitUsage
	}
	if fs.NArg() != 1 {
		fmt.Fprintln(stderr, "error: exactly one password argument is required")
		return cli.ExitUsage
	}
	password := fs.Arg(0)
	switch strings.ToLower(strings.TrimSpace(*hashType)) {
	case "nt":
		fmt.Fprintln(stdout, kerberos.HashNTHex(password))
	case "lm":
		fmt.Fprintln(stdout, kerberos.HashLMHex(password))
	case "dcc":
		if strings.TrimSpace(*user) == "" {
			fmt.Fprintln(stderr, "error: --user is required for dcc")
			return cli.ExitUsage
		}
		fmt.Fprintln(stdout, kerberos.HashDCCHex(*user, password))
	case "dcc2":
		if strings.TrimSpace(*user) == "" {
			fmt.Fprintln(stderr, "error: --user is required for dcc2")
			return cli.ExitUsage
		}
		fmt.Fprintln(stdout, kerberos.HashDCC2Hashcat(*user, password, *rounds))
	default:
		fmt.Fprintf(stderr, "error: invalid --type %q (valid: nt, lm, dcc, dcc2)\n", *hashType)
		return cli.ExitUsage
	}
	return cli.ExitOK
}

func runGPP(args []string, stdout, stderr io.Writer) int {
	if len(args) == 0 || args[0] != "decrypt" {
		fmt.Fprintln(stderr, "usage: adioe-ticketkit gpp decrypt <cpassword>")
		return cli.ExitUsage
	}
	if len(args) != 2 {
		fmt.Fprintln(stderr, "error: exactly one cpassword argument is required")
		return cli.ExitUsage
	}
	plain, err := kerberos.GPPDecrypt(args[1])
	if err != nil {
		fmt.Fprintf(stderr, "error: %v\n", err)
		return cli.ExitError
	}
	fmt.Fprintln(stdout, plain)
	return cli.ExitOK
}

func runDecode(args []string, stdout, stderr io.Writer) int {
	if len(args) > 0 && (args[0] == "spn" || args[0] == "guid") {
		return runDecodeName(args, stdout, stderr)
	}
	fs := newFlagSet("decode", "usage: adioe-ticketkit decode [--table ntstatus|hresult|win32] [--json] <code>", stderr)
	table := fs.String("table", "ntstatus", "error table: ntstatus, hresult, win32")
	asJSON := fs.Bool("json", false, "output JSON")
	if err := cli.ParseInterspersed(fs, args); err != nil {
		return cli.ExitUsage
	}
	if fs.NArg() != 1 {
		fmt.Fprintln(stderr, "error: exactly one error code argument is required")
		return cli.ExitUsage
	}
	code, err := strconv.ParseUint(strings.TrimSpace(fs.Arg(0)), 0, 32)
	if err != nil {
		fmt.Fprintf(stderr, "error: invalid error code %q (use decimal or 0x hex)\n", fs.Arg(0))
		return cli.ExitUsage
	}
	var decoded winutil.DecodedError
	switch strings.ToLower(strings.TrimSpace(*table)) {
	case "ntstatus", "nt_status":
		decoded = winutil.DecodeNTStatus(uint32(code))
	case "hresult":
		decoded = winutil.DecodeHRESULT(uint32(code))
	case "win32":
		decoded = winutil.DecodeWin32(uint32(code))
	default:
		fmt.Fprintf(stderr, "error: invalid --table %q (valid: ntstatus, hresult, win32)\n", *table)
		return cli.ExitUsage
	}
	if *asJSON {
		_ = cli.WriteJSON(stdout, decoded)
		return cli.ExitOK
	}
	if decoded.Description != "" {
		fmt.Fprintf(stdout, "%s — %s\n", decoded.Name, decoded.Description)
	} else {
		fmt.Fprintln(stdout, decoded.Name)
	}
	return cli.ExitOK
}
