// Package ticketkit implements the adioe-ticketkit utility CLI: ticket/cache
// inspection and conversion, hash helpers, GPP cpassword decryption and
// Windows error-code decoding. It is an offline utility with no network access.
package ticketkit

import (
	"flag"
	"fmt"
	"io"
	"os"
	"strconv"
	"strings"

	"golang.org/x/term"

	kerberos "github.com/Ganron007/AD-IOE/internal/adapters/kerberos/ticket"
	"github.com/Ganron007/AD-IOE/internal/adapters/winutil"
	"github.com/Ganron007/AD-IOE/internal/cli"
)

// Run executes the adioe-ticketkit CLI.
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
  adioe-ticketkit hash [--type nt|lm|dcc|dcc2] [--user <name>] [--rounds <n>] [--stdin]
  adioe-ticketkit gpp decrypt [--stdin]
  adioe-ticketkit decode [--table ntstatus|hresult|win32] [--json] <code>
  adioe-ticketkit decode spn [--json] <service/host[:port]>
  adioe-ticketkit decode guid [--json] <uuid>
  adioe-ticketkit version

Secrets are read from stdin or an interactive terminal, never positional arguments.
Exit codes: 0 ok, 1 error, 2 usage.
`)
}

var (
	secretStdin        io.Reader = os.Stdin
	isSecretTerminal             = func() bool { return term.IsTerminal(int(os.Stdin.Fd())) }
	readSecretTerminal           = func() ([]byte, error) { return term.ReadPassword(int(os.Stdin.Fd())) }
	maxSecretInput               = 1024 * 1024
)

func readSecretInput(useStdin bool, prompt string, stderr io.Writer) (string, error) {
	if useStdin {
		data, err := io.ReadAll(io.LimitReader(secretStdin, int64(maxSecretInput)+1))
		if err != nil {
			return "", fmt.Errorf("read secret from stdin: %w", err)
		}
		if len(data) > maxSecretInput {
			return "", fmt.Errorf("secret input exceeds %d bytes", maxSecretInput)
		}
		return strings.TrimRight(string(data), "\r\n"), nil
	}
	if !isSecretTerminal() {
		return "", fmt.Errorf("secret input requires --stdin or an interactive terminal")
	}
	fmt.Fprint(stderr, prompt)
	secret, err := readSecretTerminal()
	fmt.Fprintln(stderr)
	if err != nil {
		return "", fmt.Errorf("read secret from terminal: %w", err)
	}
	return string(secret), nil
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
	wsDir := fs.String("workspace", "", "workspace directory (required with --save-secrets)")
	fs.StringVar(wsDir, "w", "", "workspace directory (alias)")
	if err := cli.ParseInterspersed(fs, args); err != nil {
		return cli.ExitUsage
	}
	if fs.NArg() != 1 || strings.TrimSpace(*out) == "" {
		fmt.Fprintln(stderr, "error: input file and --out <file> are required")
		return cli.ExitUsage
	}
	if cli.ActiveGlobal().SaveSecrets && strings.TrimSpace(*wsDir) == "" {
		fmt.Fprintln(stderr, "error: --save-secrets requires -w/--workspace")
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
	if cli.ActiveGlobal().SaveSecrets {
		raw, err := os.ReadFile(*out)
		if err != nil {
			fmt.Fprintf(stderr, "error: vault: %v\n", err)
			return cli.ExitError
		}
		if _, err := cli.SaveVaultSecretsDir(*wsDir, map[string][]byte{"ticketkit/convert": raw}, stderr); err != nil {
			fmt.Fprintf(stderr, "error: vault: %v\n", err)
			return cli.ExitError
		}
	}
	cli.Statusf(stdout, "wrote %s\n", *out)
	return cli.ExitOK
}

func runHash(args []string, stdout, stderr io.Writer) int {
	fs := newFlagSet("hash", "usage: adioe-ticketkit hash [--type nt|lm|dcc|dcc2] [--user <name>] [--rounds <n>] [--stdin]", stderr)
	hashType := fs.String("type", "nt", "hash type: nt, lm, dcc, dcc2")
	user := fs.String("user", "", "username (required for dcc/dcc2)")
	rounds := fs.Int("rounds", 10240, "PBKDF2 rounds for dcc2")
	stdin := fs.Bool("stdin", false, "read the password from stdin")
	wsDir := fs.String("workspace", "", "workspace directory (required with --save-secrets)")
	fs.StringVar(wsDir, "w", "", "workspace directory (alias)")
	if err := cli.ParseInterspersed(fs, args); err != nil {
		return cli.ExitUsage
	}
	if cli.ActiveGlobal().SaveSecrets && strings.TrimSpace(*wsDir) == "" {
		fmt.Fprintln(stderr, "error: --save-secrets requires -w/--workspace")
		return cli.ExitUsage
	}
	if fs.NArg() != 0 {
		fmt.Fprintln(stderr, "error: positional secrets are not accepted; use --stdin or an interactive terminal")
		return cli.ExitUsage
	}
	kind := strings.ToLower(strings.TrimSpace(*hashType))
	switch kind {
	case "nt", "lm":
	case "dcc", "dcc2":
		if strings.TrimSpace(*user) == "" {
			fmt.Fprintf(stderr, "error: --user is required for %s\n", kind)
			return cli.ExitUsage
		}
		if kind == "dcc2" && (*rounds <= 0 || *rounds > 1_000_000) {
			fmt.Fprintln(stderr, "error: --rounds must be between 1 and 1000000")
			return cli.ExitUsage
		}
	default:
		fmt.Fprintf(stderr, "error: invalid --type %q (valid: nt, lm, dcc, dcc2)\n", *hashType)
		return cli.ExitUsage
	}
	password, err := readSecretInput(*stdin, "Password: ", stderr)
	if err != nil {
		fmt.Fprintf(stderr, "error: %v\n", err)
		return cli.ExitUsage
	}
	var output string
	switch kind {
	case "nt":
		output = kerberos.HashNTHex(password)
	case "lm":
		output = kerberos.HashLMHex(password)
	case "dcc":
		output = kerberos.HashDCCHex(*user, password)
	case "dcc2":
		output = kerberos.HashDCC2Hashcat(*user, password, *rounds)
	}
	fmt.Fprintln(stdout, output)
	if cli.ActiveGlobal().SaveSecrets {
		if _, err := cli.SaveVaultSecretsDir(*wsDir, map[string][]byte{"ticketkit/hash/" + kind: []byte(output + "\n")}, stderr); err != nil {
			fmt.Fprintf(stderr, "error: vault: %v\n", err)
			return cli.ExitError
		}
	}
	return cli.ExitOK
}

func runGPP(args []string, stdout, stderr io.Writer) int {
	if len(args) == 0 || args[0] != "decrypt" {
		fmt.Fprintln(stderr, "usage: adioe-ticketkit gpp decrypt [--stdin]")
		return cli.ExitUsage
	}
	fs := newFlagSet("gpp decrypt", "usage: adioe-ticketkit gpp decrypt [--stdin]", stderr)
	stdin := fs.Bool("stdin", false, "read the cpassword from stdin")
	wsDir := fs.String("workspace", "", "workspace directory (required with --save-secrets)")
	fs.StringVar(wsDir, "w", "", "workspace directory (alias)")
	if err := cli.ParseInterspersed(fs, args[1:]); err != nil {
		return cli.ExitUsage
	}
	if cli.ActiveGlobal().SaveSecrets && strings.TrimSpace(*wsDir) == "" {
		fmt.Fprintln(stderr, "error: --save-secrets requires -w/--workspace")
		return cli.ExitUsage
	}
	if fs.NArg() != 0 {
		fmt.Fprintln(stderr, "error: positional secrets are not accepted; use --stdin or an interactive terminal")
		return cli.ExitUsage
	}
	cpassword, err := readSecretInput(*stdin, "cpassword: ", stderr)
	if err != nil {
		fmt.Fprintf(stderr, "error: %v\n", err)
		return cli.ExitUsage
	}
	plain, err := kerberos.GPPDecrypt(cpassword)
	if err != nil {
		fmt.Fprintf(stderr, "error: %v\n", err)
		return cli.ExitError
	}
	fmt.Fprintln(stdout, plain)
	if cli.ActiveGlobal().SaveSecrets {
		if _, err := cli.SaveVaultSecretsDir(*wsDir, map[string][]byte{"ticketkit/gpp": []byte(plain + "\n")}, stderr); err != nil {
			fmt.Fprintf(stderr, "error: vault: %v\n", err)
			return cli.ExitError
		}
	}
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
