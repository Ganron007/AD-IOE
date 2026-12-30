// Package adforensics implements the adioe-adforensics CLI: offline AD and
// local secret analysis (ntds.dit, SAM, SECURITY/LSA/cache, boot key) with the
// same rule engine and workspace model as every other ADIOE tool.
package adforensics

import (
	"encoding/hex"
	"flag"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"sort"
	"strings"
	"time"

	"github.com/Ganron007/AD-IOE/internal/adapters/offline"
	"github.com/Ganron007/AD-IOE/internal/cli"
	"github.com/Ganron007/AD-IOE/internal/core/fsutil"
	"github.com/Ganron007/AD-IOE/internal/core/model"
	"github.com/Ganron007/AD-IOE/internal/core/report"
	"github.com/Ganron007/AD-IOE/internal/core/rules"
	corews "github.com/Ganron007/AD-IOE/internal/core/workspace"
)

// Run executes the adioe-adforensics CLI.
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
	case "bootkey":
		return runBootkey(args[1:], stdout, stderr)
	case "sam":
		return runSAM(args[1:], stdout, stderr)
	case "lsa":
		return runLSA(args[1:], stdout, stderr)
	case "cache":
		return runCache(args[1:], stdout, stderr)
	case "ntds":
		return runNTDS(args[1:], stdout, stderr)
	case "keycred":
		if len(args) < 2 || args[1] != "list" {
			fmt.Fprintln(stderr, "error: usage: adioe-adforensics keycred list <file>")
			return cli.ExitUsage
		}
		return runKeyCredList(args[2:], stdout, stderr)
	case "dpapi":
		if len(args) < 2 || args[1] != "decrypt" {
			fmt.Fprintln(stderr, "error: usage: adioe-adforensics dpapi decrypt <blob-file>")
			return cli.ExitUsage
		}
		return runDPAPIDecrypt(args[2:], stdout, stderr)
	case "triage":
		return runTriage(args[1:], stdout, stderr)
	case "audit":
		return runAudit(args[1:], stdout, stderr)
	case "report":
		return runReport(args[1:], stdout, stderr)
	case "export-secrets":
		return runExportSecrets(args[1:], stdout, stderr)
	case "version", "--version", "-v":
		fmt.Fprintf(stdout, "adioe-adforensics %s\n", cli.Version)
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
	fmt.Fprint(w, `adioe-adforensics — offline AD and local secret analysis

Usage:
  adioe-adforensics bootkey [--json] <SYSTEM>
  adioe-adforensics sam [--system <SYSTEM>] [--bootkey <hex>] [--json] <SAM>
  adioe-adforensics lsa secrets [--system <SYSTEM>] [--bootkey <hex>] [--include-history] [--json] <SECURITY>
  adioe-adforensics lsa cache   [--system <SYSTEM>] [--bootkey <hex>] [--json] <SECURITY>
  adioe-adforensics cache ...   (alias of lsa cache)
  adioe-adforensics ntds [dump|attributes] [--system <SYSTEM>] [--bootkey <hex>] [--json] <ntds.dit>
  adioe-adforensics keycred list [--json] <snapshot-or-text-file>
  adioe-adforensics dpapi decrypt [flags] <blob-file> --masterkey <file> (--password <pw> --sid <SID> | --nt-hash <hex> --sid <SID> | --backup-key <PEM>)
  adioe-adforensics triage [flags] <evidence-dir | files...>
  adioe-adforensics audit -w <workspace> [--format md|html|json|yaml|csv] [-o <file>]
  adioe-adforensics report -w <workspace> [--format md|html|json|yaml|csv] [-o <file>]
  adioe-adforensics export-secrets [flags] --out <file> <evidence-dir | files...>

triage flags: --workspace/-w <dir>, --format md|html|json|yaml|csv, -o/--output <file>,
              --system/--sam/--security/--ntds <explicit paths>, --bootkey <hex>.

Commands that print hashes or secrets do so explicitly on stdout; triage/report
output never contains secret material. export-secrets writes plaintext secret
lines to the requested file (mode 0600). Flags may appear before or after positional arguments.

Exit codes: 0 ok, 1 error, 2 usage, 4 verification failed.
`)
}

func newFlagSet(name, usageLine string, stderr io.Writer) *flag.FlagSet {
	fs := flag.NewFlagSet(name, flag.ContinueOnError)
	fs.SetOutput(stderr)
	fs.Usage = func() { fmt.Fprintln(stderr, usageLine) }
	return fs
}

func decodeBootKeyHex(s string) ([]byte, error) {
	b, err := hex.DecodeString(strings.TrimSpace(s))
	if err != nil {
		return nil, fmt.Errorf("invalid boot key hex: %w", err)
	}
	if len(b) != 16 {
		return nil, fmt.Errorf("boot key must be 16 bytes (32 hex chars)")
	}
	return b, nil
}

func resolveBootKey(systemPath, bootKeyHex, artifactContext string) ([]byte, error) {
	if bootKeyHex != "" {
		return decodeBootKeyHex(bootKeyHex)
	}
	if systemPath == "" {
		return nil, fmt.Errorf("--system <SYSTEM hive> or --bootkey <hex> is required")
	}
	return offline.DeriveBootKey(systemPath)
}

func runBootkey(args []string, stdout, stderr io.Writer) int {
	fs := newFlagSet("bootkey", "usage: adioe-adforensics bootkey [--json] <SYSTEM>", stderr)
	asJSON := fs.Bool("json", false, "output JSON")
	if err := cli.ParseInterspersed(fs, args); err != nil {
		return cli.ExitUsage
	}
	if fs.NArg() != 1 {
		fmt.Fprintln(stderr, "error: exactly one SYSTEM hive argument is required")
		return cli.ExitUsage
	}
	key, err := offline.DeriveBootKey(fs.Arg(0))
	if err != nil {
		fmt.Fprintf(stderr, "error: %v\n", err)
		return cli.ExitError
	}
	if *asJSON {
		_ = cli.WriteJSON(stdout, struct {
			BootKeyHex string `json:"boot_key_hex"`
		}{hex.EncodeToString(key)})
		return cli.ExitOK
	}
	fmt.Fprintln(stdout, hex.EncodeToString(key))
	return cli.ExitOK
}

type samJSON struct {
	Name            string `json:"name"`
	RID             uint32 `json:"rid"`
	LMHash          string `json:"lm_hash"`
	NTHash          string `json:"nt_hash"`
	Disabled        bool   `json:"disabled"`
	PasswordLastSet string `json:"pwd_last_set,omitempty"`
}

func runSAM(args []string, stdout, stderr io.Writer) int {
	fs := newFlagSet("sam", "usage: adioe-adforensics sam [--system <SYSTEM>] [--bootkey <hex>] [--json] <SAM>", stderr)
	system := fs.String("system", "", "SYSTEM hive path")
	bootKeyHex := fs.String("bootkey", "", "16-byte boot key hex")
	asJSON := fs.Bool("json", false, "output JSON")
	if err := cli.ParseInterspersed(fs, args); err != nil {
		return cli.ExitUsage
	}
	if fs.NArg() != 1 {
		fmt.Fprintln(stderr, "error: exactly one SAM hive argument is required")
		return cli.ExitUsage
	}
	bootKey, err := resolveBootKey(*system, *bootKeyHex, "")
	if err != nil {
		fmt.Fprintf(stderr, "error: %v\n", err)
		return cli.ExitUsage
	}
	accounts, err := offline.DumpSAMWithBootKey(fs.Arg(0), bootKey)
	if err != nil {
		fmt.Fprintf(stderr, "error: %v\n", err)
		return cli.ExitError
	}
	if *asJSON {
		out := make([]samJSON, 0, len(accounts))
		for _, a := range accounts {
			j := samJSON{Name: a.Name, RID: a.RID, LMHash: a.LMHashHex(), NTHash: a.NTHashHex(), Disabled: a.Disabled}
			if !a.PasswordLastSet.IsZero() {
				j.PasswordLastSet = a.PasswordLastSet.Format(time.RFC3339)
			}
			out = append(out, j)
		}
		_ = cli.WriteJSON(stdout, out)
		return cli.ExitOK
	}
	for _, a := range accounts {
		fmt.Fprintln(stdout, a.SecretsdumpLine())
	}
	return cli.ExitOK
}

func runLSA(args []string, stdout, stderr io.Writer) int {
	if len(args) == 0 {
		usage(stderr)
		return cli.ExitUsage
	}
	switch args[0] {
	case "secrets":
		return runLSASecrets(args[1:], stdout, stderr)
	case "cache":
		return runCache(args[1:], stdout, stderr)
	default:
		fmt.Fprintf(stderr, "unknown lsa subcommand %q (valid: secrets, cache)\n", args[0])
		return cli.ExitUsage
	}
}

func runLSASecrets(args []string, stdout, stderr io.Writer) int {
	fs := newFlagSet("lsa secrets", "usage: adioe-adforensics lsa secrets [--system <SYSTEM>] [--bootkey <hex>] [--include-history] [--json] <SECURITY>", stderr)
	system := fs.String("system", "", "SYSTEM hive path")
	bootKeyHex := fs.String("bootkey", "", "16-byte boot key hex")
	includeHistory := fs.Bool("include-history", false, "include OldVal secrets")
	asJSON := fs.Bool("json", false, "output JSON")
	if err := cli.ParseInterspersed(fs, args); err != nil {
		return cli.ExitUsage
	}
	if fs.NArg() != 1 {
		fmt.Fprintln(stderr, "error: exactly one SECURITY hive argument is required")
		return cli.ExitUsage
	}
	bootKey, err := resolveBootKey(*system, *bootKeyHex, "")
	if err != nil {
		fmt.Fprintf(stderr, "error: %v\n", err)
		return cli.ExitUsage
	}
	secrets, err := offline.DumpLSASecretsWithBootKey(fs.Arg(0), bootKey, *includeHistory)
	if err != nil {
		fmt.Fprintf(stderr, "error: %v\n", err)
		return cli.ExitError
	}
	type secretJSON struct {
		Name    string `json:"name"`
		History bool   `json:"history"`
		Value   string `json:"value"`
	}
	if *asJSON {
		out := make([]secretJSON, 0, len(secrets))
		for _, s := range secrets {
			out = append(out, secretJSON{Name: s.Name, History: s.History, Value: formatLSASecret(s)})
		}
		_ = cli.WriteJSON(stdout, out)
		return cli.ExitOK
	}
	for _, s := range secrets {
		name := s.Name
		if s.History {
			name += "_history"
		}
		fmt.Fprintf(stdout, "%s: %s\n", name, formatLSASecret(s))
	}
	return cli.ExitOK
}

func formatLSASecret(s offline.LSASecret) string {
	raw := s.Raw
	upper := strings.ToUpper(s.Name)
	switch {
	case strings.HasPrefix(upper, "DPAPI_SYSTEM") && len(raw) >= 44:
		return fmt.Sprintf("dpapi_machinekey:0x%s dpapi_userkey:0x%s", hex.EncodeToString(raw[4:24]), hex.EncodeToString(raw[24:44]))
	case strings.HasPrefix(upper, "_SC_") || strings.HasPrefix(upper, "DEFAULTPASSWORD") || strings.HasPrefix(upper, "ASPNET_WP_PASSWORD"):
		if txt := decodeUTF16(raw); txt != "" {
			return txt
		}
	}
	return "0x" + hex.EncodeToString(raw)
}

func decodeUTF16(b []byte) string {
	var sb strings.Builder
	for i := 0; i+1 < len(b); i += 2 {
		c := uint16(b[i]) | uint16(b[i+1])<<8
		if c == 0 {
			break
		}
		sb.WriteRune(rune(c))
	}
	return strings.TrimSpace(sb.String())
}

func runCache(args []string, stdout, stderr io.Writer) int {
	fs := newFlagSet("cache", "usage: adioe-adforensics cache [--system <SYSTEM>] [--bootkey <hex>] [--json] <SECURITY>", stderr)
	system := fs.String("system", "", "SYSTEM hive path")
	bootKeyHex := fs.String("bootkey", "", "16-byte boot key hex")
	asJSON := fs.Bool("json", false, "output JSON")
	if err := cli.ParseInterspersed(fs, args); err != nil {
		return cli.ExitUsage
	}
	if fs.NArg() != 1 {
		fmt.Fprintln(stderr, "error: exactly one SECURITY hive argument is required")
		return cli.ExitUsage
	}
	bootKey, err := resolveBootKey(*system, *bootKeyHex, "")
	if err != nil {
		fmt.Fprintf(stderr, "error: %v\n", err)
		return cli.ExitUsage
	}
	creds, err := offline.DumpCachedCredentialsWithBootKey(fs.Arg(0), bootKey)
	if err != nil {
		fmt.Fprintf(stderr, "error: %v\n", err)
		return cli.ExitError
	}
	if *asJSON {
		_ = cli.WriteJSON(stdout, creds)
		return cli.ExitOK
	}
	for _, c := range creds {
		fmt.Fprintf(stdout, "%s/%s:%s\n", c.Domain, c.Username, c.DCC2Hashcat())
	}
	return cli.ExitOK
}

func runNTDS(args []string, stdout, stderr io.Writer) int {
	if len(args) > 0 && args[0] == "attributes" {
		return runNTDSAttributes(args[1:], stdout, stderr)
	}
	if len(args) > 0 && args[0] == "dump" {
		args = args[1:]
	}
	fs := newFlagSet("ntds", "usage: adioe-adforensics ntds [dump|attributes] [--system <SYSTEM>] [--bootkey <hex>] [--json] <ntds.dit>", stderr)
	system := fs.String("system", "", "SYSTEM hive path")
	bootKeyHex := fs.String("bootkey", "", "16-byte boot key hex")
	asJSON := fs.Bool("json", false, "output JSON")
	if err := cli.ParseInterspersed(fs, args); err != nil {
		return cli.ExitUsage
	}
	if fs.NArg() != 1 {
		fmt.Fprintln(stderr, "error: exactly one ntds.dit path is required")
		return cli.ExitUsage
	}
	bootKey, err := resolveBootKey(*system, *bootKeyHex, "")
	if err != nil {
		fmt.Fprintf(stderr, "error: %v\n", err)
		return cli.ExitUsage
	}
	accounts, err := offline.LoadNTDS(fs.Arg(0), bootKey)
	if err != nil {
		fmt.Fprintf(stderr, "error: %v\n", err)
		return cli.ExitError
	}
	if *asJSON {
		type acctJSON struct {
			Name               string   `json:"name"`
			RID                uint32   `json:"rid"`
			UPN                string   `json:"upn,omitempty"`
			Enabled            bool     `json:"enabled"`
			LMHash             string   `json:"lm_hash"`
			NTHash             string   `json:"nt_hash"`
			SPNs               []string `json:"spns,omitempty"`
			SIDHistory         bool     `json:"sid_history"`
			PasswordLastSet    string   `json:"pwd_last_set,omitempty"`
			LastLogonTimestamp string   `json:"last_logon_timestamp,omitempty"`
		}
		out := make([]acctJSON, 0, len(accounts))
		for _, a := range accounts {
			j := acctJSON{Name: a.SAMAccountName, RID: a.RID, UPN: a.UPN, Enabled: a.Enabled, LMHash: a.LMHashHex(), NTHash: a.NTHashHex(), SPNs: a.SPNs, SIDHistory: a.SIDHistoryPresent}
			if !a.PasswordLastSet.IsZero() {
				j.PasswordLastSet = a.PasswordLastSet.Format(time.RFC3339)
			}
			if !a.LastLogonTimestamp.IsZero() {
				j.LastLogonTimestamp = a.LastLogonTimestamp.Format(time.RFC3339)
			}
			out = append(out, j)
		}
		_ = cli.WriteJSON(stdout, out)
		return cli.ExitOK
	}
	for _, a := range accounts {
		fmt.Fprintln(stdout, a.SecretsdumpLine())
	}
	return cli.ExitOK
}

type evidenceSet struct {
	system, sam, security, ntds string
}

func discoverEvidence(paths []string) (evidenceSet, error) {
	var ev evidenceSet
	assign := func(name, path string) {
		switch strings.ToLower(name) {
		case "system":
			ev.system = path
		case "sam":
			ev.sam = path
		case "security":
			ev.security = path
		case "ntds.dit", "ntds":
			ev.ntds = path
		}
	}
	for _, p := range paths {
		info, err := os.Stat(p)
		if err != nil {
			return ev, err
		}
		if !info.IsDir() {
			assign(filepath.Base(p), p)
			continue
		}
		entries, err := os.ReadDir(p)
		if err != nil {
			return ev, err
		}
		for _, ent := range entries {
			if ent.IsDir() {
				continue
			}
			lower := strings.ToLower(ent.Name())
			switch lower {
			case "system", "sam", "security", "ntds.dit", "ntds":
				assign(lower, filepath.Join(p, ent.Name()))
			}
		}
	}
	if ev.system == "" && ev.sam == "" && ev.security == "" && ev.ntds == "" {
		return ev, fmt.Errorf("no recognized evidence files (SYSTEM, SAM, SECURITY, ntds.dit) found")
	}
	return ev, nil
}

func mergeEvidence(ev evidenceSet, system, sam, security, ntds string) evidenceSet {
	if system != "" {
		ev.system = system
	}
	if sam != "" {
		ev.sam = sam
	}
	if security != "" {
		ev.security = security
	}
	if ntds != "" {
		ev.ntds = ntds
	}
	return ev
}

func runTriage(args []string, stdout, stderr io.Writer) int {
	fs := newFlagSet("triage", "usage: adioe-adforensics triage [flags] <evidence-dir | files...>", stderr)
	system := fs.String("system", "", "SYSTEM hive path")
	sam := fs.String("sam", "", "SAM hive path")
	security := fs.String("security", "", "SECURITY hive path")
	ntdsPath := fs.String("ntds", "", "ntds.dit path")
	bootKeyHex := fs.String("bootkey", "", "16-byte boot key hex")
	workspaceDir := fs.String("workspace", "", "workspace directory")
	fs.StringVar(workspaceDir, "w", "", "workspace directory (alias)")
	format := fs.String("format", "md", "report format: md, html, json, yaml, csv")
	output := fs.String("output", "", "write report to file")
	fs.StringVar(output, "o", "", "write report to file (alias)")
	if err := cli.ParseInterspersed(fs, args); err != nil {
		return cli.ExitUsage
	}
	if fs.NArg() == 0 && *system == "" && *sam == "" && *security == "" && *ntdsPath == "" {
		fmt.Fprintln(stderr, "error: evidence directory/files or explicit --system/--sam/--security/--ntds paths are required")
		return cli.ExitUsage
	}
	formatLower := strings.ToLower(strings.TrimSpace(*format))
	switch formatLower {
	case "md", "markdown", "html", "json", "yaml", "yml", "csv":
	default:
		fmt.Fprintf(stderr, "error: invalid format %q (valid: md, html, json, yaml, csv)\n", *format)
		return cli.ExitUsage
	}
	ev, err := discoverEvidence(fs.Args())
	if err != nil && fs.NArg() > 0 {
		fmt.Fprintf(stderr, "error: %v\n", err)
		return cli.ExitError
	}
	ev = mergeEvidence(ev, *system, *sam, *security, *ntdsPath)
	if ev.system == "" && ev.sam == "" && ev.security == "" && ev.ntds == "" {
		fmt.Fprintln(stderr, "error: no evidence files provided")
		return cli.ExitUsage
	}

	var ws *corews.Workspace
	if *workspaceDir != "" {
		w, err := corews.Open(*workspaceDir)
		if err != nil {
			fmt.Fprintf(stderr, "error: %v\n", err)
			return cli.ExitError
		}
		ws = w
	}
	var artifactIDs []string
	ingest := func(path, kind, label string) (string, error) {
		if path == "" {
			return "", nil
		}
		if ws != nil {
			art, err := ws.IngestFile(path, kind, map[string]string{"label": label})
			if err != nil {
				return "", err
			}
			artifactIDs = append(artifactIDs, art.ArtifactID)
			return art.ArtifactID, nil
		}
		sha, _, err := corews.ComputeSHA256(path)
		if err != nil {
			return "", err
		}
		if len(sha) > 16 {
			sha = sha[:16]
		}
		return "file:" + sha, nil
	}

	var entities []model.Entity
	var bootKey []byte
	if *bootKeyHex != "" {
		bootKey, err = decodeBootKeyHex(*bootKeyHex)
		if err != nil {
			fmt.Fprintf(stderr, "error: invalid --bootkey: %v\n", err)
			return cli.ExitUsage
		}
	} else if ev.system != "" {
		sysID, ierr := ingest(ev.system, "system_hive", "SYSTEM")
		if ierr != nil {
			fmt.Fprintf(stderr, "error: ingest SYSTEM: %v\n", ierr)
			return cli.ExitError
		}
		_ = sysID
		bootKey, err = offline.DeriveBootKey(ev.system)
		if err != nil {
			fmt.Fprintf(stderr, "error: derive boot key: %v\n", err)
			return cli.ExitError
		}
	}
	if (ev.sam != "" || ev.security != "" || ev.ntds != "") && len(bootKey) != 16 {
		fmt.Fprintln(stderr, "error: boot key unavailable for secret hives (provide --system or --bootkey)")
		return cli.ExitError
	}

	if ev.sam != "" && len(bootKey) == 16 {
		samID, ierr := ingest(ev.sam, "sam_hive", "SAM")
		if ierr != nil {
			fmt.Fprintf(stderr, "error: ingest SAM: %v\n", ierr)
			return cli.ExitError
		}
		accounts, derr := offline.DumpSAMWithBootKey(ev.sam, bootKey)
		if derr != nil {
			fmt.Fprintf(stderr, "error: %v\n", derr)
			return cli.ExitError
		}
		entities = append(entities, offline.SAMEntities(accounts, samID)...)
	}
	if ev.security != "" && len(bootKey) == 16 {
		securityID, ierr := ingest(ev.security, "security_hive", "SECURITY")
		if ierr != nil {
			fmt.Fprintf(stderr, "error: ingest SECURITY: %v\n", ierr)
			return cli.ExitError
		}
		lsaSecrets, lerr := offline.DumpLSASecretsWithBootKey(ev.security, bootKey, false)
		if lerr != nil {
			fmt.Fprintf(stderr, "error: decrypt LSA secrets: %v\n", lerr)
			return cli.ExitError
		}
		for _, s := range lsaSecrets {
			entities = append(entities, model.Entity{
				Type: "lsa_secret", Key: s.Name, Name: s.Name,
				EvidenceRefs: []model.EvidenceRef{{ArtifactID: securityID, Locator: `SECURITY\Policy\Secrets\` + s.Name}},
				Data:         map[string]any{"history": s.History, "raw_length": len(s.Raw)},
			})
		}
		cached, cerr := offline.DumpCachedCredentialsWithBootKey(ev.security, bootKey)
		if cerr != nil {
			fmt.Fprintf(stderr, "error: decrypt cached credentials: %v\n", cerr)
			return cli.ExitError
		}
		for _, cc := range cached {
			entities = append(entities, model.Entity{
				Type: "cached_credential", Key: cc.Domain + `\` + cc.Username, Name: cc.Username,
				EvidenceRefs: []model.EvidenceRef{{ArtifactID: securityID, Locator: `SECURITY\Cache\` + cc.Username}},
				Data:         map[string]any{"domain": cc.Domain, "iteration_count": cc.IterationCount},
			})
		}
	}
	if ev.ntds != "" && len(bootKey) == 16 {
		ntdsID, ierr := ingest(ev.ntds, "ntds_dit", "ntds.dit")
		if ierr != nil {
			fmt.Fprintf(stderr, "error: ingest ntds.dit: %v\n", ierr)
			return cli.ExitError
		}
		accounts, derr := offline.LoadNTDS(ev.ntds, bootKey)
		if derr != nil {
			fmt.Fprintf(stderr, "error: %v\n", derr)
			return cli.ExitError
		}
		entities = append(entities, offline.NTDSEntities(accounts, ntdsID)...)
	}

	findings := rules.DefaultRegistry().Evaluate(rules.Context{Entities: entities, Now: time.Now().UTC()})

	if ws != nil {
		store, err := corews.OpenStore(ws.DBPath())
		if err != nil {
			fmt.Fprintf(stderr, "error: %v\n", err)
			return cli.ExitError
		}
		now := time.Now().UTC()
		snapID := fmt.Sprintf("adforensics-%d", now.UnixNano())
		if err := store.SaveSnapshot(model.Snapshot{ID: snapID, Kind: "adforensics", TakenAt: now, Meta: map[string]string{"source": "adforensics triage"}}, entities, findings); err != nil {
			_ = store.Close()
			fmt.Fprintf(stderr, "error: store snapshot: %v\n", err)
			return cli.ExitError
		}
		_ = store.Close()
		if _, err := ws.AppendAudit(corews.AuditRecord{CapabilityID: "investigate.adforensics.triage", Mutation: string(model.MutationRead), Profile: ws.Profile, ArgsRedacted: cli.RedactArgs(args), Result: "ok", Artifacts: artifactIDs}); err != nil {
			fmt.Fprintf(stderr, "error: audit: %v\n", err)
			return cli.ExitError
		}
		data, err := report.Build(ws)
		if err != nil {
			fmt.Fprintf(stderr, "error: %v\n", err)
			return cli.ExitError
		}
		rendered, err := report.Render(formatLower, data)
		if err != nil {
			fmt.Fprintf(stderr, "error: %v\n", err)
			return cli.ExitError
		}
		if *output != "" {
			if err := os.WriteFile(*output, rendered, 0o644); err != nil {
				fmt.Fprintf(stderr, "error: write output: %v\n", err)
				return cli.ExitError
			}
			cli.Statusf(stdout, "report written to %s (%d findings)\n", *output, len(findings))
			return cli.FindingsExitCode(findings)
		}
		_, _ = stdout.Write(rendered)
		return cli.FindingsExitCode(findings)
	}
	data := report.Data{
		GeneratedAt: time.Now().UTC(),
		Workspace:   report.WorkspaceSummary{Name: "offline-adforensics"},
		Findings:    findings,
		Counts:      corews.Counts{Findings: len(findings), Entities: len(entities)},
	}
	rendered, err := report.Render(formatLower, data)
	if err != nil {
		fmt.Fprintf(stderr, "error: %v\n", err)
		return cli.ExitError
	}
	if *output != "" {
		if err := os.WriteFile(*output, rendered, 0o644); err != nil {
			fmt.Fprintf(stderr, "error: write output: %v\n", err)
			return cli.ExitError
		}
		cli.Statusf(stdout, "report written to %s (%d findings)\n", *output, len(findings))
		return cli.FindingsExitCode(findings)
	}
	_, _ = stdout.Write(rendered)
	return cli.FindingsExitCode(findings)
}

func runExportSecrets(args []string, stdout, stderr io.Writer) int {
	fs := newFlagSet("export-secrets", "usage: adioe-adforensics export-secrets [flags] --out <file> <evidence-dir | files...>", stderr)
	system := fs.String("system", "", "SYSTEM hive path")
	sam := fs.String("sam", "", "SAM hive path")
	security := fs.String("security", "", "SECURITY hive path")
	ntdsPath := fs.String("ntds", "", "ntds.dit path")
	bootKeyHex := fs.String("bootkey", "", "16-byte boot key hex")
	outPath := fs.String("out", "", "output file (written 0600)")
	fs.StringVar(outPath, "o", "", "output file (alias)")
	workspaceDir := fs.String("workspace", "", "workspace directory")
	fs.StringVar(workspaceDir, "w", "", "workspace directory (alias)")
	if err := cli.ParseInterspersed(fs, args); err != nil {
		return cli.ExitUsage
	}
	if strings.TrimSpace(*outPath) == "" {
		fmt.Fprintln(stderr, "error: --out <file> is required")
		return cli.ExitUsage
	}
	if cli.ActiveGlobal().SaveSecrets && strings.TrimSpace(*workspaceDir) == "" {
		fmt.Fprintln(stderr, "error: --save-secrets requires -w/--workspace")
		return cli.ExitUsage
	}
	ev, err := discoverEvidence(fs.Args())
	if err != nil && fs.NArg() > 0 {
		fmt.Fprintf(stderr, "error: %v\n", err)
		return cli.ExitError
	}
	ev = mergeEvidence(ev, *system, *sam, *security, *ntdsPath)
	if ev.system == "" && ev.sam == "" && ev.security == "" && ev.ntds == "" {
		fmt.Fprintln(stderr, "error: no evidence files provided")
		return cli.ExitUsage
	}
	var bootKey []byte
	if *bootKeyHex != "" {
		bootKey, err = decodeBootKeyHex(*bootKeyHex)
	} else if ev.system != "" {
		bootKey, err = offline.DeriveBootKey(ev.system)
	}
	if err != nil && (ev.sam != "" || ev.security != "" || ev.ntds != "") {
		fmt.Fprintf(stderr, "error: boot key unavailable: %v\n", err)
		return cli.ExitError
	}
	var lines []string
	if ev.sam != "" && len(bootKey) == 16 {
		accounts, err := offline.DumpSAMWithBootKey(ev.sam, bootKey)
		if err != nil {
			fmt.Fprintf(stderr, "error: %v\n", err)
			return cli.ExitError
		}
		for _, a := range accounts {
			lines = append(lines, a.SecretsdumpLine())
		}
	}
	if ev.ntds != "" && len(bootKey) == 16 {
		accounts, err := offline.LoadNTDS(ev.ntds, bootKey)
		if err != nil {
			fmt.Fprintf(stderr, "error: %v\n", err)
			return cli.ExitError
		}
		for _, a := range accounts {
			lines = append(lines, a.SecretsdumpLine())
		}
	}
	if ev.security != "" && len(bootKey) == 16 {
		secrets, err := offline.DumpLSASecretsWithBootKey(ev.security, bootKey, false)
		if err == nil {
			sort.Slice(secrets, func(i, j int) bool { return secrets[i].Name < secrets[j].Name })
			for _, s := range secrets {
				lines = append(lines, fmt.Sprintf("%s:%s", s.Name, hex.EncodeToString(s.Raw)))
			}
		}
		creds, err := offline.DumpCachedCredentialsWithBootKey(ev.security, bootKey)
		if err == nil {
			for _, c := range creds {
				lines = append(lines, fmt.Sprintf("%s/%s:%s", c.Domain, c.Username, c.DCC2Hashcat()))
			}
		}
	}
	content := strings.Join(lines, "\n")
	if content != "" {
		content += "\n"
	}
	if err := fsutil.WriteFileAtomic0600(*outPath, []byte(content)); err != nil {
		fmt.Fprintf(stderr, "error: write secrets: %v\n", err)
		return cli.ExitError
	}
	if err := os.Chmod(*outPath, 0o600); err != nil {
		fmt.Fprintf(stderr, "error: chmod secrets: %v\n", err)
		return cli.ExitError
	}
	var vaultPath string
	if *workspaceDir != "" {
		w, werr := corews.Open(*workspaceDir)
		if werr != nil {
			fmt.Fprintf(stderr, "error: audit: open workspace: %v\n", werr)
			return cli.ExitError
		}
		if cli.ActiveGlobal().SaveSecrets {
			vaultPath, err = cli.SaveVaultSecrets(w, map[string][]byte{"adforensics/export-secrets": []byte(content)}, stderr)
			if err != nil {
				fmt.Fprintf(stderr, "error: vault: %v\n", err)
				return cli.ExitError
			}
		}
		targets := []string{*outPath}
		if vaultPath != "" {
			targets = append(targets, vaultPath)
		}
		if _, aerr := w.AppendAudit(corews.AuditRecord{
			CapabilityID: "investigate.adforensics.export-secrets",
			Mutation:     "read",
			ArgsRedacted: cli.RedactArgs(args),
			Result:       "ok",
			Targets:      targets,
		}); aerr != nil {
			fmt.Fprintf(stderr, "error: audit: %v\n", aerr)
			return cli.ExitError
		}
	}
	if vaultPath != "" {
		cli.Statusf(stdout, "exported %d secret line(s) to %s and vault %s\n", len(lines), *outPath, vaultPath)
	} else {
		cli.Statusf(stdout, "exported %d secret line(s) to %s\n", len(lines), *outPath)
	}
	return cli.ExitOK
}
