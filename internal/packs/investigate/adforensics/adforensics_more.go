package adforensics

import (
	"encoding/hex"
	"encoding/json"
	"fmt"
	"io"
	"os"
	"strings"
	"time"

	"github.com/Ganron007/AD-IOE/internal/adapters/keycred"
	"github.com/Ganron007/AD-IOE/internal/adapters/offline"
	"github.com/Ganron007/AD-IOE/internal/cli"
	"github.com/Ganron007/AD-IOE/internal/core/fsutil"
	"github.com/Ganron007/AD-IOE/internal/core/model"
	"github.com/Ganron007/AD-IOE/internal/core/report"
	"github.com/Ganron007/AD-IOE/internal/core/rules"
	corews "github.com/Ganron007/AD-IOE/internal/core/workspace"
)

func runKeyCredList(args []string, stdout, stderr io.Writer) int {
	fs := newFlagSet("keycred list", "usage: adioe-adforensics keycred list [--json] [-w <workspace>] <snapshot-or-text-file>", stderr)
	asJSON := fs.Bool("json", false, "output JSON")
	wsDir := fs.String("workspace", "", "optional workspace for audit")
	fs.StringVar(wsDir, "w", "", "optional workspace (alias)")
	if err := cli.ParseInterspersed(fs, args); err != nil {
		return cli.ExitUsage
	}
	if fs.NArg() != 1 {
		fmt.Fprintln(stderr, "error: exactly one snapshot/text file is required")
		return cli.ExitUsage
	}
	path := fs.Arg(0)
	data, err := os.ReadFile(path)
	if err != nil {
		fmt.Fprintf(stderr, "error: %v\n", err)
		return cli.ExitError
	}
	var credentials []keycred.Credential
	var entities []model.Entity
	if json.Valid(data) {
		var snapshot struct {
			Entities []model.Entity `json:"entities"`
		}
		if err := json.Unmarshal(data, &snapshot); err == nil && len(snapshot.Entities) > 0 {
			entities = snapshot.Entities
		} else if err := json.Unmarshal(data, &entities); err != nil {
			fmt.Fprintf(stderr, "error: parse snapshot JSON: %v\n", err)
			return cli.ExitError
		}
		for _, e := range entities {
			if e.Type != "key_credential" {
				continue
			}
			cred := keycred.Credential{
				Identifier: stringField(e.Data, "identifier"), KeyHash: stringField(e.Data, "key_hash"),
				KeyMaterialFP: stringField(e.Data, "key_material_fp"), Usage: stringField(e.Data, "usage"),
				Source: stringField(e.Data, "source"), DeviceID: stringField(e.Data, "device_id"),
				IntegrityValid: boolField(e.Data, "integrity_valid"), Anomalous: boolField(e.Data, "anomalous"),
				AnomalyReasons: stringSliceField(e.Data, "anomaly_reasons"),
			}
			credentials = append(credentials, cred)
		}
	} else {
		for _, line := range strings.Split(strings.ReplaceAll(string(data), "\r\n", "\n"), "\n") {
			line = strings.TrimSpace(line)
			if line == "" {
				continue
			}
			cred, err := keycred.ParseDNWithBinary(line)
			if err != nil {
				fmt.Fprintf(stderr, "error: parse KeyCredentialLink line: %v\n", err)
				return cli.ExitError
			}
			credentials = append(credentials, cred)
		}
	}
	if *asJSON {
		_ = cli.WriteJSON(stdout, credentials)
	} else {
		for _, c := range credentials {
			fmt.Fprintf(stdout, "%s usage=%s source=%s integrity=%t anomalous=%t reasons=%s\n", c.Identifier, c.Usage, c.Source, c.IntegrityValid, c.Anomalous, strings.Join(c.AnomalyReasons, ","))
		}
		if len(credentials) == 0 {
			fmt.Fprintln(stdout, "no KeyCredentialLink entries found")
		}
	}
	if err := appendOfflineAudit(*wsDir, "investigate.adforensics.keycred.list", path, fmt.Sprintf("%d KeyCredentialLink entries", len(credentials))); err != nil {
		fmt.Fprintf(stderr, "error: %v\n", err)
		return cli.ExitError
	}
	return cli.ExitOK
}

func runDPAPIDecrypt(args []string, stdout, stderr io.Writer) int {
	fs := newFlagSet("dpapi decrypt", "usage: adioe-adforensics dpapi decrypt [flags] <blob-file>", stderr)
	masterKey := fs.String("masterkey", "", "DPAPI master-key file")
	password := fs.String("password", "", "user password")
	sid := fs.String("sid", "", "user SID")
	ntHash := fs.String("nt-hash", "", "NT password hash hex")
	sha1Hash := fs.String("sha1-hash", "", "SHA1 password hash hex")
	backupKey := fs.String("backup-key", "", "domain backup RSA private key PEM")
	entropyHex := fs.String("entropy-hex", "", "application entropy hex")
	out := fs.String("out", "", "write plaintext to file (0600)")
	wsDir := fs.String("workspace", "", "optional workspace for audit")
	fs.StringVar(wsDir, "w", "", "optional workspace (alias)")
	if err := cli.ParseInterspersed(fs, args); err != nil {
		return cli.ExitUsage
	}
	if fs.NArg() != 1 || strings.TrimSpace(*masterKey) == "" {
		fmt.Fprintln(stderr, "error: a blob file and --masterkey are required")
		return cli.ExitUsage
	}
	keySources := 0
	if *password != "" {
		keySources++
	}
	if *ntHash != "" || *sha1Hash != "" {
		keySources++
	}
	if *backupKey != "" {
		keySources++
	}
	if keySources != 1 {
		fmt.Fprintln(stderr, "error: choose exactly one of --password, --nt-hash/--sha1-hash, or --backup-key")
		return cli.ExitUsage
	}
	if *backupKey == "" && strings.TrimSpace(*sid) == "" {
		fmt.Fprintln(stderr, "error: --sid is required with password/hash master-key decryption")
		return cli.ExitUsage
	}
	entropy, err := hex.DecodeString(strings.TrimSpace(*entropyHex))
	if err != nil {
		fmt.Fprintf(stderr, "error: invalid --entropy-hex: %v\n", err)
		return cli.ExitUsage
	}
	blobRaw, err := os.ReadFile(fs.Arg(0))
	if err != nil {
		fmt.Fprintf(stderr, "error: %v\n", err)
		return cli.ExitError
	}
	masterRaw, err := os.ReadFile(*masterKey)
	if err != nil {
		fmt.Fprintf(stderr, "error: %v\n", err)
		return cli.ExitError
	}
	var master []byte
	switch {
	case *backupKey != "":
		keyPEM, readErr := os.ReadFile(*backupKey)
		if readErr != nil {
			fmt.Fprintf(stderr, "error: %v\n", readErr)
			return cli.ExitError
		}
		master, err = offline.DecryptDomainMasterKey(masterRaw, keyPEM)
		if err != nil {
			if aerr := appendOfflineAudit(*wsDir, "investigate.adforensics.dpapi.decrypt", fs.Arg(0), "error"); aerr != nil {
				fmt.Fprintf(stderr, "error: %v\n", aerr)
			}
			fmt.Fprintf(stderr, "error: %v\n", err)
			return cli.ExitError
		}
	case *password != "":
		master, err = offline.DecryptMasterKeyWithPassword(masterRaw, *password, *sid)
	default:
		hashHex := *ntHash
		if hashHex == "" {
			hashHex = *sha1Hash
		}
		hashBytes, decodeErr := hex.DecodeString(strings.TrimSpace(hashHex))
		if decodeErr != nil {
			fmt.Fprintf(stderr, "error: invalid password hash: %v\n", decodeErr)
			return cli.ExitUsage
		}
		master, err = offline.DecryptMasterKeyWithHash(masterRaw, hashBytes, *sid)
	}
	if err != nil {
		if aerr := appendOfflineAudit(*wsDir, "investigate.adforensics.dpapi.decrypt", fs.Arg(0), "error"); aerr != nil {
			fmt.Fprintf(stderr, "error: %v\n", aerr)
		}
		fmt.Fprintf(stderr, "error: %v\n", err)
		return cli.ExitError
	}
	plain, err := offline.DecryptDPAPIBlob(blobRaw, master, entropy)
	if err != nil {
		if aerr := appendOfflineAudit(*wsDir, "investigate.adforensics.dpapi.decrypt", fs.Arg(0), "error"); aerr != nil {
			fmt.Fprintf(stderr, "error: %v\n", aerr)
		}
		fmt.Fprintf(stderr, "error: %v\n", err)
		return cli.ExitError
	}
	if *out != "" {
		if err := fsutil.WriteFileAtomic0600(*out, plain); err != nil {
			fmt.Fprintf(stderr, "error: %v\n", err)
			return cli.ExitError
		}
	} else {
		_, _ = stdout.Write(plain)
		if len(plain) == 0 || plain[len(plain)-1] != '\n' {
			fmt.Fprintln(stdout)
		}
	}
	if err := appendOfflineAudit(*wsDir, "investigate.adforensics.dpapi.decrypt", fs.Arg(0), fmt.Sprintf("decrypted %d bytes", len(plain))); err != nil {
		fmt.Fprintf(stderr, "error: %v\n", err)
		return cli.ExitError
	}
	return cli.ExitOK
}

func runNTDSAttributes(args []string, stdout, stderr io.Writer) int {
	fs := newFlagSet("ntds attributes", "usage: adioe-adforensics ntds attributes [--system <SYSTEM>] [--bootkey <hex>] <ntds.dit>", stderr)
	system := fs.String("system", "", "SYSTEM hive path")
	bootKeyHex := fs.String("bootkey", "", "16-byte boot key hex")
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
	entities := offline.NTDSEntities(accounts, "")
	if err := cli.WriteJSON(stdout, entities); err != nil {
		fmt.Fprintf(stderr, "error: %v\n", err)
		return cli.ExitError
	}
	return cli.ExitOK
}

func runAudit(args []string, stdout, stderr io.Writer) int {
	fs := newFlagSet("audit", "usage: adioe-adforensics audit -w <workspace> [--format md|html|json|yaml|csv] [-o <file>]", stderr)
	wsDir := fs.String("workspace", "", "workspace directory")
	fs.StringVar(wsDir, "w", "", "workspace directory (alias)")
	format := fs.String("format", "md", "report format")
	output := fs.String("output", "", "output file")
	fs.StringVar(output, "o", "", "output file (alias)")
	if err := cli.ParseInterspersed(fs, args); err != nil {
		return cli.ExitUsage
	}
	if fs.NArg() != 0 || strings.TrimSpace(*wsDir) == "" {
		fmt.Fprintln(stderr, "error: -w/--workspace is required")
		return cli.ExitUsage
	}
	w, err := corews.Open(*wsDir)
	if err != nil {
		fmt.Fprintf(stderr, "error: %v\n", err)
		return cli.ExitError
	}
	store, err := corews.OpenStore(w.DBPath())
	if err != nil {
		fmt.Fprintf(stderr, "error: %v\n", err)
		return cli.ExitError
	}
	defer store.Close()
	sn, ok, err := store.LatestSnapshotOfKind("adforensics")
	if err != nil || !ok {
		fmt.Fprintln(stderr, "error: workspace has no snapshots")
		return cli.ExitError
	}
	entities, err := store.EntitiesBySnapshot(sn.ID)
	if err != nil {
		fmt.Fprintf(stderr, "error: %v\n", err)
		return cli.ExitError
	}
	findings := rules.DefaultRegistry().Evaluate(rules.Context{Entities: entities, Now: time.Now().UTC()})
	counts, _ := store.Counts()
	data := report.Data{GeneratedAt: time.Now().UTC(), Workspace: report.WorkspaceSummary{WorkspaceID: w.WorkspaceID, Name: w.Name, Kind: string(w.Kind), Profile: w.Profile, CreatedAt: w.CreatedAt, CreatedBy: w.CreatedBy, ToolVersion: w.ToolVersion, Scope: w.Scope}, Counts: counts, Findings: findings, Note: "Audit re-run over latest offline snapshot " + sn.ID}
	return renderOfflineReport(stdout, stderr, *format, *output, data)
}

func runReport(args []string, stdout, stderr io.Writer) int {
	fs := newFlagSet("report", "usage: adioe-adforensics report -w <workspace> [--format md|html|json|yaml|csv] [-o <file>]", stderr)
	wsDir := fs.String("workspace", "", "workspace directory")
	fs.StringVar(wsDir, "w", "", "workspace directory (alias)")
	format := fs.String("format", "md", "report format")
	output := fs.String("output", "", "output file")
	fs.StringVar(output, "o", "", "output file (alias)")
	if err := cli.ParseInterspersed(fs, args); err != nil {
		return cli.ExitUsage
	}
	if fs.NArg() != 0 || strings.TrimSpace(*wsDir) == "" {
		fmt.Fprintln(stderr, "error: -w/--workspace is required")
		return cli.ExitUsage
	}
	w, err := corews.Open(*wsDir)
	if err != nil {
		fmt.Fprintf(stderr, "error: %v\n", err)
		return cli.ExitError
	}
	data, err := report.Build(w)
	if err != nil {
		fmt.Fprintf(stderr, "error: %v\n", err)
		return cli.ExitError
	}
	return renderOfflineReport(stdout, stderr, *format, *output, data)
}

func renderOfflineReport(stdout, stderr io.Writer, format, output string, data report.Data) int {
	normalized := strings.ToLower(strings.TrimSpace(format))
	if normalized == "yml" {
		normalized = "yaml"
	}
	if normalized == "markdown" {
		normalized = "md"
	}
	switch normalized {
	case "md", "html", "json", "yaml", "csv":
	default:
		fmt.Fprintf(stderr, "error: invalid format %q (valid: md, html, json, yaml, csv)\n", format)
		return cli.ExitUsage
	}
	rendered, err := report.Render(normalized, data)
	if err != nil {
		fmt.Fprintf(stderr, "error: %v\n", err)
		return cli.ExitError
	}
	if output != "" {
		if err := os.WriteFile(output, rendered, 0o644); err != nil {
			fmt.Fprintf(stderr, "error: %v\n", err)
			return cli.ExitError
		}
		cli.Statusf(stdout, "report written to %s\n", output)
		return cli.FindingsExitCode(data.Findings)
	}
	_, _ = stdout.Write(rendered)
	return cli.FindingsExitCode(data.Findings)
}

func appendOfflineAudit(wsDir, capability, target, result string) error {
	if strings.TrimSpace(wsDir) == "" {
		return nil
	}
	w, err := corews.Open(wsDir)
	if err != nil {
		return fmt.Errorf("audit: open workspace: %w", err)
	}
	if _, err := w.AppendAudit(corews.AuditRecord{CapabilityID: capability, Mutation: string(model.MutationRead), Profile: w.Profile, Targets: []string{target}, Result: result}); err != nil {
		return fmt.Errorf("audit: %w", err)
	}
	return nil
}

func stringField(data map[string]any, key string) string {
	v, _ := data[key].(string)
	return v
}

func boolField(data map[string]any, key string) bool {
	v, _ := data[key].(bool)
	return v
}

func stringSliceField(data map[string]any, key string) []string {
	switch v := data[key].(type) {
	case []string:
		return v
	case []any:
		out := make([]string, 0, len(v))
		for _, item := range v {
			if s, ok := item.(string); ok {
				out = append(out, s)
			}
		}
		return out
	}
	return nil
}
