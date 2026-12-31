// Package adsnap implements the adioe-adsnap CLI: live read-only Active
// Directory snapshots via LDAP, rule audit of snapshots, and snapshot diffs.
package adsnap

import (
	"encoding/json"
	"flag"
	"fmt"
	"io"
	"os"
	"sort"
	"strings"
	"time"

	directory "github.com/Ganron007/AD-IOE/internal/adapters/directory/read"
	"github.com/Ganron007/AD-IOE/internal/cli"
	"github.com/Ganron007/AD-IOE/internal/core/model"
	"github.com/Ganron007/AD-IOE/internal/core/policy"
	"github.com/Ganron007/AD-IOE/internal/core/report"
	"github.com/Ganron007/AD-IOE/internal/core/rules"
	corews "github.com/Ganron007/AD-IOE/internal/core/workspace"
)

// Run executes the adioe-adsnap CLI.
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
	case "snapshot":
		return runSnapshot(args[1:], stdout, stderr)
	case "audit":
		return runAudit(args[1:], stdout, stderr)
	case "acl":
		if len(args) < 2 {
			fmt.Fprintln(stderr, "error: acl requires check or paths")
			return cli.ExitUsage
		}
		switch args[1] {
		case "check":
			return runACLCheck(args[2:], stdout, stderr)
		case "paths":
			return runACLPaths(args[2:], stdout, stderr)
		default:
			fmt.Fprintf(stderr, "error: unknown acl command %q\n", args[1])
			return cli.ExitUsage
		}
	case "keycred":
		if len(args) < 2 || args[1] != "list" {
			fmt.Fprintln(stderr, "error: usage: adioe-adsnap keycred list -w <workspace>")
			return cli.ExitUsage
		}
		return runKeyCredList(args[2:], stdout, stderr)
	case "adcs":
		return runADCS(args[1:], stdout, stderr)
	case "replication":
		return runReplication(args[1:], stdout, stderr)
	case "report":
		return runReport(args[1:], stdout, stderr)
	case "diff":
		return runDiff(args[1:], stdout, stderr)
	case "version", "--version", "-v":
		fmt.Fprintf(stdout, "adioe-adsnap %s\n", cli.Version)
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
	fmt.Fprint(w, `adioe-adsnap — live read-only Active Directory snapshot and audit

Usage:
  adioe-adsnap snapshot --dc <host> -w <workspace> [auth flags] [flags]
  adioe-adsnap audit -w <workspace> [--format md|html|json|yaml|csv] [-o <file>]
  adioe-adsnap acl check -w <workspace> <principal> [--json]
  adioe-adsnap acl paths -w <workspace> --from <A> --to <B> [--json]
  adioe-adsnap keycred list -w <workspace> [--account <name>] [--json]
  adioe-adsnap adcs enumerate -w <workspace> [--json]
  adioe-adsnap adcs posture -w <workspace> [--json]
  adioe-adsnap replication -w <workspace> [--json]
  adioe-adsnap diff [--json] [--save] <workspaceA> <workspaceB>
  adioe-adsnap report -w <workspace> [--format md|html|json|yaml|csv] [-o <file>]
  adioe-adsnap version

snapshot flags:
  --dc <host>                LDAP/DC host (required; must be in workspace scope)
  -w, --workspace <dir>      Workspace directory (required, kind=case with scope)
  --port <n>                 LDAP port (default 389, or 636 with --ldaps)
  --include-acls             Read nTSecurityDescriptor and project ACE entities
  --include-keycred          Parse msDS-KeyCredentialLink entries per account
  --include-replication      Read msDS-ReplAttributeMetaData blobs
  --read-gmsa                Request msDS-ManagedPassword and flag readable gMSA
  --include-adcs             Include ADCS templates, CAs, PKI containers and ESC data
  --http-enrollment-ca <ca>  Mark a CA's HTTP enrollment endpoint as exposed (repeatable)
  --weak-cert-binding        Assert StrongCertificateBindingEnforcement < 2 (ESC10)
  --no-icpr-encryption       Assert ICertPassage RPC encryption is not required (ESC11)
  --format md|html|json|yaml|csv  Report format (default md)
  -o, --output <file>        Write report to file
Auth flags: -u/--user, -p/--password, -d/--domain, -H/--hashes, -k/--kerberos, --ldaps, --starttls, --insecure.

diff: workspaceA is the baseline; workspaceB is current. --save persists baseline flags/findings into workspaceB.

Exit codes: 0 ok, 1 error, 2 usage, 3 policy denied, 4 verification failed.
`)
}

func newFlagSet(name, usageLine string, stderr io.Writer) *flag.FlagSet {
	fs := flag.NewFlagSet(name, flag.ContinueOnError)
	fs.SetOutput(stderr)
	fs.Usage = func() { fmt.Fprintln(stderr, usageLine) }
	return fs
}

// SaveSnapshot stores a snapshot, its entities and rule findings in a
// workspace. It returns the findings that were stored.
func SaveSnapshot(w *corews.Workspace, snapID, kind, source string, entities []model.Entity, now time.Time) ([]model.Finding, error) {
	if w == nil {
		return nil, fmt.Errorf("adsnap: nil workspace")
	}
	if now.IsZero() {
		now = time.Now().UTC()
	}
	for i := range entities {
		entities[i].SnapshotID = snapID
		if entities[i].FirstSeen.IsZero() {
			entities[i].FirstSeen = now
		}
		entities[i].LastSeen = now
	}
	findings := rules.DefaultRegistry().Evaluate(rules.Context{Entities: entities, Now: now})
	for i := range findings {
		findings[i].SnapshotID = snapID
	}
	store, err := corews.OpenStore(w.DBPath())
	if err != nil {
		return nil, err
	}
	defer store.Close()
	return findings, store.SaveSnapshot(model.Snapshot{ID: snapID, Kind: kind, TakenAt: now, Meta: map[string]string{"source": source}}, entities, findings)
}

// DiffResult is the entity-level difference between two snapshots.
type DiffResult struct {
	Added   []string `json:"added"`
	Removed []string `json:"removed"`
	Changed []string `json:"changed"`
}

// DiffEntities compares two entity sets by (type, key) and canonical Data JSON.
func DiffEntities(a, b []model.Entity) DiffResult {
	index := func(es []model.Entity) map[string]string {
		out := make(map[string]string, len(es))
		for _, e := range es {
			data, _ := json.Marshal(e.Data)
			out[e.Type+"|"+e.Key] = string(data)
		}
		return out
	}
	ma, mb := index(a), index(b)
	var res DiffResult
	for k, vb := range mb {
		va, ok := ma[k]
		if !ok {
			res.Added = append(res.Added, k)
		} else if va != vb {
			res.Changed = append(res.Changed, k)
		}
	}
	for k := range ma {
		if _, ok := mb[k]; !ok {
			res.Removed = append(res.Removed, k)
		}
	}
	sort.Strings(res.Added)
	sort.Strings(res.Removed)
	sort.Strings(res.Changed)
	return res
}

func auditSnapshotResult(w *corews.Workspace, host string, args []string, result string) error {
	if w == nil {
		return nil
	}
	authRef := ""
	if w.Authorization != nil {
		authRef = w.Authorization.Reference
	}
	if _, err := w.AppendAudit(corews.AuditRecord{
		CapabilityID: "investigate.adsnap.snapshot", Mutation: string(model.MutationRead), Profile: w.Profile,
		Targets: []string{host}, ArgsRedacted: cli.RedactArgs(args), AuthorizationRef: authRef, Result: result,
	}); err != nil {
		return fmt.Errorf("audit: %w", err)
	}
	return nil
}

func workspaceSummary(w *corews.Workspace) report.WorkspaceSummary {
	return report.WorkspaceSummary{
		WorkspaceID: w.WorkspaceID, Name: w.Name, Kind: string(w.Kind), Profile: w.Profile,
		CreatedAt: w.CreatedAt, CreatedBy: w.CreatedBy, ToolVersion: w.ToolVersion, Scope: w.Scope,
	}
}

// newGate builds the policy gate used by snapshot; tests replace it with a
// fake resolver so default tests perform no DNS I/O.
var newGate = func() *policy.Gate { return &policy.Gate{} }

// connectDirectory is a seam for tests to capture pinned directory options
// without performing network I/O.
var connectDirectory = directory.Connect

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

func logicalKDCHost(a cli.AuthFlags, fallback string) string {
	if host := strings.TrimSpace(a.DC); host != "" {
		return host
	}
	return strings.TrimSpace(fallback)
}

func snapshotKerberosEndpoints(a cli.AuthFlags, targetHost string) []policy.Endpoint {
	if !a.Kerberos {
		return nil
	}
	return policy.KerberosKDCEndpoints(logicalKDCHost(a, targetHost), authRealmKDCs(a))
}

func pinnedKerberos(a cli.AuthFlags, approved []policy.Endpoint, fallbackHost string) (string, map[string]string, error) {
	realms := authRealmKDCs(a)
	if !a.Kerberos {
		return strings.TrimSpace(a.DC), realms, nil
	}
	binding, err := policy.PinKerberosKDC(approved, logicalKDCHost(a, fallbackHost), realms)
	if err != nil {
		return "", nil, err
	}
	return binding.Home, binding.Realms, nil
}

func renderTo(stdout, stderr io.Writer, format string, data report.Data, output string) int {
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
			fmt.Fprintf(stderr, "error: write output: %v\n", err)
			return cli.ExitError
		}
		cli.Statusf(stdout, "report written to %s\n", output)
		return cli.FindingsExitCode(data.Findings)
	}
	_, _ = stdout.Write(rendered)
	return cli.FindingsExitCode(data.Findings)
}

func runSnapshot(args []string, stdout, stderr io.Writer) int {
	fs := newFlagSet("snapshot", "usage: adioe-adsnap snapshot --dc <host> -w <workspace> [flags]", stderr)
	var auth cli.AuthFlags
	auth.Register(fs)
	workspaceDir := fs.String("workspace", "", "workspace directory")
	fs.StringVar(workspaceDir, "w", "", "workspace directory (alias)")
	port := fs.Int("port", 0, "LDAP port")
	includeACLs := fs.Bool("include-acls", false, "read security descriptors and project ACE entities")
	includeKeyCred := fs.Bool("include-keycred", false, "parse msDS-KeyCredentialLink entries")
	includeReplication := fs.Bool("include-replication", false, "read msDS-ReplAttributeMetaData")
	readGMSA := fs.Bool("read-gmsa", false, "request msDS-ManagedPassword")
	includeADCS := fs.Bool("include-adcs", false, "include ADCS templates/CAs/PKI ACLs")
	var httpEnrollmentCAs cli.StringList
	fs.Var(&httpEnrollmentCAs, "http-enrollment-ca", "CA name/hostname exposing HTTP enrollment (repeatable)")
	weakCertBinding := fs.Bool("weak-cert-binding", false, "assert StrongCertificateBindingEnforcement < 2")
	noICPREncryption := fs.Bool("no-icpr-encryption", false, "assert ICertPassage RPC encryption is not required")
	format := fs.String("format", "md", "report format")
	output := fs.String("output", "", "write report to file")
	fs.StringVar(output, "o", "", "write report to file (alias)")
	if err := cli.ParseInterspersed(fs, args); err != nil {
		return cli.ExitUsage
	}
	if fs.NArg() != 0 {
		fmt.Fprintln(stderr, "error: unexpected positional arguments (use flags)")
		return cli.ExitUsage
	}
	host := strings.TrimSpace(auth.DC)
	if host == "" {
		fmt.Fprintln(stderr, "error: --dc <host> is required")
		return cli.ExitUsage
	}
	if strings.TrimSpace(*workspaceDir) == "" {
		fmt.Fprintln(stderr, "error: -w/--workspace <dir> is required")
		return cli.ExitUsage
	}
	formatLower := strings.ToLower(strings.TrimSpace(*format))
	switch formatLower {
	case "md", "markdown", "html", "json", "yaml", "yml", "csv":
	default:
		fmt.Fprintf(stderr, "error: invalid format %q (valid: md, html, json, yaml, csv)\n", *format)
		return cli.ExitUsage
	}
	w, err := corews.Open(*workspaceDir)
	if err != nil {
		fmt.Fprintf(stderr, "error: %v\n", err)
		return cli.ExitError
	}
	capability := policy.Capability{
		ID: "investigate.adsnap.snapshot", Tool: "adioe-adsnap", Pillar: policy.PillarInvestigate,
		Summary: "Live AD LDAP snapshot", Mutation: model.MutationRead,
		TargetKinds: []string{"ldap"}, RequiresScope: true, Risk: "medium",
	}
	gate := newGate()
	ldapPort := *port
	if ldapPort == 0 {
		if auth.LDAPS {
			ldapPort = 636
		} else {
			ldapPort = 389
		}
	}
	endpoints := []policy.Endpoint{{Host: host, Port: ldapPort}}
	endpoints = append(endpoints, snapshotKerberosEndpoints(auth, host)...)
	decision, err := gate.Authorize(policy.Request{
		Capability: capability, Workspace: w,
		Endpoints: endpoints,
	})
	if err != nil {
		fmt.Fprintf(stderr, "error: %v\n", err)
		if policy.IsDenial(err) {
			return cli.ExitPolicyDenied
		}
		return cli.ExitError
	}
	pinned, ok := policy.FirstApprovedEndpoint(decision.Endpoints, host, ldapPort)
	if !ok {
		fmt.Fprintln(stderr, "error: policy allowed target but returned no pinned endpoint")
		return cli.ExitError
	}
	pinnedKDC, realmKDCs, err := pinnedKerberos(auth, decision.Endpoints, host)
	if err != nil {
		fmt.Fprintf(stderr, "error: %v\n", err)
		return cli.ExitError
	}
	dialHost := host
	// Pin the socket address unless verified TLS is in use: the vendored LDAP
	// client derives TLS ServerName from the dial host and has no separate
	// override, so verified LDAPS/StartTLS must retain the hostname.
	if (!auth.LDAPS && !auth.StartTLS) || auth.Insecure {
		dialHost = pinned.DialHost()
	}
	client, err := connectDirectory(directory.ConnectOptions{
		Host: host, DialHost: dialHost, Port: ldapPort, Domain: auth.Domain, User: auth.User, Password: auth.Password, Hashes: auth.Hashes,
		UseLDAPS: auth.LDAPS, UseKerberos: auth.Kerberos, StartTLS: auth.StartTLS, InsecureSkipVerify: auth.Insecure,
		KDC: pinnedKDC, Realm: strings.ToUpper(strings.TrimSpace(auth.Domain)),
		CCache: auth.CCache, Kirbi: auth.Kirbi, Keytab: auth.Keytab, AESKey: auth.AESKey, RealmKDCs: realmKDCs,
	})
	if err != nil {
		if aerr := auditSnapshotResult(w, host, args, "error"); aerr != nil {
			fmt.Fprintf(stderr, "error: %v\n", aerr)
		}
		fmt.Fprintf(stderr, "error: %v\n", err)
		return cli.ExitError
	}
	defer client.Close()
	entities, err := client.Snapshot(directory.SnapshotOptions{
		IncludeACLs: *includeACLs, IncludeKeyCred: *includeKeyCred,
		IncludeReplication: *includeReplication, ReadGMSA: *readGMSA,
	})
	if err != nil {
		if aerr := auditSnapshotResult(w, host, args, "error"); aerr != nil {
			fmt.Fprintf(stderr, "error: %v\n", aerr)
		}
		fmt.Fprintf(stderr, "error: %v\n", err)
		return cli.ExitError
	}
	if *includeADCS {
		opts := directory.ADCSOptions{IncludeACLs: *includeACLs, HTTPEnrollmentCAs: []string(httpEnrollmentCAs)}
		if *weakCertBinding {
			v := uint32(1)
			opts.StrongCertificateBindingEnforcement = &v
		}
		if *noICPREncryption {
			v := false
			opts.ICPREncryptionRequired = &v
		}
		adcsEntities, err := client.ADCSInventory(opts)
		if err != nil {
			if aerr := auditSnapshotResult(w, host, args, "error"); aerr != nil {
				fmt.Fprintf(stderr, "error: %v\n", aerr)
			}
			fmt.Fprintf(stderr, "error: %v\n", err)
			return cli.ExitError
		}
		entities = append(entities, adcsEntities...)
	}
	now := time.Now().UTC()
	snapshotPayload := struct {
		Host     string         `json:"host"`
		TakenAt  time.Time      `json:"taken_at"`
		Entities []model.Entity `json:"entities"`
	}{Host: host, TakenAt: now, Entities: entities}
	raw, err := json.Marshal(snapshotPayload)
	if err != nil {
		fmt.Fprintf(stderr, "error: encode snapshot: %v\n", err)
		return cli.ExitError
	}
	tmp, err := os.CreateTemp("", "adioe-adsnap-*.json")
	if err != nil {
		fmt.Fprintf(stderr, "error: temp file: %v\n", err)
		return cli.ExitError
	}
	tmpPath := tmp.Name()
	if _, err := tmp.Write(raw); err != nil {
		_ = tmp.Close()
		_ = os.Remove(tmpPath)
		fmt.Fprintf(stderr, "error: temp file: %v\n", err)
		return cli.ExitError
	}
	_ = tmp.Close()
	artifact, err := w.IngestFile(tmpPath, "ldap_snapshot", map[string]string{"host": host})
	_ = os.Remove(tmpPath)
	if err != nil {
		if aerr := auditSnapshotResult(w, host, args, "error"); aerr != nil {
			fmt.Fprintf(stderr, "error: %v\n", aerr)
		}
		fmt.Fprintf(stderr, "error: ingest snapshot: %v\n", err)
		return cli.ExitError
	}
	for i := range entities {
		locator := "snapshot:" + entities[i].Key
		if dn, ok := entities[i].Data["dn"].(string); ok && dn != "" {
			locator = "ldap:" + dn
		} else if entities[i].Type == "domain" {
			locator = "ldap:" + entities[i].Key
		} else if entities[i].Type == "ace" {
			if dn, ok := entities[i].Data["object_dn"].(string); ok && dn != "" {
				locator = "ldap:" + dn
			}
		} else if entities[i].Type == "key_credential" {
			if dn, ok := entities[i].Data["owner_dn"].(string); ok && dn != "" {
				locator = "ldap:" + dn + "#msDS-KeyCredentialLink"
			}
		} else if entities[i].Type == "replication_metadata" {
			if dn, ok := entities[i].Data["dn"].(string); ok && dn != "" {
				locator = "ldap:" + dn + "#msDS-ReplAttributeMetaData"
			}
		}
		entities[i].EvidenceRefs = []model.EvidenceRef{{ArtifactID: artifact.ArtifactID, Locator: locator}}
	}
	if _, err := SaveSnapshot(w, artifact.ArtifactID, "ldap_snapshot", host, entities, now); err != nil {
		if aerr := auditSnapshotResult(w, host, args, "error"); aerr != nil {
			fmt.Fprintf(stderr, "error: %v\n", aerr)
		}
		fmt.Fprintf(stderr, "error: save snapshot: %v\n", err)
		return cli.ExitError
	}
	auditArgs := cli.RedactArgs(args)
	authRef := ""
	if w.Authorization != nil {
		authRef = w.Authorization.Reference
	}
	if _, err := w.AppendAudit(corews.AuditRecord{
		CapabilityID: capability.ID, Mutation: string(capability.Mutation), Profile: w.Profile,
		Targets: []string{host}, ArgsRedacted: auditArgs, AuthorizationRef: authRef, Result: "ok",
		Artifacts: []string{artifact.ArtifactID},
	}); err != nil {
		fmt.Fprintf(stderr, "error: audit: %v\n", err)
		return cli.ExitError
	}
	data, err := report.Build(w)
	if err != nil {
		fmt.Fprintf(stderr, "error: %v\n", err)
		return cli.ExitError
	}
	return renderTo(stdout, stderr, formatLower, data, *output)
}

func runAudit(args []string, stdout, stderr io.Writer) int {
	fs := newFlagSet("audit", "usage: adioe-adsnap audit -w <workspace> [--format ...] [-o <file>]", stderr)
	workspaceDir := fs.String("workspace", "", "workspace directory")
	fs.StringVar(workspaceDir, "w", "", "workspace directory (alias)")
	format := fs.String("format", "md", "report format")
	output := fs.String("output", "", "write report to file")
	fs.StringVar(output, "o", "", "write report to file (alias)")
	if err := cli.ParseInterspersed(fs, args); err != nil {
		return cli.ExitUsage
	}
	if fs.NArg() != 0 {
		fmt.Fprintln(stderr, "error: unexpected positional arguments")
		return cli.ExitUsage
	}
	if strings.TrimSpace(*workspaceDir) == "" {
		fmt.Fprintln(stderr, "error: -w/--workspace <dir> is required")
		return cli.ExitUsage
	}
	w, err := corews.Open(*workspaceDir)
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
	sn, ok, err := store.LatestSnapshotOfKind("ldap_snapshot")
	if err != nil {
		fmt.Fprintf(stderr, "error: %v\n", err)
		return cli.ExitError
	}
	if !ok {
		fmt.Fprintln(stderr, "error: workspace has no snapshots")
		return cli.ExitError
	}
	entities, err := store.EntitiesBySnapshot(sn.ID)
	if err != nil {
		fmt.Fprintf(stderr, "error: %v\n", err)
		return cli.ExitError
	}
	findings := rules.DefaultRegistry().Evaluate(rules.Context{Entities: entities, Now: time.Now().UTC()})
	for i := range findings {
		findings[i].SnapshotID = sn.ID
	}
	counts, _ := store.Counts()
	data := report.Data{
		GeneratedAt: time.Now().UTC(), Workspace: workspaceSummary(w),
		Counts: counts, Findings: findings,
		Note: fmt.Sprintf("Audit re-run over latest snapshot %s (%d entities).", sn.ID, len(entities)),
	}
	return renderTo(stdout, stderr, *format, data, *output)
}

func runDiff(args []string, stdout, stderr io.Writer) int {
	fs := newFlagSet("diff", "usage: adioe-adsnap diff [--json] [--save] <workspaceA> <workspaceB>", stderr)
	asJSON := fs.Bool("json", false, "output detailed JSON diff")
	save := fs.Bool("save", false, "persist baseline annotations and findings into workspaceB")
	if err := cli.ParseInterspersed(fs, args); err != nil {
		return cli.ExitUsage
	}
	if fs.NArg() != 2 {
		fmt.Fprintln(stderr, "error: two workspace directories are required")
		return cli.ExitUsage
	}
	_, _, ea, err := loadLatest(fs.Arg(0))
	if err != nil {
		fmt.Fprintf(stderr, "error: %v\n", err)
		return cli.ExitError
	}
	wb, snb, eb, err := loadLatest(fs.Arg(1))
	if err != nil {
		fmt.Fprintf(stderr, "error: %v\n", err)
		return cli.ExitError
	}
	res := CompareEntities(ea, eb)
	if *save {
		annotated := AnnotateBaseline(ea, eb)
		if err := saveBaseline(wb, snb.ID, annotated, time.Now().UTC()); err != nil {
			fmt.Fprintf(stderr, "error: save baseline: %v\n", err)
			return cli.ExitError
		}
		if err := auditRead(wb, "investigate.adsnap.diff", args, []string{snb.ID}); err != nil {
			fmt.Fprintf(stderr, "error: audit: %v\n", err)
			return cli.ExitError
		}
	}
	if *asJSON {
		if err := cli.WriteJSON(stdout, res); err != nil {
			fmt.Fprintf(stderr, "error: %v\n", err)
			return cli.ExitError
		}
		return cli.ExitOK
	}
	for _, e := range res.Added {
		fmt.Fprintf(stdout, "+ %s\n", entityID(e))
	}
	for _, e := range res.Removed {
		fmt.Fprintf(stdout, "- %s\n", entityID(e))
	}
	for _, e := range res.Changed {
		fmt.Fprintf(stdout, "~ %s\n", entityID(e))
	}
	for _, fc := range res.FieldChanges {
		fmt.Fprintf(stdout, "  %s|%s %s: %s -> %s\n", fc.Type, fc.Key, fc.Field, fc.Old, fc.New)
	}
	if res.AddedCount+res.RemovedCount+res.ChangedCount == 0 {
		fmt.Fprintln(stdout, "no differences")
	}
	return cli.ExitOK
}
