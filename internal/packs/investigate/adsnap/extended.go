package adsnap

import (
	"encoding/json"
	"fmt"
	"io"
	"sort"
	"strconv"
	"strings"
	"time"

	"github.com/Ganron007/AD-IOE/internal/adapters/acl"
	"github.com/Ganron007/AD-IOE/internal/cli"
	"github.com/Ganron007/AD-IOE/internal/core/model"
	"github.com/Ganron007/AD-IOE/internal/core/report"
	"github.com/Ganron007/AD-IOE/internal/core/rules"
	corews "github.com/Ganron007/AD-IOE/internal/core/workspace"
)

// DetailedDiff is a field-aware comparison of two snapshots. The legacy
// string-only DiffResult remains available for compatibility.
type DetailedDiff struct {
	Added        []model.Entity `json:"added"`
	Removed      []model.Entity `json:"removed"`
	Changed      []model.Entity `json:"changed"`
	FieldChanges []FieldChange  `json:"field_changes"`
	AddedCount   int            `json:"added_count"`
	RemovedCount int            `json:"removed_count"`
	ChangedCount int            `json:"changed_count"`
}

// FieldChange describes one changed Data field on a stable entity key.
type FieldChange struct {
	Type  string `json:"type"`
	Key   string `json:"key"`
	Field string `json:"field"`
	Old   string `json:"old,omitempty"`
	New   string `json:"new,omitempty"`
}

// CompareEntities compares two entity sets by (type, key), including field-level
// changes to Data and Name. Results are deterministic by type/key/field.
func CompareEntities(a, b []model.Entity) DetailedDiff {
	index := func(es []model.Entity) map[string]model.Entity {
		out := make(map[string]model.Entity, len(es))
		for _, e := range es {
			out[e.Type+"|"+e.Key] = e
		}
		return out
	}
	ma, mb := index(a), index(b)
	res := DetailedDiff{
		Added: []model.Entity{}, Removed: []model.Entity{}, Changed: []model.Entity{}, FieldChanges: []FieldChange{},
	}
	for k, e := range mb {
		old, ok := ma[k]
		if !ok {
			res.Added = append(res.Added, e)
			continue
		}
		if canonicalEntity(old) != canonicalEntity(e) {
			res.Changed = append(res.Changed, e)
			for _, fc := range entityFieldChanges(old, e) {
				res.FieldChanges = append(res.FieldChanges, fc)
			}
		}
	}
	for k, e := range ma {
		if _, ok := mb[k]; !ok {
			res.Removed = append(res.Removed, e)
		}
	}
	sort.Slice(res.Added, func(i, j int) bool { return entityID(res.Added[i]) < entityID(res.Added[j]) })
	sort.Slice(res.Removed, func(i, j int) bool { return entityID(res.Removed[i]) < entityID(res.Removed[j]) })
	sort.Slice(res.Changed, func(i, j int) bool { return entityID(res.Changed[i]) < entityID(res.Changed[j]) })
	sort.Slice(res.FieldChanges, func(i, j int) bool {
		a, b := res.FieldChanges[i], res.FieldChanges[j]
		if a.Type != b.Type {
			return a.Type < b.Type
		}
		if a.Key != b.Key {
			return a.Key < b.Key
		}
		return a.Field < b.Field
	})
	res.AddedCount = len(res.Added)
	res.RemovedCount = len(res.Removed)
	res.ChangedCount = len(res.Changed)
	return res
}

func canonicalEntity(e model.Entity) string {
	b, _ := json.Marshal(struct {
		Name string
		Data map[string]any
	}{e.Name, e.Data})
	return string(b)
}

func entityID(e model.Entity) string { return e.Type + "|" + e.Key }

func entityFieldChanges(old, current model.Entity) []FieldChange {
	var out []FieldChange
	if old.Name != current.Name {
		out = append(out, FieldChange{Type: current.Type, Key: current.Key, Field: "name", Old: old.Name, New: current.Name})
	}
	fields := map[string]struct{}{}
	for k := range old.Data {
		fields[k] = struct{}{}
	}
	for k := range current.Data {
		fields[k] = struct{}{}
	}
	for k := range fields {
		ov, nv := jsonValue(old.Data[k]), jsonValue(current.Data[k])
		if ov != nv {
			out = append(out, FieldChange{Type: current.Type, Key: current.Key, Field: k, Old: ov, New: nv})
		}
	}
	return out
}

func jsonValue(v any) string {
	if v == nil {
		return ""
	}
	b, err := json.Marshal(v)
	if err != nil {
		return fmt.Sprint(v)
	}
	return string(b)
}

// AnnotateBaseline returns a copy of current with baseline_new and
// baseline_changed markers suitable for the AD-PER-* rules. Added entities are
// marked new; changed entities are marked new+changed; unchanged entities are
// left untouched.
func AnnotateBaseline(baseline, current []model.Entity) []model.Entity {
	diff := CompareEntities(baseline, current)
	newKeys := map[string]bool{}
	changedKeys := map[string]bool{}
	for _, e := range diff.Added {
		newKeys[entityID(e)] = true
	}
	for _, e := range diff.Changed {
		newKeys[entityID(e)] = true
		changedKeys[entityID(e)] = true
	}
	out := make([]model.Entity, len(current))
	for i, e := range current {
		out[i] = e
		out[i].Data = cloneEntityData(e.Data)
		id := entityID(e)
		if newKeys[id] {
			out[i].Data["baseline_new"] = true
		}
		if changedKeys[id] {
			out[i].Data["baseline_changed"] = true
		}
	}
	return out
}

func cloneEntityData(in map[string]any) map[string]any {
	out := make(map[string]any, len(in)+2)
	for k, v := range in {
		out[k] = v
	}
	return out
}

func loadLatest(dir string) (*corews.Workspace, model.Snapshot, []model.Entity, error) {
	w, err := corews.Open(dir)
	if err != nil {
		return nil, model.Snapshot{}, nil, err
	}
	store, err := corews.OpenStore(w.DBPath())
	if err != nil {
		return nil, model.Snapshot{}, nil, err
	}
	defer store.Close()
	sn, ok, err := store.LatestSnapshotOfKind("ldap_snapshot")
	if err != nil {
		return nil, model.Snapshot{}, nil, err
	}
	if !ok {
		return nil, model.Snapshot{}, nil, fmt.Errorf("workspace %q has no snapshots", dir)
	}
	entities, err := store.EntitiesBySnapshot(sn.ID)
	if err != nil {
		return nil, model.Snapshot{}, nil, err
	}
	return w, sn, entities, nil
}

func filterEntities(entities []model.Entity, types ...string) []model.Entity {
	want := map[string]bool{}
	for _, t := range types {
		want[t] = true
	}
	out := make([]model.Entity, 0, len(entities))
	for _, e := range entities {
		if want[e.Type] {
			out = append(out, e)
		}
	}
	return out
}

func runACLCheck(args []string, stdout, stderr io.Writer) int {
	fs := newFlagSet("acl check", "usage: adioe-adsnap acl check -w <workspace> <principal> [--json]", stderr)
	wsDir := fs.String("workspace", "", "workspace directory")
	fs.StringVar(wsDir, "w", "", "workspace directory (alias)")
	asJSON := fs.Bool("json", false, "output JSON")
	if err := cli.ParseInterspersed(fs, args); err != nil {
		return cli.ExitUsage
	}
	if fs.NArg() != 1 || strings.TrimSpace(*wsDir) == "" {
		fmt.Fprintln(stderr, "error: -w <workspace> and exactly one principal (SID or name) are required")
		return cli.ExitUsage
	}
	_, _, entities, err := loadLatest(*wsDir)
	if err != nil {
		fmt.Fprintf(stderr, "error: %v\n", err)
		return cli.ExitError
	}
	ctx := buildACLContext(entities)
	sids := resolvePrincipalIDs(fs.Arg(0), entities, ctx.aliases)
	if len(sids) == 0 {
		fmt.Fprintf(stderr, "error: principal %q not found in snapshot\n", fs.Arg(0))
		return cli.ExitError
	}
	rights := acl.EffectiveRights(ctx.aces, sids)
	type result struct {
		ObjectDN string   `json:"object_dn"`
		Object   string   `json:"object_name,omitempty"`
		Mask     uint32   `json:"mask"`
		Rights   []string `json:"rights"`
	}
	results := make([]result, 0, len(rights))
	for dn, mask := range rights {
		results = append(results, result{ObjectDN: dn, Object: ctx.objectNames[dn], Mask: mask, Rights: acl.RightNames(mask)})
	}
	sort.Slice(results, func(i, j int) bool { return results[i].ObjectDN < results[j].ObjectDN })
	if *asJSON {
		if err := cli.WriteJSON(stdout, results); err != nil {
			fmt.Fprintf(stderr, "error: %v\n", err)
			return cli.ExitError
		}
		return cli.ExitOK
	}
	if len(results) == 0 {
		fmt.Fprintf(stdout, "no effective rights found for %s\n", fs.Arg(0))
	}
	for _, r := range results {
		label := r.ObjectDN
		if r.Object != "" {
			label = r.Object + " (" + r.ObjectDN + ")"
		}
		fmt.Fprintf(stdout, "%s: 0x%08x %s\n", label, r.Mask, strings.Join(r.Rights, ", "))
	}
	return cli.ExitOK
}

func runACLPaths(args []string, stdout, stderr io.Writer) int {
	fs := newFlagSet("acl paths", "usage: adioe-adsnap acl paths -w <workspace> --from <principal> --to <target> [--json]", stderr)
	wsDir := fs.String("workspace", "", "workspace directory")
	fs.StringVar(wsDir, "w", "", "workspace directory (alias)")
	from := fs.String("from", "", "source principal SID or name")
	to := fs.String("to", "", "target principal SID or name")
	asJSON := fs.Bool("json", false, "output JSON (default)")
	if err := cli.ParseInterspersed(fs, args); err != nil {
		return cli.ExitUsage
	}
	if fs.NArg() != 0 || strings.TrimSpace(*wsDir) == "" || strings.TrimSpace(*from) == "" || strings.TrimSpace(*to) == "" {
		fmt.Fprintln(stderr, "error: -w, --from and --to are required")
		return cli.ExitUsage
	}
	_, _, entities, err := loadLatest(*wsDir)
	if err != nil {
		fmt.Fprintf(stderr, "error: %v\n", err)
		return cli.ExitError
	}
	ctx := buildACLContext(entities)
	fromIDs := resolvePrincipalIDs(*from, entities, ctx.aliases)
	toIDs := resolvePrincipalIDs(*to, entities, ctx.aliases)
	if len(fromIDs) == 0 || len(toIDs) == 0 {
		fmt.Fprintln(stderr, "error: --from/--to principal could not be resolved in snapshot")
		return cli.ExitError
	}
	// ACL graph nodes use object DNs for ACE targets, while principal
	// resolution normally returns SIDs. Include every alias for each target
	// so paths to both domain objects and principal objects are found.
	for alias, canonical := range ctx.aliases {
		if containsString(toIDs, canonical) && !containsString(toIDs, alias) {
			toIDs = append(toIDs, alias)
		}
	}
	edges := acl.BuildGraph(ctx.aces, ctx.memberships)
	type pathResult struct {
		From string            `json:"from"`
		To   string            `json:"to"`
		Path [][]acl.GraphEdge `json:"path"`
	}
	results := make([]pathResult, 0, len(fromIDs)*len(toIDs))
	for _, f := range fromIDs {
		for _, t := range toIDs {
			paths := acl.FindPaths(edges, f, t)
			if len(paths) > 0 {
				results = append(results, pathResult{From: f, To: t, Path: paths})
			}
		}
	}
	if *asJSON {
		if err := cli.WriteJSON(stdout, results); err != nil {
			fmt.Fprintf(stderr, "error: %v\n", err)
			return cli.ExitError
		}
		return cli.ExitOK
	}
	for _, r := range results {
		fmt.Fprintf(stdout, "%s -> %s\n", r.From, r.To)
		for _, path := range r.Path {
			steps := make([]string, 0, len(path))
			for _, edge := range path {
				steps = append(steps, edge.From+" -["+edge.Right+"]-> "+edge.To)
			}
			fmt.Fprintf(stdout, "  %s\n", strings.Join(steps, " ; "))
		}
	}
	if len(results) == 0 {
		fmt.Fprintln(stdout, "no attack paths found")
	}
	return cli.ExitOK
}

type aclContext struct {
	aces        []acl.ACE
	aliases     map[string]string
	memberships map[string][]string
	objectNames map[string]string
}

func buildACLContext(entities []model.Entity) aclContext {
	ctx := aclContext{aliases: map[string]string{}, memberships: map[string][]string{}, objectNames: map[string]string{}}
	canonical := func(e model.Entity) string {
		if sid := strings.TrimSpace(strField(e, "sid")); sid != "" {
			return sid
		}
		return e.Key
	}
	for _, e := range entities {
		switch e.Type {
		case "account", "group", "domain", "trust", "computer":
			id := canonical(e)
			for _, alias := range []string{e.Key, e.Name, strField(e, "dn"), strField(e, "sam_account_name"), strField(e, "sid"), strField(e, "name")} {
				if alias = strings.TrimSpace(alias); alias != "" {
					ctx.aliases[strings.ToLower(alias)] = id
				}
			}
		case "ace":
			a := acl.ACE{
				ObjectDN: strField(e, "object_dn"), ObjectName: strField(e, "object_name"),
				ObjectType: strField(e, "object_type"),
				TrusteeSID: strField(e, "trustee_sid"), TrusteeName: strField(e, "trustee_name"),
				TypeValue: uint8Number(e.Data["type_value"]), Mask: uint32Number(e.Data["mask"]),
				ExtendedRightGUID:       strField(e, "extended_right_guid"),
				InheritedObjectTypeGUID: strField(e, "inherited_object_type_guid"),
				Inherited:               boolValue(e.Data["inherited"]), InheritOnly: boolValue(e.Data["inherit_only"]),
			}
			if rights, ok := e.Data["rights"].([]any); ok {
				for _, r := range rights {
					if s, ok := r.(string); ok {
						a.Rights = append(a.Rights, s)
					}
				}
			}
			if reasons, ok := e.Data["dangerous_reasons"].([]any); ok {
				for _, r := range reasons {
					if s, ok := r.(string); ok {
						a.DangerousReasons = append(a.DangerousReasons, s)
					}
				}
			}
			acl.ClassifyACE(&a)
			ctx.aces = append(ctx.aces, a)
			if a.ObjectName != "" {
				ctx.objectNames[a.ObjectDN] = a.ObjectName
			}
		}
	}
	for _, e := range entities {
		if e.Type != "group" {
			continue
		}
		groupID := canonical(e)
		members := stringValues(e.Data["members"])
		for _, member := range members {
			if id, ok := ctx.aliases[strings.ToLower(member)]; ok {
				ctx.memberships[id] = append(ctx.memberships[id], groupID)
			}
		}
	}
	return ctx
}

func resolvePrincipalIDs(input string, entities []model.Entity, aliases map[string]string) []string {
	input = strings.TrimSpace(input)
	if strings.HasPrefix(strings.ToUpper(input), "S-") {
		return []string{input}
	}
	if id, ok := aliases[strings.ToLower(input)]; ok {
		ids := []string{id}
		// Expand direct and nested group membership by name.
		for depth := 0; depth < 8; depth++ {
			changed := false
			for _, e := range entities {
				if e.Type != "group" {
					continue
				}
				gid := strField(e, "sid")
				if gid == "" {
					gid = e.Key
				}
				inGroup := false
				for _, id := range ids {
					if id == gid {
						inGroup = true
						break
					}
				}
				if !inGroup {
					continue
				}
				for _, m := range stringValues(e.Data["members"]) {
					if mid, ok := aliases[strings.ToLower(m)]; ok && !containsString(ids, mid) {
						ids = append(ids, mid)
						changed = true
					}
				}
			}
			if !changed {
				break
			}
		}
		return ids
	}
	return nil
}

func runKeyCredList(args []string, stdout, stderr io.Writer) int {
	fs := newFlagSet("keycred list", "usage: adioe-adsnap keycred list -w <workspace> [--account <name>] [--json]", stderr)
	wsDir := fs.String("workspace", "", "workspace directory")
	fs.StringVar(wsDir, "w", "", "workspace directory (alias)")
	account := fs.String("account", "", "filter by owner name")
	asJSON := fs.Bool("json", false, "output JSON")
	if err := cli.ParseInterspersed(fs, args); err != nil {
		return cli.ExitUsage
	}
	if fs.NArg() != 0 || strings.TrimSpace(*wsDir) == "" {
		fmt.Fprintln(stderr, "error: -w <workspace> is required")
		return cli.ExitUsage
	}
	_, _, entities, err := loadLatest(*wsDir)
	if err != nil {
		fmt.Fprintf(stderr, "error: %v\n", err)
		return cli.ExitError
	}
	creds := filterEntities(entities, "key_credential")
	if *account != "" {
		filtered := creds[:0:0]
		for _, c := range creds {
			if strings.EqualFold(strField(c, "owner_name"), *account) || strings.EqualFold(c.Name, *account+":"+strField(c, "identifier")) {
				filtered = append(filtered, c)
			}
		}
		creds = filtered
	}
	if *asJSON {
		if err := cli.WriteJSON(stdout, creds); err != nil {
			fmt.Fprintf(stderr, "error: %v\n", err)
			return cli.ExitError
		}
		return cli.ExitOK
	}
	for _, c := range creds {
		fmt.Fprintf(stdout, "%s %s usage=%s source=%s integrity=%t anomalous=%t reasons=%s\n",
			strField(c, "owner_name"), strField(c, "identifier"), strField(c, "usage"), strField(c, "source"),
			boolValue(c.Data["integrity_valid"]), boolValue(c.Data["anomalous"]), strings.Join(stringValues(c.Data["anomaly_reasons"]), ","))
	}
	if len(creds) == 0 {
		fmt.Fprintln(stdout, "no KeyCredentialLink entries found")
	}
	return cli.ExitOK
}

func runADCS(args []string, stdout, stderr io.Writer) int {
	if len(args) == 0 {
		fmt.Fprintln(stderr, "error: adcs requires enumerate or posture")
		return cli.ExitUsage
	}
	switch args[0] {
	case "enumerate":
		return runADCSEnumerate(args[1:], stdout, stderr)
	case "posture":
		return runADCSPosture(args[1:], stdout, stderr)
	default:
		fmt.Fprintf(stderr, "error: unknown adcs command %q\n", args[0])
		return cli.ExitUsage
	}
}

func runADCSEnumerate(args []string, stdout, stderr io.Writer) int {
	fs := newFlagSet("adcs enumerate", "usage: adioe-adsnap adcs enumerate -w <workspace> [--json]", stderr)
	wsDir := fs.String("workspace", "", "workspace directory")
	fs.StringVar(wsDir, "w", "", "workspace directory (alias)")
	asJSON := fs.Bool("json", false, "output JSON")
	if err := cli.ParseInterspersed(fs, args); err != nil {
		return cli.ExitUsage
	}
	if fs.NArg() != 0 || strings.TrimSpace(*wsDir) == "" {
		fmt.Fprintln(stderr, "error: -w <workspace> is required")
		return cli.ExitUsage
	}
	_, _, entities, err := loadLatest(*wsDir)
	if err != nil {
		fmt.Fprintf(stderr, "error: %v\n", err)
		return cli.ExitError
	}
	adcs := filterEntities(entities, "certificate_template", "ca", "pki_container", "adcs_config")
	if *asJSON {
		if err := cli.WriteJSON(stdout, adcs); err != nil {
			fmt.Fprintf(stderr, "error: %v\n", err)
			return cli.ExitError
		}
		return cli.ExitOK
	}
	for _, e := range adcs {
		switch e.Type {
		case "certificate_template":
			fmt.Fprintf(stdout, "template %s enrollee_subject=%t client_auth=%t any_purpose=%t low_priv_enrollment=%t\n", e.Name,
				boolValue(e.Data["enrollee_supplies_subject"]), boolValue(e.Data["client_auth"]), boolValue(e.Data["any_purpose"]), boolValue(e.Data["low_priv_enrollment"]))
		case "ca":
			fmt.Fprintf(stdout, "ca %s host=%s edit_flags=%v http_enrollment=%t\n", e.Name, strField(e, "dns_host_name"), e.Data["edit_flags"], boolValue(e.Data["http_enrollment"]))
		case "pki_container":
			fmt.Fprintf(stdout, "pki-container %s dangerous_aces=%v\n", e.Name, e.Data["acl_dangerous_count"])
		case "adcs_config":
			fmt.Fprintf(stdout, "adcs-config binding=%v icpr_encryption=%v\n", e.Data["strong_certificate_binding_enforcement"], e.Data["icpr_encryption_required"])
		}
	}
	if len(adcs) == 0 {
		fmt.Fprintln(stdout, "no ADCS entities found (use snapshot --include-adcs)")
	}
	return cli.ExitOK
}

func runADCSPosture(args []string, stdout, stderr io.Writer) int {
	fs := newFlagSet("adcs posture", "usage: adioe-adsnap adcs posture -w <workspace> [--json]", stderr)
	wsDir := fs.String("workspace", "", "workspace directory")
	fs.StringVar(wsDir, "w", "", "workspace directory (alias)")
	asJSON := fs.Bool("json", false, "output JSON")
	if err := cli.ParseInterspersed(fs, args); err != nil {
		return cli.ExitUsage
	}
	if fs.NArg() != 0 || strings.TrimSpace(*wsDir) == "" {
		fmt.Fprintln(stderr, "error: -w <workspace> is required")
		return cli.ExitUsage
	}
	_, sn, entities, err := loadLatest(*wsDir)
	if err != nil {
		fmt.Fprintf(stderr, "error: %v\n", err)
		return cli.ExitError
	}
	findings := rules.DefaultRegistry().Evaluate(rules.Context{Entities: entities, Now: time.Now().UTC()})
	adcsFindings := findings[:0:0]
	for _, f := range findings {
		if strings.HasPrefix(f.RuleID, "ADCS-") {
			f.SnapshotID = sn.ID
			adcsFindings = append(adcsFindings, f)
		}
	}
	if *asJSON {
		if err := cli.WriteJSON(stdout, adcsFindings); err != nil {
			fmt.Fprintf(stderr, "error: %v\n", err)
			return cli.ExitError
		}
		return cli.ExitOK
	}
	for _, f := range adcsFindings {
		subject := ""
		if len(f.Entities) > 0 {
			subject = f.Entities[0].Key
		}
		fmt.Fprintf(stdout, "%s %s %s — %s\n", f.Severity, f.RuleID, f.Title, subject)
	}
	if len(adcsFindings) == 0 {
		fmt.Fprintln(stdout, "no ADCS findings")
	}
	return cli.ExitOK
}

func runReplication(args []string, stdout, stderr io.Writer) int {
	fs := newFlagSet("replication", "usage: adioe-adsnap replication -w <workspace> [--json]", stderr)
	wsDir := fs.String("workspace", "", "workspace directory")
	fs.StringVar(wsDir, "w", "", "workspace directory (alias)")
	asJSON := fs.Bool("json", false, "output JSON")
	if err := cli.ParseInterspersed(fs, args); err != nil {
		return cli.ExitUsage
	}
	if fs.NArg() != 0 || strings.TrimSpace(*wsDir) == "" {
		fmt.Fprintln(stderr, "error: -w <workspace> is required")
		return cli.ExitUsage
	}
	_, _, entities, err := loadLatest(*wsDir)
	if err != nil {
		fmt.Fprintf(stderr, "error: %v\n", err)
		return cli.ExitError
	}
	repl := filterEntities(entities, "replication_metadata")
	if *asJSON {
		if err := cli.WriteJSON(stdout, repl); err != nil {
			fmt.Fprintf(stderr, "error: %v\n", err)
			return cli.ExitError
		}
		return cli.ExitOK
	}
	for _, e := range repl {
		fmt.Fprintf(stdout, "%s %s version=%v last_change=%s last_dsa=%s\n", strField(e, "dn"), strField(e, "attribute"),
			e.Data["version"], strField(e, "last_originating_change"), strField(e, "last_originating_dsa_dn"))
	}
	if len(repl) == 0 {
		fmt.Fprintln(stdout, "no replication metadata found (use snapshot --include-replication)")
	}
	return cli.ExitOK
}

func runReport(args []string, stdout, stderr io.Writer) int {
	fs := newFlagSet("report", "usage: adioe-adsnap report -w <workspace> [--format md|html|json|yaml|csv] [-o <file>]", stderr)
	wsDir := fs.String("workspace", "", "workspace directory")
	fs.StringVar(wsDir, "w", "", "workspace directory (alias)")
	format := fs.String("format", "md", "report format")
	output := fs.String("output", "", "write report to file")
	fs.StringVar(output, "o", "", "write report to file (alias)")
	if err := cli.ParseInterspersed(fs, args); err != nil {
		return cli.ExitUsage
	}
	if fs.NArg() != 0 || strings.TrimSpace(*wsDir) == "" {
		fmt.Fprintln(stderr, "error: -w <workspace> is required")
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
	return renderTo(stdout, stderr, *format, data, *output)
}

// saveBaseline persists baseline annotations and regenerates the current
// snapshot's findings atomically per entity/finding set.
func saveBaseline(w *corews.Workspace, snapshotID string, entities []model.Entity, now time.Time) error {
	for i := range entities {
		entities[i].SnapshotID = snapshotID
		if entities[i].LastSeen.IsZero() {
			entities[i].LastSeen = now
		}
	}
	findings := rules.DefaultRegistry().Evaluate(rules.Context{Entities: entities, Now: now})
	for i := range findings {
		findings[i].SnapshotID = snapshotID
	}
	store, err := corews.OpenStore(w.DBPath())
	if err != nil {
		return err
	}
	defer store.Close()
	for _, e := range entities {
		if err := store.InsertEntity(e); err != nil {
			return err
		}
	}
	return store.ReplaceSnapshotFindings(snapshotID, findings)
}

// auditRead appends a local-read audit record to a workspace.
func auditRead(w *corews.Workspace, capabilityID string, args []string, artifacts []string) error {
	authRef := ""
	if w.Authorization != nil {
		authRef = w.Authorization.Reference
	}
	_, err := w.AppendAudit(corews.AuditRecord{
		CapabilityID: capabilityID, Mutation: string(model.MutationRead), Profile: w.Profile,
		ArgsRedacted: cli.RedactArgs(args), AuthorizationRef: authRef, Result: "ok", Artifacts: artifacts,
	})
	return err
}

func strField(e model.Entity, key string) string {
	v, _ := e.Data[key].(string)
	return v
}

func boolValue(v any) bool {
	switch x := v.(type) {
	case bool:
		return x
	case string:
		b, _ := strconv.ParseBool(x)
		return b
	}
	return false
}

func uint32Number(v any) uint32 {
	switch x := v.(type) {
	case uint32:
		return x
	case uint64:
		return uint32(x)
	case int:
		return uint32(x)
	case float64:
		return uint32(x)
	case json.Number:
		n, _ := x.Int64()
		return uint32(n)
	}
	return 0
}

func uint8Number(v any) uint8 { return uint8(uint32Number(v)) }

func stringValues(v any) []string {
	switch x := v.(type) {
	case []string:
		return x
	case []any:
		out := make([]string, 0, len(x))
		for _, item := range x {
			if s, ok := item.(string); ok {
				out = append(out, s)
			}
		}
		return out
	}
	return nil
}

func containsString(in []string, want string) bool {
	for _, s := range in {
		if s == want {
			return true
		}
	}
	return false
}
