package read

import (
	"encoding/binary"
	"fmt"
	"sort"
	"strconv"
	"strings"
	"time"

	mldap "github.com/TheManticoreProject/Manticore/network/ldap"
	"github.com/TheManticoreProject/Manticore/windows/activedirectory/replication/dsrepl"
	gldap "github.com/go-ldap/ldap/v3"

	"github.com/Ganron007/AD-IOE/internal/adapters/acl"
	"github.com/Ganron007/AD-IOE/internal/adapters/keycred"
	"github.com/Ganron007/AD-IOE/internal/core/model"
)

// SnapshotOptions controls LDAP snapshot normalization.
type SnapshotOptions struct {
	ArtifactID         string
	IncludeACLs        bool
	IncludeKeyCred     bool
	IncludeReplication bool
	IncludeADCS        bool
	ReadGMSA           bool
}

var snapshotAttributes = []string{
	"objectSid", "sAMAccountName", "userPrincipalName", "objectClass", "name",
	"userAccountControl", "pwdLastSet", "lastLogonTimestamp", "servicePrincipalName",
	"sIDHistory", "adminCount", "msDS-AllowedToActOnBehalfOfOtherIdentity",
	"msDS-AllowedToDelegateTo", "msDS-KeyCredentialLink", "ms-DS-MachineAccountQuota",
	"trustPartner", "trustDirection", "msDS-GroupMSAMembership",
	"displayName", "mail", "member",
}

func snapshotAttrs(opts SnapshotOptions) []string {
	attrs := append([]string(nil), snapshotAttributes...)
	if opts.IncludeACLs {
		attrs = append(attrs, "nTSecurityDescriptor")
	}
	if opts.IncludeReplication {
		attrs = append(attrs, "msDS-ReplAttributeMetaData")
	}
	if opts.ReadGMSA {
		// Sensitive attribute: only requested with explicit opt-in.
		attrs = append(attrs, "msDS-ManagedPassword")
	}
	return attrs
}

// Snapshot queries the default naming context and returns normalized entities
// for users, computers, groups, domains and trusts. Optional ACL, KeyCredentialLink
// and replication metadata are included when requested.
func (c *Client) Snapshot(opts SnapshotOptions) ([]model.Entity, error) {
	if c == nil || c.sess == nil {
		return nil, fmt.Errorf("directory: not connected")
	}
	base, err := c.DefaultNamingContext()
	if err != nil {
		return nil, err
	}
	filter := "(|(objectClass=user)(objectClass=computer)(objectClass=group)(objectClass=domainDNS)(objectClass=trustedDomain))"
	attrs := snapshotAttrs(opts)
	var controls []gldap.Control
	if opts.IncludeACLs {
		// Without SD flags a DC may return an empty descriptor to a client
		// that lacks SE_SECURITY_NAME, silently hiding every ACE.
		controls = []gldap.Control{&mldap.ControlMicrosoftSDFlags{ControlValue: int32(mldap.SECURITY_INFORMATION_DEFAULT)}}
	}
	entries, err := c.sess.QueryWithControls(base, filter, attrs, gldap.ScopeWholeSubtree, controls)
	if err != nil {
		return nil, fmt.Errorf("directory: snapshot query: %w", err)
	}
	if opts.IncludeACLs {
		// AdminSDHolder lives outside the objectClass filter above; include it so
		// the AdminSDHolder ACL rule can evaluate its DACL. Read failures are
		// non-fatal because the object may be hidden by ACLs.
		if admin, aerr := c.sess.QueryWithControls("CN=AdminSDHolder,CN=System,"+base, "(objectClass=*)", attrs, gldap.ScopeBaseObject, controls); aerr == nil {
			entries = append(entries, admin...)
		}
	}
	out, err := EntitiesFromEntries(entries, opts)
	if err != nil {
		return nil, err
	}
	if opts.IncludeReplication {
		out = append(out, ReplicationEntitiesFromEntries(entries, opts.ArtifactID)...)
	}
	return out, nil
}

// QueryRaw is exposed for tests/inspection: it returns entries for a subtree.
func (c *Client) QueryRaw(base, filter string, attrs []string) ([]*gldap.Entry, error) {
	if c == nil || c.sess == nil {
		return nil, fmt.Errorf("directory: not connected")
	}
	return c.sess.QueryWholeSubtree(base, filter, attrs)
}

// EntitiesFromEntries maps LDAP entries to ADIOE model entities. It performs no
// network I/O and is unit-tested with in-memory entries.
func EntitiesFromEntries(entries []*gldap.Entry, opts SnapshotOptions) ([]model.Entity, error) {
	// First pass: SID and DN display names for trustee enrichment.
	sidNames := map[string]string{}
	dnNames := map[string]string{}
	for _, e := range entries {
		if e == nil {
			continue
		}
		sam := e.GetAttributeValue("sAMAccountName")
		if sam == "" {
			sam = e.GetAttributeValue("name")
		}
		if sam == "" {
			sam = e.DN
		}
		dnNames[e.DN] = sam
		if raw := firstRaw(e, "objectSid"); len(raw) > 0 {
			if sid, err := SIDString(raw); err == nil {
				sidNames[sid] = sam
			}
		}
	}
	out := make([]model.Entity, 0, len(entries))
	index := map[string]int{}
	var allACEs []acl.ACE
	domainDCSync := map[string][]string{}
	rootBase := ""

	addMain := func(ent model.Entity) {
		out = append(out, ent)
		index[ent.Type+"|"+ent.Key] = len(out) - 1
	}

	for _, e := range entries {
		if e == nil {
			continue
		}
		classes := lowerSet(e.GetAttributeValues("objectClass"))
		dn := e.DN
		sid := ""
		if raw := firstRaw(e, "objectSid"); len(raw) > 0 {
			if s, err := SIDString(raw); err == nil {
				sid = s
			}
		}
		entityKey := sid
		if entityKey == "" {
			entityKey = "dn:" + dn
		}
		evidence := []model.EvidenceRef(nil)
		if opts.ArtifactID != "" {
			evidence = []model.EvidenceRef{{ArtifactID: opts.ArtifactID, Locator: "ldap:" + dn}}
		}
		objectType := ""
		objectName := dnNames[dn]
		var keyCredEntities []model.Entity
		switch {
		case classes["user"] || classes["computer"]:
			objectType = "user"
			if classes["computer"] || strings.HasSuffix(strings.TrimSpace(e.GetAttributeValue("sAMAccountName")), "$") {
				objectType = "computer"
			}
			ent, kcEnts := accountEntity(e, entityKey, objectType == "computer", sid, opts, evidence)
			keyCredEntities = kcEnts
			addMain(ent)
		case classes["group"]:
			objectType = "group"
			sam := e.GetAttributeValue("sAMAccountName")
			data := map[string]any{
				"sam_account_name": sam,
				"dn":               dn,
				"member_count":     len(e.GetAttributeValues("member")),
			}
			if sid != "" {
				data["sid"] = sid
			}
			if members := e.GetAttributeValues("member"); len(members) > 0 {
				data["members"] = members
			}
			if admin := e.GetAttributeValue("adminCount"); admin != "" {
				if n, err := strconv.ParseUint(admin, 10, 32); err == nil {
					data["admin_count"] = uint32(n)
				}
			}
			addMain(model.Entity{Type: "group", Key: entityKey, Name: sam, Data: data, EvidenceRefs: evidence})
		case classes["domaindns"]:
			objectType = "domain"
			rootBase = dn
			name := e.GetAttributeValue("name")
			if name == "" {
				name = dn
			}
			data := map[string]any{"name": name, "dn": dn}
			if sid != "" {
				data["sid"] = sid
			}
			if q := e.GetAttributeValue("ms-DS-MachineAccountQuota"); q != "" {
				if n, err := strconv.ParseUint(q, 10, 32); err == nil {
					data["machine_account_quota"] = uint32(n)
				}
			}
			addMain(model.Entity{Type: "domain", Key: dn, Name: name, Data: data, EvidenceRefs: evidence})
		case classes["trusteddomain"]:
			objectType = "trust"
			partner := e.GetAttributeValue("trustPartner")
			data := map[string]any{"dn": dn, "trust_partner": partner, "name": e.GetAttributeValue("name")}
			if d := e.GetAttributeValue("trustDirection"); d != "" {
				if n, err := strconv.ParseUint(d, 10, 32); err == nil {
					data["trust_direction"] = uint32(n)
				}
			}
			addMain(model.Entity{Type: "trust", Key: dn, Name: partner, Data: data, EvidenceRefs: evidence})
		default:
			// Non-model objects such as AdminSDHolder still contribute ACE
			// entities when ACL collection is enabled.
			if cn := strings.ToLower(strings.TrimSpace(e.GetAttributeValue("name"))); cn == "adminsdholder" || strings.HasPrefix(strings.ToLower(dn), "cn=adminsdholder,") {
				objectType = "adminsdholder"
			}
		}
		out = append(out, keyCredEntities...)

		// Security descriptor (ACL) projection.
		if opts.IncludeACLs {
			if raw := firstRaw(e, "nTSecurityDescriptor"); len(raw) > 0 {
				if sd, err := acl.ParseRaw(raw); err == nil {
					if i, ok := index["domain|"+dn]; ok && objectType == "domain" {
						out[i].Data["owner_sid"] = sd.OwnerSID
						out[i].Data["group_sid"] = sd.GroupSID
					}
					for _, a := range sd.DACL {
						a.ObjectDN = dn
						a.ObjectName = objectName
						a.ObjectType = objectType
						if a.TrusteeName == "" {
							a.TrusteeName = sidNames[a.TrusteeSID]
						}
						a.Rights = acl.RightNames(a.Mask)
						a.ExtendedRightName = acl.ExtendedRightName(a.ExtendedRightGUID)
						allACEs = append(allACEs, a)
						if objectType == "domain" && a.DCSync && acl.ACEIsAllow(a.TypeValue) && !a.InheritOnly {
							name := a.TrusteeName
							if name == "" {
								name = a.TrusteeSID
							}
							domainDCSync[dn] = append(domainDCSync[dn], name+" ("+a.TrusteeSID+")")
						}
					}
				}
			}
		}
	}

	// Propagate privileged-group membership (including nesting) so the
	// AdminSDHolder/privileged-member rule can evaluate live snapshots.
	dnIndex := map[string]int{}
	for i := range out {
		if dn, ok := out[i].Data["dn"].(string); ok && dn != "" {
			dnIndex[strings.ToLower(dn)] = i
		}
	}
	groupMembers := map[int][]string{}
	queue := make([]int, 0)
	for i := range out {
		if out[i].Type != "group" {
			continue
		}
		sid, _ := out[i].Data["sid"].(string)
		if acl.IsPrivilegedTrustee(acl.ACE{TrusteeSID: sid, TrusteeName: out[i].Name}) {
			out[i].Data["privileged_group"] = true
			queue = append(queue, i)
		}
		for _, member := range stringSliceAttribute(out[i].Data["members"]) {
			groupMembers[i] = append(groupMembers[i], member)
		}
	}
	seenGroups := map[int]bool{}
	for len(queue) > 0 {
		gi := queue[0]
		queue = queue[1:]
		if seenGroups[gi] {
			continue
		}
		seenGroups[gi] = true
		for _, member := range groupMembers[gi] {
			mi, ok := dnIndex[strings.ToLower(member)]
			if !ok {
				continue
			}
			switch out[mi].Type {
			case "account":
				out[mi].Data["privileged_member"] = true
			case "group":
				out[mi].Data["privileged_group"] = true
				queue = append(queue, mi)
			}
		}
	}

	// ACE entities and per-object ACL summaries.
	dangerousCount := map[string]int{}
	for _, a := range allACEs {
		if a.Dangerous {
			dangerousCount[a.ObjectDN]++
		}
		data := aceData(a)
		key := a.Key()
		ev := []model.EvidenceRef(nil)
		if opts.ArtifactID != "" {
			ev = []model.EvidenceRef{{ArtifactID: opts.ArtifactID, Locator: "ldap:" + a.ObjectDN}}
		}
		name := a.ObjectName
		if name == "" {
			name = a.ObjectDN
		}
		out = append(out, model.Entity{Type: "ace", Key: key, Name: name, Data: data, EvidenceRefs: ev})
	}
	for dn, count := range dangerousCount {
		if i, ok := index["domain|"+dn]; ok {
			out[i].Data["acl_dangerous_count"] = count
		}
		for k, i := range index {
			if strings.HasSuffix(k, "|"+dn) && !strings.HasPrefix(k, "domain|") {
				if dnFromData, _ := out[i].Data["dn"].(string); dnFromData == dn {
					out[i].Data["acl_dangerous_count"] = count
				}
			}
		}
	}
	for dn, rights := range domainDCSync {
		if i, ok := index["domain|"+dn]; ok {
			sort.Strings(rights)
			out[i].Data["dcsync_rights"] = dedupeStrings(rights)
		}
	}
	_ = rootBase
	return out, nil
}

func aceData(a acl.ACE) map[string]any {
	data := map[string]any{
		"object_dn":         a.ObjectDN,
		"object_name":       a.ObjectName,
		"object_type":       a.ObjectType,
		"trustee_sid":       a.TrusteeSID,
		"trustee_name":      a.TrusteeName,
		"type":              a.Type,
		"type_value":        a.TypeValue,
		"mask":              a.Mask,
		"rights":            a.Rights,
		"inherited":         a.Inherited,
		"inherit_only":      a.InheritOnly,
		"dangerous":         a.Dangerous,
		"dangerous_reasons": a.DangerousReasons,
		"dcsync":            a.DCSync,
	}
	if a.ExtendedRightGUID != "" {
		data["extended_right_guid"] = a.ExtendedRightGUID
	}
	if a.ExtendedRightName != "" {
		data["extended_right_name"] = a.ExtendedRightName
	}
	if a.InheritedObjectTypeGUID != "" {
		data["inherited_object_type_guid"] = a.InheritedObjectTypeGUID
	}
	if len(a.Flags) > 0 {
		data["flags"] = a.Flags
	}
	return data
}

func accountEntity(e *gldap.Entry, key string, isComputer bool, sid string, opts SnapshotOptions, evidence []model.EvidenceRef) (model.Entity, []model.Entity) {
	sam := e.GetAttributeValue("sAMAccountName")
	name := sam
	if name == "" {
		name = e.DN
	}
	data := map[string]any{
		"sam_account_name": sam,
		"dn":               e.DN,
		"account_type":     "user",
	}
	if sid != "" {
		data["sid"] = sid
	}
	if isComputer || strings.HasSuffix(strings.TrimSpace(sam), "$") {
		data["account_type"] = "machine"
	}
	if upn := e.GetAttributeValue("userPrincipalName"); upn != "" {
		data["upn"] = upn
	}
	if uac := e.GetAttributeValue("userAccountControl"); uac != "" {
		if n, err := strconv.ParseUint(uac, 10, 32); err == nil {
			u := uint32(n)
			data["user_account_control"] = u
			data["enabled"] = u&0x0002 == 0
		}
	}
	if ts := filetimeAttr(e.GetAttributeValue("pwdLastSet")); !ts.IsZero() {
		data["pwd_last_set"] = ts.Format(time.RFC3339)
	}
	if ts := filetimeAttr(e.GetAttributeValue("lastLogonTimestamp")); !ts.IsZero() {
		data["last_logon_timestamp"] = ts.Format(time.RFC3339)
	}
	if spns := e.GetAttributeValues("servicePrincipalName"); len(spns) > 0 {
		data["spns"] = spns
	}
	if admin := e.GetAttributeValue("adminCount"); admin != "" {
		if n, err := strconv.ParseUint(admin, 10, 32); err == nil {
			data["admin_count"] = uint32(n)
		}
	}
	if len(e.GetRawAttributeValues("sIDHistory")) > 0 {
		data["sid_history"] = true
	}
	if raw := firstRaw(e, "msDS-AllowedToActOnBehalfOfOtherIdentity"); len(raw) > 0 {
		targets, err := mldap.ParseRBCDDescriptor(raw)
		if err != nil || len(targets) == 0 {
			targets = []string{"present"}
		}
		data["rbcd_targets"] = targets
	}
	if targets := e.GetAttributeValues("msDS-AllowedToDelegateTo"); len(targets) > 0 {
		data["allowed_to_delegate_to"] = targets
	}
	var kcEntities []model.Entity
	if opts.IncludeKeyCred {
		values := e.GetAttributeValues("msDS-KeyCredentialLink")
		if len(values) == 0 {
			// Fall back to raw values (LDAP may return DN-with-binary as bytes).
			for _, raw := range e.GetRawAttributeValues("msDS-KeyCredentialLink") {
				values = append(values, string(raw))
			}
		}
		if len(values) > 0 {
			summaries := make([]map[string]any, 0, len(values))
			for _, v := range values {
				cred, err := keycred.ParseDNWithBinary(v)
				if err != nil {
					summaries = append(summaries, map[string]any{"parse_error": err.Error()})
					continue
				}
				summaries = append(summaries, map[string]any{
					"identifier":        cred.Identifier,
					"usage":             cred.Usage,
					"usage_value":       cred.UsageValue,
					"source":            cred.Source,
					"source_value":      cred.SourceValue,
					"device_id":         cred.DeviceID,
					"key_hash":          cred.KeyHash,
					"key_material_fp":   cred.KeyMaterialFP,
					"integrity_valid":   cred.IntegrityValid,
					"anomalous":         cred.Anomalous,
					"anomaly_reasons":   cred.AnomalyReasons,
					"privileged_key":    cred.PrivilegedKey,
					"suspicious_source": cred.SuspiciousSource,
					"creation_time":     formatOptionalTime(cred.CreationTime),
					"last_logon_time":   formatOptionalTime(cred.LastLogonTime),
				})
				kcData := map[string]any{
					"owner_dn":           e.DN,
					"owner_name":         name,
					"owner_sid":          sid,
					"identifier":         cred.Identifier,
					"key_hash":           cred.KeyHash,
					"key_material_fp":    cred.KeyMaterialFP,
					"usage":              cred.Usage,
					"usage_value":        cred.UsageValue,
					"legacy_usage":       cred.LegacyUsage,
					"source":             cred.Source,
					"source_value":       cred.SourceValue,
					"device_id":          cred.DeviceID,
					"integrity_valid":    cred.IntegrityValid,
					"anomalous":          cred.Anomalous,
					"anomaly_reasons":    cred.AnomalyReasons,
					"privileged_key":     cred.PrivilegedKey,
					"suspicious_source":  cred.SuspiciousSource,
					"raw_dn_with_binary": cred.RawDNWithBinary,
				}
				if !cred.CreationTime.IsZero() {
					kcData["creation_time"] = cred.CreationTime.Format(time.RFC3339)
				}
				if !cred.LastLogonTime.IsZero() {
					kcData["last_logon_time"] = cred.LastLogonTime.Format(time.RFC3339)
				}
				ev := evidence
				if opts.ArtifactID != "" {
					ev = []model.EvidenceRef{{ArtifactID: opts.ArtifactID, Locator: fmt.Sprintf("ldap:%s#msDS-KeyCredentialLink=%s", e.DN, cred.Identifier)}}
				}
				kcEntities = append(kcEntities, model.Entity{
					Type:         "key_credential",
					Key:          "keycred:" + key + ":" + cred.Identifier,
					Name:         name + ":" + cred.Identifier,
					Data:         kcData,
					EvidenceRefs: ev,
				})
			}
			data["key_credential_count"] = len(values)
			data["key_credentials"] = summaries
		}
	}
	if opts.ReadGMSA {
		if raw := firstRaw(e, "msDS-ManagedPassword"); len(raw) > 0 {
			data["gmsa_readable"] = true
		}
	}
	return model.Entity{Type: "account", Key: key, Name: name, Data: data, EvidenceRefs: evidence}, kcEntities
}

func formatOptionalTime(t time.Time) string {
	if t.IsZero() {
		return ""
	}
	return t.Format(time.RFC3339)
}

// ReplicationEntitiesFromEntries parses msDS-ReplAttributeMetaData blobs into
// replication_metadata entities for replication forensics.
func ReplicationEntitiesFromEntries(entries []*gldap.Entry, artifactID string) []model.Entity {
	var out []model.Entity
	for _, e := range entries {
		if e == nil {
			continue
		}
		raws := e.GetRawAttributeValues("msDS-ReplAttributeMetaData")
		if len(raws) == 0 {
			continue
		}
		for _, raw := range raws {
			var blob dsrepl.DS_REPL_ATTR_META_DATA_BLOB
			if _, err := blob.Unmarshal(raw); err != nil {
				continue
			}
			attr := ""
			if blob.AttributeName != nil {
				attr = *blob.AttributeName
			}
			dsaDN := ""
			if blob.LastOriginatingDsaDN != nil {
				dsaDN = *blob.LastOriginatingDsaDN
			}
			data := map[string]any{
				"dn":                                 e.DN,
				"attribute":                          attr,
				"version":                            blob.Version,
				"originating_change":                 blob.OriginatingChange,
				"local_change":                       blob.LocalChange,
				"last_originating_dsa_invocation_id": blob.LastOriginatingDsaInvocationID.ToFormatD(),
				"last_originating_dsa_dn":            dsaDN,
			}
			if t := blob.LastOriginatingChange.GetTime(); !t.IsZero() {
				data["last_originating_change"] = t.UTC().Format(time.RFC3339)
			}
			key := "repl:" + e.DN + ":" + attr
			ev := []model.EvidenceRef(nil)
			if artifactID != "" {
				ev = []model.EvidenceRef{{ArtifactID: artifactID, Locator: fmt.Sprintf("ldap:%s#msDS-ReplAttributeMetaData=%s", e.DN, attr)}}
			}
			out = append(out, model.Entity{Type: "replication_metadata", Key: key, Name: attr, Data: data, EvidenceRefs: ev})
		}
	}
	return out
}

func stringSliceAttribute(v any) []string {
	switch values := v.(type) {
	case []string:
		return values
	case []any:
		out := make([]string, 0, len(values))
		for _, item := range values {
			if s, ok := item.(string); ok {
				out = append(out, s)
			}
		}
		return out
	}
	return nil
}

func dedupeStrings(in []string) []string {
	if len(in) == 0 {
		return in
	}
	out := in[:0:0]
	for _, s := range in {
		if len(out) == 0 || out[len(out)-1] != s {
			out = append(out, s)
		}
	}
	return out
}

func lowerSet(values []string) map[string]bool {
	out := make(map[string]bool, len(values))
	for _, v := range values {
		out[strings.ToLower(strings.TrimSpace(v))] = true
	}
	return out
}

func firstRaw(e *gldap.Entry, attr string) []byte {
	vals := e.GetRawAttributeValues(attr)
	if len(vals) == 0 {
		return nil
	}
	return vals[0]
}

func filetimeAttr(v string) time.Time {
	v = strings.TrimSpace(v)
	if v == "" || v == "0" {
		return time.Time{}
	}
	ft, err := strconv.ParseUint(v, 10, 64)
	if err != nil || ft == 0 {
		return time.Time{}
	}
	const delta = 116444736000000000
	if ft < delta {
		return time.Time{}
	}
	ticks := ft - delta
	return time.Unix(int64(ticks/10_000_000), int64(ticks%10_000_000)*100).UTC()
}

// SIDString formats a binary SID as "S-1-5-21-...".
func SIDString(raw []byte) (string, error) {
	if len(raw) < 8 {
		return "", fmt.Errorf("directory: SID too short (%d bytes)", len(raw))
	}
	rev := raw[0]
	count := int(raw[1])
	if len(raw) < 8+count*4 {
		return "", fmt.Errorf("directory: SID truncated")
	}
	var authority uint64
	for _, b := range raw[2:8] {
		authority = authority<<8 | uint64(b)
	}
	var sb strings.Builder
	fmt.Fprintf(&sb, "S-%d-%d", rev, authority)
	for i := 0; i < count; i++ {
		sub := binary.LittleEndian.Uint32(raw[8+i*4 : 12+i*4])
		fmt.Fprintf(&sb, "-%d", sub)
	}
	return sb.String(), nil
}
