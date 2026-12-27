// Package acl wraps winacl to turn Windows/AD security descriptors into ADIOE
// access-control entries and to evaluate effective rights and attack paths.
// Manticore/winacl types never leak out of this package.
package acl

import (
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"sort"
	"strings"

	"github.com/TheManticoreProject/winacl/ace"
	"github.com/TheManticoreProject/winacl/ace/acetype"
	"github.com/TheManticoreProject/winacl/rights"
	"github.com/TheManticoreProject/winacl/securitydescriptor"
)

// Well-known AD extended-right GUIDs used by the analysis engine.
const (
	GUIDReplicationGetChanges               = "1131f6aa-9c07-11d1-f79f-00c04fc2dcd2"
	GUIDReplicationGetChangesAll            = "1131f6ad-9c07-11d1-f79f-00c04fc2dcd2"
	GUIDReplicationGetChangesFiltered       = "89e95b76-444d-4c62-991a-0facbeda640c"
	GUIDUserForceChangePassword             = "00299570-246d-11d0-a768-00aa006e0529"
	GUIDUserChangePassword                  = "ab721a53-1e2f-11d0-9819-00aa0040529b"
	GUIDCertificateEnrollment               = "0e10c968-78fb-11d2-90d4-00c04f79dc55"
	GUIDCertificateAutoEnrollment           = "a05b8cc2-17bc-4802-a710-e7c15ab866a2"
	GUIDDSReplicationSynchronize            = "1131f6ab-9c07-11d1-f79f-00c04fc2dcd2"
	GUIDReanimateTombstones                 = "45ec5156-db7e-47bb-b53f-dbeb2d03c40f"
	GUIDDSWriteAccountRestrictions          = "4c164200-20c0-11d0-a768-00aa006e0529"
	GUIDDSReadAccountRestrictions           = "5f202010-79a5-11d0-9020-00c04fc2d4cf"
	GUIDValidatedWriteToSPN                 = "f3a64788-5306-11d1-a9c5-0000f80367c1"
	GUIDAllExtendedRights                   = "00000000-0000-0000-0000-000000000000"
	AccessAllowedType                 uint8 = 0x00
)

var extendedRightNames = map[string]string{
	GUIDReplicationGetChanges:         "DS-Replication-Get-Changes",
	GUIDReplicationGetChangesAll:      "DS-Replication-Get-Changes-All",
	GUIDReplicationGetChangesFiltered: "DS-Replication-Get-Changes-In-Filtered-Set",
	GUIDUserForceChangePassword:       "User-Force-Change-Password",
	GUIDUserChangePassword:            "User-Change-Password",
	GUIDCertificateEnrollment:         "Certificate-Enrollment",
	GUIDCertificateAutoEnrollment:     "Certificate-AutoEnrollment",
	GUIDDSReplicationSynchronize:      "DS-Replication-Synchronize",
	GUIDReanimateTombstones:           "Reanimate-Tombstones",
	GUIDDSWriteAccountRestrictions:    "DS-Write-Account-Restrictions",
	GUIDDSReadAccountRestrictions:     "DS-Read-Account-Restrictions",
	GUIDValidatedWriteToSPN:           "Validated-Write-To-Service-Principal-Name",
}

// ExtendedRightName returns a friendly name for a well-known extended right.
func ExtendedRightName(guid string) string {
	if n, ok := extendedRightNames[strings.ToLower(strings.TrimSpace(guid))]; ok {
		return n
	}
	return ""
}

// ACE is the provider-independent representation of one access-control entry.
type ACE struct {
	ObjectDN                string   `json:"object_dn,omitempty"`
	ObjectName              string   `json:"object_name,omitempty"`
	ObjectType              string   `json:"object_type,omitempty"`
	TrusteeSID              string   `json:"trustee_sid"`
	TrusteeName             string   `json:"trustee_name,omitempty"`
	Type                    string   `json:"type"`
	TypeValue               uint8    `json:"type_value"`
	Mask                    uint32   `json:"mask"`
	Rights                  []string `json:"rights,omitempty"`
	ExtendedRightGUID       string   `json:"extended_right_guid,omitempty"`
	ExtendedRightName       string   `json:"extended_right_name,omitempty"`
	InheritedObjectTypeGUID string   `json:"inherited_object_type_guid,omitempty"`
	Flags                   []string `json:"flags,omitempty"`
	Inherited               bool     `json:"inherited"`
	InheritOnly             bool     `json:"inherit_only"`
	Dangerous               bool     `json:"dangerous,omitempty"`
	DangerousReasons        []string `json:"dangerous_reasons,omitempty"`
	DCSync                  bool     `json:"dcsync,omitempty"`
}

// SecurityDescriptor is a parsed Windows security descriptor.
type SecurityDescriptor struct {
	OwnerSID string `json:"owner_sid,omitempty"`
	GroupSID string `json:"group_sid,omitempty"`
	Control  uint16 `json:"control"`
	SDDL     string `json:"sddl,omitempty"`
	DACL     []ACE  `json:"dacl"`
}

// ParseRaw parses a binary self-relative security descriptor.
func ParseRaw(raw []byte) (SecurityDescriptor, error) {
	var sd securitydescriptor.NtSecurityDescriptor
	if _, err := sd.Unmarshal(raw); err != nil {
		return SecurityDescriptor{}, fmt.Errorf("acl: parse security descriptor: %w", err)
	}
	return convertSD(&sd), nil
}

// ParseSDDL parses an SDDL string (e.g. "O:DAG:DAD:(A;;GA;;;WD)").
func ParseSDDL(sddl string) (SecurityDescriptor, error) {
	sddl = strings.TrimSpace(sddl)
	// winacl's SDDL parser is permissive about arbitrary text; require at least
	// one SDDL section marker before handing the string over.
	hasSection := strings.HasPrefix(sddl, "O:") || strings.HasPrefix(sddl, "G:") ||
		strings.HasPrefix(sddl, "D:") || strings.HasPrefix(sddl, "S:")
	if !hasSection {
		return SecurityDescriptor{}, fmt.Errorf("acl: parse SDDL: not an SDDL string")
	}
	var sd securitydescriptor.NtSecurityDescriptor
	if _, err := sd.FromSDDLString(sddl); err != nil {
		return SecurityDescriptor{}, fmt.Errorf("acl: parse SDDL: %w", err)
	}
	return convertSD(&sd), nil
}

func convertSD(sd *securitydescriptor.NtSecurityDescriptor) SecurityDescriptor {
	out := SecurityDescriptor{Control: sd.Header.Control.RawValue}
	if owner := sd.GetOwner(); owner != nil {
		out.OwnerSID = owner.SID.ToString()
	}
	if group := sd.GetGroup(); group != nil {
		out.GroupSID = group.SID.ToString()
	}
	if sddl, err := sd.ToSDDLString(); err == nil {
		out.SDDL = sddl
	}
	if dacl := sd.GetDacl(); dacl != nil {
		for _, a := range dacl.Entries {
			out.DACL = append(out.DACL, ConvertACE(a))
		}
	}
	return out
}

func ConvertACE(a ace.AccessControlEntry) ACE {
	flags := a.Header.Flags.RawValue
	flagNames := append([]string(nil), a.Header.Flags.Flags...)
	// winacl builds the flag slice by ranging over a map; sort so ACE keys are
	// deterministic across reparses.
	sort.Strings(flagNames)
	out := ACE{
		TrusteeSID:  a.Identity.SID.ToString(),
		TrusteeName: a.Identity.Name,
		Type:        a.Header.Type.String(),
		TypeValue:   a.Header.Type.Value,
		Mask:        a.Mask.RawValue,
		Flags:       flagNames,
		Inherited:   flags&0x10 != 0,
		InheritOnly: flags&0x08 != 0,
	}
	if g := a.AccessControlObjectType.ObjectType.GUID.ToFormatD(); !isZeroGUIDString(g) {
		out.ExtendedRightGUID = strings.ToLower(g)
	}
	if g := a.AccessControlObjectType.InheritedObjectType.GUID.ToFormatD(); !isZeroGUIDString(g) {
		out.InheritedObjectTypeGUID = strings.ToLower(g)
	}
	ClassifyACE(&out)
	return out
}

func isZeroGUIDString(s string) bool {
	s = strings.TrimSpace(strings.ToLower(s))
	return s == "" || s == "00000000-0000-0000-0000-000000000000"
}

// RightNames returns stable friendly names for an access mask.
func RightNames(mask uint32) []string {
	type entry struct {
		bit  uint32
		name string
	}
	entries := []entry{
		{rights.RIGHT_GENERIC_ALL, "GenericAll"},
		{rights.RIGHT_GENERIC_WRITE, "GenericWrite"},
		{rights.RIGHT_GENERIC_READ, "GenericRead"},
		{rights.RIGHT_GENERIC_EXECUTE, "GenericExecute"},
		{rights.RIGHT_WRITE_DAC, "WriteDACL"},
		{rights.RIGHT_WRITE_OWNER, "WriteOwner"},
		{rights.RIGHT_DELETE, "Delete"},
		{rights.RIGHT_READ_CONTROL, "ReadControl"},
		{rights.RIGHT_DS_CONTROL_ACCESS, "ExtendedRight"},
		{rights.RIGHT_DS_CREATE_CHILD, "CreateChild"},
		{rights.RIGHT_DS_DELETE_CHILD, "DeleteChild"},
		{rights.RIGHT_DS_LIST_CONTENTS, "ListContents"},
		{rights.RIGHT_DS_WRITE_PROPERTY_EXTENDED, "WriteExtendedProperty"},
		{rights.RIGHT_DS_READ_PROPERTY, "ReadProperty"},
		{rights.RIGHT_DS_WRITE_PROPERTY, "WriteProperty"},
		{rights.RIGHT_DS_DELETE_TREE, "DeleteTree"},
		{rights.RIGHT_DS_LIST_OBJECT, "ListObject"},
	}
	var names []string
	known := uint32(0)
	for _, e := range entries {
		if mask&e.bit != 0 {
			names = append(names, e.name)
			known |= e.bit
		}
	}
	if rest := mask &^ known; rest != 0 {
		names = append(names, fmt.Sprintf("0x%08x", rest))
	}
	return names
}

// ACEIsAllow reports whether the ACE type grants access.
func ACEIsAllow(t uint8) bool {
	switch t {
	case acetype.ACE_TYPE_ACCESS_ALLOWED,
		acetype.ACE_TYPE_ACCESS_ALLOWED_COMPOUND,
		acetype.ACE_TYPE_ACCESS_ALLOWED_OBJECT,
		acetype.ACE_TYPE_ACCESS_ALLOWED_CALLBACK,
		acetype.ACE_TYPE_ACCESS_ALLOWED_CALLBACK_OBJECT:
		return true
	}
	return false
}

// ClassifyACE fills derived rights/danger flags on an ACE.
func ClassifyACE(a *ACE) {
	a.Rights = RightNames(a.Mask)
	a.ExtendedRightName = ExtendedRightName(a.ExtendedRightGUID)
	a.DCSync = false
	a.Dangerous = false
	var reasons []string
	if ACEIsAllow(a.TypeValue) {
		// GenericAll, WriteDACL, WriteOwner, GenericWrite and broad WriteProperty
		// give a trustee control over the object.
		if a.Mask&rights.RIGHT_GENERIC_ALL != 0 {
			reasons = append(reasons, "GenericAll")
			// GenericAll covers every extended right, including the
			// replication rights when held on a domain object.
			a.DCSync = true
		}
		if a.Mask&rights.RIGHT_WRITE_DAC != 0 {
			reasons = append(reasons, "WriteDACL")
		}
		if a.Mask&rights.RIGHT_WRITE_OWNER != 0 {
			reasons = append(reasons, "WriteOwner")
		}
		if a.Mask&rights.RIGHT_GENERIC_WRITE != 0 {
			reasons = append(reasons, "GenericWrite")
		}
		if a.Mask&rights.RIGHT_DS_WRITE_PROPERTY_EXTENDED != 0 && !a.InheritOnly {
			reasons = append(reasons, "WriteExtendedProperty")
		}
		if a.Mask&rights.RIGHT_DS_CONTROL_ACCESS != 0 {
			switch strings.ToLower(a.ExtendedRightGUID) {
			case GUIDReplicationGetChanges:
				a.DCSync = true
				reasons = append(reasons, "DS-Replication-Get-Changes")
			case GUIDReplicationGetChangesAll:
				a.DCSync = true
				reasons = append(reasons, "DS-Replication-Get-Changes-All")
			case "":
				// Control-access without an object type applies to all extended
				// rights (AllExtendedRights), which includes DCSync on a domain.
				a.DCSync = true
				reasons = append(reasons, "AllExtendedRights")
			case GUIDAllExtendedRights:
				a.DCSync = true
				reasons = append(reasons, "AllExtendedRights")
			case GUIDUserForceChangePassword:
				reasons = append(reasons, "ForceChangePassword")
			case GUIDValidatedWriteToSPN:
				reasons = append(reasons, "WriteSPN")
			case GUIDDSWriteAccountRestrictions:
				reasons = append(reasons, "WriteAccountRestrictions")
			}
		}
		if a.Mask&rights.RIGHT_GENERIC_ALL != 0 && a.Mask&rights.RIGHT_DS_CONTROL_ACCESS != 0 {
			a.DCSync = true
		}
	}
	a.DangerousReasons = reasons
	a.Dangerous = len(reasons) > 0
}

// Key returns a stable hash key for an ACE on an object.
func (a ACE) Key() string {
	payload, _ := json.Marshal([]any{a.ObjectDN, a.TrusteeSID, a.TypeValue, a.Mask, strings.ToLower(a.ExtendedRightGUID), strings.ToLower(a.InheritedObjectTypeGUID), a.Flags})
	sum := sha256.Sum256(payload)
	return "ace:" + hex.EncodeToString(sum[:12])
}

// EffectiveRights sums the allow masks applying to principal SIDs, taking
// deny ACEs into account (deny wins for matching bits) and group membership.
func EffectiveRights(aces []ACE, principalSIDs []string) map[string]uint32 {
	out := map[string]uint32{}
	seen := map[string]bool{}
	for _, a := range aces {
		if a.InheritOnly || a.ObjectDN == "" || seen[a.ObjectDN] {
			continue
		}
		seen[a.ObjectDN] = true
		for dn, mask := range EffectiveRightsForObject(aces, principalSIDs, a.ObjectDN) {
			out[dn] = mask
		}
	}
	return out
}

// EffectiveRightsForObject evaluates direct and inherited ACEs for one object
// DN. Inherited ACEs are collected from ancestor DNs; InheritOnly entries do
// not apply to the object itself. Deny bits remove matching allow bits.
func EffectiveRightsForObject(aces []ACE, principalSIDs []string, objectDN string) map[string]uint32 {
	sids := map[string]bool{}
	for _, s := range principalSIDs {
		if s = strings.TrimSpace(s); s != "" {
			sids[s] = true
		}
	}
	var allow, deny uint32
	for _, a := range aces {
		if !sids[a.TrusteeSID] {
			continue
		}
		direct := strings.EqualFold(a.ObjectDN, objectDN)
		inherited := a.Inherited && !a.InheritOnly && isDescendantDN(objectDN, a.ObjectDN)
		if !direct && !inherited {
			continue
		}
		if direct && a.InheritOnly {
			continue
		}
		if ACEIsAllow(a.TypeValue) {
			allow |= a.Mask
		} else if a.TypeValue == acetype.ACE_TYPE_ACCESS_DENIED || a.TypeValue == acetype.ACE_TYPE_ACCESS_DENIED_OBJECT || a.TypeValue == acetype.ACE_TYPE_ACCESS_DENIED_CALLBACK || a.TypeValue == acetype.ACE_TYPE_ACCESS_DENIED_CALLBACK_OBJECT {
			deny |= a.Mask
		}
	}
	// Deny always wins, independent of ACE order in the descriptor.
	return map[string]uint32{objectDN: allow &^ deny}
}

func isDescendantDN(child, parent string) bool {
	child = strings.ToLower(strings.TrimSpace(child))
	parent = strings.ToLower(strings.TrimSpace(parent))
	if child == parent || parent == "" {
		return false
	}
	return strings.HasSuffix(child, ","+parent)
}

// GraphEdge is a directed privilege edge used for attack-path search.
type GraphEdge struct {
	From  string `json:"from"`
	To    string `json:"to"`
	Right string `json:"right"`
	Kind  string `json:"kind"` // "ace" or "memberOf"
}

// BuildGraph builds a directed graph from ACEs, entity membership and group
// members. Keys are SIDs when available (DN fallback).
func BuildGraph(aces []ACE, memberships map[string][]string) []GraphEdge {
	var edges []GraphEdge
	for _, a := range aces {
		if !a.Dangerous || !ACEIsAllow(a.TypeValue) {
			continue
		}
		reason := strings.Join(a.DangerousReasons, ",")
		edges = append(edges, GraphEdge{From: a.TrusteeSID, To: a.ObjectDN, Right: reason, Kind: "ace"})
	}
	keys := make([]string, 0, len(memberships))
	for k := range memberships {
		keys = append(keys, k)
	}
	sort.Strings(keys)
	for _, member := range keys {
		for _, group := range memberships[member] {
			edges = append(edges, GraphEdge{From: member, To: group, Right: "memberOf", Kind: "memberOf"})
		}
	}
	return edges
}

// FindPaths performs breadth-first search over a privilege graph.
func FindPaths(edges []GraphEdge, from, to string) [][]GraphEdge {
	from = strings.TrimSpace(from)
	to = strings.TrimSpace(to)
	if from == "" || to == "" {
		return nil
	}
	adj := map[string][]GraphEdge{}
	for _, e := range edges {
		adj[strings.ToLower(e.From)] = append(adj[strings.ToLower(e.From)], e)
	}
	start, goal := strings.ToLower(from), strings.ToLower(to)
	if start == goal {
		return nil
	}
	type state struct {
		node string
		path []GraphEdge
	}
	queue := []state{{node: start}}
	visited := map[string]bool{start: true}
	var results [][]GraphEdge
	for len(queue) > 0 && len(results) < 16 {
		cur := queue[0]
		queue = queue[1:]
		for _, e := range adj[cur.node] {
			next := strings.ToLower(e.To)
			if visited[next] {
				continue
			}
			path := append(append([]GraphEdge(nil), cur.path...), e)
			if next == goal {
				results = append(results, path)
				continue
			}
			if len(path) >= 8 {
				continue
			}
			visited[next] = true
			queue = append(queue, state{node: next, path: path})
		}
	}
	return results
}

// DangerousACE returns true when mask/type/guid combination is privesc-relevant.
func DangerousACE(mask uint32, typeValue uint8, extGUID string) bool {
	a := ACE{TypeValue: typeValue, Mask: mask, ExtendedRightGUID: extGUID}
	ClassifyACE(&a)
	return a.Dangerous
}
