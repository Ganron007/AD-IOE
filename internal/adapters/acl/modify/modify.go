package modify

import (
	"fmt"
	"strings"

	"github.com/TheManticoreProject/winacl/ace"
	"github.com/TheManticoreProject/winacl/ace/acetype"
	wacl "github.com/TheManticoreProject/winacl/acl"
	wguid "github.com/TheManticoreProject/winacl/guid"
	wflags "github.com/TheManticoreProject/winacl/object/flags"
	"github.com/TheManticoreProject/winacl/rights"
	"github.com/TheManticoreProject/winacl/securitydescriptor"
	"github.com/TheManticoreProject/winacl/securitydescriptor/control"

	"github.com/Ganron007/AD-IOE/internal/adapters/acl"
)

// ACETemplate describes an allow ACE to add to a binary security descriptor.
type ACETemplate struct {
	TrusteeSID              string
	Mask                    uint32
	ExtendedRightGUID       string
	InheritedObjectTypeGUID string
	Flags                   uint8
}

// EncodeSDDL marshals an SDDL string to a binary self-relative security
// descriptor. Well-known SID aliases and numeric SIDs limited to the
// winacl SDDL parser's range are supported; prefer binary descriptors built
// from real evidence for anything else.
func EncodeSDDL(sddl string) ([]byte, error) {
	var sd securitydescriptor.NtSecurityDescriptor
	if _, err := sd.FromSDDLString(strings.TrimSpace(sddl)); err != nil {
		return nil, fmt.Errorf("acl: encode SDDL: %w", err)
	}
	out, err := sd.Marshal()
	if err != nil {
		return nil, fmt.Errorf("acl: marshal SDDL descriptor: %w", err)
	}
	return out, nil
}

// ModifyDACL parses raw, optionally adds an allow ACE and/or removes ACEs for
// which remove returns true, and returns the re-marshaled self-relative
// security descriptor. add may be nil; remove may be nil.
func ModifyDACL(raw []byte, add *ACETemplate, remove func(acl.ACE) bool) ([]byte, error) {
	var sd securitydescriptor.NtSecurityDescriptor
	if _, err := sd.Unmarshal(raw); err != nil {
		return nil, fmt.Errorf("acl: parse security descriptor: %w", err)
	}
	if sd.DACL == nil {
		sd.DACL = &wacl.DiscretionaryAccessControlList{}
	}
	var kept []ace.AccessControlEntry
	for _, entry := range sd.DACL.Entries {
		if remove != nil {
			converted := convertACEForModify(entry)
			if remove(converted) {
				continue
			}
		}
		kept = append(kept, entry)
	}
	if add != nil {
		entry, err := buildAllowACE(*add)
		if err != nil {
			return nil, err
		}
		kept = append(kept, entry)
	}
	if remove != nil && add == nil && len(kept) == len(sd.DACL.Entries) {
		return nil, fmt.Errorf("acl: no matching ACE to remove")
	}
	if len(kept) == 0 {
		// An empty DACL is a NULL DACL on the wire: it grants everyone full
		// access. Never produce it by removing ACEs.
		return nil, fmt.Errorf("acl: refusing to remove every ACE (an empty DACL grants full access)")
	}
	sd.DACL.Entries = kept
	// Ensure the DACL is present and has a usable revision when we create or
	// modify it. winacl's DACL.Marshal recomputes AclSize but not AceCount.
	sd.Header.Control.RawValue |= control.NT_SECURITY_DESCRIPTOR_CONTROL_DP
	if sd.DACL.Header.Revision.Value == 0 {
		sd.DACL.Header.Revision.Value = 2
	}
	sd.DACL.Header.AceCount = uint16(len(kept))
	out, err := sd.Marshal()
	if err != nil {
		return nil, fmt.Errorf("acl: marshal security descriptor: %w", err)
	}
	return out, nil
}

func convertACEForModify(a ace.AccessControlEntry) acl.ACE {
	return acl.ConvertACE(a)
}

func buildAllowACE(t ACETemplate) (ace.AccessControlEntry, error) {
	var entry ace.AccessControlEntry
	if strings.TrimSpace(t.TrusteeSID) == "" {
		return entry, fmt.Errorf("acl: trustee SID is required")
	}
	if err := entry.Identity.SID.FromString(strings.TrimSpace(t.TrusteeSID)); err != nil {
		return entry, fmt.Errorf("acl: invalid trustee SID %q: %w", t.TrusteeSID, err)
	}
	entry.Mask.RawValue = t.Mask
	entry.Header.Flags.RawValue = t.Flags
	entry.Header.Flags.Values = nil
	entry.Header.Flags.Flags = nil
	guidStr := strings.TrimSpace(t.ExtendedRightGUID)
	inheritedStr := strings.TrimSpace(t.InheritedObjectTypeGUID)
	if t.Mask&0x00000100 != 0 && guidStr == "" {
		return entry, fmt.Errorf("acl: an extended-right/control-access mask requires an explicit object GUID")
	}
	if guidStr == "" && inheritedStr == "" {
		entry.Header.Type.Value = acetype.ACE_TYPE_ACCESS_ALLOWED
		return entry, nil
	}
	entry.Header.Type.Value = acetype.ACE_TYPE_ACCESS_ALLOWED_OBJECT
	var objFlags uint32
	if guidStr != "" {
		g, err := wguid.FromFormatD(guidStr)
		if err != nil {
			return entry, fmt.Errorf("acl: invalid extended right GUID %q: %w", guidStr, err)
		}
		entry.AccessControlObjectType.ObjectType.GUID = *g
		objFlags |= wflags.ACCESS_CONTROL_OBJECT_TYPE_FLAG_OBJECT_TYPE_PRESENT
	}
	if inheritedStr != "" {
		g, err := wguid.FromFormatD(inheritedStr)
		if err != nil {
			return entry, fmt.Errorf("acl: invalid inherited object type GUID %q: %w", inheritedStr, err)
		}
		entry.AccessControlObjectType.InheritedObjectType.GUID = *g
		objFlags |= wflags.ACCESS_CONTROL_OBJECT_TYPE_FLAG_INHERITED_OBJECT_TYPE_PRESENT
	}
	entry.AccessControlObjectType.Flags.Value = objFlags
	return entry, nil
}

// RightsMask converts a comma-separated list of friendly rights (as produced by
// RightNames, or the common aliases below) into an access mask.
func RightsMask(names ...string) (uint32, error) {
	aliases := map[string]uint32{
		"genericall":            rights.RIGHT_GENERIC_ALL,
		"genericwrite":          rights.RIGHT_GENERIC_WRITE,
		"genericread":           rights.RIGHT_GENERIC_READ,
		"genericexecute":        rights.RIGHT_GENERIC_EXECUTE,
		"writedacl":             rights.RIGHT_WRITE_DAC,
		"writeowner":            rights.RIGHT_WRITE_OWNER,
		"delete":                rights.RIGHT_DELETE,
		"readcontrol":           rights.RIGHT_READ_CONTROL,
		"extendedright":         rights.RIGHT_DS_CONTROL_ACCESS,
		"writeextendedproperty": rights.RIGHT_DS_WRITE_PROPERTY_EXTENDED,
		"createchild":           rights.RIGHT_DS_CREATE_CHILD,
		"deletechild":           rights.RIGHT_DS_DELETE_CHILD,
		"listcontents":          rights.RIGHT_DS_LIST_CONTENTS,
		"writeproperty":         rights.RIGHT_DS_WRITE_PROPERTY,
		"readproperty":          rights.RIGHT_DS_READ_PROPERTY,
		"deletetree":            rights.RIGHT_DS_DELETE_TREE,
		"listobject":            rights.RIGHT_DS_LIST_OBJECT,
		"controlaccess":         rights.RIGHT_DS_CONTROL_ACCESS,
		"dcsync":                rights.RIGHT_DS_CONTROL_ACCESS,
		"all":                   0x000F01FF,
	}
	var mask uint32
	for _, raw := range names {
		for _, part := range strings.Split(raw, ",") {
			key := strings.ToLower(strings.TrimSpace(part))
			if key == "" {
				continue
			}
			v, ok := aliases[key]
			if !ok {
				return 0, fmt.Errorf("acl: unknown right %q", part)
			}
			mask |= v
		}
	}
	if mask == 0 {
		return 0, fmt.Errorf("acl: at least one right is required")
	}
	return mask, nil
}
