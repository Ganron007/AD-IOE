package offline

import (
	"fmt"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"time"

	"github.com/Ganron007/AD-IOE/internal/core/model"

	"github.com/TheManticoreProject/Manticore/windows/registry"
	"github.com/TheManticoreProject/Manticore/windows/registry/regf"
)

// WalkOptions controls RegistryEntities.
type WalkOptions struct {
	// Label is the hive label used in entity paths (typically the hive file
	// name, e.g. "SYSTEM"). When empty the root key name is used.
	Label string
	// LogPaths are transaction logs passed to regf.OpenWithLogs.
	LogPaths []string
	// ArtifactID is used to build evidence references (locator "key:<path>" or
	// "value:<path>:<name>"). May be empty for ad-hoc CLI display.
	ArtifactID string
	// IncludeDeleted adds recovered deleted keys/values from unallocated cells.
	IncludeDeleted bool
}

// ApplyHiveLogs opens hivePath with the given transaction logs replayed. When
// outPath is non-empty the recovered hive is saved to outPath (never in place).
func ApplyHiveLogs(hivePath string, logPaths []string, outPath string) error {
	if outPath != "" {
		for _, in := range append([]string{hivePath}, logPaths...) {
			if samePath(outPath, in) {
				return fmt.Errorf("offline: output %q aliases input evidence %q; choose a new file", outPath, in)
			}
		}
	}
	h, err := openHive(hivePath, logPaths)
	if err != nil {
		return err
	}
	defer h.Close()
	if outPath != "" {
		if err := h.Save(outPath); err != nil {
			return fmt.Errorf("offline: save recovered hive: %w", err)
		}
		if err := os.Chmod(outPath, 0o600); err != nil {
			return fmt.Errorf("offline: secure recovered hive: %w", err)
		}
	}
	return nil
}

// samePath reports whether two paths refer to the same file, including
// symlinks and hard links. When either does not exist it falls back to a
// cleaned absolute comparison (case-insensitive on Windows).
func samePath(a, b string) bool {
	if ai, aerr := os.Stat(a); aerr == nil {
		if bi, berr := os.Stat(b); berr == nil {
			return os.SameFile(ai, bi)
		}
	}
	aa, aerr := filepath.Abs(a)
	bb, berr := filepath.Abs(b)
	if aerr != nil || berr != nil {
		return filepath.Clean(a) == filepath.Clean(b)
	}
	if runtime.GOOS == "windows" {
		return strings.EqualFold(filepath.Clean(aa), filepath.Clean(bb))
	}
	return filepath.Clean(aa) == filepath.Clean(bb)
}

// RegistryEntities opens a registry hive and converts its live keys and values
// into model entities ("registry_key" and "registry_value") suitable for the
// registry rule pack. When IncludeDeleted is set, recovered deleted keys and
// values are appended with Data["deleted"] = true.
func RegistryEntities(hivePath string, opts WalkOptions) ([]model.Entity, error) {
	h, err := openHive(hivePath, opts.LogPaths)
	if err != nil {
		return nil, err
	}
	defer h.Close()
	root, err := h.RootKey()
	if err != nil {
		return nil, fmt.Errorf("offline: read hive root: %w", err)
	}
	label := strings.TrimSpace(opts.Label)
	if label == "" {
		label = strings.TrimSpace(root.Name())
	}
	if label == "" {
		label = "HIVE"
	}
	var out []model.Entity
	if err := walkRegistryKey(root, label, opts, 0, &out); err != nil {
		return nil, err
	}
	if opts.IncludeDeleted {
		deleted, err := recoveredEntities(h, label, opts.ArtifactID)
		if err != nil {
			return nil, err
		}
		out = append(out, deleted...)
	}
	return out, nil
}

func openHive(hivePath string, logs []string) (*regf.Hive, error) {
	if len(logs) > 0 {
		h, err := regf.OpenWithLogs(hivePath, logs...)
		if err != nil {
			return nil, fmt.Errorf("offline: open hive with logs: %w", err)
		}
		return h, nil
	}
	h, err := regf.Open(hivePath)
	if err != nil {
		return nil, fmt.Errorf("offline: open hive: %w", err)
	}
	return h, nil
}

func walkRegistryKey(k *regf.KeyNode, path string, opts WalkOptions, depth int, out *[]model.Entity) error {
	if depth > 64 {
		return fmt.Errorf("offline: registry nesting too deep at %q", path)
	}
	keyData := map[string]any{
		"hive":     labelFromPath(path),
		"key_path": path,
		"name":     k.Name(),
		"deleted":  false,
	}
	if ts := k.LastWrittenTimestamp; ts != 0 {
		if t := filetimeToTime(ts); !t.IsZero() {
			keyData["last_written"] = t.Format(time.RFC3339)
		}
	}
	keyEntity := model.Entity{Type: "registry_key", Key: path, Name: k.Name(), Data: keyData}
	if opts.ArtifactID != "" {
		keyEntity.EvidenceRefs = []model.EvidenceRef{{ArtifactID: opts.ArtifactID, Locator: "key:" + path}}
	}
	*out = append(*out, keyEntity)

	values, err := k.Values()
	if err != nil {
		return fmt.Errorf("offline: read values of %q: %w", path, err)
	}
	for _, v := range values {
		data, err := v.Data()
		if err != nil {
			continue
		}
		ent := registryValueEntity(path, labelFromPath(path), v.Name(), v.DataType, data, opts.ArtifactID)
		*out = append(*out, ent)
	}

	subkeys, err := k.SubKeys()
	if err != nil {
		return fmt.Errorf("offline: read subkeys of %q: %w", path, err)
	}
	for _, sub := range subkeys {
		childPath := path + `\` + sub.Name()
		if err := walkRegistryKey(sub, childPath, opts, depth+1, out); err != nil {
			return err
		}
	}
	return nil
}

func labelFromPath(path string) string {
	if i := strings.IndexByte(path, '\\'); i >= 0 {
		return path[:i]
	}
	return path
}

func registryValueEntity(keyPath, label, name string, dataType uint32, data []byte, artifactID string) model.Entity {
	rv := registry.Value{Type: dataType, Data: data}
	entData := map[string]any{
		"hive":       label,
		"key_path":   keyPath,
		"value_name": name,
		"type":       dataType,
		"type_name":  RegistryTypeName(dataType),
		"size":       len(data),
		"deleted":    false,
	}
	switch dataType {
	case registry.RegSz, registry.RegExpandSz, registry.RegLink:
		entData["value_string"] = rv.String()
	case registry.RegDword:
		if n, ok := rv.Uint32(); ok {
			entData["value_dword"] = n
		}
	case registry.RegQword:
		if n, ok := rv.Uint64(); ok {
			entData["value_qword"] = n
		}
	case registry.RegMultiSz:
		entData["value_multi"] = rv.MultiString()
	}
	ent := model.Entity{
		Type: "registry_value",
		Key:  keyPath + "::" + name,
		Name: name,
		Data: entData,
	}
	if artifactID != "" {
		ent.EvidenceRefs = []model.EvidenceRef{{ArtifactID: artifactID, Locator: "value:" + keyPath + ":" + name}}
	}
	return ent
}

func recoveredEntities(h *regf.Hive, label, artifactID string) ([]model.Entity, error) {
	var out []model.Entity
	keys, err := h.RecoverDeletedKeys()
	if err != nil {
		return nil, fmt.Errorf("offline: recover deleted keys: %w", err)
	}
	for _, k := range keys {
		name := k.Name()
		ent := model.Entity{
			Type: "registry_key",
			Key:  label + `\` + name + "::deleted",
			Name: name,
			Data: map[string]any{
				"hive":     label,
				"key_path": label + `\` + name,
				"name":     name,
				"deleted":  true,
			},
		}
		if artifactID != "" {
			ent.EvidenceRefs = []model.EvidenceRef{{ArtifactID: artifactID, Locator: "deleted-key:" + name}}
		}
		out = append(out, ent)
	}
	values, err := h.RecoverDeletedValues()
	if err != nil {
		return nil, fmt.Errorf("offline: recover deleted values: %w", err)
	}
	for _, v := range values {
		name := v.Name()
		ent := model.Entity{
			Type: "registry_value",
			Key:  label + `\` + name + "::deleted::" + RegistryTypeName(v.DataType),
			Name: name,
			Data: map[string]any{
				"hive":       label,
				"value_name": name,
				"type":       v.DataType,
				"type_name":  RegistryTypeName(v.DataType),
				"deleted":    true,
			},
		}
		if artifactID != "" {
			ent.EvidenceRefs = []model.EvidenceRef{{ArtifactID: artifactID, Locator: "deleted-value:" + name}}
		}
		out = append(out, ent)
	}
	return out, nil
}

// RegistryTypeName returns the REG_* symbolic name for a registry value type.
func RegistryTypeName(t uint32) string {
	switch t {
	case registry.RegNone:
		return "REG_NONE"
	case registry.RegSz:
		return "REG_SZ"
	case registry.RegExpandSz:
		return "REG_EXPAND_SZ"
	case registry.RegBinary:
		return "REG_BINARY"
	case registry.RegDword:
		return "REG_DWORD"
	case registry.RegDwordBigEndian:
		return "REG_DWORD_BIG_ENDIAN"
	case registry.RegLink:
		return "REG_LINK"
	case registry.RegMultiSz:
		return "REG_MULTI_SZ"
	case registry.RegResourceList:
		return "REG_RESOURCE_LIST"
	case registry.RegFullResourceDescriptor:
		return "REG_FULL_RESOURCE_DESCRIPTOR"
	case registry.RegResourceRequirementsList:
		return "REG_RESOURCE_REQUIREMENTS_LIST"
	case registry.RegQword:
		return "REG_QWORD"
	default:
		return fmt.Sprintf("REG_UNKNOWN(0x%08x)", t)
	}
}
