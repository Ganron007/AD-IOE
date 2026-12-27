package offline

import (
	"fmt"
	"os"
	"strings"

	"github.com/TheManticoreProject/Manticore/windows/registry"
	"github.com/TheManticoreProject/Manticore/windows/registry/regf"
	"github.com/TheManticoreProject/Manticore/windows/registry/regfile"
)

// RegFileValue is one value decoded from a .reg file.
type RegFileValue struct {
	Name     string `json:"name"`
	Type     uint32 `json:"type"`
	TypeName string `json:"type_name"`
	Data     []byte `json:"data,omitempty"`
	Delete   bool   `json:"delete,omitempty"`
}

// RegFileBlock is one key block decoded from a .reg file.
type RegFileBlock struct {
	Path   string         `json:"path"`
	Delete bool           `json:"delete,omitempty"`
	Values []RegFileValue `json:"values,omitempty"`
}

// RenderRegFile marshals ADIOE-owned .reg blocks to bytes.
func RenderRegFile(blocks []RegFileBlock) []byte {
	out := make([]regfile.KeyBlock, 0, len(blocks))
	for _, b := range blocks {
		kb := regfile.KeyBlock{Path: b.Path, Delete: b.Delete}
		for _, v := range b.Values {
			kb.Values = append(kb.Values, regfile.ValueLine{Name: v.Name, Delete: v.Delete, Value: registry.Value{Type: v.Type, Data: v.Data}})
		}
		out = append(out, kb)
	}
	return regfile.Marshal(out)
}

// RegistrySubtreeRegFile exports a key subtree from a hive as .reg bytes.
func RegistrySubtreeRegFile(hivePath, keyPath string) ([]byte, error) {
	h, err := openHive(hivePath, nil)
	if err != nil {
		return nil, err
	}
	defer h.Close()
	root, err := h.RootKey()
	if err != nil {
		return nil, err
	}
	label := root.Name()
	rel := strings.TrimSpace(keyPath)
	if strings.EqualFold(rel, label) {
		rel = ""
	} else if strings.HasPrefix(strings.ToLower(rel), strings.ToLower(label)+`\`) {
		rel = rel[len(label)+1:]
	}
	start := root
	if rel != "" {
		start, err = h.FindKey(rel)
		if err != nil {
			return nil, fmt.Errorf("offline: find registry key %q: %w", keyPath, err)
		}
	}
	var blocks []RegFileBlock
	var walk func(*regf.KeyNode, string) error
	walk = func(k *regf.KeyNode, path string) error {
		block := RegFileBlock{Path: path}
		values, err := k.Values()
		if err != nil {
			return err
		}
		for _, v := range values {
			data, err := v.Data()
			if err != nil {
				continue
			}
			block.Values = append(block.Values, RegFileValue{Name: v.Name(), Type: v.DataType, TypeName: RegistryTypeName(v.DataType), Data: data})
		}
		blocks = append(blocks, block)
		subs, err := k.SubKeys()
		if err != nil {
			return err
		}
		for _, sub := range subs {
			if err := walk(sub, path+`\`+sub.Name()); err != nil {
				return err
			}
		}
		return nil
	}
	fullPath := label
	if rel != "" {
		fullPath += `\` + rel
	}
	if err := walk(start, fullPath); err != nil {
		return nil, err
	}
	return RenderRegFile(blocks), nil
}

// EditRegistryCopy applies one offline registry edit and saves the hive to
// outPath. It never writes to hivePath.
func EditRegistryCopy(hivePath, outPath, action, keyPath, name string, dataType uint32, data []byte) error {
	if samePath(hivePath, outPath) {
		return fmt.Errorf("offline: output must differ from input hive")
	}
	h, err := openHive(hivePath, nil)
	if err != nil {
		return err
	}
	defer h.Close()
	root, err := h.RootKey()
	if err != nil {
		return err
	}
	label := root.Name()
	rel := strings.TrimSpace(keyPath)
	if strings.EqualFold(rel, label) {
		rel = ""
	} else if strings.HasPrefix(strings.ToLower(rel), strings.ToLower(label)+`\`) {
		rel = rel[len(label)+1:]
	}
	parent, leaf := "", rel
	if i := strings.LastIndex(rel, `\`); i >= 0 {
		parent, leaf = rel[:i], rel[i+1:]
	}
	switch action {
	case "set":
		err = h.SetValue(rel, name, dataType, data)
	case "delete-value":
		err = h.DeleteValue(rel, name)
	case "create":
		err = h.CreateKey(parent, leaf)
	case "delete-key":
		err = h.DeleteKey(parent, leaf)
	default:
		return fmt.Errorf("offline: unknown registry edit %q", action)
	}
	if err != nil {
		return err
	}
	if err := h.Save(outPath); err != nil {
		return fmt.Errorf("offline: save edited hive: %w", err)
	}
	if err := os.Chmod(outPath, 0o600); err != nil {
		return fmt.Errorf("offline: secure edited hive: %w", err)
	}
	return nil
}

// ParseRegFile parses a textual .reg export using Manticore's regfile codec and
// returns ADIOE-owned structs (no Manticore types leak out of the adapter).
func ParseRegFile(path string) ([]RegFileBlock, error) {
	raw, err := os.ReadFile(path)
	if err != nil {
		return nil, fmt.Errorf("offline: read .reg file: %w", err)
	}
	blocks, err := regfile.Parse(raw)
	if err != nil {
		return nil, fmt.Errorf("offline: parse .reg file: %w", err)
	}
	out := make([]RegFileBlock, 0, len(blocks))
	for _, b := range blocks {
		blk := RegFileBlock{Path: b.Path, Delete: b.Delete}
		for _, v := range b.Values {
			blk.Values = append(blk.Values, RegFileValue{
				Name:     v.Name,
				Type:     v.Value.Type,
				TypeName: RegistryTypeName(v.Value.Type),
				Data:     append([]byte(nil), v.Value.Data...),
				Delete:   v.Delete,
			})
		}
		out = append(out, blk)
	}
	return out, nil
}
