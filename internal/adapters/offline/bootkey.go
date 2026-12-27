package offline

import (
	"encoding/binary"
	"encoding/hex"
	"fmt"
	"sort"
	"strings"
	"unicode/utf16"

	"github.com/TheManticoreProject/Manticore/windows/registry/regf"
)

const bootKeySize = 16

// bootKeyPermutation is the classic SysKey byte permutation (credump / Impacket
// getBootKey).
var bootKeyPermutation = [bootKeySize]int{8, 5, 4, 2, 11, 9, 13, 3, 0, 6, 1, 12, 14, 10, 15, 7}

// DeriveBootKey reads a SYSTEM registry hive and derives the 16-byte boot key
// (SysKey) from the class data of the JD, Skew1, GBG and Data keys under the
// current control set's Control\Lsa key.
func DeriveBootKey(systemHivePath string) ([]byte, error) {
	h, err := regf.Open(systemHivePath)
	if err != nil {
		return nil, fmt.Errorf("offline: open SYSTEM hive: %w", err)
	}
	defer h.Close()
	return DeriveBootKeyFromHive(h)
}

// DeriveBootKeyFromHive derives the boot key from an already opened SYSTEM hive.
func DeriveBootKeyFromHive(h *regf.Hive) ([]byte, error) {
	if h == nil {
		return nil, fmt.Errorf("offline: nil SYSTEM hive")
	}
	controlSet, err := currentControlSetName(h)
	if err != nil {
		return nil, err
	}
	lsaPath := controlSet + `\Control\Lsa`
	var scrambledHex strings.Builder
	for _, name := range []string{"JD", "Skew1", "GBG", "Data"} {
		raw, err := h.GetClass(lsaPath + `\` + name)
		if err != nil {
			return nil, fmt.Errorf("offline: read class data of %s\\%s: %w", lsaPath, name, err)
		}
		text := strings.TrimSpace(decodeClassText(raw))
		if text == "" {
			return nil, fmt.Errorf("offline: class data of %s is empty", name)
		}
		scrambledHex.WriteString(text)
	}
	return parseBootKeyHex(scrambledHex.String())
}

// parseBootKeyHex decodes the concatenated class strings (hex) and applies the
// SysKey permutation.
func parseBootKeyHex(scrambledHex string) ([]byte, error) {
	s := strings.TrimSpace(strings.TrimRight(scrambledHex, "\x00"))
	raw, err := hex.DecodeString(s)
	if err != nil {
		return nil, fmt.Errorf("offline: boot key class data is not valid hex: %w", err)
	}
	if len(raw) != bootKeySize {
		return nil, fmt.Errorf("offline: scrambled boot key is %d bytes, want %d", len(raw), bootKeySize)
	}
	out := make([]byte, bootKeySize)
	for i, idx := range bootKeyPermutation {
		out[i] = raw[idx]
	}
	return out, nil
}

// decodeClassText decodes REGF key class data, which can be stored as ASCII or
// UTF-16LE hex text (with trailing NULs).
func decodeClassText(raw []byte) string {
	if len(raw) == 0 {
		return ""
	}
	if len(raw)%2 == 0 {
		zeros := 0
		for i := 1; i < len(raw); i += 2 {
			if raw[i] == 0 {
				zeros++
			}
		}
		if zeros >= len(raw)/4 {
			u := make([]uint16, 0, len(raw)/2)
			for i := 0; i+1 < len(raw); i += 2 {
				u = append(u, binary.LittleEndian.Uint16(raw[i:i+2]))
			}
			return strings.TrimRight(string(utf16.Decode(u)), "\x00")
		}
	}
	return strings.TrimRight(string(raw), "\x00")
}

func currentControlSetName(h *regf.Hive) (string, error) {
	if _, data, err := h.GetValue("Select", "Current"); err == nil && len(data) >= 4 {
		n := binary.LittleEndian.Uint32(data[:4])
		name := fmt.Sprintf("ControlSet%03d", n)
		if _, err := h.FindKey(name); err == nil {
			return name, nil
		}
	}
	subkeys, err := h.EnumKey("")
	if err != nil {
		return "", fmt.Errorf("offline: enumerate SYSTEM root: %w", err)
	}
	var sets []string
	for _, name := range subkeys {
		if strings.HasPrefix(strings.ToLower(name), "controlset") {
			sets = append(sets, name)
		}
	}
	sort.Strings(sets)
	if len(sets) == 1 {
		return sets[0], nil
	}
	for _, s := range sets {
		if strings.EqualFold(s, "ControlSet001") {
			return s, nil
		}
	}
	if len(sets) == 0 {
		return "", fmt.Errorf("offline: no ControlSet key found (Select\\Current missing)")
	}
	return sets[0], nil
}
