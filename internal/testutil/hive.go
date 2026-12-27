// Package testutil contains pure-Go test fixture builders shared by ADIOE
// packages. It does not import Manticore (keeping the adapter boundary clean);
// the registry hive format is serialized directly from the documented REGF
// layout so generated hives can be parsed by Manticore's regf package.
package testutil

import (
	"encoding/binary"
	"unicode/utf16"
)

// Registry value types (subset used by tests; numeric values match REG_*).
const (
	RegSz       uint32 = 1
	RegExpandSz uint32 = 2
	RegBinary   uint32 = 3
	RegDword    uint32 = 4
	RegMultiSz  uint32 = 7
	RegQword    uint32 = 11
)

// HiveValue is one registry value in a synthetic hive.
type HiveValue struct {
	Name string
	Type uint32
	Data []byte
}

// HiveKey is one registry key (with optional class data) in a synthetic hive.
type HiveKey struct {
	Name      string
	ClassData []byte
	Values    []HiveValue
	Subkeys   []HiveKey
}

const (
	hbinHeaderSize = 32
	cellNull       = 0xFFFFFFFF
	nkSignature    = 0x6B6E
	vkSignature    = 0x6B76
	lhSignature    = 0x686C
	keyHiveEntry   = 0x0004
	keyCompName    = 0x0020
	valueCompName  = 0x0001
	inlineFlag     = 0x80000000
)

type hiveBuilder struct {
	bins []byte
}

func newHiveBuilder() *hiveBuilder {
	b := &hiveBuilder{}
	hdr := make([]byte, hbinHeaderSize)
	binary.LittleEndian.PutUint32(hdr[0:4], 0x6E696268) // "hbin"
	// Offset and size are patched when the hive is finalized.
	b.bins = append(b.bins, hdr...)
	return b
}

func (b *hiveBuilder) addCell(content []byte) uint32 {
	off := uint32(len(b.bins))
	size := 4 + len(content)
	if r := size % 8; r != 0 {
		size += 8 - r
	}
	cell := make([]byte, size)
	binary.LittleEndian.PutUint32(cell[0:4], uint32(int32(-size)))
	copy(cell[4:], content)
	b.bins = append(b.bins, cell...)
	return off
}

func utf16le(s string) []byte {
	u := utf16.Encode([]rune(s))
	out := make([]byte, len(u)*2)
	for i, c := range u {
		binary.LittleEndian.PutUint16(out[i*2:], c)
	}
	return out
}

func isASCIIPrintable(s string) bool {
	for i := 0; i < len(s); i++ {
		if s[i] < 0x20 || s[i] > 0x7E {
			return false
		}
	}
	return true
}

func encodeName(s string) (raw []byte, compressed bool) {
	if isASCIIPrintable(s) {
		return []byte(s), true
	}
	return utf16le(s), false
}

func (b *hiveBuilder) addValue(v HiveValue) uint32 {
	nameRaw, compressed := encodeName(v.Name)
	dataSize := uint32(len(v.Data))
	dataOffset := uint32(0)
	if len(v.Data) == 0 {
		dataSize = inlineFlag
	} else if len(v.Data) <= 4 {
		var inline [4]byte
		copy(inline[:], v.Data)
		dataSize = inlineFlag | dataSize
		dataOffset = binary.LittleEndian.Uint32(inline[:])
	} else {
		dataOffset = b.addCell(v.Data)
	}
	rec := make([]byte, 20+len(nameRaw))
	binary.LittleEndian.PutUint16(rec[0:2], vkSignature)
	binary.LittleEndian.PutUint16(rec[2:4], uint16(len(nameRaw)))
	binary.LittleEndian.PutUint32(rec[4:8], dataSize)
	binary.LittleEndian.PutUint32(rec[8:12], dataOffset)
	binary.LittleEndian.PutUint32(rec[12:16], v.Type)
	if compressed {
		binary.LittleEndian.PutUint16(rec[16:18], valueCompName)
	}
	copy(rec[20:], nameRaw)
	return b.addCell(rec)
}

type keyNode struct {
	name       string
	className  []byte
	valueList  []uint32
	subkeyList []uint32
	subOff     uint32
	valOff     uint32
	classOff   uint32
	root       bool
}

func (b *hiveBuilder) nkRecord(k keyNode) []byte {
	nameRaw, compressed := encodeName(k.name)
	rec := make([]byte, 76+len(nameRaw))
	binary.LittleEndian.PutUint16(rec[0:2], nkSignature)
	flags := uint16(0)
	if compressed {
		flags |= keyCompName
	}
	if k.root {
		flags |= keyHiveEntry
	}
	binary.LittleEndian.PutUint16(rec[2:4], flags)
	binary.LittleEndian.PutUint32(rec[16:20], cellNull) // Parent
	binary.LittleEndian.PutUint32(rec[20:24], uint32(len(k.subkeyList)))
	binary.LittleEndian.PutUint32(rec[24:28], 0)
	if len(k.subkeyList) > 0 {
		binary.LittleEndian.PutUint32(rec[28:32], k.subOff)
	} else {
		binary.LittleEndian.PutUint32(rec[28:32], cellNull)
	}
	binary.LittleEndian.PutUint32(rec[32:36], cellNull)
	binary.LittleEndian.PutUint32(rec[36:40], uint32(len(k.valueList)))
	if len(k.valueList) > 0 {
		binary.LittleEndian.PutUint32(rec[40:44], k.valOff)
	} else {
		binary.LittleEndian.PutUint32(rec[40:44], cellNull)
	}
	binary.LittleEndian.PutUint32(rec[44:48], cellNull) // Security
	if len(k.className) > 0 {
		binary.LittleEndian.PutUint32(rec[48:52], k.classOff)
	} else {
		binary.LittleEndian.PutUint32(rec[48:52], cellNull)
	}
	binary.LittleEndian.PutUint32(rec[52:56], 0)
	binary.LittleEndian.PutUint32(rec[56:60], 0)
	binary.LittleEndian.PutUint32(rec[60:64], 0)
	binary.LittleEndian.PutUint32(rec[64:68], 0)
	binary.LittleEndian.PutUint32(rec[68:72], 0)
	binary.LittleEndian.PutUint16(rec[72:74], uint16(len(nameRaw)))
	binary.LittleEndian.PutUint16(rec[74:76], uint16(len(k.className)))
	copy(rec[76:], nameRaw)
	return rec
}

func (b *hiveBuilder) buildKey(k HiveKey) uint32 {
	kn := keyNode{name: k.Name, className: k.ClassData}
	// Build values first, then the value list cell.
	for _, v := range k.Values {
		kn.valueList = append(kn.valueList, b.addValue(v))
	}
	if len(kn.valueList) > 0 {
		list := make([]byte, 4*len(kn.valueList))
		for i, off := range kn.valueList {
			binary.LittleEndian.PutUint32(list[i*4:], off)
		}
		kn.valOff = b.addCell(list)
	}
	// Build subkeys, then the LH subkey list cell.
	for _, sub := range k.Subkeys {
		kn.subkeyList = append(kn.subkeyList, b.buildKey(sub))
	}
	if len(kn.subkeyList) > 0 {
		list := make([]byte, 4+8*len(kn.subkeyList))
		binary.LittleEndian.PutUint16(list[0:2], lhSignature)
		binary.LittleEndian.PutUint16(list[2:4], uint16(len(kn.subkeyList)))
		for i, off := range kn.subkeyList {
			binary.LittleEndian.PutUint32(list[4+i*8:], off)
		}
		kn.subOff = b.addCell(list)
	}
	if len(k.ClassData) > 0 {
		kn.classOff = b.addCell(k.ClassData)
	}
	return b.addCell(b.nkRecord(kn))
}

// BuildHive serializes root into a complete REGF hive image (base block +
// hive bins). root becomes the hive's root key and is placed as the first cell
// of the first hive bin, as required by the REGF layout.
func BuildHive(root HiveKey) []byte {
	b := newHiveBuilder()
	rootRaw, _ := encodeName(root.Name)
	rootPlaceholder := make([]byte, 76+len(rootRaw))
	rootOff := b.addCell(rootPlaceholder)

	kn := keyNode{name: root.Name, className: root.ClassData, root: true}
	for _, v := range root.Values {
		kn.valueList = append(kn.valueList, b.addValue(v))
	}
	if len(kn.valueList) > 0 {
		list := make([]byte, 4*len(kn.valueList))
		for i, off := range kn.valueList {
			binary.LittleEndian.PutUint32(list[i*4:], off)
		}
		kn.valOff = b.addCell(list)
	}
	for _, sub := range root.Subkeys {
		kn.subkeyList = append(kn.subkeyList, b.buildKey(sub))
	}
	if len(kn.subkeyList) > 0 {
		list := make([]byte, 4+8*len(kn.subkeyList))
		binary.LittleEndian.PutUint16(list[0:2], lhSignature)
		binary.LittleEndian.PutUint16(list[2:4], uint16(len(kn.subkeyList)))
		for i, off := range kn.subkeyList {
			binary.LittleEndian.PutUint32(list[4+i*8:], off)
		}
		kn.subOff = b.addCell(list)
	}
	if len(root.ClassData) > 0 {
		kn.classOff = b.addCell(root.ClassData)
	}
	rootRec := b.nkRecord(kn)
	copy(b.bins[rootOff+4:], rootRec)

	// Pad hive bins to a 4096-byte boundary and patch the hbin header size.
	for len(b.bins)%4096 != 0 {
		b.bins = append(b.bins, 0)
	}
	binary.LittleEndian.PutUint32(b.bins[4:8], 0) // hbin offset
	binary.LittleEndian.PutUint32(b.bins[8:12], uint32(len(b.bins)))

	base := make([]byte, 4096)
	binary.LittleEndian.PutUint32(base[0:4], 0x66676572) // "regf"
	binary.LittleEndian.PutUint32(base[4:8], 1)          // primary sequence
	binary.LittleEndian.PutUint32(base[8:12], 1)         // secondary sequence
	binary.LittleEndian.PutUint32(base[20:24], 1)        // major version
	binary.LittleEndian.PutUint32(base[24:28], 3)        // minor version
	binary.LittleEndian.PutUint32(base[28:32], 0)        // primary file
	binary.LittleEndian.PutUint32(base[32:36], 1)        // direct memory load
	binary.LittleEndian.PutUint32(base[36:40], rootOff)  // root cell offset
	binary.LittleEndian.PutUint32(base[40:44], uint32(len(b.bins)))
	binary.LittleEndian.PutUint32(base[44:48], 1) // clustering factor

	var checksum uint32
	for i := 0; i < 508; i += 4 {
		checksum ^= binary.LittleEndian.Uint32(base[i : i+4])
	}
	switch checksum {
	case 0:
		checksum = 1
	case 0xFFFFFFFF:
		checksum = 0xFFFFFFFE
	}
	binary.LittleEndian.PutUint32(base[508:512], checksum)
	return append(base, b.bins...)
}

// U16, U32 and U64 are small helpers for building registry value payloads.
func U16(v uint16) []byte { b := make([]byte, 2); binary.LittleEndian.PutUint16(b, v); return b }
func U32(v uint32) []byte { b := make([]byte, 4); binary.LittleEndian.PutUint32(b, v); return b }
func U64(v uint64) []byte { b := make([]byte, 8); binary.LittleEndian.PutUint64(b, v); return b }

// UTF16LE encodes s as UTF-16LE (without terminator).
func UTF16LE(s string) []byte { return utf16le(s) }

// MultiSZ encodes a REG_MULTI_SZ payload (UTF-16LE strings, each NUL-terminated
// plus a final empty string).
func MultiSZ(items ...string) []byte {
	var out []byte
	for _, s := range items {
		out = append(out, utf16le(s)...)
		out = append(out, 0, 0)
	}
	out = append(out, 0, 0)
	return out
}

// Sz encodes a REG_SZ payload (UTF-16LE with terminating NUL).
func Sz(s string) []byte {
	out := utf16le(s)
	return append(out, 0, 0)
}
