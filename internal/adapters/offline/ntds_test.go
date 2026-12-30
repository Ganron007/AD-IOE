package offline

import (
	"encoding/binary"
	"os"
	"path/filepath"
	"testing"
	"time"
	"unicode/utf16"

	"github.com/TheManticoreProject/Manticore/windows/database/ese"
)

// Minimal synthetic ESE (all-tagged datatable) builder for NTDS adapter tests.
// Cross-validated vectors below come from Manticore's ntds dump test (which
// were generated independently with Impacket).
const (
	testEdbSig      = 0x89ABCDEF
	testEdbPageSize = 8192
)

func tU16(v int) []byte    { b := make([]byte, 2); binary.LittleEndian.PutUint16(b, uint16(v)); return b }
func tU32(v uint32) []byte { b := make([]byte, 4); binary.LittleEndian.PutUint32(b, v); return b }
func tUtf16(s string) []byte {
	u := utf16.Encode([]rune(s))
	b := make([]byte, len(u)*2)
	for i, c := range u {
		binary.LittleEndian.PutUint16(b[i*2:], c)
	}
	return b
}
func tLeaf(data []byte) []byte { return append(tU16(0), data...) }
func tCatEntry(fixed []byte, name string) []byte {
	out := append([]byte{7, 128}, tU16(4+len(fixed))...)
	out = append(out, fixed...)
	out = append(out, tU16(len(name))...)
	return append(out, []byte(name)...)
}
func tCatTable(objid, page uint32, name string) []byte {
	f := append(tU32(objid), tU16(1)...)
	f = append(f, tU32(objid)...)
	f = append(f, tU32(page)...)
	f = append(f, tU32(0)...)
	return tCatEntry(f, name)
}
func tCatColumn(objid, id, colType, codePage uint32, name string) []byte {
	f := append(tU32(objid), tU16(2)...)
	f = append(f, tU32(id)...)
	f = append(f, tU32(colType)...)
	f = append(f, tU32(0)...)
	f = append(f, tU32(0)...)
	f = append(f, tU32(codePage)...)
	return tCatEntry(f, name)
}
func tTaggedRecord(cols map[uint32][]byte) []byte {
	// ids must fit in uint16: our schema ids are sorted explicitly.
	ids := make([]int, 0, len(cols))
	for id := range cols {
		ids = append(ids, int(id))
	}
	for i := 0; i < len(ids); i++ {
		for j := i + 1; j < len(ids); j++ {
			if ids[j] < ids[i] {
				ids[i], ids[j] = ids[j], ids[i]
			}
		}
	}
	arraySize := len(ids) * 4
	var arr, vals []byte
	off := arraySize
	for _, id := range ids {
		v := cols[uint32(id)]
		arr = append(arr, tU16(id)...)
		arr = append(arr, tU16(off)...)
		vals = append(vals, v...)
		off += len(v)
	}
	rec := append([]byte{0, 127}, tU16(4)...)
	rec = append(rec, arr...)
	return append(rec, vals...)
}
func tBuildPage(flags, next uint32, records [][]byte) []byte {
	page := make([]byte, testEdbPageSize)
	const common, headerLen = 8, 40
	binary.LittleEndian.PutUint32(page[common+12:], next)
	binary.LittleEndian.PutUint16(page[common+26:], uint16(len(records)+1))
	binary.LittleEndian.PutUint32(page[common+28:], flags)
	put := func(i, size, voff int) {
		pos := testEdbPageSize - 4*(i+1)
		binary.LittleEndian.PutUint16(page[pos:], uint16(size&0x1fff))
		binary.LittleEndian.PutUint16(page[pos+2:], uint16(voff&0x1fff))
	}
	put(0, 0, 0)
	o := headerLen
	for i, r := range records {
		copy(page[o:], r)
		put(i+1, len(r), o-headerLen)
		o += len(r)
	}
	return page
}

const (
	vecBootKey  = "000102030405060708090a0b0c0d0e0f"
	vecPekList  = "0200000000000000aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa01eb46cbb54c926d566dc36e44e20d3946a3ad276548def414bf2828cd1559a6f5c526b2917ec2e28bc891bb52d9c16b467b20ae"
	vecEncNT    = "0000000000000000c1c1c1c1c1c1c1c1c1c1c1c1c1c1c1c15222e8fd0bc1751323e9fc9768131b24"
	vecEncLM    = "0000000000000000c2c2c2c2c2c2c2c2c2c2c2c2c2c2c2c235a006c017bb3f114adcda25a2f8256c"
	vecSID      = "010500000000000515000000010000000200000003000000000003e8"
	vecExpectNT = "8846f7eaee8fb117ad06bdd830b7586c"
	vecExpectLM = "e52cac67419a9a224a3b108f3fa6cb6d"
)

func buildNTDSFixture(t *testing.T, pwdLastSet time.Time) []byte {
	t.Helper()
	const (
		colTypeLong = 4
		colTypeBin  = 9
		colTypeText = 12
		cpUnicode   = 1200
	)
	hdr := make([]byte, testEdbPageSize)
	binary.LittleEndian.PutUint32(hdr[4:], testEdbSig)
	binary.LittleEndian.PutUint32(hdr[8:], 0x620)
	binary.LittleEndian.PutUint32(hdr[232:], 0x11)
	binary.LittleEndian.PutUint32(hdr[236:], testEdbPageSize)

	catalog := tBuildPage(0x03, 0, [][]byte{
		tLeaf(tCatTable(16, 5, "datatable")),
		tLeaf(tCatColumn(16, 256, colTypeBin, 0, "ATTk590689")),          // pekList
		tLeaf(tCatColumn(16, 257, colTypeText, cpUnicode, "ATTm590045")), // sAMAccountName
		tLeaf(tCatColumn(16, 258, colTypeBin, 0, "ATTr589970")),          // objectSid
		tLeaf(tCatColumn(16, 259, colTypeBin, 0, "ATTk589914")),          // unicodePwd
		tLeaf(tCatColumn(16, 260, colTypeBin, 0, "ATTk589879")),          // dBCSPwd
		tLeaf(tCatColumn(16, 261, colTypeLong, 0, "ATTj589832")),         // userAccountControl
		tLeaf(tCatColumn(16, 262, colTypeLong, 0, "ATTj590126")),         // sAMAccountType
		tLeaf(tCatColumn(16, 263, colTypeLong, 0, "ATTq589920")),         // pwdLastSet
		tLeaf(tCatColumn(16, 264, colTypeBin, 0, "ATTr590433")),          // sIDHistory
		tLeaf(tCatColumn(16, 265, colTypeText, cpUnicode, "ATTm590595")), // servicePrincipalName
		tLeaf(tCatColumn(16, 266, colTypeLong, 0, "ATTj589974")),         // adminCount
	})
	data := tBuildPage(0x03, 0, [][]byte{
		tLeaf(tTaggedRecord(map[uint32][]byte{256: mustHexOffline(t, vecPekList)})),
		tLeaf(tTaggedRecord(map[uint32][]byte{
			257: tUtf16("Administrator"),
			258: mustHexOffline(t, vecSID),
			259: mustHexOffline(t, vecENCnt()),
			260: mustHexOffline(t, vecEncLM),
			261: tU32(0x200),
			262: tU32(0x30000000),
			263: testutilU64(timeToFiletime(pwdLastSet)),
			264: []byte{1, 2, 3, 4},
			265: tUtf16("MSSQLSvc/sql.lab.local:1433"),
			266: tU32(1),
		})),
	})
	out := append([]byte(nil), hdr...)
	for i := 0; i < 4; i++ {
		out = append(out, make([]byte, testEdbPageSize)...)
	}
	out = append(out, catalog...)
	return append(out, data...)
}

func vecENCnt() string {
	return "0000000000000000c1c1c1c1c1c1c1c1c1c1c1c1c1c1c1c15222e8fd0bc1751323e9fc9768131b24"
}

func testutilU64(v uint64) []byte {
	b := make([]byte, 8)
	binary.LittleEndian.PutUint64(b, v)
	return b
}

func TestLoadNTDSExtended(t *testing.T) {
	pwdSet := time.Date(2026, 1, 2, 3, 4, 5, 0, time.UTC)
	data := buildNTDSFixture(t, pwdSet)
	path := writeTempBytes(t, "ntds.dit", data)
	accounts, err := LoadNTDS(path, mustHexOffline(t, vecBootKey))
	if err != nil {
		t.Fatalf("LoadNTDS: %v", err)
	}
	if len(accounts) != 1 {
		t.Fatalf("got %d accounts, want 1", len(accounts))
	}
	a := accounts[0]
	if a.SAMAccountName != "Administrator" || a.RID != 1000 {
		t.Fatalf("unexpected account: %+v", a)
	}
	if a.SID != "S-1-5-21-1-2-3-1000" {
		t.Fatalf("SID = %q, want S-1-5-21-1-2-3-1000", a.SID)
	}
	if a.AdminCount != 1 {
		t.Fatalf("AdminCount = %d, want 1", a.AdminCount)
	}
	if a.NTHashHex() != vecExpectNT || a.LMHashHex() != vecExpectLM {
		t.Fatalf("hashes: LM=%s NT=%s", a.LMHashHex(), a.NTHashHex())
	}
	if !a.Enabled || !a.SIDHistoryPresent {
		t.Fatalf("extended attributes not projected: %+v", a)
	}
	if len(a.SPNs) != 1 || a.SPNs[0] != "MSSQLSvc/sql.lab.local:1433" {
		t.Fatalf("SPNs = %v", a.SPNs)
	}
	if !a.PasswordLastSet.Equal(pwdSet) {
		t.Fatalf("pwdLastSet = %s, want %s", a.PasswordLastSet, pwdSet)
	}
	ents := NTDSEntities(accounts, "art-ntds")
	if len(ents) != 1 || ents[0].Type != "account" || ents[0].Key != "S-1-5-21-1-2-3-1000" {
		t.Fatalf("unexpected entities: %+v", ents)
	}
	if ents[0].Data["sid"] != "S-1-5-21-1-2-3-1000" || ents[0].Data["rid"] != uint32(1000) || ents[0].Data["admin_count"] != uint32(1) {
		t.Fatalf("unexpected entity data: %+v", ents[0].Data)
	}
	for _, secretKey := range []string{"nt_hash", "lm_hash", "NTHash", "LMHash"} {
		if _, exists := ents[0].Data[secretKey]; exists {
			t.Fatalf("entity must not contain secret field %q", secretKey)
		}
	}
	if ents[0].Data["account_type"] != "user" {
		t.Fatalf("unexpected entity data: %+v", ents[0].Data)
	}
	// Ensure Manticore ESE accepts the fixture too.
	db, err := ese.Open(path)
	if err != nil {
		t.Fatalf("ese.Open: %v", err)
	}
	_ = db.Close()
}

func TestLoadNTDSCorruptReturnsError(t *testing.T) {
	// Truncated / corrupt ESE input must return an error, not panic.
	for i, data := range [][]byte{
		[]byte("not an ese database"),
		[]byte{0xef, 0xcd, 0xab, 0x89},
	} {
		path := writeTempBytes(t, "corrupt.dit", data)
		if _, err := LoadNTDS(path, mustHexOffline(t, vecBootKey)); err == nil {
			t.Fatalf("case %d: corrupt NTDS returned no error", i)
		}
	}
	if sid, ok := formatNTDSSID(mustHexOffline(t, vecSID)); !ok || sid != "S-1-5-21-1-2-3-1000" {
		t.Fatalf("formatNTDSSID = %q, %v", sid, ok)
	}
}

func writeTempBytes(t *testing.T, name string, data []byte) string {
	t.Helper()
	p := filepath.Join(t.TempDir(), name)
	if err := os.WriteFile(p, data, 0o644); err != nil {
		t.Fatal(err)
	}
	return p
}
