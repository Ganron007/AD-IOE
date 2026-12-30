package adforensics

import (
	"bytes"
	"crypto/aes"
	"crypto/cipher"
	"crypto/des"
	"crypto/md5"
	"crypto/sha256"
	"encoding/binary"
	"encoding/hex"
	"encoding/json"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"
	"unicode/utf16"

	"github.com/Ganron007/AD-IOE/internal/cli"
	"github.com/Ganron007/AD-IOE/internal/core/report"
	corews "github.com/Ganron007/AD-IOE/internal/core/workspace"
	"github.com/Ganron007/AD-IOE/internal/testutil"
)

const (
	testScrambled  = "00112233445566778899aabbccddeeff"
	testBootKeyHex = "88554422bb99dd33006611cceeaaff77"
	testNTHashHex  = "8846f7eaee8fb117ad06bdd830b7586c"
	testLMHashHex  = "e52cac67419a9a224a3b108f3fa6cb6d"
)

func tBootKey(t *testing.T) []byte {
	t.Helper()
	b, err := hex.DecodeString(testBootKeyHex)
	if err != nil {
		t.Fatal(err)
	}
	return b
}

func tHex(t *testing.T, s string) []byte {
	t.Helper()
	b, err := hex.DecodeString(s)
	if err != nil {
		t.Fatal(err)
	}
	return b
}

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

func tFiletime(t time.Time) uint64 {
	const delta = 116444736000000000
	return uint64(t.Unix())*10_000_000 + uint64(t.Nanosecond()/100) + delta
}

func tAESEncrypt(t *testing.T, key, iv, plain []byte) []byte {
	t.Helper()
	block, err := aes.NewCipher(key)
	if err != nil {
		t.Fatal(err)
	}
	pad := aes.BlockSize - len(plain)%aes.BlockSize
	padded := append(append([]byte(nil), plain...), make([]byte, pad)...)
	for i := len(padded) - pad; i < len(padded); i++ {
		padded[i] = byte(pad)
	}
	out := make([]byte, len(padded))
	cipher.NewCBCEncrypter(block, iv).CryptBlocks(out, padded)
	return out
}

func tDESEncrypt(t *testing.T, key, data []byte) []byte {
	t.Helper()
	block, err := des.NewCipher(key)
	if err != nil {
		t.Fatal(err)
	}
	out := make([]byte, len(data))
	for i := 0; i < len(data); i += 8 {
		block.Encrypt(out[i:i+8], data[i:i+8])
	}
	return out
}

func tTransformKey(in []byte) []byte {
	out := make([]byte, 8)
	out[0] = in[0] >> 1
	out[1] = ((in[0] & 0x01) << 6) | (in[1] >> 2)
	out[2] = ((in[1] & 0x03) << 5) | (in[2] >> 3)
	out[3] = ((in[2] & 0x07) << 4) | (in[3] >> 4)
	out[4] = ((in[3] & 0x0F) << 3) | (in[4] >> 5)
	out[5] = ((in[4] & 0x1F) << 2) | (in[5] >> 6)
	out[6] = ((in[5] & 0x3F) << 1) | (in[6] >> 7)
	out[7] = in[6] & 0x7F
	for i := range out {
		out[i] = (out[i] << 1) & 0xFE
	}
	return out
}

func tDESKeys(rid uint32) ([]byte, []byte) {
	var b [4]byte
	binary.LittleEndian.PutUint32(b[:], rid)
	return tTransformKey([]byte{b[0], b[1], b[2], b[3], b[0], b[1], b[2]}),
		tTransformKey([]byte{b[3], b[0], b[1], b[2], b[3], b[0], b[1]})
}

func tMD5(parts ...[]byte) []byte {
	h := md5.New()
	for _, p := range parts {
		_, _ = h.Write(p)
	}
	return h.Sum(nil)
}

func classBytes(s string) []byte { return []byte(s) }

func buildSystem() testutil.HiveKey {
	chunks := []string{testScrambled[0:8], testScrambled[8:16], testScrambled[16:24], testScrambled[24:32]}
	return testutil.HiveKey{
		Name: "SYSTEM",
		Subkeys: []testutil.HiveKey{
			{Name: "Select", Values: []testutil.HiveValue{{Name: "Current", Type: testutil.RegDword, Data: testutil.U32(1)}}},
			{Name: "ControlSet001", Subkeys: []testutil.HiveKey{{Name: "Control", Subkeys: []testutil.HiveKey{{Name: "Lsa", Subkeys: []testutil.HiveKey{
				{Name: "JD", ClassData: classBytes(chunks[0])},
				{Name: "Skew1", ClassData: classBytes(chunks[1])},
				{Name: "GBG", ClassData: classBytes(chunks[2])},
				{Name: "Data", ClassData: classBytes(chunks[3])},
			}}}}}},
		},
	}
}

func sameStyleHashBlob(t *testing.T, rid uint32, plainHash []byte, hashedBootKey []byte) []byte {
	t.Helper()
	k1, k2 := tDESKeys(rid)
	middle := append(tDESEncrypt(t, k1, plainHash[:8]), tDESEncrypt(t, k2, plainHash[8:16])...)
	salt := []byte("saltsalt12345678")
	enc := tAESEncrypt(t, hashedBootKey[:16], salt, middle)
	blob := make([]byte, 24+len(enc))
	blob[0] = 2
	binary.LittleEndian.PutUint16(blob[2:4], 2)
	copy(blob[8:24], salt)
	copy(blob[24:], enc)
	return blob
}

func buildSAM(t *testing.T, bootKey []byte) testutil.HiveKey {
	t.Helper()
	hashedBootKey := bytes.Repeat([]byte{0x42}, 16)
	salt := []byte("fedcba9876543210")
	cipherText := tAESEncrypt(t, bootKey[:16], salt, hashedBootKey)
	fDomain := make([]byte, 0x68+80)
	key0 := fDomain[0x68:]
	key0[0] = 2
	binary.LittleEndian.PutUint32(key0[12:16], uint32(len(cipherText)))
	copy(key0[16:32], salt)
	copy(key0[32:], cipherText)

	rid := uint32(500)
	lm := tHex(t, testLMHashHex)
	nt := tHex(t, testNTHashHex)
	name := tUtf16("Administrator")
	lmBlob := sameStyleHashBlob(t, rid, lm, hashedBootKey)
	ntBlob := sameStyleHashBlob(t, rid, nt, hashedBootKey)
	body := append([]byte(nil), name...)
	lmOff := len(body)
	body = append(body, lmBlob...)
	ntOff := len(body)
	body = append(body, ntBlob...)
	v := make([]byte, 204+len(body))
	binary.LittleEndian.PutUint32(v[0x0C:0x10], 0)
	binary.LittleEndian.PutUint32(v[0x10:0x14], uint32(len(name)))
	binary.LittleEndian.PutUint32(v[0x9C:0xA0], uint32(lmOff))
	binary.LittleEndian.PutUint32(v[0xA0:0xA4], uint32(len(lmBlob)))
	binary.LittleEndian.PutUint32(v[0xA8:0xAC], uint32(ntOff))
	binary.LittleEndian.PutUint32(v[0xAC:0xB0], uint32(len(ntBlob)))
	copy(v[204:], body)
	uf := make([]byte, 80)
	binary.LittleEndian.PutUint64(uf[24:32], tFiletime(time.Date(2020, 1, 2, 3, 4, 5, 0, time.UTC))) // stale

	return testutil.HiveKey{
		Name: "SAM",
		Subkeys: []testutil.HiveKey{{Name: "Domains", Subkeys: []testutil.HiveKey{{Name: "Account",
			Values: []testutil.HiveValue{{Name: "F", Type: testutil.RegBinary, Data: fDomain}},
			Subkeys: []testutil.HiveKey{{Name: "Users", Subkeys: []testutil.HiveKey{{Name: "000001f4", Values: []testutil.HiveValue{
				{Name: "F", Type: testutil.RegBinary, Data: uf},
				{Name: "V", Type: testutil.RegBinary, Data: v},
			}}}}},
		}}}},
	}
}

func tSHA256Repeat(key, value []byte, rounds int) []byte {
	h := sha256.New()
	_, _ = h.Write(key)
	for i := 0; i < rounds; i++ {
		_, _ = h.Write(value)
	}
	return h.Sum(nil)
}

func lsaVistaValue(t *testing.T, key, prefix, secret []byte) []byte {
	t.Helper()
	plain := make([]byte, 16+len(secret))
	binary.LittleEndian.PutUint32(plain[0:4], uint32(len(secret)))
	copy(plain[16:], secret)
	tmpKey := tSHA256Repeat(key, prefix, 1000)
	cipherText := tAESEncrypt(t, tmpKey, make([]byte, 16), plain)
	out := make([]byte, 28+32+len(cipherText))
	binary.LittleEndian.PutUint32(out[0:4], 1)
	copy(out[28:60], prefix)
	copy(out[60:], cipherText)
	return out
}

func buildSecurity(t *testing.T, bootKey []byte) testutil.HiveKey {
	t.Helper()
	lsaKey := bytes.Repeat([]byte{0x8A}, 32)
	polSecret := append(bytes.Repeat([]byte{0x01}, 52), lsaKey...)
	polValue := lsaVistaValue(t, bootKey, bytes.Repeat([]byte{0xA0}, 32), polSecret)
	dpapiSecret := append(tU32(1), bytes.Repeat([]byte{0x20}, 40)...)
	nlkmKey := append(bytes.Repeat([]byte{0x55}, 16), bytes.Repeat([]byte{0x66}, 16)...)
	// cache record (same layout as offline tests)
	username := tUtf16("alice")
	domain := tUtf16("LAB")
	dnsDomain := tUtf16("lab.local")
	hash := bytes.Repeat([]byte{0xAA}, 16)
	plain := append([]byte(nil), hash...)
	plain = append(plain, make([]byte, 0x48-len(plain))...)
	plain = append(plain, username...)
	plain = append(plain, make([]byte, 2)...)
	plain = append(plain, domain...)
	plain = append(plain, make([]byte, 2)...)
	plain = append(plain, dnsDomain...)
	plain = append(plain, make([]byte, 20-len(dnsDomain))...)
	iv := bytes.Repeat([]byte{0x30}, 16)
	ct := tAESEncrypt(t, nlkmKey[16:32], iv, plain)
	rec := make([]byte, 96+len(ct))
	binary.LittleEndian.PutUint16(rec[0:2], uint16(len(username)))
	binary.LittleEndian.PutUint16(rec[2:4], uint16(len(domain)))
	binary.LittleEndian.PutUint16(rec[60:62], uint16(len(dnsDomain)))
	binary.LittleEndian.PutUint32(rec[48:52], 1)
	copy(rec[64:80], iv)
	copy(rec[96:], ct)

	return testutil.HiveKey{
		Name: "SECURITY",
		Subkeys: []testutil.HiveKey{
			{Name: "Policy", Subkeys: []testutil.HiveKey{
				{Name: "PolEKList", Values: []testutil.HiveValue{{Name: "", Type: testutil.RegBinary, Data: polValue}}},
				{Name: "Secrets", Subkeys: []testutil.HiveKey{
					{Name: "_SC_MyService", Subkeys: []testutil.HiveKey{{Name: "CurrVal", Values: []testutil.HiveValue{{Name: "", Type: testutil.RegBinary, Data: lsaVistaValue(t, lsaKey, bytes.Repeat([]byte{0xB0}, 32), tUtf16("SvcPassw0rd!"))}}}}},
					{Name: "DPAPI_SYSTEM", Subkeys: []testutil.HiveKey{{Name: "CurrVal", Values: []testutil.HiveValue{{Name: "", Type: testutil.RegBinary, Data: lsaVistaValue(t, lsaKey, bytes.Repeat([]byte{0xC0}, 32), dpapiSecret)}}}}},
					{Name: "NL$KM", Subkeys: []testutil.HiveKey{{Name: "CurrVal", Values: []testutil.HiveValue{{Name: "", Type: testutil.RegBinary, Data: lsaVistaValue(t, lsaKey, bytes.Repeat([]byte{0xD0}, 32), nlkmKey)}}}}},
				}},
			}},
			{Name: "Cache", Values: []testutil.HiveValue{
				{Name: "NL$IterationCount", Type: testutil.RegDword, Data: testutil.U32(10)},
				{Name: "NL$1", Type: testutil.RegBinary, Data: rec},
			}},
		},
	}
}

func writeEvidence(t *testing.T) (dir, system, sam, security string) {
	t.Helper()
	dir = t.TempDir()
	system = filepath.Join(dir, "SYSTEM")
	sam = filepath.Join(dir, "SAM")
	security = filepath.Join(dir, "SECURITY")
	if err := os.WriteFile(system, testutil.BuildHive(buildSystem()), 0o644); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(sam, testutil.BuildHive(buildSAM(t, tBootKey(t))), 0o644); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(security, testutil.BuildHive(buildSecurity(t, tBootKey(t))), 0o644); err != nil {
		t.Fatal(err)
	}
	return
}

func run(t *testing.T, args ...string) (int, string, string) {
	t.Helper()
	var out, errOut bytes.Buffer
	code := Run(args, &out, &errOut)
	return code, out.String(), errOut.String()
}

func TestBootkeySamLsaCacheCommands(t *testing.T) {
	_, system, sam, security := writeEvidence(t)

	code, out, errOut := run(t, "bootkey", system)
	if code != cli.ExitOK || strings.TrimSpace(out) != testBootKeyHex {
		t.Fatalf("bootkey exit=%d out=%q err=%q", code, out, errOut)
	}
	code, out, _ = run(t, "bootkey", "--json", system)
	if code != cli.ExitOK || !strings.Contains(out, testBootKeyHex) {
		t.Fatalf("bootkey json exit=%d out=%q", code, out)
	}

	code, out, errOut = run(t, "sam", "--system", system, "--json", sam)
	if code != cli.ExitOK {
		t.Fatalf("sam exit=%d err=%q", code, errOut)
	}
	var samOut []struct {
		Name   string `json:"name"`
		RID    uint32 `json:"rid"`
		NTHash string `json:"nt_hash"`
		LMHash string `json:"lm_hash"`
	}
	if err := json.Unmarshal([]byte(out), &samOut); err != nil || len(samOut) != 1 {
		t.Fatalf("sam json invalid: %v %s", err, out)
	}
	if samOut[0].Name != "Administrator" || samOut[0].RID != 500 || samOut[0].NTHash != testNTHashHex || samOut[0].LMHash != testLMHashHex {
		t.Fatalf("unexpected sam account: %+v", samOut[0])
	}
	code, out, _ = run(t, "sam", "--system", system, sam)
	if code != cli.ExitOK || !strings.Contains(out, "Administrator:500:"+testLMHashHex+":"+testNTHashHex+":::") {
		t.Fatalf("sam text exit=%d out=%q", code, out)
	}

	code, out, errOut = run(t, "lsa", "secrets", "--system", system, "--json", security)
	if code != cli.ExitOK {
		t.Fatalf("lsa secrets exit=%d err=%q", code, errOut)
	}
	var secrets []struct {
		Name  string `json:"name"`
		Value string `json:"value"`
	}
	if err := json.Unmarshal([]byte(out), &secrets); err != nil {
		t.Fatalf("lsa json invalid: %v %s", err, out)
	}
	byName := map[string]string{}
	for _, s := range secrets {
		byName[s.Name] = s.Value
	}
	if byName["_SC_MyService"] != "SvcPassw0rd!" {
		t.Fatalf("service secret = %q", byName["_SC_MyService"])
	}
	if !strings.HasPrefix(byName["DPAPI_SYSTEM"], "dpapi_machinekey:0x") {
		t.Fatalf("dpapi secret = %q", byName["DPAPI_SYSTEM"])
	}

	code, out, errOut = run(t, "cache", "--system", system, "--json", security)
	if code != cli.ExitOK {
		t.Fatalf("cache exit=%d err=%q", code, errOut)
	}
	if !strings.Contains(out, `"username": "alice"`) || !strings.Contains(out, `"dcc2_hash": "`+strings.Repeat("aa", 16)+`"`) || !strings.Contains(out, `"iteration_count": 10240`) {
		t.Fatalf("unexpected cache json: %s", out)
	}
	code, out, _ = run(t, "cache", "--system", system, security)
	if code != cli.ExitOK || !strings.Contains(out, "lab.local/alice:$DCC2$10240#alice#"+strings.Repeat("aa", 16)) {
		t.Fatalf("cache text exit=%d out=%q", code, out)
	}
}

func TestTriageAndWorkspaceAndExportSecrets(t *testing.T) {
	dir, system, sam, security := writeEvidence(t)
	_ = system
	_ = sam
	_ = security

	// Offline triage (no workspace), auto-discover evidence directory.
	code, out, errOut := run(t, "triage", "--format", "json", dir)
	if code != cli.ExitOK {
		t.Fatalf("triage exit=%d err=%q", code, errOut)
	}
	var data report.Data
	if err := json.Unmarshal([]byte(out), &data); err != nil {
		t.Fatalf("triage json invalid: %v\n%s", err, out)
	}
	foundStale := false
	for _, f := range data.Findings {
		if f.RuleID == "AD-EXP-004" && len(f.Entities) == 1 && f.Entities[0].Key == "rid:500" {
			foundStale = true
		}
	}
	if !foundStale {
		t.Fatalf("expected AD-EXP-004 for stale Administrator, got %+v", data.Findings)
	}
	if strings.Contains(strings.ToLower(out), testNTHashHex) || strings.Contains(strings.ToLower(out), testLMHashHex) || strings.Contains(out, "SvcPassw0rd!") {
		t.Fatal("triage output must not contain secret material")
	}

	// Workspace triage.
	wsDir := filepath.Join(t.TempDir(), "case01.adioe")
	if _, err := corews.Init(wsDir, corews.InitOptions{Name: "case01"}); err != nil {
		t.Fatal(err)
	}
	code, out, errOut = run(t, "triage", "-w", wsDir, "--format", "md", dir)
	if code != cli.ExitOK {
		t.Fatalf("workspace triage exit=%d out=%q err=%q", code, out, errOut)
	}
	if !strings.Contains(out, "AD-EXP-004") {
		t.Fatalf("workspace report missing finding: %q", out)
	}
	if strings.Contains(out, testNTHashHex) || strings.Contains(out, "SvcPassw0rd!") {
		t.Fatal("workspace report must not contain secrets")
	}
	w, err := corews.Open(wsDir)
	if err != nil {
		t.Fatal(err)
	}
	res, err := w.Verify()
	if err != nil || !res.OK {
		t.Fatalf("workspace verify: err=%v res=%+v", err, res)
	}
	if res.ManifestEntries != 3 {
		t.Fatalf("manifest entries = %d, want 3", res.ManifestEntries)
	}
	store, err := corews.OpenStore(w.DBPath())
	if err != nil {
		t.Fatal(err)
	}
	findings, err := store.Findings()
	_ = store.Close()
	if err != nil || len(findings) == 0 {
		t.Fatalf("stored findings: %v err=%v", findings, err)
	}

	// export-secrets writes explicit secret lines and audit record.
	secretFile := filepath.Join(t.TempDir(), "secrets.txt")
	code, out, errOut = run(t, "export-secrets", "--workspace", wsDir, "--out", secretFile, dir)
	if code != cli.ExitOK {
		t.Fatalf("export-secrets exit=%d out=%q err=%q", code, out, errOut)
	}
	raw, err := os.ReadFile(secretFile)
	if err != nil {
		t.Fatal(err)
	}
	text := string(raw)
	if !strings.Contains(text, "Administrator:500:"+testLMHashHex+":"+testNTHashHex+":::") {
		t.Fatalf("export missing SAM account line: %s", text)
	}
	if !strings.Contains(text, "lab.local/alice:$DCC2$10240#alice#"+strings.Repeat("aa", 16)) {
		t.Fatalf("export missing cached credential line: %s", text)
	}
	// Audit record appended and chain still valid.
	audit, err := w.AuditEntries()
	if err != nil || len(audit) != 2 || audit[0].CapabilityID != "investigate.adforensics.triage" || audit[1].CapabilityID != "investigate.adforensics.export-secrets" {
		t.Fatalf("audit entries: %+v err=%v", audit, err)
	}
	res, err = w.Verify()
	if err != nil || !res.OK || res.AuditEntries != 2 {
		t.Fatalf("verify after export: err=%v res=%+v", err, res)
	}
}

func TestTriageYAMLAndFailOn(t *testing.T) {
	dir, _, _, _ := writeEvidence(t)
	code, out, errOut := run(t, "triage", "--format", "yaml", dir)
	if code != cli.ExitOK || !strings.Contains(out, "findings:") || !strings.Contains(out, "rule_id:") {
		t.Fatalf("yaml triage exit=%d out=%q err=%q", code, out, errOut)
	}
	code, _, errOut = run(t, "triage", "--format", "json", "--fail-on", "medium", dir)
	if code != cli.ExitFindingsThreshold {
		t.Fatalf("fail-on medium exit=%d want %d err=%q", code, cli.ExitFindingsThreshold, errOut)
	}
	if code, _, _ := run(t, "triage", "--fail-on", "bogus", dir); code != cli.ExitUsage {
		t.Fatalf("invalid fail-on exit=%d want 2", code)
	}
}

func TestUsageErrors(t *testing.T) {
	if code, _, _ := run(t); code != cli.ExitUsage {
		t.Fatalf("no args exit=%d", code)
	}
	if code, _, _ := run(t, "nope"); code != cli.ExitUsage {
		t.Fatalf("unknown exit=%d", code)
	}
	if code, _, _ := run(t, "sam", "missing.sam"); code != cli.ExitUsage {
		t.Fatalf("sam without bootkey/source exit=%d", code)
	}
	if code, _, _ := run(t, "sam", "--bootkey", "zz", "missing.sam"); code != cli.ExitUsage {
		t.Fatalf("bad bootkey exit=%d", code)
	}
	if code, _, _ := run(t, "triage"); code != cli.ExitUsage {
		t.Fatalf("triage no args exit=%d", code)
	}
	if code, _, _ := run(t, "triage", "--format", "xml", "x"); code != cli.ExitUsage {
		t.Fatalf("bad format exit=%d", code)
	}
	if code, _, _ := run(t, "export-secrets", "missing-dir"); code != cli.ExitUsage {
		t.Fatalf("export no out exit=%d", code)
	}
	if code, _, _ := run(t, "lsa", "bogus"); code != cli.ExitUsage {
		t.Fatalf("lsa bad subcommand exit=%d", code)
	}
	if code, _, _ := run(t, "ntds", "--bootkey", testBootKeyHex, filepath.Join(t.TempDir(), "missing.dit")); code != cli.ExitError {
		t.Fatalf("ntds missing file exit=%d", code)
	}
	if code, _, _ := run(t, "version"); code != cli.ExitOK {
		t.Fatalf("version exit=%d", code)
	}
	if code, _, _ := run(t, "help"); code != cli.ExitOK {
		t.Fatalf("help exit=%d", code)
	}
}
