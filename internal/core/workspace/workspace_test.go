package workspace

import (
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"testing"
	"time"
)

func newTestWorkspace(t *testing.T, opts InitOptions) *Workspace {
	t.Helper()
	dir := filepath.Join(t.TempDir(), "case01.adioe")
	w, err := Init(dir, opts)
	if err != nil {
		t.Fatalf("Init: %v", err)
	}
	return w
}

func TestInitOpen(t *testing.T) {
	now := time.Date(2026, 12, 20, 10, 0, 0, 0, time.UTC)
	dir := filepath.Join(t.TempDir(), "case01.adioe")
	w, err := Init(dir, InitOptions{
		CreatedBy:   "analyst",
		ToolVersion: "0.1.0-test",
		Scope:       Scope{Hosts: []string{"dc01.lab.local"}},
		Labels:      map[string]string{"source": "unit-test"},
		Now:         now,
	})
	if err != nil {
		t.Fatalf("Init: %v", err)
	}
	if w.Name != "case01" || w.Kind != KindCase || w.Profile != "investigate" {
		t.Fatalf("unexpected defaults: name=%q kind=%q profile=%q", w.Name, w.Kind, w.Profile)
	}
	if w.SchemaVersion != SchemaVersion || w.WorkspaceID == "" {
		t.Fatalf("bad metadata: %+v", w)
	}
	if !w.CreatedAt.Equal(now) {
		t.Fatalf("CreatedAt = %s, want %s", w.CreatedAt, now)
	}
	for _, p := range []string{"workspace.json", "manifest.jsonl", "audit.jsonl", "workspace.db"} {
		if _, err := os.Stat(filepath.Join(dir, p)); err != nil {
			t.Fatalf("expected %s to exist: %v", p, err)
		}
	}
	for _, d := range []string{"raw", "reports", "exports"} {
		info, err := os.Stat(filepath.Join(dir, d))
		if err != nil || !info.IsDir() {
			t.Fatalf("expected directory %s: %v", d, err)
		}
	}
	opened, err := Open(dir)
	if err != nil {
		t.Fatalf("Open: %v", err)
	}
	if opened.WorkspaceID != w.WorkspaceID || opened.Name != w.Name || opened.Kind != w.Kind || opened.Profile != w.Profile {
		t.Fatalf("Open mismatch: %+v vs %+v", opened, w)
	}
	if len(opened.Scope.Hosts) != 1 || opened.Scope.Hosts[0] != "dc01.lab.local" {
		t.Fatalf("scope not preserved: %+v", opened.Scope)
	}
	res, err := opened.Verify()
	if err != nil || !res.OK {
		t.Fatalf("fresh workspace failed verification: err=%v result=%+v", err, res)
	}
}

func TestInitNonEmptyDirFails(t *testing.T) {
	dir := filepath.Join(t.TempDir(), "notempty.adioe")
	if err := os.MkdirAll(dir, 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(dir, "file.txt"), []byte("x"), 0o644); err != nil {
		t.Fatal(err)
	}
	if _, err := Init(dir, InitOptions{}); err == nil {
		t.Fatal("Init must fail on a non-empty directory")
	}
}

func TestInitTightensExistingEmptyDirectory(t *testing.T) {
	if runtime.GOOS == "windows" {
		t.Skip("POSIX mode bits are not enforced on Windows")
	}
	dir := filepath.Join(t.TempDir(), "existing.adioe")
	if err := os.Mkdir(dir, 0o755); err != nil {
		t.Fatal(err)
	}
	if _, err := Init(dir, InitOptions{}); err != nil {
		t.Fatal(err)
	}
	info, err := os.Stat(dir)
	if err != nil {
		t.Fatal(err)
	}
	if info.Mode().Perm() != 0o700 {
		t.Fatalf("workspace root mode=%o want 700", info.Mode().Perm())
	}
}

func TestInitEngagementValidation(t *testing.T) {
	base := filepath.Join(t.TempDir(), "eng.adioe")
	if _, err := Init(base, InitOptions{Kind: KindEngagement}); err == nil {
		t.Fatal("engagement without authorization must fail")
	}
	from := time.Date(2026, 12, 1, 0, 0, 0, 0, time.UTC)
	until := time.Date(2026, 12, 31, 0, 0, 0, 0, time.UTC)
	auth := &Authorization{AuthorizedBy: "CISO", Reference: "ENG-1", ValidFrom: &from, ValidUntil: &until}
	if _, err := Init(base, InitOptions{Kind: KindEngagement, Authorization: auth}); err == nil {
		t.Fatal("engagement with empty scope must fail")
	}
	w, err := Init(base, InitOptions{
		Kind:          KindEngagement,
		Profile:       "operate",
		Authorization: auth,
		Scope:         Scope{Domains: []string{"lab.local"}},
	})
	if err != nil {
		t.Fatalf("valid engagement rejected: %v", err)
	}
	if w.Kind != KindEngagement || w.Profile != "operate" {
		t.Fatalf("unexpected workspace: %+v", w)
	}

	badFrom := time.Date(2026, 12, 21, 0, 0, 0, 0, time.UTC)
	badUntil := time.Date(2026, 12, 20, 0, 0, 0, 0, time.UTC)
	badAuth := &Authorization{AuthorizedBy: "CISO", Reference: "ENG-1", ValidFrom: &badFrom, ValidUntil: &badUntil}
	badDir := filepath.Join(t.TempDir(), "bad.adioe")
	if _, err := Init(badDir, InitOptions{Kind: KindEngagement, Authorization: badAuth, Scope: Scope{Hosts: []string{"dc01"}}}); err == nil {
		t.Fatal("authorization with valid_until before valid_from must fail")
	}
	for name, incomplete := range map[string]*Authorization{
		"missing reference":   {AuthorizedBy: "CISO", ValidFrom: &from, ValidUntil: &until},
		"missing valid_from":  {AuthorizedBy: "CISO", Reference: "ENG-1", ValidUntil: &until},
		"missing valid_until": {AuthorizedBy: "CISO", Reference: "ENG-1", ValidFrom: &from},
	} {
		if err := incomplete.Validate(); err == nil {
			t.Errorf("%s must fail validation", name)
		}
	}
}

func TestOpenRejectsUnsupportedSchema(t *testing.T) {
	w := newTestWorkspace(t, InitOptions{})
	raw, err := os.ReadFile(filepath.Join(w.Path(), "workspace.json"))
	if err != nil {
		t.Fatal(err)
	}
	var doc map[string]any
	if err := json.Unmarshal(raw, &doc); err != nil {
		t.Fatal(err)
	}
	doc["schema_version"] = 99
	raw, _ = json.MarshalIndent(doc, "", "  ")
	if err := os.WriteFile(filepath.Join(w.Path(), "workspace.json"), raw, 0o644); err != nil {
		t.Fatal(err)
	}
	if _, err := Open(w.Path()); err == nil {
		t.Fatal("Open must reject an unsupported schema version")
	}
	if _, err := Open(filepath.Join(t.TempDir(), "missing.adioe")); err == nil {
		t.Fatal("Open must fail on a missing workspace")
	}
}

func writeRawFile(t *testing.T, w *Workspace, rel string, content []byte) (string, int64) {
	t.Helper()
	p := filepath.Join(w.Path(), filepath.FromSlash(rel))
	if err := os.MkdirAll(filepath.Dir(p), 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(p, content, 0o644); err != nil {
		t.Fatal(err)
	}
	sum := sha256.Sum256(content)
	return hex.EncodeToString(sum[:]), int64(len(content))
}

func TestManifestAppendAndVerify(t *testing.T) {
	w := newTestWorkspace(t, InitOptions{})
	sum, size := writeRawFile(t, w, "raw/sample.bin", []byte("evidence"))
	a := Artifact{
		Kind:       "sample",
		Source:     "offline",
		StoredPath: `raw\sample.bin`, // backslashes must normalize
		SHA256:     strings.ToUpper(sum),
		Size:       size,
		Tool:       "adioe-adforensics",
	}
	if err := w.AppendArtifact(&a); err != nil {
		t.Fatalf("AppendArtifact: %v", err)
	}
	if a.ArtifactID == "" || a.StoredPath != "raw/sample.bin" || a.SHA256 != sum || a.IngestedAt.IsZero() {
		t.Fatalf("artifact not normalized: %+v", a)
	}
	entries, err := w.ManifestEntries()
	if err != nil || len(entries) != 1 {
		t.Fatalf("ManifestEntries = %d, %v", len(entries), err)
	}
	res, err := w.Verify()
	if err != nil || !res.OK || res.ManifestEntries != 1 {
		t.Fatalf("Verify: err=%v res=%+v", err, res)
	}

	// Path/format validation errors.
	bad := []Artifact{
		{Kind: "x", SHA256: "nothex", Size: 1},
		{Kind: "", SHA256: sum, Size: size},
		{Kind: "x", SHA256: sum, Size: size, StoredPath: "../escape.bin"},
		{Kind: "x", SHA256: sum, Size: size, StoredPath: "C:/Windows/win.ini"},
		{Kind: "x", SHA256: sum, Size: size, StoredPath: "raw/missing.bin"},
		{Kind: "x", SHA256: strings.Repeat("0", 64), Size: size, StoredPath: "raw/sample.bin"},
		{Kind: "x", SHA256: sum, Size: size + 1, StoredPath: "raw/sample.bin"},
	}
	for i, art := range bad {
		art := art
		if err := w.AppendArtifact(&art); err == nil {
			t.Fatalf("bad artifact case %d should fail", i)
		}
	}
	// External artifact without stored_path is accepted on format alone.
	ext := Artifact{Kind: "external", SHA256: strings.Repeat("a", 64), Size: 0}
	if err := w.AppendArtifact(&ext); err != nil {
		t.Fatalf("external artifact rejected: %v", err)
	}
}

func TestVerifyDetectsManifestTampering(t *testing.T) {
	w := newTestWorkspace(t, InitOptions{})
	sum, size := writeRawFile(t, w, "raw/file.txt", []byte("original"))
	a := Artifact{Kind: "file", StoredPath: "raw/file.txt", SHA256: sum, Size: size}
	if err := w.AppendArtifact(&a); err != nil {
		t.Fatal(err)
	}
	// Tamper the stored artifact.
	if err := os.WriteFile(filepath.Join(w.Path(), "raw", "file.txt"), []byte("modified"), 0o644); err != nil {
		t.Fatal(err)
	}
	res, err := w.Verify()
	if err != nil {
		t.Fatal(err)
	}
	if res.OK {
		t.Fatal("Verify must fail when a stored artifact was modified")
	}
	if joined := strings.Join(res.Problems, "\n"); !strings.Contains(joined, "mismatch") {
		t.Fatalf("expected mismatch problem, got: %s", joined)
	}

	// Tamper the manifest content itself: change the declared hash of the stored artifact.
	original, err := os.ReadFile(w.ManifestPath())
	if err != nil {
		t.Fatal(err)
	}
	tamperedManifest := strings.Replace(string(original), sum, strings.Repeat("b", 64), 1)
	if err := os.WriteFile(w.ManifestPath(), []byte(tamperedManifest), 0o644); err != nil {
		t.Fatal(err)
	}
	res, err = w.Verify()
	if err != nil {
		t.Fatal(err)
	}
	if res.OK {
		t.Fatal("Verify must fail when manifest.jsonl declares a wrong hash")
	}
	// Garbage manifest line is also a problem.
	if err := os.WriteFile(w.ManifestPath(), []byte("not json\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	res, _ = w.Verify()
	if res.OK {
		t.Fatal("Verify must fail on malformed manifest line")
	}
}

func TestAuditChain(t *testing.T) {
	w := newTestWorkspace(t, InitOptions{})
	r1, err := w.AppendAudit(AuditRecord{CapabilityID: "investigate.adforensics.triage", Mutation: "read", Result: "ok"})
	if err != nil {
		t.Fatalf("AppendAudit 1: %v", err)
	}
	if r1.Seq != 1 || r1.PrevHash != zeroHash || r1.WorkspaceID != w.WorkspaceID || r1.Hash == "" || r1.Timestamp.IsZero() {
		t.Fatalf("bad first audit record: %+v", r1)
	}
	r2, err := w.AppendAudit(AuditRecord{CapabilityID: "investigate.reghive.triage", Mutation: "read", Targets: []string{"SYSTEM"}, Result: "ok"})
	if err != nil {
		t.Fatalf("AppendAudit 2: %v", err)
	}
	if r2.Seq != 2 || r2.PrevHash != r1.Hash {
		t.Fatalf("bad second audit record: %+v", r2)
	}
	entries, err := w.AuditEntries()
	if err != nil || len(entries) != 2 {
		t.Fatalf("AuditEntries = %d, %v", len(entries), err)
	}
	res, err := w.Verify()
	if err != nil || !res.OK || res.AuditEntries != 2 {
		t.Fatalf("Verify: err=%v res=%+v", err, res)
	}

	if _, err := w.AppendAudit(AuditRecord{}); err == nil {
		t.Fatal("audit without capability_id must fail")
	}
	if _, err := w.AppendAudit(AuditRecord{CapabilityID: "x", Mutation: "drop"}); err == nil {
		t.Fatal("audit with invalid mutation must fail")
	}
	if _, err := w.AppendAudit(AuditRecord{CapabilityID: "x", WorkspaceID: "other"}); err == nil {
		t.Fatal("audit with foreign workspace_id must fail")
	}
}

func TestVerifyDetectsAuditTampering(t *testing.T) {
	w := newTestWorkspace(t, InitOptions{})
	for i := 0; i < 3; i++ {
		if _, err := w.AppendAudit(AuditRecord{CapabilityID: "cap", Mutation: "read", Result: "ok"}); err != nil {
			t.Fatal(err)
		}
	}
	raw, err := os.ReadFile(w.AuditPath())
	if err != nil {
		t.Fatal(err)
	}
	lines := strings.Split(strings.TrimSpace(string(raw)), "\n")
	if len(lines) != 3 {
		t.Fatalf("expected 3 audit lines, got %d", len(lines))
	}
	// Tamper the second record's result while keeping its old hash.
	tampered := lines
	tampered[1] = strings.Replace(lines[1], `"result":"ok"`, `"result":"tampered"`, 1)
	if err := os.WriteFile(w.AuditPath(), []byte(strings.Join(tampered, "\n")+"\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	res, err := w.Verify()
	if err != nil {
		t.Fatal(err)
	}
	if res.OK {
		t.Fatal("Verify must detect a modified audit record")
	}
	if joined := strings.Join(res.Problems, "\n"); !strings.Contains(joined, "hash mismatch") {
		t.Fatalf("expected hash mismatch problem, got: %s", joined)
	}

	// Remove the middle record: seq/prev_hash chain must fail.
	if err := os.WriteFile(w.AuditPath(), []byte(lines[0]+"\n"+lines[2]+"\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	res, _ = w.Verify()
	if res.OK {
		t.Fatal("Verify must detect a broken audit sequence")
	}
}

func TestVerifyDetectsMissingLayoutAndBadStore(t *testing.T) {
	w := newTestWorkspace(t, InitOptions{})
	if err := os.Remove(w.AuditPath()); err != nil {
		t.Fatal(err)
	}
	if err := os.RemoveAll(w.ReportsDir()); err != nil {
		t.Fatal(err)
	}
	res, err := w.Verify()
	if err != nil {
		t.Fatal(err)
	}
	if res.OK {
		t.Fatal("Verify must fail when layout files are missing")
	}
	joined := strings.Join(res.Problems, "\n")
	if !strings.Contains(joined, "missing audit.jsonl") || !strings.Contains(joined, "missing reports directory") {
		t.Fatalf("missing layout problems not reported: %s", joined)
	}

	// Fresh workspace, corrupt the SQLite database.
	w2 := newTestWorkspace(t, InitOptions{})
	if err := os.WriteFile(w2.DBPath(), []byte("this is not a sqlite database"), 0o644); err != nil {
		t.Fatal(err)
	}
	res2, err := w2.Verify()
	if err != nil {
		t.Fatal(err)
	}
	if res2.OK {
		t.Fatal("Verify must fail when workspace.db is corrupted")
	}
	if joined := strings.Join(res2.Problems, "\n"); !strings.Contains(joined, "store:") {
		t.Fatalf("expected store problem, got: %s", joined)
	}
}

func TestStoreBasics(t *testing.T) {
	w := newTestWorkspace(t, InitOptions{})
	store, err := OpenStore(w.DBPath())
	if err != nil {
		t.Fatalf("OpenStore: %v", err)
	}
	defer store.Close()
	v, err := store.SchemaVersion()
	if err != nil || v != StoreSchemaVersion {
		t.Fatalf("SchemaVersion = %d, %v", v, err)
	}
	if err := store.IntegrityCheck(); err != nil {
		t.Fatalf("IntegrityCheck: %v", err)
	}
	counts, err := store.Counts()
	if err != nil {
		t.Fatalf("Counts: %v", err)
	}
	if counts != (Counts{}) {
		t.Fatalf("expected zero counts, got %+v", counts)
	}
}
