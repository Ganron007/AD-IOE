package workspace

import (
	"crypto/sha256"
	"database/sql"
	"encoding/hex"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/Ganron007/AD-IOE/internal/core/model"
)

func TestVerifyReadOnlyStoreAndSymlinkRejection(t *testing.T) {
	w := newTestWorkspace(t, InitOptions{})
	sum, size := writeRawFile(t, w, "raw/file.bin", []byte("evidence"))
	a := Artifact{Kind: "file", StoredPath: "raw/file.bin", SHA256: sum, Size: size}
	if err := w.AppendArtifact(&a); err != nil {
		t.Fatal(err)
	}
	dbPath := w.DBPath()
	before, err := os.ReadFile(dbPath)
	if err != nil {
		t.Fatal(err)
	}
	// Make the database file read-only; verification must open it with
	// mode=ro/immutable and must not modify it or create WAL sidecars.
	if err := os.Chmod(dbPath, 0o444); err != nil {
		t.Fatal(err)
	}
	defer os.Chmod(dbPath, 0o644)
	res, err := w.Verify()
	if err != nil || !res.OK {
		t.Fatalf("verify read-only DB: err=%v res=%+v", err, res)
	}
	after, err := os.ReadFile(dbPath)
	if err != nil {
		t.Fatal(err)
	}
	if string(before) != string(after) {
		t.Fatal("verify modified workspace.db")
	}
	if _, err := os.Stat(dbPath + "-wal"); err == nil {
		t.Fatal("verify created workspace.db-wal on a read-only check")
	}

	// A manifest entry pointing at a symlink escaping the workspace must be
	// rejected even when the target content matches the recorded hash.
	outsideDir := t.TempDir()
	outside := filepath.Join(outsideDir, "outside.bin")
	content := []byte("outside evidence")
	if err := os.WriteFile(outside, content, 0o600); err != nil {
		t.Fatal(err)
	}
	link := filepath.Join(w.Path(), "raw", "link.bin")
	if err := os.Symlink(outside, link); err != nil {
		t.Skipf("symlinks unavailable on this system: %v", err)
	}
	h := sha256.Sum256(content)
	linked := Artifact{Kind: "file", StoredPath: "raw/link.bin", SHA256: hex.EncodeToString(h[:]), Size: int64(len(content))}
	if err := w.AppendArtifact(&linked); err != nil {
		t.Fatal(err)
	}
	res, err = w.Verify()
	if err != nil {
		t.Fatal(err)
	}
	if res.OK {
		t.Fatal("verify must reject a stored_path symlink")
	}
	if joined := strings.Join(res.Problems, "\n"); !strings.Contains(joined, "symlink") {
		t.Fatalf("expected symlink problem, got: %s", joined)
	}
}

func TestVerifyDanglingEvidenceAndForeignKey(t *testing.T) {
	w := newTestWorkspace(t, InitOptions{})
	ok := Artifact{ArtifactID: "art-ok", Kind: "ldap_snapshot", SHA256: strings.Repeat("a", 64)}
	if err := w.AppendArtifact(&ok); err != nil {
		t.Fatal(err)
	}
	store, err := OpenStore(w.DBPath())
	if err != nil {
		t.Fatal(err)
	}
	finding := model.Finding{
		RuleID: "AD-EXP-001", Title: "dangling", Severity: model.SeverityHigh,
		EvidenceRefs: []model.EvidenceRef{{ArtifactID: "art-missing", Locator: "x"}},
	}
	if _, err := store.InsertFinding(finding); err != nil {
		_ = store.Close()
		t.Fatal(err)
	}
	_ = store.Close()
	res, err := w.Verify()
	if err != nil {
		t.Fatal(err)
	}
	if res.OK {
		t.Fatal("verify must fail for finding_evidence artifact missing from manifest")
	}
	if joined := strings.Join(res.Problems, "\n"); !strings.Contains(joined, "missing from manifest") {
		t.Fatalf("expected missing artifact problem, got: %s", joined)
	}

	// Orphan finding_evidence row with FK enforcement disabled must be caught
	// by PRAGMA foreign_key_check.
	w2 := newTestWorkspace(t, InitOptions{})
	ok2 := Artifact{ArtifactID: "art-ok", Kind: "ldap_snapshot", SHA256: strings.Repeat("b", 64)}
	if err := w2.AppendArtifact(&ok2); err != nil {
		t.Fatal(err)
	}
	db, err := sql.Open("sqlite", w2.DBPath())
	if err != nil {
		t.Fatal(err)
	}
	if _, err := db.Exec(`PRAGMA foreign_keys = OFF`); err != nil {
		_ = db.Close()
		t.Fatal(err)
	}
	if _, err := db.Exec(`INSERT INTO finding_evidence(finding_id, artifact_id, locator) VALUES (9999, 'art-ok', 'x')`); err != nil {
		_ = db.Close()
		t.Fatal(err)
	}
	_ = db.Close()
	res, err = w2.Verify()
	if err != nil {
		t.Fatal(err)
	}
	if res.OK {
		t.Fatal("verify must fail for foreign key violations")
	}
	if joined := strings.Join(res.Problems, "\n"); !strings.Contains(joined, "foreign key violation") {
		t.Fatalf("expected foreign key violation problem, got: %s", joined)
	}
}

func TestOpenStoreEnablesWAL(t *testing.T) {
	w := newTestWorkspace(t, InitOptions{})
	store, err := OpenStore(w.DBPath())
	if err != nil {
		t.Fatal(err)
	}
	defer store.Close()
	var mode string
	if err := store.DB().QueryRow(`PRAGMA journal_mode`).Scan(&mode); err != nil {
		t.Fatal(err)
	}
	if !strings.EqualFold(mode, "wal") {
		t.Fatalf("journal_mode = %q, want wal", mode)
	}
}

func TestIngestFullSHA256AndDedup(t *testing.T) {
	w := newTestWorkspace(t, InitOptions{})
	dir := t.TempDir()
	prefix := []byte("0123456789abcdef")
	contentA := append(append([]byte(nil), prefix...), []byte("AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA")...)
	contentB := append(append([]byte(nil), prefix...), []byte("BBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBB")...)
	if len(contentA) != len(contentB) {
		t.Fatal("test fixtures must have equal size")
	}
	srcA := filepath.Join(dir, "a.bin")
	srcB := filepath.Join(dir, "b.bin")
	if err := os.WriteFile(srcA, contentA, 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(srcB, contentB, 0o600); err != nil {
		t.Fatal(err)
	}
	artA, err := w.IngestFile(srcA, "sample", nil)
	if err != nil {
		t.Fatal(err)
	}
	artB, err := w.IngestFile(srcB, "sample", nil)
	if err != nil {
		t.Fatal(err)
	}
	if artA.SHA256 == artB.SHA256 || artA.StoredPath == artB.StoredPath {
		t.Fatalf("same-size same-prefix content collided: A=%+v B=%+v", artA, artB)
	}
	for _, tc := range []struct {
		art  Artifact
		want []byte
	}{{artA, contentA}, {artB, contentB}} {
		got, err := os.ReadFile(filepath.Join(w.Path(), filepath.FromSlash(tc.art.StoredPath)))
		if err != nil || string(got) != string(tc.want) {
			t.Fatalf("stored content mismatch for %s: err=%v got=%q", tc.art.StoredPath, err, got)
		}
	}
	// Re-ingesting identical content reuses the full-hash addressed file.
	artA2, err := w.IngestFile(srcA, "sample", nil)
	if err != nil {
		t.Fatal(err)
	}
	if artA2.SHA256 != artA.SHA256 || artA2.StoredPath != artA.StoredPath {
		t.Fatalf("dedup did not reuse full-SHA path: %+v vs %+v", artA2, artA)
	}
	entries, err := os.ReadDir(filepath.Join(w.Path(), "raw"))
	if err != nil {
		t.Fatal(err)
	}
	if len(entries) != 2 {
		t.Fatalf("raw dir contains %d files, want 2 (no duplicate copy and no temp residue)", len(entries))
	}
	res, err := w.Verify()
	if err != nil || !res.OK {
		t.Fatalf("verify after ingest: err=%v res=%+v", err, res)
	}
}

func TestAuditAppendTailO1AndTamperDetection(t *testing.T) {
	w := newTestWorkspace(t, InitOptions{})
	start := time.Now()
	const n = 5000
	for i := 0; i < n; i++ {
		if _, err := w.AppendAudit(AuditRecord{CapabilityID: "batch-a.test", Mutation: "read", Result: "ok"}); err != nil {
			t.Fatalf("append %d: %v", i, err)
		}
	}
	elapsed := time.Since(start)
	t.Logf("appended %d audit records in %s", n, elapsed)
	entries, err := w.AuditEntries()
	if err != nil || len(entries) != n {
		t.Fatalf("AuditEntries = %d, %v", len(entries), err)
	}
	if entries[n-1].Seq != n {
		t.Fatalf("last seq = %d, want %d", entries[n-1].Seq, n)
	}
	res, err := w.Verify()
	if err != nil || !res.OK || res.AuditEntries != n {
		t.Fatalf("Verify: err=%v res=%+v", err, res)
	}
	// Corrupting the tail record must make the next O(1) append fail closed.
	raw, err := os.ReadFile(w.AuditPath())
	if err != nil {
		t.Fatal(err)
	}
	lines := strings.Split(strings.TrimSpace(string(raw)), "\n")
	lines[len(lines)-1] = strings.Replace(lines[len(lines)-1], `"result":"ok"`, `"result":"tampered"`, 1)
	if err := os.WriteFile(w.AuditPath(), []byte(strings.Join(lines, "\n")+"\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	if _, err := w.AppendAudit(AuditRecord{CapabilityID: "batch-a.test", Mutation: "read", Result: "ok"}); err == nil {
		t.Fatal("append after tampering the tail record must fail")
	}
}

func TestAuditLockNotStolenByAgeAndConcurrentChain(t *testing.T) {
	w := newTestWorkspace(t, InitOptions{})
	lockPath := w.AuditPath() + ".lock"
	unlock, err := acquireWorkspaceLock(lockPath)
	if err != nil {
		t.Fatal(err)
	}
	old := time.Now().Add(-time.Hour)
	if err := os.Chtimes(lockPath, old, old); err != nil {
		unlock()
		t.Fatal(err)
	}
	// Use a separate Workspace handle so the in-process mutex does not mask
	// the cross-process file lock.
	w2, err := Open(w.Path())
	if err != nil {
		unlock()
		t.Fatal(err)
	}
	done := make(chan error, 1)
	go func() {
		_, err := w2.AppendAudit(AuditRecord{CapabilityID: "batch-a.lock", Mutation: "read", Result: "ok"})
		done <- err
	}()
	select {
	case err := <-done:
		unlock()
		t.Fatalf("AppendAudit stole an active stale-dated lock: %v", err)
	case <-time.After(150 * time.Millisecond):
	}
	unlock()
	select {
	case err := <-done:
		if err != nil {
			t.Fatalf("AppendAudit after unlock: %v", err)
		}
	case <-time.After(5 * time.Second):
		t.Fatal("AppendAudit did not proceed after lock release")
	}

	// Concurrent writers on independent Workspace handles must produce one
	// contiguous, verifiable hash chain.
	before, _ := w.AuditEntries()
	handles := make([]*Workspace, 0, 4)
	for i := 0; i < 4; i++ {
		h, err := Open(w.Path())
		if err != nil {
			t.Fatal(err)
		}
		handles = append(handles, h)
	}
	var wg sync.WaitGroup
	errCh := make(chan error, len(handles)*20)
	for _, h := range handles {
		wg.Add(1)
		go func(ws *Workspace) {
			defer wg.Done()
			for i := 0; i < 20; i++ {
				if _, err := ws.AppendAudit(AuditRecord{CapabilityID: "batch-a.concurrent", Mutation: "read", Result: "ok"}); err != nil {
					errCh <- err
					return
				}
			}
		}(h)
	}
	wg.Wait()
	close(errCh)
	for err := range errCh {
		t.Fatalf("concurrent audit append: %v", err)
	}
	entries, err := w.AuditEntries()
	if err != nil {
		t.Fatal(err)
	}
	if len(entries) != len(before)+len(handles)*20 {
		t.Fatalf("audit entries = %d, want %d", len(entries), len(before)+len(handles)*20)
	}
	res, err := w.Verify()
	if err != nil || !res.OK {
		t.Fatalf("Verify after concurrent appends: err=%v res=%+v", err, res)
	}
}
