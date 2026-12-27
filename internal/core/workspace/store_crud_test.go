package workspace

import (
	"os"
	"path/filepath"
	"testing"
	"time"

	"github.com/Ganron007/AD-IOE/internal/core/model"
)

func TestIngestAndStoreCRUD(t *testing.T) {
	w := newTestWorkspace(t, InitOptions{})
	srcDir := t.TempDir()
	src := filepath.Join(srcDir, "sample.bin")
	if err := os.WriteFile(src, []byte("evidence-bytes"), 0o644); err != nil {
		t.Fatal(err)
	}
	art, err := w.IngestFile(src, "sample", map[string]string{"note": "test"})
	if err != nil {
		t.Fatalf("IngestFile: %v", err)
	}
	if art.ArtifactID == "" || art.SHA256 == "" || art.StoredPath == "" || art.Size != int64(len("evidence-bytes")) {
		t.Fatalf("unexpected artifact: %+v", art)
	}
	stored := filepath.Join(w.Path(), filepath.FromSlash(art.StoredPath))
	got, err := os.ReadFile(stored)
	if err != nil || string(got) != "evidence-bytes" {
		t.Fatalf("stored artifact mismatch: %q err=%v", got, err)
	}
	res, err := w.Verify()
	if err != nil || !res.OK {
		t.Fatalf("Verify after ingest: err=%v res=%+v", err, res)
	}

	store, err := OpenStore(w.DBPath())
	if err != nil {
		t.Fatal(err)
	}
	defer store.Close()

	now := time.Date(2026, 12, 20, 10, 0, 0, 0, time.UTC)
	if err := store.InsertSnapshot(model.Snapshot{ID: "snap-1", Kind: "offline", TakenAt: now}); err != nil {
		t.Fatalf("InsertSnapshot: %v", err)
	}
	ent := model.Entity{
		Type: "account", Key: "rid:500", Name: "Administrator", SnapshotID: "snap-1",
		Data:         map[string]any{"enabled": true, "rid": 500},
		EvidenceRefs: []model.EvidenceRef{{ArtifactID: art.ArtifactID, Locator: "ntds:rid=500"}},
		FirstSeen:    now, LastSeen: now,
	}
	if err := store.InsertEntity(ent); err != nil {
		t.Fatalf("InsertEntity: %v", err)
	}
	ent.Name = "Administrator2"
	if err := store.InsertEntity(ent); err != nil {
		t.Fatalf("InsertEntity upsert: %v", err)
	}
	if err := store.InsertRelation(model.Relation{SrcType: "account", SrcKey: "rid:500", Rel: "memberOf", DstType: "group", DstKey: "rid:512", SnapshotID: "snap-1"}); err != nil {
		t.Fatalf("InsertRelation: %v", err)
	}
	finding := model.Finding{
		RuleID: "AD-EXP-001", Title: "Kerberoastable user account", Severity: model.SeverityHigh,
		Confidence: model.ConfidenceHigh, AttackTechnique: "T1558.003",
		Entities:     []model.EntityRef{{Type: "account", Key: "rid:500"}},
		Details:      map[string]any{"spns": []string{"HTTP/x"}},
		EvidenceRefs: []model.EvidenceRef{{ArtifactID: art.ArtifactID, Locator: "ntds:rid=500"}},
		Remediation:  "remove SPN", CreatedAt: now,
	}
	id, err := store.InsertFinding(finding)
	if err != nil || id == 0 {
		t.Fatalf("InsertFinding: id=%d err=%v", id, err)
	}
	if _, err := store.InsertFinding(model.Finding{RuleID: "x", Title: "y", Severity: model.SeverityHigh}); err == nil {
		t.Fatal("finding without evidence must be rejected")
	}
	findings, err := store.Findings()
	if err != nil {
		t.Fatalf("Findings: %v", err)
	}
	if len(findings) != 1 {
		t.Fatalf("Findings count = %d", len(findings))
	}
	gotF := findings[0]
	if gotF.RuleID != "AD-EXP-001" || gotF.Severity != model.SeverityHigh || len(gotF.EvidenceRefs) != 1 || gotF.EvidenceRefs[0].Locator != "ntds:rid=500" {
		t.Fatalf("findings roundtrip mismatch: %+v", gotF)
	}
	if gotF.EvidenceRefs[0].ArtifactID != art.ArtifactID || gotF.Remediation != "remove SPN" {
		t.Fatalf("finding fields mismatch: %+v", gotF)
	}
	counts, err := store.Counts()
	if err != nil {
		t.Fatal(err)
	}
	if counts.Entities != 1 || counts.Relations != 1 || counts.Snapshots != 1 || counts.Findings != 1 {
		t.Fatalf("unexpected counts: %+v", counts)
	}
}

func TestStoreIdempotencyAndFindingSubjects(t *testing.T) {
	w := newTestWorkspace(t, InitOptions{})
	store, err := OpenStore(w.DBPath())
	if err != nil {
		t.Fatal(err)
	}
	defer store.Close()
	now := time.Date(2026, 12, 20, 10, 0, 0, 0, time.UTC)
	if err := store.InsertSnapshot(model.Snapshot{ID: "ldap-1", Kind: "ldap", TakenAt: now}); err != nil {
		t.Fatal(err)
	}
	if err := store.InsertSnapshot(model.Snapshot{ID: "pcap-1", Kind: "pcap", TakenAt: now.Add(time.Minute)}); err != nil {
		t.Fatal(err)
	}
	if sn, ok, err := store.LatestSnapshotOfKind("ldap"); err != nil || !ok || sn.ID != "ldap-1" {
		t.Fatalf("LatestSnapshotOfKind(ldap)=%+v ok=%v err=%v", sn, ok, err)
	}
	if _, ok, err := store.LatestSnapshotOfKind("missing"); err != nil || ok {
		t.Fatalf("missing kind ok=%v err=%v", ok, err)
	}
	rel := model.Relation{SrcType: "account", SrcKey: "a", Rel: "memberOf", DstType: "group", DstKey: "g", SnapshotID: "ldap-1"}
	for i := 0; i < 2; i++ {
		if err := store.InsertRelation(rel); err != nil {
			t.Fatal(err)
		}
	}
	ent := model.Entity{Type: "account", Key: "a", SnapshotID: "ldap-1", FirstSeen: now.Add(-time.Hour), LastSeen: now}
	if err := store.InsertEntity(ent); err != nil {
		t.Fatal(err)
	}
	ent.FirstSeen = now.Add(time.Hour) // later observation must not regress first_seen
	ent.LastSeen = now.Add(-time.Hour)
	if err := store.InsertEntity(ent); err != nil {
		t.Fatal(err)
	}
	entities, err := store.EntitiesBySnapshot("ldap-1")
	if err != nil || len(entities) != 1 {
		t.Fatalf("entities=%+v err=%v", entities, err)
	}
	if !entities[0].FirstSeen.Equal(now.Add(-time.Hour)) || !entities[0].LastSeen.Equal(now) {
		t.Fatalf("observation window regressed: first=%s last=%s", entities[0].FirstSeen, entities[0].LastSeen)
	}
	f := model.Finding{
		RuleID: "AD-EXP-001", Title: "t", Severity: model.SeverityHigh, SnapshotID: "ldap-1",
		Entities:     []model.EntityRef{{Type: "account", Key: "a"}},
		EvidenceRefs: []model.EvidenceRef{{ArtifactID: "art-1", Locator: "ldap:cn=a"}},
	}
	if _, err := store.InsertFinding(f); err != nil {
		t.Fatal(err)
	}
	findings, err := store.Findings()
	if err != nil || len(findings) != 1 || len(findings[0].Entities) != 1 || findings[0].Entities[0].Key != "a" {
		t.Fatalf("finding subjects not persisted: %+v err=%v", findings, err)
	}
	if err := store.ReplaceSnapshotFindings("", nil); err == nil {
		t.Fatal("empty snapshot id must be rejected")
	}
	f.SnapshotID = "other"
	if err := store.ReplaceSnapshotFindings("ldap-1", []model.Finding{f}); err == nil {
		t.Fatal("finding from a different snapshot must be rejected")
	}
}

func TestOpenStoreRejectsNewerSchema(t *testing.T) {
	w := newTestWorkspace(t, InitOptions{})
	store, err := OpenStore(w.DBPath())
	if err != nil {
		t.Fatal(err)
	}
	if _, err := store.DB().Exec(`UPDATE schema_meta SET value = '99' WHERE key = 'schema_version'`); err != nil {
		t.Fatal(err)
	}
	_ = store.Close()
	if _, err := OpenStore(w.DBPath()); err == nil {
		t.Fatal("OpenStore must fail on a newer schema version")
	}
}
