package workspace

import (
	"testing"
	"time"

	"github.com/Ganron007/AD-IOE/internal/core/model"
)

func TestSaveSnapshotRollsBackPartialWrites(t *testing.T) {
	w := newTestWorkspace(t, InitOptions{})
	store, err := OpenStore(w.DBPath())
	if err != nil {
		t.Fatal(err)
	}
	defer store.Close()
	sn := model.Snapshot{ID: "snap-1", Kind: "test", TakenAt: time.Now().UTC()}
	entities := []model.Entity{{
		Type: "account", Key: "account-1", SnapshotID: sn.ID,
		Data: map[string]any{"invalid": func() {}},
	}}
	if err := store.SaveSnapshot(sn, entities, nil); err == nil {
		t.Fatal("expected JSON encoding failure")
	}
	counts, err := store.Counts()
	if err != nil {
		t.Fatal(err)
	}
	if counts.Snapshots != 0 || counts.Entities != 0 {
		t.Fatalf("partial snapshot persisted: %+v", counts)
	}
}

func TestSaveSnapshotPersistsEntitiesAndFindings(t *testing.T) {
	w := newTestWorkspace(t, InitOptions{})
	store, err := OpenStore(w.DBPath())
	if err != nil {
		t.Fatal(err)
	}
	defer store.Close()
	now := time.Now().UTC()
	sn := model.Snapshot{ID: "snap-1", Kind: "test", TakenAt: now}
	entities := []model.Entity{{
		Type: "account", Key: "account-1", Name: "alice",
		EvidenceRefs: []model.EvidenceRef{{ArtifactID: "artifact-1", Locator: "row:1"}},
	}}
	findings := []model.Finding{{
		RuleID: "TEST-001", Title: "Test finding", Severity: model.SeverityHigh,
		Entities:     []model.EntityRef{{Type: "account", Key: "account-1"}},
		EvidenceRefs: []model.EvidenceRef{{ArtifactID: "artifact-1", Locator: "row:1"}},
	}}
	if err := store.SaveSnapshot(sn, entities, findings); err != nil {
		t.Fatal(err)
	}
	gotEntities, err := store.EntitiesBySnapshot(sn.ID)
	if err != nil || len(gotEntities) != 1 {
		t.Fatalf("entities=%+v err=%v", gotEntities, err)
	}
	gotFindings, err := store.Findings()
	if err != nil || len(gotFindings) != 1 || gotFindings[0].SnapshotID != sn.ID {
		t.Fatalf("findings=%+v err=%v", gotFindings, err)
	}
}
