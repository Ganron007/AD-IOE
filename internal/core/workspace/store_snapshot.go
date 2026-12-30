package workspace

import (
	"encoding/json"
	"fmt"
	"strings"
	"time"

	"github.com/Ganron007/AD-IOE/internal/core/model"
)

// SaveSnapshot atomically stores a snapshot, its entities, and its findings.
// A failure leaves no partial snapshot that later consumers can mistake for a
// complete collection run.
func (s *Store) SaveSnapshot(sn model.Snapshot, entities []model.Entity, findings []model.Finding) error {
	if s == nil || s.db == nil {
		return fmt.Errorf("store: nil database")
	}
	if strings.TrimSpace(sn.ID) == "" {
		return fmt.Errorf("store: snapshot id is required")
	}
	if strings.TrimSpace(sn.Kind) == "" {
		return fmt.Errorf("store: snapshot kind is required")
	}
	if sn.TakenAt.IsZero() {
		sn.TakenAt = time.Now().UTC()
	}
	for i := range entities {
		entities[i].SnapshotID = sn.ID
		if entities[i].FirstSeen.IsZero() {
			entities[i].FirstSeen = sn.TakenAt
		}
		if entities[i].LastSeen.IsZero() {
			entities[i].LastSeen = sn.TakenAt
		}
		if err := entities[i].Validate(); err != nil {
			return err
		}
	}
	for i := range findings {
		if findings[i].SnapshotID == "" {
			findings[i].SnapshotID = sn.ID
		}
		if findings[i].SnapshotID != sn.ID {
			return fmt.Errorf("store: finding %s belongs to snapshot %q, not %q", findings[i].RuleID, findings[i].SnapshotID, sn.ID)
		}
		if findings[i].CreatedAt.IsZero() {
			findings[i].CreatedAt = sn.TakenAt
		}
		if err := findings[i].Validate(); err != nil {
			return err
		}
	}

	tx, err := s.db.Begin()
	if err != nil {
		return fmt.Errorf("store: begin snapshot tx: %w", err)
	}
	defer func() { _ = tx.Rollback() }()

	meta := "{}"
	if len(sn.Meta) > 0 {
		b, err := json.Marshal(sn.Meta)
		if err != nil {
			return fmt.Errorf("store: encode snapshot meta: %w", err)
		}
		meta = string(b)
	}
	if _, err := tx.Exec(
		`INSERT INTO snapshots(id, kind, taken_at, meta_json) VALUES (?, ?, ?, ?)
		 ON CONFLICT(id) DO UPDATE SET kind=excluded.kind, taken_at=excluded.taken_at, meta_json=excluded.meta_json`,
		sn.ID, sn.Kind, sn.TakenAt.UTC().Format(time.RFC3339Nano), meta,
	); err != nil {
		return fmt.Errorf("store: insert snapshot: %w", err)
	}

	for _, e := range entities {
		data := "{}"
		if len(e.Data) > 0 {
			b, err := json.Marshal(e.Data)
			if err != nil {
				return fmt.Errorf("store: encode entity data: %w", err)
			}
			data = string(b)
		}
		evidence := "[]"
		if len(e.EvidenceRefs) > 0 {
			b, err := json.Marshal(e.EvidenceRefs)
			if err != nil {
				return fmt.Errorf("store: encode entity evidence: %w", err)
			}
			evidence = string(b)
		}
		firstSeen, lastSeen := "", ""
		if !e.FirstSeen.IsZero() {
			firstSeen = e.FirstSeen.UTC().Format(time.RFC3339Nano)
		}
		if !e.LastSeen.IsZero() {
			lastSeen = e.LastSeen.UTC().Format(time.RFC3339Nano)
		}
		if _, err := tx.Exec(
			`INSERT INTO entities(type, key, name, snapshot_id, data_json, evidence_refs_json, first_seen, last_seen)
			 VALUES (?, ?, ?, ?, ?, ?, ?, ?)
			 ON CONFLICT(type, key, snapshot_id) DO UPDATE SET
			   name=excluded.name, data_json=excluded.data_json,
			   evidence_refs_json=excluded.evidence_refs_json,
			   first_seen=CASE
			     WHEN entities.first_seen = '' THEN excluded.first_seen
			     WHEN excluded.first_seen = '' THEN entities.first_seen
			     WHEN julianday(excluded.first_seen) < julianday(entities.first_seen) THEN excluded.first_seen
			     ELSE entities.first_seen END,
			   last_seen=CASE
			     WHEN entities.last_seen = '' THEN excluded.last_seen
			     WHEN excluded.last_seen = '' THEN entities.last_seen
			     WHEN julianday(excluded.last_seen) > julianday(entities.last_seen) THEN excluded.last_seen
			     ELSE entities.last_seen END`,
			e.Type, e.Key, e.Name, e.SnapshotID, data, evidence, firstSeen, lastSeen,
		); err != nil {
			return fmt.Errorf("store: insert entity: %w", err)
		}
	}

	for _, f := range findings {
		details := "{}"
		if len(f.Details) > 0 {
			b, err := json.Marshal(f.Details)
			if err != nil {
				return fmt.Errorf("store: encode finding details: %w", err)
			}
			details = string(b)
		}
		res, err := tx.Exec(
			`INSERT INTO findings(rule_id, title, severity, confidence, attack_technique, snapshot_id, details_json, remediation, created_at)
			 VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?)`,
			f.RuleID, f.Title, string(f.Severity), string(f.Confidence), f.AttackTechnique, f.SnapshotID, details, f.Remediation, f.CreatedAt.UTC().Format(time.RFC3339Nano),
		)
		if err != nil {
			return fmt.Errorf("store: insert finding: %w", err)
		}
		id, err := res.LastInsertId()
		if err != nil {
			return fmt.Errorf("store: finding id: %w", err)
		}
		for _, ref := range f.EvidenceRefs {
			if _, err := tx.Exec(`INSERT INTO finding_evidence(finding_id, artifact_id, locator) VALUES (?, ?, ?)`, id, ref.ArtifactID, ref.Locator); err != nil {
				return fmt.Errorf("store: insert finding evidence: %w", err)
			}
		}
		for _, ent := range f.Entities {
			if _, err := tx.Exec(`INSERT INTO finding_entities(finding_id, entity_type, entity_key) VALUES (?, ?, ?)`, id, ent.Type, ent.Key); err != nil {
				return fmt.Errorf("store: insert finding entity: %w", err)
			}
		}
	}
	if err := tx.Commit(); err != nil {
		return fmt.Errorf("store: commit snapshot: %w", err)
	}
	return nil
}
