package workspace

import (
	"database/sql"
	"encoding/json"
	"fmt"
	"strings"
	"time"

	"github.com/Ganron007/AD-IOE/internal/core/model"
)

// InsertSnapshot stores or replaces a snapshot record.
func (s *Store) InsertSnapshot(sn model.Snapshot) error {
	if strings.TrimSpace(sn.ID) == "" {
		return fmt.Errorf("store: snapshot id is required")
	}
	if strings.TrimSpace(sn.Kind) == "" {
		return fmt.Errorf("store: snapshot kind is required")
	}
	if sn.TakenAt.IsZero() {
		sn.TakenAt = time.Now().UTC()
	}
	meta := "{}"
	if len(sn.Meta) > 0 {
		b, err := json.Marshal(sn.Meta)
		if err != nil {
			return fmt.Errorf("store: encode snapshot meta: %w", err)
		}
		meta = string(b)
	}
	_, err := s.db.Exec(
		`INSERT INTO snapshots(id, kind, taken_at, meta_json) VALUES (?, ?, ?, ?)
		 ON CONFLICT(id) DO UPDATE SET kind=excluded.kind, taken_at=excluded.taken_at, meta_json=excluded.meta_json`,
		sn.ID, sn.Kind, sn.TakenAt.Format(time.RFC3339Nano), meta,
	)
	if err != nil {
		return fmt.Errorf("store: insert snapshot: %w", err)
	}
	return nil
}

// InsertEntity inserts or updates an entity keyed by (type, key, snapshot_id).
func (s *Store) InsertEntity(e model.Entity) error {
	if err := e.Validate(); err != nil {
		return err
	}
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
	_, err := s.db.Exec(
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
		     WHEN excluded.last_seen = '' THEN entities.last_seen
		     WHEN entities.last_seen = '' THEN excluded.last_seen
		     WHEN julianday(excluded.last_seen) > julianday(entities.last_seen) THEN excluded.last_seen
		     ELSE entities.last_seen END`,
		e.Type, e.Key, e.Name, e.SnapshotID, data, evidence, firstSeen, lastSeen,
	)
	if err != nil {
		return fmt.Errorf("store: insert entity: %w", err)
	}
	return nil
}

// InsertRelation stores a directed relation between two entities.
func (s *Store) InsertRelation(r model.Relation) error {
	if err := r.Validate(); err != nil {
		return err
	}
	data := "{}"
	if len(r.Data) > 0 {
		b, err := json.Marshal(r.Data)
		if err != nil {
			return fmt.Errorf("store: encode relation data: %w", err)
		}
		data = string(b)
	}
	_, err := s.db.Exec(
		`INSERT INTO relations(src_type, src_key, rel, dst_type, dst_key, snapshot_id, data_json)
		 VALUES (?, ?, ?, ?, ?, ?, ?)
		 ON CONFLICT(src_type, src_key, rel, dst_type, dst_key, snapshot_id)
		 DO UPDATE SET data_json=excluded.data_json`,
		r.SrcType, r.SrcKey, r.Rel, r.DstType, r.DstKey, r.SnapshotID, data,
	)
	if err != nil {
		return fmt.Errorf("store: insert relation: %w", err)
	}
	return nil
}

// InsertFinding validates and stores a finding together with its evidence
// references in one transaction, returning the finding row id.
func (s *Store) InsertFinding(f model.Finding) (int64, error) {
	if err := f.Validate(); err != nil {
		return 0, err
	}
	if f.CreatedAt.IsZero() {
		f.CreatedAt = time.Now().UTC()
	}
	details := "{}"
	if len(f.Details) > 0 {
		b, err := json.Marshal(f.Details)
		if err != nil {
			return 0, fmt.Errorf("store: encode finding details: %w", err)
		}
		details = string(b)
	}
	tx, err := s.db.Begin()
	if err != nil {
		return 0, fmt.Errorf("store: begin finding tx: %w", err)
	}
	defer func() { _ = tx.Rollback() }()
	res, err := tx.Exec(
		`INSERT INTO findings(rule_id, title, severity, confidence, attack_technique, snapshot_id, details_json, remediation, created_at)
		 VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?)`,
		f.RuleID, f.Title, string(f.Severity), string(f.Confidence), f.AttackTechnique, f.SnapshotID, details, f.Remediation, f.CreatedAt.UTC().Format(time.RFC3339Nano),
	)
	if err != nil {
		return 0, fmt.Errorf("store: insert finding: %w", err)
	}
	id, err := res.LastInsertId()
	if err != nil {
		return 0, fmt.Errorf("store: finding id: %w", err)
	}
	for _, ref := range f.EvidenceRefs {
		if _, err := tx.Exec(`INSERT INTO finding_evidence(finding_id, artifact_id, locator) VALUES (?, ?, ?)`, id, ref.ArtifactID, ref.Locator); err != nil {
			return 0, fmt.Errorf("store: insert finding evidence: %w", err)
		}
	}
	for _, ent := range f.Entities {
		if _, err := tx.Exec(`INSERT INTO finding_entities(finding_id, entity_type, entity_key) VALUES (?, ?, ?)`, id, ent.Type, ent.Key); err != nil {
			return 0, fmt.Errorf("store: insert finding entity: %w", err)
		}
	}
	if err := tx.Commit(); err != nil {
		return 0, fmt.Errorf("store: commit finding: %w", err)
	}
	return id, nil
}

// Findings returns all stored findings with their evidence references, ordered
// by insertion id.
func (s *Store) Findings() ([]model.Finding, error) {
	rows, err := s.db.Query(`SELECT id, rule_id, title, severity, confidence, attack_technique, snapshot_id, details_json, remediation, created_at FROM findings ORDER BY id`)
	if err != nil {
		return nil, fmt.Errorf("store: query findings: %w", err)
	}
	type row struct {
		id int64
		f  model.Finding
	}
	var loaded []row
	for rows.Next() {
		var (
			id                                            int64
			ruleID, title, severity, confidence, attack   string
			snapshotID, detailsJSON, remediation, created string
		)
		if err := rows.Scan(&id, &ruleID, &title, &severity, &confidence, &attack, &snapshotID, &detailsJSON, &remediation, &created); err != nil {
			_ = rows.Close()
			return nil, fmt.Errorf("store: scan finding: %w", err)
		}
		f := model.Finding{
			RuleID:          ruleID,
			Title:           title,
			Severity:        model.Severity(severity),
			Confidence:      model.Confidence(confidence),
			AttackTechnique: attack,
			SnapshotID:      snapshotID,
			Remediation:     remediation,
		}
		if detailsJSON != "" && detailsJSON != "{}" {
			if err := json.Unmarshal([]byte(detailsJSON), &f.Details); err != nil {
				_ = rows.Close()
				return nil, fmt.Errorf("store: decode details of finding %d: %w", id, err)
			}
		}
		if created != "" {
			t, err := time.Parse(time.RFC3339Nano, created)
			if err != nil {
				_ = rows.Close()
				return nil, fmt.Errorf("store: invalid created_at of finding %d: %w", id, err)
			}
			f.CreatedAt = t
		}
		loaded = append(loaded, row{id: id, f: f})
	}
	if err := rows.Err(); err != nil {
		_ = rows.Close()
		return nil, fmt.Errorf("store: iterate findings: %w", err)
	}
	// Close before issuing per-finding evidence queries (single connection pool).
	if err := rows.Close(); err != nil {
		return nil, err
	}
	out := make([]model.Finding, 0, len(loaded))
	for _, r := range loaded {
		evRows, err := s.db.Query(`SELECT artifact_id, locator FROM finding_evidence WHERE finding_id = ? ORDER BY rowid`, r.id)
		if err != nil {
			return nil, fmt.Errorf("store: query finding evidence: %w", err)
		}
		var refs []model.EvidenceRef
		for evRows.Next() {
			var ref model.EvidenceRef
			if err := evRows.Scan(&ref.ArtifactID, &ref.Locator); err != nil {
				_ = evRows.Close()
				return nil, fmt.Errorf("store: scan finding evidence: %w", err)
			}
			refs = append(refs, ref)
		}
		if err := evRows.Err(); err != nil {
			_ = evRows.Close()
			return nil, fmt.Errorf("store: iterate finding evidence: %w", err)
		}
		_ = evRows.Close()
		r.f.EvidenceRefs = refs
		entRows, err := s.db.Query(`SELECT entity_type, entity_key FROM finding_entities WHERE finding_id = ? ORDER BY rowid`, r.id)
		if err != nil {
			return nil, fmt.Errorf("store: query finding entities: %w", err)
		}
		var ents []model.EntityRef
		for entRows.Next() {
			var ent model.EntityRef
			if err := entRows.Scan(&ent.Type, &ent.Key); err != nil {
				_ = entRows.Close()
				return nil, fmt.Errorf("store: scan finding entity: %w", err)
			}
			ents = append(ents, ent)
		}
		if err := entRows.Err(); err != nil {
			_ = entRows.Close()
			return nil, fmt.Errorf("store: iterate finding entities: %w", err)
		}
		_ = entRows.Close()
		r.f.Entities = ents
		if err := r.f.Validate(); err != nil {
			return nil, fmt.Errorf("store: invalid stored finding %d: %w", r.id, err)
		}
		out = append(out, r.f)
	}
	return out, nil
}

// ReplaceSnapshotFindings atomically replaces all findings for snapshotID with
// findings. Evidence references are inserted in the same transaction; deleting
// a finding cascades to finding_evidence.
func (s *Store) ReplaceSnapshotFindings(snapshotID string, findings []model.Finding) error {
	if strings.TrimSpace(snapshotID) == "" {
		return fmt.Errorf("store: snapshot id is required for finding replacement")
	}
	for _, f := range findings {
		if f.SnapshotID != "" && f.SnapshotID != snapshotID {
			return fmt.Errorf("store: finding %s belongs to snapshot %q, not %q", f.RuleID, f.SnapshotID, snapshotID)
		}
	}
	tx, err := s.db.Begin()
	if err != nil {
		return fmt.Errorf("store: begin replace findings: %w", err)
	}
	defer func() { _ = tx.Rollback() }()
	if _, err := tx.Exec(`DELETE FROM findings WHERE snapshot_id = ?`, snapshotID); err != nil {
		return fmt.Errorf("store: delete snapshot findings: %w", err)
	}
	for _, f := range findings {
		if err := f.Validate(); err != nil {
			return err
		}
		if f.SnapshotID == "" {
			f.SnapshotID = snapshotID
		}
		created := f.CreatedAt
		if created.IsZero() {
			created = time.Now().UTC()
		}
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
			f.RuleID, f.Title, string(f.Severity), string(f.Confidence), f.AttackTechnique, f.SnapshotID, details, f.Remediation, created.UTC().Format(time.RFC3339Nano),
		)
		if err != nil {
			return fmt.Errorf("store: insert snapshot finding: %w", err)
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
		return fmt.Errorf("store: commit replace findings: %w", err)
	}
	return nil
}

// InsertTimelineEvent stores one normalized timeline event.
func (s *Store) InsertTimelineEvent(e model.TimelineEvent) error {
	if strings.TrimSpace(e.Summary) == "" {
		return fmt.Errorf("store: timeline summary is required")
	}
	if e.Timestamp.IsZero() {
		e.Timestamp = time.Now().UTC()
	}
	artifactID, locator := "", ""
	if e.Evidence != nil {
		artifactID, locator = e.Evidence.ArtifactID, e.Evidence.Locator
	}
	_, err := s.db.Exec(`INSERT INTO timeline_events(ts, source, entity_type, entity_key, summary, artifact_id, locator) VALUES (?, ?, ?, ?, ?, ?, ?)`,
		e.Timestamp.UTC().Format(time.RFC3339Nano), e.Source, e.EntityType, e.EntityKey, e.Summary, artifactID, locator)
	if err != nil {
		return fmt.Errorf("store: insert timeline event: %w", err)
	}
	return nil
}

// TimelineEvents returns all timeline events ordered by timestamp.
func (s *Store) TimelineEvents() ([]model.TimelineEvent, error) {
	rows, err := s.db.Query(`SELECT ts, source, entity_type, entity_key, summary, artifact_id, locator FROM timeline_events ORDER BY julianday(ts), rowid`)
	if err != nil {
		return nil, fmt.Errorf("store: timeline events: %w", err)
	}
	defer rows.Close()
	var out []model.TimelineEvent
	for rows.Next() {
		var e model.TimelineEvent
		var ts, artifactID, locator string
		if err := rows.Scan(&ts, &e.Source, &e.EntityType, &e.EntityKey, &e.Summary, &artifactID, &locator); err != nil {
			return nil, fmt.Errorf("store: scan timeline event: %w", err)
		}
		t, err := time.Parse(time.RFC3339Nano, ts)
		if err != nil {
			return nil, fmt.Errorf("store: invalid timeline timestamp %q: %w", ts, err)
		}
		e.Timestamp = t
		if artifactID != "" || locator != "" {
			e.Evidence = &model.EvidenceRef{ArtifactID: artifactID, Locator: locator}
		}
		out = append(out, e)
	}
	if err := rows.Err(); err != nil {
		return nil, fmt.Errorf("store: iterate timeline events: %w", err)
	}
	return out, nil
}

// LatestSnapshot returns the most recently taken snapshot (by taken_at/id).
// ok is false when no snapshot exists.
func (s *Store) LatestSnapshot() (model.Snapshot, bool, error) {
	return s.latestSnapshot(`SELECT id, kind, taken_at, meta_json FROM snapshots ORDER BY julianday(taken_at) DESC, id DESC LIMIT 1`)
}

// LatestSnapshotOfKind returns the most recent snapshot of a given kind so a
// mixed workspace does not hand PCAP data to an LDAP consumer (or vice versa).
func (s *Store) LatestSnapshotOfKind(kind string) (model.Snapshot, bool, error) {
	if strings.TrimSpace(kind) == "" {
		return model.Snapshot{}, false, fmt.Errorf("store: snapshot kind is required")
	}
	return s.latestSnapshot(`SELECT id, kind, taken_at, meta_json FROM snapshots WHERE kind = ? ORDER BY julianday(taken_at) DESC, id DESC LIMIT 1`, kind)
}

func (s *Store) latestSnapshot(query string, args ...any) (model.Snapshot, bool, error) {
	var sn model.Snapshot
	var takenAt, meta string
	err := s.db.QueryRow(query, args...).Scan(&sn.ID, &sn.Kind, &takenAt, &meta)
	if err == sql.ErrNoRows {
		return model.Snapshot{}, false, nil
	}
	if err != nil {
		return model.Snapshot{}, false, fmt.Errorf("store: latest snapshot: %w", err)
	}
	t, err := time.Parse(time.RFC3339Nano, takenAt)
	if err != nil {
		return model.Snapshot{}, false, fmt.Errorf("store: invalid snapshot taken_at %q: %w", takenAt, err)
	}
	sn.TakenAt = t
	if meta != "" && meta != "{}" {
		if err := json.Unmarshal([]byte(meta), &sn.Meta); err != nil {
			return model.Snapshot{}, false, fmt.Errorf("store: decode snapshot meta: %w", err)
		}
	}
	return sn, true, nil
}

// EntitiesBySnapshot returns all entities recorded in a snapshot.
func (s *Store) EntitiesBySnapshot(snapshotID string) ([]model.Entity, error) {
	rows, err := s.db.Query(`SELECT type, key, name, snapshot_id, data_json, evidence_refs_json, first_seen, last_seen FROM entities WHERE snapshot_id = ? ORDER BY type, key`, snapshotID)
	if err != nil {
		return nil, fmt.Errorf("store: query entities: %w", err)
	}
	defer rows.Close()
	var out []model.Entity
	for rows.Next() {
		var e model.Entity
		var dataJSON, evidenceJSON, firstSeen, lastSeen string
		if err := rows.Scan(&e.Type, &e.Key, &e.Name, &e.SnapshotID, &dataJSON, &evidenceJSON, &firstSeen, &lastSeen); err != nil {
			return nil, fmt.Errorf("store: scan entity: %w", err)
		}
		if dataJSON != "" && dataJSON != "{}" {
			if err := json.Unmarshal([]byte(dataJSON), &e.Data); err != nil {
				return nil, fmt.Errorf("store: decode entity data: %w", err)
			}
		}
		if evidenceJSON != "" && evidenceJSON != "[]" {
			if err := json.Unmarshal([]byte(evidenceJSON), &e.EvidenceRefs); err != nil {
				return nil, fmt.Errorf("store: decode entity evidence: %w", err)
			}
		}
		if firstSeen != "" {
			t, err := time.Parse(time.RFC3339Nano, firstSeen)
			if err != nil {
				return nil, fmt.Errorf("store: invalid entity first_seen %q: %w", firstSeen, err)
			}
			e.FirstSeen = t
		}
		if lastSeen != "" {
			t, err := time.Parse(time.RFC3339Nano, lastSeen)
			if err != nil {
				return nil, fmt.Errorf("store: invalid entity last_seen %q: %w", lastSeen, err)
			}
			e.LastSeen = t
		}
		out = append(out, e)
	}
	if err := rows.Err(); err != nil {
		return nil, fmt.Errorf("store: iterate entities: %w", err)
	}
	return out, nil
}

// Ensure database/sql remains referenced even if future refactors remove direct
// use in this file.
var _ = sql.ErrNoRows
