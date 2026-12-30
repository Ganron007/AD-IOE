package workspace

import (
	"database/sql"
	"errors"
	"fmt"
	"os"
	"strconv"

	_ "modernc.org/sqlite"
)

// StoreSchemaVersion is the current SQLite schema version.
const StoreSchemaVersion = 2

// schemaV1Statements creates the Phase 0 workspace store schema.
var schemaV1Statements = []string{
	`CREATE TABLE IF NOT EXISTS schema_meta (
		key TEXT PRIMARY KEY,
		value TEXT NOT NULL
	)`,
	`CREATE TABLE IF NOT EXISTS snapshots (
		id TEXT PRIMARY KEY,
		kind TEXT NOT NULL,
		taken_at TEXT NOT NULL,
		meta_json TEXT NOT NULL DEFAULT '{}'
	)`,
	`CREATE TABLE IF NOT EXISTS entities (
		id INTEGER PRIMARY KEY AUTOINCREMENT,
		type TEXT NOT NULL,
		key TEXT NOT NULL,
		name TEXT NOT NULL DEFAULT '',
		snapshot_id TEXT NOT NULL DEFAULT '',
		data_json TEXT NOT NULL DEFAULT '{}',
		evidence_refs_json TEXT NOT NULL DEFAULT '[]',
		first_seen TEXT NOT NULL DEFAULT '',
		last_seen TEXT NOT NULL DEFAULT '',
		UNIQUE(type, key, snapshot_id)
	)`,
	`CREATE INDEX IF NOT EXISTS idx_entities_lookup ON entities(type, key)`,
	`CREATE TABLE IF NOT EXISTS relations (
		id INTEGER PRIMARY KEY AUTOINCREMENT,
		src_type TEXT NOT NULL,
		src_key TEXT NOT NULL,
		rel TEXT NOT NULL,
		dst_type TEXT NOT NULL,
		dst_key TEXT NOT NULL,
		snapshot_id TEXT NOT NULL DEFAULT '',
		data_json TEXT NOT NULL DEFAULT '{}'
	)`,
	`CREATE INDEX IF NOT EXISTS idx_relations_src ON relations(src_type, src_key, rel)`,
	`CREATE INDEX IF NOT EXISTS idx_relations_dst ON relations(dst_type, dst_key, rel)`,
	`CREATE TABLE IF NOT EXISTS findings (
		id INTEGER PRIMARY KEY AUTOINCREMENT,
		rule_id TEXT NOT NULL,
		title TEXT NOT NULL,
		severity TEXT NOT NULL,
		confidence TEXT NOT NULL DEFAULT '',
		attack_technique TEXT NOT NULL DEFAULT '',
		snapshot_id TEXT NOT NULL DEFAULT '',
		details_json TEXT NOT NULL DEFAULT '{}',
		remediation TEXT NOT NULL DEFAULT '',
		created_at TEXT NOT NULL
	)`,
	`CREATE INDEX IF NOT EXISTS idx_findings_rule ON findings(rule_id)`,
	`CREATE TABLE IF NOT EXISTS finding_evidence (
		finding_id INTEGER NOT NULL REFERENCES findings(id) ON DELETE CASCADE,
		artifact_id TEXT NOT NULL,
		locator TEXT NOT NULL
	)`,
	`CREATE INDEX IF NOT EXISTS idx_finding_evidence_finding ON finding_evidence(finding_id)`,
	`CREATE TABLE IF NOT EXISTS actions (
		id INTEGER PRIMARY KEY AUTOINCREMENT,
		capability_id TEXT NOT NULL,
		mutation TEXT NOT NULL,
		targets_json TEXT NOT NULL DEFAULT '[]',
		params_json TEXT NOT NULL DEFAULT '{}',
		result TEXT NOT NULL DEFAULT '',
		authorization_ref TEXT NOT NULL DEFAULT '',
		started_at TEXT NOT NULL,
		ended_at TEXT NOT NULL DEFAULT ''
	)`,
	`CREATE TABLE IF NOT EXISTS timeline_events (
		id INTEGER PRIMARY KEY AUTOINCREMENT,
		ts TEXT NOT NULL,
		source TEXT NOT NULL DEFAULT '',
		entity_type TEXT NOT NULL DEFAULT '',
		entity_key TEXT NOT NULL DEFAULT '',
		summary TEXT NOT NULL,
		artifact_id TEXT NOT NULL DEFAULT '',
		locator TEXT NOT NULL DEFAULT ''
	)`,
	`CREATE INDEX IF NOT EXISTS idx_timeline_ts ON timeline_events(ts)`,
}

// schemaV2Statements adds finding subjects, relation idempotency and an
// ordering index. It is applied to both fresh and existing v1 databases.
var schemaV2Statements = []string{
	`CREATE TABLE IF NOT EXISTS finding_entities (
		finding_id INTEGER NOT NULL REFERENCES findings(id) ON DELETE CASCADE,
		entity_type TEXT NOT NULL,
		entity_key TEXT NOT NULL
	)`,
	`CREATE INDEX IF NOT EXISTS idx_finding_entities_finding ON finding_entities(finding_id)`,
	`DELETE FROM relations WHERE id NOT IN (
		SELECT MIN(id) FROM relations
		GROUP BY src_type, src_key, rel, dst_type, dst_key, snapshot_id
	)`,
	`CREATE UNIQUE INDEX IF NOT EXISTS idx_relations_unique
		ON relations(src_type, src_key, rel, dst_type, dst_key, snapshot_id)`,
}

// Store wraps the workspace SQLite database.
type Store struct {
	db   *sql.DB
	path string
}

// Counts holds row counts used by info and report commands.
type Counts struct {
	Entities       int `json:"entities" yaml:"entities"`
	Relations      int `json:"relations" yaml:"relations"`
	Snapshots      int `json:"snapshots" yaml:"snapshots"`
	Findings       int `json:"findings" yaml:"findings"`
	Actions        int `json:"actions" yaml:"actions"`
	TimelineEvents int `json:"timeline_events" yaml:"timeline_events"`
}

// OpenStore opens (creating if needed) the SQLite store at dbPath and applies
// schema migrations.
func OpenStore(dbPath string) (*Store, error) {
	db, err := sql.Open("sqlite", dbPath)
	if err != nil {
		return nil, fmt.Errorf("store: open: %w", err)
	}
	db.SetMaxOpenConns(1)
	if err := db.Ping(); err != nil {
		_ = db.Close()
		return nil, fmt.Errorf("store: ping: %w", err)
	}
	if _, err := db.Exec(`PRAGMA foreign_keys = ON; PRAGMA busy_timeout = 5000; PRAGMA journal_mode = WAL;`); err != nil {
		_ = db.Close()
		return nil, fmt.Errorf("store: pragmas: %w", err)
	}
	// Workspace databases can contain sensitive evidence. Tighten permissions
	// for both newly-created and pre-existing stores (best-effort on Windows).
	_ = os.Chmod(dbPath, 0o600)
	_ = os.Chmod(dbPath+"-wal", 0o600)
	_ = os.Chmod(dbPath+"-shm", 0o600)
	s := &Store{db: db, path: dbPath}
	if err := s.migrate(); err != nil {
		_ = db.Close()
		return nil, err
	}
	return s, nil
}

func (s *Store) migrate() error {
	if _, err := s.db.Exec(`CREATE TABLE IF NOT EXISTS schema_meta (key TEXT PRIMARY KEY, value TEXT NOT NULL)`); err != nil {
		return fmt.Errorf("store: create schema_meta: %w", err)
	}
	var versionText string
	err := s.db.QueryRow(`SELECT value FROM schema_meta WHERE key = 'schema_version'`).Scan(&versionText)
	if errors.Is(err, sql.ErrNoRows) {
		tx, err := s.db.Begin()
		if err != nil {
			return fmt.Errorf("store: begin migration: %w", err)
		}
		defer func() { _ = tx.Rollback() }()
		if err := applySchemaStatements(tx, schemaV1Statements); err != nil {
			return err
		}
		if err := applySchemaStatements(tx, schemaV2Statements); err != nil {
			return err
		}
		if _, err := tx.Exec(`INSERT INTO schema_meta(key, value) VALUES ('schema_version', ?)`, strconv.Itoa(StoreSchemaVersion)); err != nil {
			return fmt.Errorf("store: record schema version: %w", err)
		}
		if err := tx.Commit(); err != nil {
			return fmt.Errorf("store: commit migration: %w", err)
		}
		return nil
	}
	if err != nil {
		return fmt.Errorf("store: read schema version: %w", err)
	}
	v, err := strconv.Atoi(versionText)
	if err != nil {
		return fmt.Errorf("store: invalid schema version %q", versionText)
	}
	if v > StoreSchemaVersion {
		return fmt.Errorf("store: schema version %d is newer than supported version %d", v, StoreSchemaVersion)
	}
	for v < StoreSchemaVersion {
		var stmts []string
		switch v {
		case 1:
			stmts = schemaV2Statements
		default:
			return fmt.Errorf("store: no migration from schema version %d", v)
		}
		tx, err := s.db.Begin()
		if err != nil {
			return fmt.Errorf("store: begin migration %d: %w", v, err)
		}
		if err := applySchemaStatements(tx, stmts); err != nil {
			_ = tx.Rollback()
			return err
		}
		v++
		if _, err := tx.Exec(`UPDATE schema_meta SET value = ? WHERE key = 'schema_version'`, strconv.Itoa(v)); err != nil {
			_ = tx.Rollback()
			return fmt.Errorf("store: record schema version: %w", err)
		}
		if err := tx.Commit(); err != nil {
			return fmt.Errorf("store: commit migration %d: %w", v, err)
		}
	}
	return nil
}

func applySchemaStatements(tx *sql.Tx, stmts []string) error {
	for _, stmt := range stmts {
		if _, err := tx.Exec(stmt); err != nil {
			return fmt.Errorf("store: apply schema: %w", err)
		}
	}
	return nil
}

// Close closes the underlying database.
func (s *Store) Close() error {
	if s == nil || s.db == nil {
		return nil
	}
	return s.db.Close()
}

// DB exposes the underlying database handle for future CRUD packages.
func (s *Store) DB() *sql.DB { return s.db }

// Path returns the database file path.
func (s *Store) Path() string { return s.path }

// SchemaVersion returns the schema version stored in schema_meta.
func (s *Store) SchemaVersion() (int, error) {
	var versionText string
	if err := s.db.QueryRow(`SELECT value FROM schema_meta WHERE key = 'schema_version'`).Scan(&versionText); err != nil {
		return 0, fmt.Errorf("store: read schema version: %w", err)
	}
	v, err := strconv.Atoi(versionText)
	if err != nil {
		return 0, fmt.Errorf("store: invalid schema version %q", versionText)
	}
	return v, nil
}

// IntegrityCheck runs PRAGMA integrity_check and returns nil only when SQLite
// reports "ok".
func (s *Store) IntegrityCheck() error {
	rows, err := s.db.Query(`PRAGMA integrity_check`)
	if err != nil {
		return fmt.Errorf("store: integrity_check: %w", err)
	}
	defer rows.Close()
	var results []string
	for rows.Next() {
		var line string
		if err := rows.Scan(&line); err != nil {
			return fmt.Errorf("store: integrity_check scan: %w", err)
		}
		results = append(results, line)
	}
	if err := rows.Err(); err != nil {
		return fmt.Errorf("store: integrity_check rows: %w", err)
	}
	if len(results) == 0 || (len(results) == 1 && results[0] == "ok") {
		return nil
	}
	return fmt.Errorf("store: integrity_check failed: %v", results)
}

// Counts returns the row counts of the main tables.
func (s *Store) Counts() (Counts, error) {
	var c Counts
	tables := []struct {
		name string
		dst  *int
	}{
		{"entities", &c.Entities},
		{"relations", &c.Relations},
		{"snapshots", &c.Snapshots},
		{"findings", &c.Findings},
		{"actions", &c.Actions},
		{"timeline_events", &c.TimelineEvents},
	}
	for _, t := range tables {
		if err := s.db.QueryRow(`SELECT COUNT(*) FROM ` + t.name).Scan(t.dst); err != nil {
			return Counts{}, fmt.Errorf("store: count %s: %w", t.name, err)
		}
	}
	return c, nil
}
