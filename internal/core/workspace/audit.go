package workspace

import (
	"bufio"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"os"
	"strings"
	"time"

	"github.com/Ganron007/AD-IOE/internal/core/model"
)

// zeroHash is the prev_hash of the first audit record.
const zeroHash = "0000000000000000000000000000000000000000000000000000000000000000"

// AuditRecord is one entry in the hash-chained audit.jsonl.
type AuditRecord struct {
	Seq              int64     `json:"seq"`
	Timestamp        time.Time `json:"ts"`
	Actor            string    `json:"actor,omitempty"`
	WorkspaceID      string    `json:"workspace_id"`
	CapabilityID     string    `json:"capability_id"`
	Profile          string    `json:"profile,omitempty"`
	Mutation         string    `json:"mutation,omitempty"`
	Targets          []string  `json:"targets,omitempty"`
	ArgsRedacted     []string  `json:"args_redacted,omitempty"`
	AuthorizationRef string    `json:"authorization_ref,omitempty"`
	Result           string    `json:"result,omitempty"`
	DurationMS       int64     `json:"duration_ms,omitempty"`
	Artifacts        []string  `json:"artifacts,omitempty"`
	PrevHash         string    `json:"prev_hash"`
	Hash             string    `json:"hash"`
}

// auditHashInput is the hashed content of an AuditRecord: every field except
// Hash, in the same order and with the same JSON tags.
type auditHashInput struct {
	Seq              int64     `json:"seq"`
	Timestamp        time.Time `json:"ts"`
	Actor            string    `json:"actor,omitempty"`
	WorkspaceID      string    `json:"workspace_id"`
	CapabilityID     string    `json:"capability_id"`
	Profile          string    `json:"profile,omitempty"`
	Mutation         string    `json:"mutation,omitempty"`
	Targets          []string  `json:"targets,omitempty"`
	ArgsRedacted     []string  `json:"args_redacted,omitempty"`
	AuthorizationRef string    `json:"authorization_ref,omitempty"`
	Result           string    `json:"result,omitempty"`
	DurationMS       int64     `json:"duration_ms,omitempty"`
	Artifacts        []string  `json:"artifacts,omitempty"`
	PrevHash         string    `json:"prev_hash"`
}

func (r AuditRecord) hashInput() auditHashInput {
	return auditHashInput{
		Seq:              r.Seq,
		Timestamp:        r.Timestamp,
		Actor:            r.Actor,
		WorkspaceID:      r.WorkspaceID,
		CapabilityID:     r.CapabilityID,
		Profile:          r.Profile,
		Mutation:         r.Mutation,
		Targets:          r.Targets,
		ArgsRedacted:     r.ArgsRedacted,
		AuthorizationRef: r.AuthorizationRef,
		Result:           r.Result,
		DurationMS:       r.DurationMS,
		Artifacts:        r.Artifacts,
		PrevHash:         r.PrevHash,
	}
}

// computeAuditHash returns the hex SHA-256 of the canonical (Go-marshaled)
// record without its Hash field.
func computeAuditHash(r AuditRecord) (string, error) {
	b, err := json.Marshal(r.hashInput())
	if err != nil {
		return "", err
	}
	sum := sha256.Sum256(b)
	return hex.EncodeToString(sum[:]), nil
}

// AppendAudit fills Seq, PrevHash, WorkspaceID (if empty), Timestamp (if zero)
// and Hash, then appends the record to audit.jsonl.
func (w *Workspace) AppendAudit(rec AuditRecord) (AuditRecord, error) {
	if w == nil {
		return AuditRecord{}, fmt.Errorf("workspace: nil")
	}
	if strings.TrimSpace(rec.CapabilityID) == "" {
		return AuditRecord{}, fmt.Errorf("audit: capability_id is required")
	}
	if rec.Mutation != "" && !model.Mutation(rec.Mutation).Valid() {
		return AuditRecord{}, fmt.Errorf("audit: invalid mutation %q", rec.Mutation)
	}
	if rec.WorkspaceID == "" {
		rec.WorkspaceID = w.WorkspaceID
	}
	if rec.WorkspaceID != w.WorkspaceID {
		return AuditRecord{}, fmt.Errorf("audit: workspace_id %q does not match workspace %q", rec.WorkspaceID, w.WorkspaceID)
	}

	w.mu.Lock()
	defer w.mu.Unlock()

	unlock, err := acquireWorkspaceLock(w.AuditPath() + ".lock")
	if err != nil {
		return AuditRecord{}, err
	}
	defer unlock()

	existing, err := readAudit(w.AuditPath())
	if err != nil {
		return AuditRecord{}, err
	}
	if err := validateAuditChain(existing); err != nil {
		return AuditRecord{}, err
	}
	if len(existing) == 0 {
		rec.Seq = 1
		rec.PrevHash = zeroHash
	} else {
		last := existing[len(existing)-1]
		if last.Hash == "" {
			return AuditRecord{}, fmt.Errorf("audit: last record (seq %d) has no hash", last.Seq)
		}
		rec.Seq = last.Seq + 1
		rec.PrevHash = last.Hash
	}
	if rec.Timestamp.IsZero() {
		rec.Timestamp = time.Now().UTC()
	}
	rec.Hash = ""
	hash, err := computeAuditHash(rec)
	if err != nil {
		return AuditRecord{}, fmt.Errorf("audit: compute hash: %w", err)
	}
	rec.Hash = hash

	line, err := json.Marshal(rec)
	if err != nil {
		return AuditRecord{}, fmt.Errorf("audit: encode record: %w", err)
	}
	line = append(line, '\n')

	f, err := os.OpenFile(w.AuditPath(), os.O_CREATE|os.O_WRONLY|os.O_APPEND, 0o600)
	if err != nil {
		return AuditRecord{}, fmt.Errorf("audit: open: %w", err)
	}
	_ = f.Chmod(0o600)
	if _, err := f.Write(line); err != nil {
		_ = f.Close()
		return AuditRecord{}, fmt.Errorf("audit: write: %w", err)
	}
	if err := f.Sync(); err != nil {
		_ = f.Close()
		return AuditRecord{}, fmt.Errorf("audit: sync: %w", err)
	}
	if err := f.Close(); err != nil {
		return AuditRecord{}, fmt.Errorf("audit: close: %w", err)
	}
	return rec, nil
}

// AuditEntries reads all records from audit.jsonl.
func (w *Workspace) AuditEntries() ([]AuditRecord, error) {
	if w == nil {
		return nil, fmt.Errorf("workspace: nil")
	}
	return readAudit(w.AuditPath())
}

func readAudit(auditPath string) ([]AuditRecord, error) {
	f, err := os.Open(auditPath)
	if err != nil {
		return nil, fmt.Errorf("audit: open: %w", err)
	}
	defer f.Close()

	var out []AuditRecord
	scanner := bufio.NewScanner(f)
	scanner.Buffer(make([]byte, 0, 64*1024), 4*1024*1024)
	lineNo := 0
	for scanner.Scan() {
		lineNo++
		line := strings.TrimSpace(scanner.Text())
		if line == "" {
			continue
		}
		var rec AuditRecord
		if err := json.Unmarshal([]byte(line), &rec); err != nil {
			return nil, fmt.Errorf("audit: line %d: %w", lineNo, err)
		}
		out = append(out, rec)
	}
	if err := scanner.Err(); err != nil {
		return nil, fmt.Errorf("audit: read: %w", err)
	}
	return out, nil
}

func validateAuditChain(records []AuditRecord) error {
	prev := zeroHash
	for i, rec := range records {
		if rec.Seq != int64(i+1) {
			return fmt.Errorf("audit: sequence mismatch at record %d (got %d)", i+1, rec.Seq)
		}
		if rec.PrevHash != prev {
			return fmt.Errorf("audit: prev_hash mismatch at record %d", rec.Seq)
		}
		expected, err := computeAuditHash(rec)
		if err != nil {
			return fmt.Errorf("audit: compute hash at record %d: %w", rec.Seq, err)
		}
		if rec.Hash != expected {
			return fmt.Errorf("audit: hash mismatch at record %d", rec.Seq)
		}
		prev = rec.Hash
	}
	return nil
}

// acquireWorkspaceLock provides a small cross-process critical section for the
// read-last/append operation. The lock is a directory because mkdir is atomic
// on every supported platform. Stale locks are recoverable after a crash.
func acquireWorkspaceLock(path string) (func(), error) {
	deadline := time.Now().Add(10 * time.Second)
	for {
		if err := os.Mkdir(path, 0o700); err == nil {
			return func() { _ = os.Remove(path) }, nil
		} else if !os.IsExist(err) {
			return nil, fmt.Errorf("audit: acquire lock: %w", err)
		}
		if info, err := os.Stat(path); err == nil && time.Since(info.ModTime()) > 30*time.Second {
			_ = os.RemoveAll(path)
			continue
		}
		if time.Now().After(deadline) {
			return nil, fmt.Errorf("audit: lock acquisition timed out")
		}
		time.Sleep(10 * time.Millisecond)
	}
}
