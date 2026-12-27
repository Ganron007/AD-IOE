package workspace

import (
	"bufio"
	"database/sql"
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"
	"strconv"
	"strings"
)

// VerifyResult is the outcome of Workspace.Verify.
type VerifyResult struct {
	OK              bool     `json:"ok"`
	WorkspaceID     string   `json:"workspace_id,omitempty"`
	ManifestEntries int      `json:"manifest_entries"`
	AuditEntries    int      `json:"audit_entries"`
	Problems        []string `json:"problems,omitempty"`
}

// Verify checks the workspace metadata, required layout, manifest hashes, the
// audit hash chain and the SQLite store. Problems are collected in result;
// err is reserved for unexpected internal failures (currently always nil).
func (w *Workspace) Verify() (*VerifyResult, error) {
	if w == nil {
		return nil, fmt.Errorf("workspace: nil")
	}
	res := &VerifyResult{WorkspaceID: w.WorkspaceID}
	addProblem := func(format string, args ...any) {
		res.Problems = append(res.Problems, fmt.Sprintf(format, args...))
	}
	if err := w.Validate(); err != nil {
		addProblem("metadata: %v", err)
	}

	for _, p := range []struct {
		label string
		path  string
		isDir bool
	}{
		{"workspace directory", w.path, true},
		{"workspace.json", w.metaPath(), false},
		{"manifest.jsonl", w.ManifestPath(), false},
		{"audit.jsonl", w.AuditPath(), false},
		{"workspace.db", w.DBPath(), false},
		{"raw directory", w.RawDir(), true},
		{"reports directory", w.ReportsDir(), true},
		{"exports directory", w.ExportsDir(), true},
	} {
		info, err := os.Stat(p.path)
		if err != nil {
			if os.IsNotExist(err) {
				addProblem("missing %s", p.label)
			} else {
				addProblem("stat %s: %v", p.label, err)
			}
			continue
		}
		if p.isDir && !info.IsDir() {
			addProblem("%s is not a directory", p.label)
		}
		if !p.isDir && info.IsDir() {
			addProblem("%s is a directory, expected a file", p.label)
		}
	}

	manifestCount, manifestProblems := verifyManifestFile(w)
	res.ManifestEntries = manifestCount
	res.Problems = append(res.Problems, manifestProblems...)

	auditCount, auditProblems := verifyAuditFile(w)
	res.AuditEntries = auditCount
	res.Problems = append(res.Problems, auditProblems...)

	if dbInfo, err := os.Stat(w.DBPath()); err == nil && !dbInfo.IsDir() {
		res.Problems = append(res.Problems, verifyStoreFile(w.DBPath())...)
	}

	res.OK = len(res.Problems) == 0
	return res, nil
}

func verifyManifestFile(w *Workspace) (int, []string) {
	var problems []string
	f, err := os.Open(w.ManifestPath())
	if err != nil {
		if os.IsNotExist(err) {
			return 0, problems // already reported as missing
		}
		return 0, []string{fmt.Sprintf("manifest: open: %v", err)}
	}
	defer f.Close()

	seenIDs := map[string]bool{}
	count := 0
	scanner := bufio.NewScanner(f)
	scanner.Buffer(make([]byte, 0, 64*1024), 4*1024*1024)
	lineNo := 0
	for scanner.Scan() {
		lineNo++
		line := strings.TrimSpace(scanner.Text())
		if line == "" {
			continue
		}
		count++
		var a Artifact
		if err := json.Unmarshal([]byte(line), &a); err != nil {
			problems = append(problems, fmt.Sprintf("manifest: line %d: %v", lineNo, err))
			continue
		}
		prefix := fmt.Sprintf("manifest: line %d", lineNo)
		if strings.TrimSpace(a.ArtifactID) == "" {
			problems = append(problems, prefix+": artifact_id is empty")
		} else {
			if seenIDs[a.ArtifactID] {
				problems = append(problems, fmt.Sprintf("%s: duplicate artifact_id %q", prefix, a.ArtifactID))
			}
			seenIDs[a.ArtifactID] = true
		}
		if strings.TrimSpace(a.Kind) == "" {
			problems = append(problems, prefix+": kind is empty")
		}
		if !isHexSHA256(strings.ToLower(a.SHA256)) {
			problems = append(problems, fmt.Sprintf("%s: invalid sha256 %q", prefix, a.SHA256))
		}
		if a.Size < 0 {
			problems = append(problems, prefix+": negative size")
		}
		if a.StoredPath == "" {
			continue
		}
		rel, err := normalizeRelPath(a.StoredPath)
		if err != nil {
			problems = append(problems, fmt.Sprintf("%s: stored_path: %v", prefix, err))
			continue
		}
		abs := filepath.Join(w.path, filepath.FromSlash(rel))
		info, err := os.Stat(abs)
		if err != nil {
			problems = append(problems, fmt.Sprintf("%s: stored_path %q: %v", prefix, rel, err))
			continue
		}
		if !info.Mode().IsRegular() {
			problems = append(problems, fmt.Sprintf("%s: stored_path %q is not a regular file", prefix, rel))
			continue
		}
		if info.Size() != a.Size {
			problems = append(problems, fmt.Sprintf("%s: stored_path %q size %d does not match manifest size %d", prefix, rel, info.Size(), a.Size))
		}
		got, _, err := fileSHA256(abs)
		if err != nil {
			problems = append(problems, fmt.Sprintf("%s: hash stored_path %q: %v", prefix, rel, err))
			continue
		}
		if !strings.EqualFold(got, a.SHA256) {
			problems = append(problems, fmt.Sprintf("%s: stored_path %q sha256 mismatch: manifest %s, actual %s", prefix, rel, a.SHA256, got))
		}
	}
	if err := scanner.Err(); err != nil {
		problems = append(problems, fmt.Sprintf("manifest: read: %v", err))
	}
	return count, problems
}

func verifyAuditFile(w *Workspace) (int, []string) {
	var problems []string
	f, err := os.Open(w.AuditPath())
	if err != nil {
		if os.IsNotExist(err) {
			return 0, problems
		}
		return 0, []string{fmt.Sprintf("audit: open: %v", err)}
	}
	defer f.Close()

	expectedSeq := int64(1)
	expectedPrev := zeroHash
	count := 0
	scanner := bufio.NewScanner(f)
	scanner.Buffer(make([]byte, 0, 64*1024), 4*1024*1024)
	lineNo := 0
	for scanner.Scan() {
		lineNo++
		line := strings.TrimSpace(scanner.Text())
		if line == "" {
			continue
		}
		count++
		var rec AuditRecord
		if err := json.Unmarshal([]byte(line), &rec); err != nil {
			problems = append(problems, fmt.Sprintf("audit: line %d: %v", lineNo, err))
			expectedSeq++
			continue
		}
		if rec.Seq != expectedSeq {
			problems = append(problems, fmt.Sprintf("audit: line %d: seq %d, expected %d", lineNo, rec.Seq, expectedSeq))
		}
		if rec.PrevHash != expectedPrev {
			problems = append(problems, fmt.Sprintf("audit: line %d (seq %d): prev_hash mismatch", lineNo, rec.Seq))
		}
		computed, err := computeAuditHash(rec)
		if err != nil {
			problems = append(problems, fmt.Sprintf("audit: line %d (seq %d): compute hash: %v", lineNo, rec.Seq, err))
		} else if rec.Hash != computed {
			problems = append(problems, fmt.Sprintf("audit: line %d (seq %d): hash mismatch", lineNo, rec.Seq))
		}
		if rec.WorkspaceID != "" && w.WorkspaceID != "" && rec.WorkspaceID != w.WorkspaceID {
			problems = append(problems, fmt.Sprintf("audit: line %d (seq %d): workspace_id %q does not match %q", lineNo, rec.Seq, rec.WorkspaceID, w.WorkspaceID))
		}
		if rec.Hash == "" {
			expectedPrev = computed
		} else {
			expectedPrev = rec.Hash
		}
		expectedSeq = rec.Seq + 1
	}
	if err := scanner.Err(); err != nil {
		problems = append(problems, fmt.Sprintf("audit: read: %v", err))
	}
	return count, problems
}

func verifyStoreFile(dbPath string) []string {
	var problems []string
	db, err := sql.Open("sqlite", dbPath)
	if err != nil {
		return []string{fmt.Sprintf("store: open: %v", err)}
	}
	defer db.Close()

	rows, err := db.Query(`PRAGMA integrity_check`)
	if err != nil {
		problems = append(problems, fmt.Sprintf("store: integrity_check: %v", err))
	} else {
		var results []string
		for rows.Next() {
			var line string
			if err := rows.Scan(&line); err != nil {
				problems = append(problems, fmt.Sprintf("store: integrity_check scan: %v", err))
				break
			}
			results = append(results, line)
		}
		if err := rows.Err(); err != nil {
			problems = append(problems, fmt.Sprintf("store: integrity_check rows: %v", err))
		}
		_ = rows.Close()
		if len(results) > 0 && !(len(results) == 1 && results[0] == "ok") {
			problems = append(problems, fmt.Sprintf("store: integrity_check failed: %s", strings.Join(results, "; ")))
		}
	}

	var versionText string
	if err := db.QueryRow(`SELECT value FROM schema_meta WHERE key = 'schema_version'`).Scan(&versionText); err != nil {
		problems = append(problems, fmt.Sprintf("store: read schema_version: %v", err))
	} else if v, err := strconv.Atoi(versionText); err != nil {
		problems = append(problems, fmt.Sprintf("store: invalid schema_version %q", versionText))
	} else if v != StoreSchemaVersion {
		problems = append(problems, fmt.Sprintf("store: schema_version %d, expected %d", v, StoreSchemaVersion))
	}
	return problems
}
