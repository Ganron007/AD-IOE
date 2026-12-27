package workspace

import (
	"bufio"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"io"
	"os"
	"path"
	"path/filepath"
	"strings"
	"time"
)

// Artifact is one record in manifest.jsonl: an ingested evidence artifact.
type Artifact struct {
	ArtifactID   string            `json:"artifact_id"`
	Kind         string            `json:"kind"`
	Source       string            `json:"source,omitempty"`
	OriginalPath string            `json:"original_path,omitempty"`
	StoredPath   string            `json:"stored_path,omitempty"`
	SHA256       string            `json:"sha256"`
	Size         int64             `json:"size"`
	IngestedAt   time.Time         `json:"ingested_at"`
	CollectedBy  string            `json:"collected_by,omitempty"`
	Tool         string            `json:"tool,omitempty"`
	ToolVersion  string            `json:"tool_version,omitempty"`
	Meta         map[string]string `json:"meta,omitempty"`
}

// AppendArtifact validates a and appends it as one JSON line to
// manifest.jsonl. If ArtifactID is empty an ID is generated; if IngestedAt is
// zero the current UTC time is used. When StoredPath is set the file must
// exist inside the workspace and its SHA-256 and size must match the record.
func (w *Workspace) AppendArtifact(a *Artifact) error {
	if w == nil {
		return fmt.Errorf("workspace: nil")
	}
	if a == nil {
		return fmt.Errorf("manifest: artifact is required")
	}
	if strings.TrimSpace(a.Kind) == "" {
		return fmt.Errorf("manifest: artifact kind is required")
	}
	sha := strings.ToLower(strings.TrimSpace(a.SHA256))
	if !isHexSHA256(sha) {
		return fmt.Errorf("manifest: sha256 must be 64 hex characters")
	}
	if a.Size < 0 {
		return fmt.Errorf("manifest: size must not be negative")
	}
	if a.ArtifactID == "" {
		id, err := newUUID()
		if err != nil {
			return fmt.Errorf("manifest: generate artifact id: %w", err)
		}
		a.ArtifactID = id
	}
	if a.IngestedAt.IsZero() {
		a.IngestedAt = time.Now().UTC()
	}
	if a.StoredPath != "" {
		rel, err := normalizeRelPath(a.StoredPath)
		if err != nil {
			return fmt.Errorf("manifest: stored_path: %w", err)
		}
		a.StoredPath = rel
		abs := filepath.Join(w.path, filepath.FromSlash(rel))
		info, err := os.Stat(abs)
		if err != nil {
			return fmt.Errorf("manifest: stored_path %q: %w", rel, err)
		}
		if !info.Mode().IsRegular() {
			return fmt.Errorf("manifest: stored_path %q is not a regular file", rel)
		}
		if info.Size() != a.Size {
			return fmt.Errorf("manifest: stored_path %q size %d does not match declared size %d", rel, info.Size(), a.Size)
		}
		got, _, err := fileSHA256(abs)
		if err != nil {
			return fmt.Errorf("manifest: hash stored_path %q: %w", rel, err)
		}
		if got != sha {
			return fmt.Errorf("manifest: stored_path %q sha256 %s does not match declared %s", rel, got, sha)
		}
	}
	a.SHA256 = sha

	line, err := json.Marshal(a)
	if err != nil {
		return fmt.Errorf("manifest: encode artifact: %w", err)
	}
	line = append(line, '\n')

	w.mu.Lock()
	defer w.mu.Unlock()
	unlock, err := acquireWorkspaceLock(w.ManifestPath() + ".lock")
	if err != nil {
		return err
	}
	defer unlock()
	f, err := os.OpenFile(w.ManifestPath(), os.O_CREATE|os.O_WRONLY|os.O_APPEND, 0o600)
	if err != nil {
		return fmt.Errorf("manifest: open: %w", err)
	}
	_ = f.Chmod(0o600)
	if _, err := f.Write(line); err != nil {
		_ = f.Close()
		return fmt.Errorf("manifest: write: %w", err)
	}
	if err := f.Sync(); err != nil {
		_ = f.Close()
		return fmt.Errorf("manifest: sync: %w", err)
	}
	if err := f.Close(); err != nil {
		return fmt.Errorf("manifest: close: %w", err)
	}
	return nil
}

// ManifestEntries reads all records from manifest.jsonl.
func (w *Workspace) ManifestEntries() ([]Artifact, error) {
	if w == nil {
		return nil, fmt.Errorf("workspace: nil")
	}
	return readManifest(w.ManifestPath())
}

func readManifest(manifestPath string) ([]Artifact, error) {
	f, err := os.Open(manifestPath)
	if err != nil {
		return nil, fmt.Errorf("manifest: open: %w", err)
	}
	defer f.Close()

	var out []Artifact
	scanner := bufio.NewScanner(f)
	// Manifest lines can contain long paths/metadata; allow up to 4 MiB.
	scanner.Buffer(make([]byte, 0, 64*1024), 4*1024*1024)
	lineNo := 0
	for scanner.Scan() {
		lineNo++
		line := strings.TrimSpace(scanner.Text())
		if line == "" {
			continue
		}
		var a Artifact
		if err := json.Unmarshal([]byte(line), &a); err != nil {
			return nil, fmt.Errorf("manifest: line %d: %w", lineNo, err)
		}
		out = append(out, a)
	}
	if err := scanner.Err(); err != nil {
		return nil, fmt.Errorf("manifest: read: %w", err)
	}
	return out, nil
}

// fileSHA256 computes the hex SHA-256 and byte size of the file at p.
func fileSHA256(p string) (string, int64, error) {
	f, err := os.Open(p)
	if err != nil {
		return "", 0, err
	}
	defer f.Close()
	h := sha256.New()
	n, err := io.Copy(h, f)
	if err != nil {
		return "", 0, err
	}
	return hex.EncodeToString(h.Sum(nil)), n, nil
}

func isHexSHA256(s string) bool {
	if len(s) != 64 {
		return false
	}
	_, err := hex.DecodeString(s)
	return err == nil
}

// normalizeRelPath validates and normalizes a workspace-relative path. It
// rejects absolute paths, drive-letter paths and any path escaping the
// workspace root. The result uses forward slashes.
func normalizeRelPath(rel string) (string, error) {
	rel = strings.TrimSpace(rel)
	if rel == "" {
		return "", fmt.Errorf("path is empty")
	}
	rel = strings.ReplaceAll(rel, "\\", "/")
	if strings.HasPrefix(rel, "/") {
		return "", fmt.Errorf("path must be relative: %q", rel)
	}
	if len(rel) >= 2 && rel[1] == ':' {
		return "", fmt.Errorf("path must not contain a drive letter: %q", rel)
	}
	cleaned := path.Clean(rel)
	if cleaned == "." || cleaned == ".." || strings.HasPrefix(cleaned, "../") {
		return "", fmt.Errorf("path escapes the workspace: %q", rel)
	}
	return cleaned, nil
}
