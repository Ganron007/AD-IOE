package workspace

import (
	"crypto/sha256"
	"encoding/hex"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"strings"
)

// IngestFile streams srcPath once into a 0600 temporary file in raw/ while
// computing its SHA-256, then atomically renames it to a full-SHA-256
// content-addressed path and appends the manifest record. Existing content
// with the same full SHA-256 is reused instead of copied twice.
func (w *Workspace) IngestFile(srcPath, kind string, meta map[string]string) (Artifact, error) {
	if w == nil {
		return Artifact{}, fmt.Errorf("workspace: nil")
	}
	if strings.TrimSpace(srcPath) == "" {
		return Artifact{}, fmt.Errorf("ingest: source path is required")
	}
	if strings.TrimSpace(kind) == "" {
		return Artifact{}, fmt.Errorf("ingest: artifact kind is required")
	}
	info, err := os.Stat(srcPath)
	if err != nil {
		return Artifact{}, fmt.Errorf("ingest: stat source: %w", err)
	}
	if !info.Mode().IsRegular() {
		return Artifact{}, fmt.Errorf("ingest: source is not a regular file")
	}
	rawDir := filepath.Join(w.Path(), "raw")
	if err := os.MkdirAll(rawDir, 0o700); err != nil {
		return Artifact{}, fmt.Errorf("ingest: create raw dir: %w", err)
	}
	src, err := os.Open(srcPath)
	if err != nil {
		return Artifact{}, fmt.Errorf("ingest: open source: %w", err)
	}
	defer src.Close()

	tmp, err := os.CreateTemp(rawDir, ".ingest-*")
	if err != nil {
		return Artifact{}, fmt.Errorf("ingest: create temp artifact: %w", err)
	}
	tmpName := tmp.Name()
	cleanup := true
	defer func() {
		if cleanup {
			_ = os.Remove(tmpName)
		}
	}()
	if err := tmp.Chmod(0o600); err != nil {
		_ = tmp.Close()
		return Artifact{}, fmt.Errorf("ingest: secure temp artifact: %w", err)
	}
	h := sha256.New()
	written, err := io.Copy(tmp, io.TeeReader(src, h))
	if err != nil {
		_ = tmp.Close()
		return Artifact{}, fmt.Errorf("ingest: stream artifact: %w", err)
	}
	if err := tmp.Sync(); err != nil {
		_ = tmp.Close()
		return Artifact{}, fmt.Errorf("ingest: sync temp artifact: %w", err)
	}
	if err := tmp.Close(); err != nil {
		return Artifact{}, fmt.Errorf("ingest: close temp artifact: %w", err)
	}
	sum := hex.EncodeToString(h.Sum(nil))
	base := sanitizeArtifactBase(filepath.Base(srcPath))
	rel := "raw/" + sum + "-" + base
	dst := filepath.Join(rawDir, sum+"-"+base)
	reused := false
	if existing, statErr := os.Lstat(dst); statErr == nil && existing.Mode().IsRegular() && existing.Size() == written {
		if existingSum, _, hashErr := fileSHA256(dst); hashErr == nil && existingSum == sum {
			_ = os.Remove(tmpName)
			cleanup = false
			reused = true
		}
	}
	if !reused {
		if err := os.Rename(tmpName, dst); err != nil {
			// Windows does not replace an existing destination with Rename.
			if removeErr := os.Remove(dst); removeErr == nil {
				if renameErr := os.Rename(tmpName, dst); renameErr == nil {
					cleanup = false
				} else {
					return Artifact{}, fmt.Errorf("ingest: commit artifact: %w", renameErr)
				}
			} else {
				return Artifact{}, fmt.Errorf("ingest: commit artifact: %w", err)
			}
		} else {
			cleanup = false
		}
	}
	if err := os.Chmod(dst, 0o600); err != nil {
		return Artifact{}, fmt.Errorf("ingest: secure artifact permissions: %w", err)
	}
	artifact := Artifact{
		Kind:         kind,
		Source:       "offline",
		OriginalPath: srcPath,
		StoredPath:   rel,
		SHA256:       sum,
		Size:         written,
		Meta:         meta,
	}
	if err := w.AppendArtifact(&artifact); err != nil {
		return Artifact{}, err
	}
	return artifact, nil
}

func sanitizeArtifactBase(base string) string {
	base = strings.TrimSpace(base)
	if base == "" || base == "." || base == string(filepath.Separator) {
		return "artifact.bin"
	}
	base = strings.ReplaceAll(base, "/", "_")
	base = strings.ReplaceAll(base, "\\", "_")
	if len(base) > 96 {
		base = base[:96]
	}
	return base
}

// ComputeSHA256 returns the hex SHA-256 and size of a file.
func ComputeSHA256(path string) (string, int64, error) {
	return fileSHA256(path)
}
