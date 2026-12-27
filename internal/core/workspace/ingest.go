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

// IngestFile copies srcPath into the workspace raw/ directory (content-addressed
// prefix + original base name), then appends a manifest record. It returns the
// stored Artifact (with generated ID and StoredPath). The copies are 0600
// regular files; large files are streamed.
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
	sum, size, err := fileSHA256(srcPath)
	if err != nil {
		return Artifact{}, fmt.Errorf("ingest: hash source: %w", err)
	}
	base := filepath.Base(srcPath)
	if base == "." || base == string(filepath.Separator) || base == "" {
		base = "artifact.bin"
	}
	rel := "raw/" + sum[:16] + "-" + base
	dst := filepath.Join(w.Path(), filepath.FromSlash(rel))
	if err := os.MkdirAll(filepath.Dir(dst), 0o700); err != nil {
		return Artifact{}, fmt.Errorf("ingest: create raw dir: %w", err)
	}
	if existing, err := os.Stat(dst); err != nil || existing.Size() != size {
		if err := copyFile(srcPath, dst); err != nil {
			return Artifact{}, fmt.Errorf("ingest: copy artifact: %w", err)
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
		Size:         size,
		Meta:         meta,
	}
	if err := w.AppendArtifact(&artifact); err != nil {
		return Artifact{}, err
	}
	return artifact, nil
}

func copyFile(src, dst string) error {
	in, err := os.Open(src)
	if err != nil {
		return err
	}
	defer in.Close()
	out, err := os.OpenFile(dst, os.O_CREATE|os.O_WRONLY|os.O_TRUNC, 0o600)
	if err != nil {
		return err
	}
	if err := out.Chmod(0o600); err != nil {
		_ = out.Close()
		return err
	}
	if _, err := io.Copy(out, in); err != nil {
		_ = out.Close()
		return err
	}
	if err := out.Sync(); err != nil {
		_ = out.Close()
		return err
	}
	return out.Close()
}

// ComputeSHA256 returns the hex SHA-256 and size of a file.
func ComputeSHA256(path string) (string, int64, error) {
	return fileSHA256(path)
}

var _ = sha256.New
var _ = hex.EncodeToString
