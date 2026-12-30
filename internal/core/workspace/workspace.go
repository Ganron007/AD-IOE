// Package workspace implements the ADIOE workspace container: workspace
// metadata, the evidence manifest, the hash-chained audit log and the SQLite
// store. It is part of the provider-independent core and must not import
// Manticore or any adapter.
package workspace

import (
	"crypto/rand"
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"time"
)

const (
	// SchemaVersion is the current workspace.json schema version.
	SchemaVersion = 1
	// DirSuffix is the conventional suffix for a workspace directory.
	DirSuffix = ".adioe"

	workspaceFileName = "workspace.json"
	manifestFileName  = "manifest.jsonl"
	auditFileName     = "audit.jsonl"
	dbFileName        = "workspace.db"
)

// Kind distinguishes investigation workspaces from authorized engagement
// workspaces.
type Kind string

const (
	// KindCase is an investigation/evidence workspace (read-only profile).
	KindCase Kind = "case"
	// KindEngagement is an authorized operator workspace.
	KindEngagement Kind = "engagement"
)

// Valid reports whether k is a known workspace kind.
func (k Kind) Valid() bool { return k == KindCase || k == KindEngagement }

// Scope is the engagement or investigation scope stored in workspace.json.
type Scope struct {
	Domains      []string `json:"domains,omitempty" yaml:"domains,omitempty"`
	Hosts        []string `json:"hosts,omitempty" yaml:"hosts,omitempty"`
	ExcludeHosts []string `json:"exclude_hosts,omitempty" yaml:"exclude_hosts,omitempty"`
	Ports        []string `json:"ports,omitempty" yaml:"ports,omitempty"`
}

// IsEmpty reports whether the scope contains no allowed domains or hosts.
// Exclusions alone do not make a usable scope.
func (s Scope) IsEmpty() bool { return len(s.Domains) == 0 && len(s.Hosts) == 0 }

// Authorization records the authorization of an engagement workspace.
type Authorization struct {
	AuthorizedBy string     `json:"authorized_by"`
	Reference    string     `json:"reference,omitempty"`
	ValidFrom    *time.Time `json:"valid_from,omitempty"`
	ValidUntil   *time.Time `json:"valid_until,omitempty"`
}

// Validate enforces the engagement authorization fields: an authorizing
// identity, a traceable reference, and an explicit bounded validity window.
func (a *Authorization) Validate() error {
	if a == nil {
		return fmt.Errorf("authorization is required for engagement workspaces")
	}
	if strings.TrimSpace(a.AuthorizedBy) == "" {
		return fmt.Errorf("authorization.authorized_by is required")
	}
	if strings.TrimSpace(a.Reference) == "" {
		return fmt.Errorf("authorization.reference is required")
	}
	if a.ValidFrom == nil {
		return fmt.Errorf("authorization.valid_from is required")
	}
	if a.ValidUntil == nil {
		return fmt.Errorf("authorization.valid_until is required")
	}
	if !a.ValidUntil.After(*a.ValidFrom) {
		return fmt.Errorf("authorization.valid_until must be after valid_from")
	}
	return nil
}

// Workspace is the typed content of workspace.json plus the on-disk location.
type Workspace struct {
	SchemaVersion int               `json:"schema_version"`
	WorkspaceID   string            `json:"workspace_id"`
	Name          string            `json:"name"`
	Kind          Kind              `json:"kind"`
	Profile       string            `json:"profile"`
	CreatedAt     time.Time         `json:"created_at"`
	CreatedBy     string            `json:"created_by,omitempty"`
	ToolVersion   string            `json:"tool_version,omitempty"`
	Scope         Scope             `json:"scope"`
	Authorization *Authorization    `json:"authorization,omitempty"`
	Labels        map[string]string `json:"labels,omitempty"`

	path string
	mu   sync.Mutex
}

// InitOptions configures Init.
type InitOptions struct {
	Name          string
	Kind          Kind
	Profile       string
	CreatedBy     string
	ToolVersion   string
	Scope         Scope
	Authorization *Authorization
	Labels        map[string]string
	// Now overrides the creation timestamp in tests; zero means time.Now().UTC().
	Now time.Time
}

// Init creates a new workspace directory in dir. The directory may not exist
// yet, or it may exist only if empty. It creates the directory layout, writes
// workspace.json, creates empty manifest/audit files and initializes the
// SQLite store.
func Init(dir string, opts InitOptions) (*Workspace, error) {
	if strings.TrimSpace(dir) == "" {
		return nil, fmt.Errorf("workspace: directory path is required")
	}
	if opts.Kind == "" {
		opts.Kind = KindCase
	}
	if strings.TrimSpace(opts.Profile) == "" {
		opts.Profile = "investigate"
	}
	now := opts.Now
	if now.IsZero() {
		now = time.Now().UTC()
	} else {
		now = now.UTC()
	}
	name := strings.TrimSpace(opts.Name)
	if name == "" {
		name = strings.TrimSuffix(filepath.Base(filepath.Clean(dir)), DirSuffix)
	}
	if name == "" {
		name = "workspace"
	}
	id, err := newUUID()
	if err != nil {
		return nil, fmt.Errorf("workspace: generate id: %w", err)
	}
	w := &Workspace{
		SchemaVersion: SchemaVersion,
		WorkspaceID:   id,
		Name:          name,
		Kind:          opts.Kind,
		Profile:       strings.TrimSpace(opts.Profile),
		CreatedAt:     now,
		CreatedBy:     opts.CreatedBy,
		ToolVersion:   opts.ToolVersion,
		Scope:         cloneScope(opts.Scope),
		Authorization: cloneAuthorization(opts.Authorization),
		Labels:        cloneLabels(opts.Labels),
		path:          filepath.Clean(dir),
	}
	if err := w.Validate(); err != nil {
		return nil, err
	}

	if info, statErr := os.Stat(dir); statErr == nil {
		if !info.IsDir() {
			return nil, fmt.Errorf("workspace: %q exists and is not a directory", dir)
		}
		entries, err := os.ReadDir(dir)
		if err != nil {
			return nil, fmt.Errorf("workspace: read directory: %w", err)
		}
		if len(entries) > 0 {
			return nil, fmt.Errorf("workspace: directory %q is not empty", dir)
		}
	} else if os.IsNotExist(statErr) {
		if err := os.MkdirAll(dir, 0o700); err != nil {
			return nil, fmt.Errorf("workspace: create directory: %w", err)
		}
	} else {
		return nil, fmt.Errorf("workspace: stat directory: %w", statErr)
	}
	if err := os.Chmod(dir, 0o700); err != nil {
		return nil, fmt.Errorf("workspace: secure directory permissions: %w", err)
	}

	for _, sub := range []string{"raw", "reports", "exports"} {
		if err := os.MkdirAll(filepath.Join(dir, sub), 0o700); err != nil {
			return nil, fmt.Errorf("workspace: create %s directory: %w", sub, err)
		}
	}

	meta, err := json.MarshalIndent(w, "", "  ")
	if err != nil {
		return nil, fmt.Errorf("workspace: encode metadata: %w", err)
	}
	meta = append(meta, '\n')
	if err := os.WriteFile(w.metaPath(), meta, 0o600); err != nil {
		return nil, fmt.Errorf("workspace: write metadata: %w", err)
	}
	for _, name := range []string{manifestFileName, auditFileName} {
		f, err := os.OpenFile(filepath.Join(dir, name), os.O_CREATE|os.O_WRONLY, 0o600)
		if err != nil {
			return nil, fmt.Errorf("workspace: create %s: %w", name, err)
		}
		if err := f.Close(); err != nil {
			return nil, fmt.Errorf("workspace: close %s: %w", name, err)
		}
	}
	store, err := OpenStore(w.DBPath())
	if err != nil {
		return nil, fmt.Errorf("workspace: initialize store: %w", err)
	}
	if err := store.Close(); err != nil {
		return nil, fmt.Errorf("workspace: close store: %w", err)
	}
	return w, nil
}

// Open loads an existing workspace from dir.
func Open(dir string) (*Workspace, error) {
	if strings.TrimSpace(dir) == "" {
		return nil, fmt.Errorf("workspace: directory path is required")
	}
	info, err := os.Stat(dir)
	if err != nil {
		return nil, fmt.Errorf("workspace: %w", err)
	}
	if !info.IsDir() {
		return nil, fmt.Errorf("workspace: %q is not a directory", dir)
	}
	data, err := os.ReadFile(filepath.Join(dir, workspaceFileName))
	if err != nil {
		return nil, fmt.Errorf("workspace: read metadata: %w", err)
	}
	var w Workspace
	if err := json.Unmarshal(data, &w); err != nil {
		return nil, fmt.Errorf("workspace: decode metadata: %w", err)
	}
	w.path = filepath.Clean(dir)
	if err := w.Validate(); err != nil {
		return nil, err
	}
	return &w, nil
}

// Validate checks the invariants of the workspace metadata.
func (w *Workspace) Validate() error {
	if w == nil {
		return fmt.Errorf("workspace: nil")
	}
	if w.SchemaVersion != SchemaVersion {
		return fmt.Errorf("workspace: unsupported schema version %d (supported: %d)", w.SchemaVersion, SchemaVersion)
	}
	if strings.TrimSpace(w.WorkspaceID) == "" {
		return fmt.Errorf("workspace: workspace_id is required")
	}
	if strings.TrimSpace(w.Name) == "" {
		return fmt.Errorf("workspace: name is required")
	}
	if !w.Kind.Valid() {
		return fmt.Errorf("workspace: invalid kind %q", w.Kind)
	}
	if strings.TrimSpace(w.Profile) == "" {
		return fmt.Errorf("workspace: profile is required")
	}
	if err := validateScopeEntries(w.Scope); err != nil {
		return err
	}
	if w.Kind == KindEngagement {
		if err := w.Authorization.Validate(); err != nil {
			return fmt.Errorf("workspace: engagement %w", err)
		}
		if w.Scope.IsEmpty() {
			return fmt.Errorf("workspace: engagement scope requires at least one domain or host")
		}
	}
	for k := range w.Labels {
		if strings.TrimSpace(k) == "" {
			return fmt.Errorf("workspace: label keys must not be empty")
		}
	}
	return nil
}

// Path returns the workspace directory.
func (w *Workspace) Path() string { return w.path }

// ManifestPath returns the path to manifest.jsonl.
func (w *Workspace) ManifestPath() string { return filepath.Join(w.path, manifestFileName) }

// AuditPath returns the path to audit.jsonl.
func (w *Workspace) AuditPath() string { return filepath.Join(w.path, auditFileName) }

// DBPath returns the path to workspace.db.
func (w *Workspace) DBPath() string { return filepath.Join(w.path, dbFileName) }

// RawDir returns the path to the raw artifact directory.
func (w *Workspace) RawDir() string { return filepath.Join(w.path, "raw") }

// ReportsDir returns the path to the reports directory.
func (w *Workspace) ReportsDir() string { return filepath.Join(w.path, "reports") }

// ExportsDir returns the path to the exports directory.
func (w *Workspace) ExportsDir() string { return filepath.Join(w.path, "exports") }

func (w *Workspace) metaPath() string { return filepath.Join(w.path, workspaceFileName) }

func validateScopeEntries(s Scope) error {
	check := func(field string, values []string) error {
		for i, v := range values {
			if strings.TrimSpace(v) == "" {
				return fmt.Errorf("workspace: scope.%s[%d] is empty", field, i)
			}
			if strings.ContainsAny(v, " \t\r\n") {
				return fmt.Errorf("workspace: scope.%s[%d] contains whitespace", field, i)
			}
		}
		return nil
	}
	if err := check("domains", s.Domains); err != nil {
		return err
	}
	if err := check("hosts", s.Hosts); err != nil {
		return err
	}
	if err := check("exclude_hosts", s.ExcludeHosts); err != nil {
		return err
	}
	return check("ports", s.Ports)
}

func cloneScope(s Scope) Scope {
	return Scope{
		Domains:      append([]string(nil), s.Domains...),
		Hosts:        append([]string(nil), s.Hosts...),
		ExcludeHosts: append([]string(nil), s.ExcludeHosts...),
		Ports:        append([]string(nil), s.Ports...),
	}
}

func cloneAuthorization(a *Authorization) *Authorization {
	if a == nil {
		return nil
	}
	out := *a
	if a.ValidFrom != nil {
		v := *a.ValidFrom
		out.ValidFrom = &v
	}
	if a.ValidUntil != nil {
		v := *a.ValidUntil
		out.ValidUntil = &v
	}
	return &out
}

func cloneLabels(in map[string]string) map[string]string {
	if len(in) == 0 {
		return nil
	}
	out := make(map[string]string, len(in))
	for k, v := range in {
		out[k] = v
	}
	return out
}

func newUUID() (string, error) {
	var b [16]byte
	if _, err := rand.Read(b[:]); err != nil {
		return "", err
	}
	b[6] = (b[6] & 0x0f) | 0x40
	b[8] = (b[8] & 0x3f) | 0x80
	return fmt.Sprintf("%x-%x-%x-%x-%x", b[0:4], b[4:6], b[6:8], b[8:10], b[10:16]), nil
}
