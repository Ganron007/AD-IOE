// Package model holds the provider-independent domain types shared by every
// ADIOE tool: entities, relations, findings, evidence references, snapshots
// and timeline events. It must not import Manticore or any adapter.
package model

import (
	"fmt"
	"strings"
	"time"
)

// Severity is the impact level of a finding. Ordered from lowest to highest.
type Severity string

const (
	SeverityInfo     Severity = "info"
	SeverityLow      Severity = "low"
	SeverityMedium   Severity = "medium"
	SeverityHigh     Severity = "high"
	SeverityCritical Severity = "critical"
)

// Valid reports whether s is a known severity.
func (s Severity) Valid() bool {
	switch s {
	case SeverityInfo, SeverityLow, SeverityMedium, SeverityHigh, SeverityCritical:
		return true
	}
	return false
}

// Rank returns the numeric rank of the severity (info=0 .. critical=4), or -1
// for an unknown severity.
func (s Severity) Rank() int {
	switch s {
	case SeverityInfo:
		return 0
	case SeverityLow:
		return 1
	case SeverityMedium:
		return 2
	case SeverityHigh:
		return 3
	case SeverityCritical:
		return 4
	}
	return -1
}

// ParseSeverity parses a case-insensitive severity string.
func ParseSeverity(s string) (Severity, error) {
	v := Severity(strings.ToLower(strings.TrimSpace(s)))
	if !v.Valid() {
		return "", fmt.Errorf("unknown severity %q", s)
	}
	return v, nil
}

// Confidence expresses how certain a rule is about a finding.
type Confidence string

const (
	ConfidenceLow    Confidence = "low"
	ConfidenceMedium Confidence = "medium"
	ConfidenceHigh   Confidence = "high"
)

// Valid reports whether c is a known confidence or empty.
func (c Confidence) Valid() bool {
	switch c {
	case "", ConfidenceLow, ConfidenceMedium, ConfidenceHigh:
		return true
	}
	return false
}

// Mutation classifies what a capability does to its target.
type Mutation string

const (
	// MutationRead observes or reads; it does not modify the target.
	MutationRead Mutation = "read"
	// MutationWrite changes target state.
	MutationWrite Mutation = "write"
	// MutationDestructive deletes, clears or otherwise irreversibly changes state.
	MutationDestructive Mutation = "destructive"
)

// Valid reports whether m is a known mutation class.
func (m Mutation) Valid() bool {
	switch m {
	case MutationRead, MutationWrite, MutationDestructive:
		return true
	}
	return false
}

// IsMutating reports whether m modifies the target (write or destructive).
func (m Mutation) IsMutating() bool {
	return m == MutationWrite || m == MutationDestructive
}

// EvidenceRef points into a manifested artifact so a finding can be traced back
// to the exact evidence it was derived from.
type EvidenceRef struct {
	ArtifactID string `json:"artifact_id" yaml:"artifact_id"`
	Locator    string `json:"locator" yaml:"locator"`
}

// Validate checks that the reference is usable.
func (e EvidenceRef) Validate() error {
	if strings.TrimSpace(e.ArtifactID) == "" {
		return fmt.Errorf("evidence ref: artifact_id is required")
	}
	if strings.TrimSpace(e.Locator) == "" {
		return fmt.Errorf("evidence ref: locator is required")
	}
	return nil
}

// Entity is a normalized piece of environment knowledge (account, computer,
// group, key credential, registry value, ...).
type Entity struct {
	Type         string         `json:"type"`
	Key          string         `json:"key"`
	Name         string         `json:"name,omitempty"`
	SnapshotID   string         `json:"snapshot_id,omitempty"`
	Data         map[string]any `json:"data,omitempty"`
	EvidenceRefs []EvidenceRef  `json:"evidence_refs,omitempty"`
	FirstSeen    time.Time      `json:"first_seen,omitempty"`
	LastSeen     time.Time      `json:"last_seen,omitempty"`
}

// Validate checks the minimum required fields of an entity.
func (e Entity) Validate() error {
	if strings.TrimSpace(e.Type) == "" {
		return fmt.Errorf("entity: type is required")
	}
	if strings.TrimSpace(e.Key) == "" {
		return fmt.Errorf("entity: key is required")
	}
	for _, ref := range e.EvidenceRefs {
		if err := ref.Validate(); err != nil {
			return err
		}
	}
	return nil
}

// EntityRef identifies an entity without carrying its payload.
type EntityRef struct {
	Type string `json:"type" yaml:"type"`
	Key  string `json:"key" yaml:"key"`
}

// Relation is a directed edge between two entities.
type Relation struct {
	SrcType    string         `json:"src_type"`
	SrcKey     string         `json:"src_key"`
	Rel        string         `json:"rel"`
	DstType    string         `json:"dst_type"`
	DstKey     string         `json:"dst_key"`
	SnapshotID string         `json:"snapshot_id,omitempty"`
	Data       map[string]any `json:"data,omitempty"`
}

// Validate checks that all relation endpoints and the relation name are set.
func (r Relation) Validate() error {
	switch {
	case strings.TrimSpace(r.SrcType) == "" || strings.TrimSpace(r.SrcKey) == "":
		return fmt.Errorf("relation: source entity is required")
	case strings.TrimSpace(r.Rel) == "":
		return fmt.Errorf("relation: relation name is required")
	case strings.TrimSpace(r.DstType) == "" || strings.TrimSpace(r.DstKey) == "":
		return fmt.Errorf("relation: destination entity is required")
	}
	return nil
}

// SecretRef is a placeholder for secret material. Raw secrets never live in
// findings, reports, manifests or audit logs.
type SecretRef struct {
	Label    string `json:"label"`
	VaultKey string `json:"vault_key,omitempty"`
	Hint     string `json:"hint,omitempty"`
}

// Finding is the output of a rule.
type Finding struct {
	RuleID          string         `json:"rule_id" yaml:"rule_id"`
	Title           string         `json:"title" yaml:"title"`
	Severity        Severity       `json:"severity" yaml:"severity"`
	Confidence      Confidence     `json:"confidence,omitempty" yaml:"confidence,omitempty"`
	AttackTechnique string         `json:"attack_technique,omitempty" yaml:"attack_technique,omitempty"`
	Entities        []EntityRef    `json:"entities,omitempty" yaml:"entities,omitempty"`
	EvidenceRefs    []EvidenceRef  `json:"evidence_refs" yaml:"evidence_refs"`
	Details         map[string]any `json:"details,omitempty" yaml:"details,omitempty"`
	Remediation     string         `json:"remediation,omitempty" yaml:"remediation,omitempty"`
	SnapshotID      string         `json:"snapshot_id,omitempty" yaml:"snapshot_id,omitempty"`
	CreatedAt       time.Time      `json:"created_at,omitempty" yaml:"created_at,omitempty"`
}

// Validate enforces the finding invariants: identity, valid severity/confidence
// and at least one well-formed evidence reference. A finding without evidence
// is invalid.
func (f Finding) Validate() error {
	if strings.TrimSpace(f.RuleID) == "" {
		return fmt.Errorf("finding: rule_id is required")
	}
	if strings.TrimSpace(f.Title) == "" {
		return fmt.Errorf("finding: title is required")
	}
	if !f.Severity.Valid() {
		return fmt.Errorf("finding: invalid severity %q", f.Severity)
	}
	if !f.Confidence.Valid() {
		return fmt.Errorf("finding: invalid confidence %q", f.Confidence)
	}
	if len(f.EvidenceRefs) == 0 {
		return fmt.Errorf("finding %s: at least one evidence reference is required", f.RuleID)
	}
	for _, ref := range f.EvidenceRefs {
		if err := ref.Validate(); err != nil {
			return fmt.Errorf("finding %s: %w", f.RuleID, err)
		}
	}
	return nil
}

// Snapshot records one collection run that produced entities.
type Snapshot struct {
	ID      string            `json:"id"`
	Kind    string            `json:"kind"`
	TakenAt time.Time         `json:"taken_at"`
	Meta    map[string]string `json:"meta,omitempty"`
}

// TimelineEvent is one normalized event on the workspace timeline.
type TimelineEvent struct {
	Timestamp  time.Time    `json:"ts"`
	Source     string       `json:"source,omitempty"`
	EntityType string       `json:"entity_type,omitempty"`
	EntityKey  string       `json:"entity_key,omitempty"`
	Summary    string       `json:"summary"`
	Evidence   *EvidenceRef `json:"evidence_ref,omitempty"`
}
