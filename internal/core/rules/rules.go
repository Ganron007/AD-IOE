package rules

import (
	"fmt"
	"sort"
	"strings"
	"time"

	"github.com/Ganron007/AD-IOE/internal/core/model"
)

// Context is the input to rule evaluation: normalized entities collected from
// one or more sources, plus the evaluation clock.
type Context struct {
	Entities []model.Entity
	Now      time.Time
}

// Hit is one rule match produced by a rule check function. An optional
// Severity overrides the rule's default severity for gated or contextual hits.
type Hit struct {
	Subject  model.Entity
	Details  map[string]any
	Severity model.Severity
}

// RuleSpec describes a rule and its check function.
type RuleSpec struct {
	ID              string
	Title           string
	Description     string
	AttackTechnique string
	Remediation     string
	Severity        model.Severity
	Confidence      model.Confidence
	Check           func(Context) []Hit
}

// Rule is an executable rule with stable metadata.
type Rule struct {
	spec RuleSpec
}

// NewRule builds a Rule from a RuleSpec.
func NewRule(spec RuleSpec) Rule {
	if spec.Confidence == "" {
		spec.Confidence = model.ConfidenceHigh
	}
	return Rule{spec: spec}
}

// ID returns the stable rule identifier.
func (r Rule) ID() string { return r.spec.ID }

// Title returns the rule title.
func (r Rule) Title() string { return r.spec.Title }

// Severity returns the rule severity.
func (r Rule) Severity() model.Severity { return r.spec.Severity }

// AttackTechnique returns the mapped ATT&CK technique, if any.
func (r Rule) AttackTechnique() string { return r.spec.AttackTechnique }

// Description returns the rule description.
func (r Rule) Description() string { return r.spec.Description }

// Evaluate runs the rule and returns validated findings. A hit whose subject
// has no evidence references is not emitted (a finding without evidence is
// invalid).
func (r Rule) Evaluate(ctx Context) []model.Finding {
	if r.spec.Check == nil {
		return nil
	}
	now := ctx.Now
	if now.IsZero() {
		now = time.Now().UTC()
	}
	hits := r.spec.Check(ctx)
	findings := make([]model.Finding, 0, len(hits))
	for _, h := range hits {
		if h.Subject.Type == "" || h.Subject.Key == "" || len(h.Subject.EvidenceRefs) == 0 {
			continue
		}
		severity := r.spec.Severity
		if h.Severity != "" && h.Severity.Valid() {
			severity = h.Severity
		}
		f := model.Finding{
			RuleID:          r.spec.ID,
			Title:           r.spec.Title,
			Severity:        severity,
			Confidence:      r.spec.Confidence,
			AttackTechnique: r.spec.AttackTechnique,
			Entities:        []model.EntityRef{{Type: h.Subject.Type, Key: h.Subject.Key}},
			EvidenceRefs:    append([]model.EvidenceRef(nil), h.Subject.EvidenceRefs...),
			Details:         h.Details,
			Remediation:     r.spec.Remediation,
			CreatedAt:       now,
		}
		if err := f.Validate(); err != nil {
			continue
		}
		findings = append(findings, f)
	}
	return findings
}

// Registry holds a set of rules.
type Registry struct {
	rules []Rule
}

// NewRegistry builds a registry from the given rules.
func NewRegistry(rs ...Rule) *Registry {
	return &Registry{rules: append([]Rule(nil), rs...)}
}

// Register adds a rule.
func (r *Registry) Register(rule Rule) { r.rules = append(r.rules, rule) }

// Rules returns the registered rules in registration order.
func (r *Registry) Rules() []Rule { return append([]Rule(nil), r.rules...) }

// Rule looks up a rule by ID.
func (r *Registry) Rule(id string) (Rule, bool) {
	for _, rule := range r.rules {
		if rule.ID() == id {
			return rule, true
		}
	}
	return Rule{}, false
}

// Evaluate runs every rule against ctx and returns findings sorted by severity
// (highest first), then rule ID, then subject key.
func (r *Registry) Evaluate(ctx Context) []model.Finding {
	var out []model.Finding
	for _, rule := range r.rules {
		out = append(out, rule.Evaluate(ctx)...)
	}
	sort.SliceStable(out, func(i, j int) bool {
		if out[i].Severity.Rank() != out[j].Severity.Rank() {
			return out[i].Severity.Rank() > out[j].Severity.Rank()
		}
		if out[i].RuleID != out[j].RuleID {
			return out[i].RuleID < out[j].RuleID
		}
		ki, kj := "", ""
		if len(out[i].Entities) > 0 {
			ki = out[i].Entities[0].Key
		}
		if len(out[j].Entities) > 0 {
			kj = out[j].Entities[0].Key
		}
		return ki < kj
	})
	return out
}

// DefaultRegistry returns all registered rule packs (exposure, registry, ADCS).
func DefaultRegistry() *Registry {
	all := append([]Rule{}, ExposureRules()...)
	all = append(all, AdditionalExposureRules()...)
	all = append(all, RegistryRules()...)
	all = append(all, PersistenceADRules()...)
	all = append(all, ADCSRules()...)
	all = append(all, ActivityRules()...)
	return NewRegistry(all...)
}

// RuleIDs returns the IDs of all registered rules in order.
func RuleIDs(r *Registry) []string {
	ids := make([]string, 0, len(r.rules))
	for _, rule := range r.rules {
		ids = append(ids, rule.ID())
	}
	return ids
}

// --- entity field helpers ---

func strField(e model.Entity, key string) string {
	if e.Data == nil {
		return ""
	}
	if v, ok := e.Data[key].(string); ok {
		return v
	}
	return ""
}

func boolField(e model.Entity, key string) (bool, bool) {
	if e.Data == nil {
		return false, false
	}
	switch v := e.Data[key].(type) {
	case bool:
		return v, true
	default:
		return false, false
	}
}

func numericField(e model.Entity, key string) (int64, bool) {
	if e.Data == nil {
		return 0, false
	}
	return asInt64(e.Data[key])
}

func asInt64(v any) (int64, bool) {
	switch n := v.(type) {
	case int:
		return int64(n), true
	case int8:
		return int64(n), true
	case int16:
		return int64(n), true
	case int32:
		return int64(n), true
	case int64:
		return n, true
	case uint:
		return int64(n), true
	case uint8:
		return int64(n), true
	case uint16:
		return int64(n), true
	case uint32:
		return int64(n), true
	case uint64:
		if n > uint64(^uint64(0)>>1) {
			return 0, false
		}
		return int64(n), true
	case float64:
		return int64(n), true
	case float32:
		return int64(n), true
	}
	return 0, false
}

func timeField(e model.Entity, key string) time.Time {
	if e.Data == nil {
		return time.Time{}
	}
	switch v := e.Data[key].(type) {
	case string:
		if t, err := time.Parse(time.RFC3339, v); err == nil {
			return t
		}
	case time.Time:
		return v
	}
	return time.Time{}
}

func stringSliceField(e model.Entity, key string) []string {
	if e.Data == nil {
		return nil
	}
	switch v := e.Data[key].(type) {
	case []string:
		return append([]string(nil), v...)
	case []any:
		out := make([]string, 0, len(v))
		for _, x := range v {
			if s, ok := x.(string); ok {
				out = append(out, s)
			}
		}
		return out
	case string:
		if strings.TrimSpace(v) == "" {
			return nil
		}
		return []string{v}
	}
	return nil
}

func nonEmptyField(e model.Entity, key string) (string, bool) {
	if e.Data == nil {
		return "", false
	}
	switch v := e.Data[key].(type) {
	case bool:
		if v {
			return "true", true
		}
	case string:
		if strings.TrimSpace(v) != "" {
			return v, true
		}
	case []string:
		if len(v) > 0 {
			return strings.Join(v, ", "), true
		}
	case []any:
		if len(v) > 0 {
			parts := make([]string, 0, len(v))
			for _, x := range v {
				parts = append(parts, fmt.Sprint(x))
			}
			return strings.Join(parts, ", "), true
		}
	}
	return "", false
}

func entitiesOfType(ctx Context, typ string) []model.Entity {
	var out []model.Entity
	for _, e := range ctx.Entities {
		if e.Type == typ {
			out = append(out, e)
		}
	}
	return out
}
