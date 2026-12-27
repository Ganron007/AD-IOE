package policy

import (
	"fmt"
	"strings"

	"github.com/Ganron007/AD-IOE/internal/core/model"
)

// Pillar values for Capability.Pillar.
const (
	PillarInvestigate = "investigate"
	PillarOperate     = "operate"
	PillarEmulate     = "emulate"
	PillarUtility     = "utility"
)

// Capability is the policy-relevant descriptor of one command. Every tool
// command registers one and the gate evaluates it before execution.
type Capability struct {
	ID                 string         `json:"id"`
	Tool               string         `json:"tool"`
	Pillar             string         `json:"pillar"`
	Summary            string         `json:"summary"`
	Mutation           model.Mutation `json:"mutation"`
	TargetKinds        []string       `json:"target_kinds,omitempty"`
	RequiresAuth       []string       `json:"requires_auth,omitempty"`
	RequiresScope      bool           `json:"requires_scope"`
	RequiresEngagement bool           `json:"requires_engagement"`
	Secrets            bool           `json:"secrets"`
	Risk               string         `json:"risk"`
	Produces           []string       `json:"produces,omitempty"`
}

// Validate checks the capability descriptor itself.
func (c Capability) Validate() error {
	if strings.TrimSpace(c.ID) == "" {
		return fmt.Errorf("capability id is required")
	}
	if strings.TrimSpace(c.Tool) == "" {
		return fmt.Errorf("capability %s: tool is required", c.ID)
	}
	switch c.Pillar {
	case PillarInvestigate, PillarOperate, PillarEmulate, PillarUtility:
	default:
		return fmt.Errorf("capability %s: invalid pillar %q", c.ID, c.Pillar)
	}
	if strings.TrimSpace(c.Summary) == "" {
		return fmt.Errorf("capability %s: summary is required", c.ID)
	}
	if !c.Mutation.Valid() {
		return fmt.Errorf("capability %s: invalid mutation %q", c.ID, c.Mutation)
	}
	switch c.Risk {
	case "low", "medium", "high", "critical":
	default:
		return fmt.Errorf("capability %s: invalid risk %q (valid: low, medium, high, critical)", c.ID, c.Risk)
	}
	return nil
}

// IsMutating reports whether the capability changes target state.
func (c Capability) IsMutating() bool { return c.Mutation.IsMutating() }

// IsDestructive reports whether the capability is destructive.
func (c Capability) IsDestructive() bool { return c.Mutation == model.MutationDestructive }
