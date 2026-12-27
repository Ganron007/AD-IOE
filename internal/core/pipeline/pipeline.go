// Package pipeline provides small shared ingest → analyze → report helpers for
// tool packs that do not need a custom orchestration flow.
package pipeline

import (
	"time"

	"github.com/Ganron007/AD-IOE/internal/core/model"
	"github.com/Ganron007/AD-IOE/internal/core/report"
	"github.com/Ganron007/AD-IOE/internal/core/rules"
	"github.com/Ganron007/AD-IOE/internal/core/workspace"
)

// Analyze evaluates the default rule registry over a normalized entity set.
func Analyze(entities []model.Entity, now time.Time) []model.Finding {
	if now.IsZero() {
		now = time.Now().UTC()
	}
	return rules.DefaultRegistry().Evaluate(rules.Context{Entities: entities, Now: now})
}

// WorkspaceReport collects the canonical report data for a workspace.
func WorkspaceReport(w *workspace.Workspace) (report.Data, error) {
	return report.Build(w)
}
