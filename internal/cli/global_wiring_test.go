package cli

import (
	"bytes"
	"io"
	"strings"
	"testing"

	"github.com/Ganron007/AD-IOE/internal/core/model"
)

func TestExtractGlobalFlags(t *testing.T) {
	g, rest, err := ExtractGlobalFlags([]string{"triage", "dir", "--debug", "--quiet", "--no-color", "--save-secrets", "--fail-on", "high", "--format", "json"})
	if err != nil {
		t.Fatal(err)
	}
	if !g.Debug || !g.Quiet || !g.NoColor || !g.SaveSecrets || g.FailOn != "high" {
		t.Fatalf("extracted globals = %+v", g)
	}
	if strings.Join(rest, "|") != "triage|dir|--format|json" {
		t.Fatalf("remaining args = %v", rest)
	}
	// Boolean = syntax and literal separator handling.
	g, rest, err = ExtractGlobalFlags([]string{"--debug=true", "--quiet=false", "--", "--quiet"})
	if err != nil || !g.Debug || g.Quiet || strings.Join(rest, "|") != "--|--quiet" {
		t.Fatalf("bool/separator extraction g=%+v rest=%v err=%v", g, rest, err)
	}
	if _, _, err := ExtractGlobalFlags([]string{"--fail-on", "bogus"}); err == nil {
		t.Fatal("invalid --fail-on must error")
	}
	if _, _, err := ExtractGlobalFlags([]string{"--fail-on"}); err == nil {
		t.Fatal("missing --fail-on value must error")
	}
}

func TestActiveGlobalStatusDebugAndFindings(t *testing.T) {
	defer SetActiveGlobal(GlobalFlags{})
	g, _, err := ExtractGlobalFlags([]string{"--fail-on", "high", "--quiet"})
	if err != nil {
		t.Fatal(err)
	}
	SetActiveGlobal(g)
	var out bytes.Buffer
	Statusf(&out, "should be hidden\n")
	if out.Len() != 0 {
		t.Fatalf("quiet status leaked: %q", out.String())
	}
	SetActiveGlobal(GlobalFlags{Debug: true})
	Debugf(&out, "details=%d", 7)
	if !strings.Contains(out.String(), "debug: details=7") {
		t.Fatalf("debug output missing: %q", out.String())
	}
	SetActiveGlobal(GlobalFlags{FailOn: "high"})
	if code := FindingsExitCode([]model.Finding{{Severity: model.SeverityHigh}}); code != ExitFindingsThreshold {
		t.Fatalf("high finding exit=%d want %d", code, ExitFindingsThreshold)
	}
	if code := FindingsExitCode([]model.Finding{{Severity: model.SeverityMedium}}); code != ExitOK {
		t.Fatalf("medium finding exit=%d want 0", code)
	}
	SetActiveGlobal(GlobalFlags{})
	if code := FindingsExitCode([]model.Finding{{Severity: model.SeverityCritical}}); code != ExitOK {
		t.Fatalf("no threshold exit=%d want 0", code)
	}
}

func TestPrepareGlobalArgs(t *testing.T) {
	defer SetActiveGlobal(GlobalFlags{})
	rest, ok := PrepareGlobalArgs([]string{"--debug", "version"}, io.Discard)
	if !ok || len(rest) != 1 || rest[0] != "version" || !ActiveGlobal().Debug {
		t.Fatalf("PrepareGlobalArgs rest=%v ok=%v global=%+v", rest, ok, ActiveGlobal())
	}
	var errOut bytes.Buffer
	if _, ok := PrepareGlobalArgs([]string{"--fail-on", "nope"}, &errOut); ok {
		t.Fatal("invalid global flags must fail")
	}
	if !strings.Contains(errOut.String(), "--fail-on") {
		t.Fatalf("error output = %q", errOut.String())
	}
}
