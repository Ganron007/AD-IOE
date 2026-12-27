package cli

import (
	"flag"
	"io"
	"reflect"
	"strings"
	"testing"

	"github.com/Ganron007/AD-IOE/internal/core/model"
)

func TestParseInterspersed(t *testing.T) {
	fs := flag.NewFlagSet("test", flag.ContinueOnError)
	fs.SetOutput(io.Discard)
	workspace := fs.String("workspace", "", "")
	verbose := fs.Bool("verbose", false, "")
	limit := fs.Int("limit", 0, "")
	if err := ParseInterspersed(fs, []string{"input", "--workspace", "case.adioe", "--verbose", "second", "--limit=-2"}); err != nil {
		t.Fatal(err)
	}
	if *workspace != "case.adioe" || !*verbose || *limit != -2 {
		t.Fatalf("parsed workspace=%q verbose=%v limit=%d", *workspace, *verbose, *limit)
	}
	if got := fs.Args(); !reflect.DeepEqual(got, []string{"input", "second"}) {
		t.Fatalf("args=%v", got)
	}
}

func TestParseInterspersedLiteralSeparator(t *testing.T) {
	fs := flag.NewFlagSet("test", flag.ContinueOnError)
	fs.SetOutput(io.Discard)
	value := fs.String("value", "", "")
	if err := ParseInterspersed(fs, []string{"first", "--value", "x", "--", "--not-a-flag", "last"}); err != nil {
		t.Fatal(err)
	}
	if *value != "x" || !reflect.DeepEqual(fs.Args(), []string{"first", "--not-a-flag", "last"}) {
		t.Fatalf("value=%q args=%v", *value, fs.Args())
	}
}

func TestGlobalFlagsValidationAndThreshold(t *testing.T) {
	g := GlobalFlags{FailOn: "high"}
	if err := g.Validate(); err != nil {
		t.Fatal(err)
	}
	hit, err := g.FindingsThreshold([]model.Finding{{Severity: model.SeverityCritical}})
	if err != nil || !hit {
		t.Fatalf("hit=%v err=%v", hit, err)
	}
	hit, err = g.FindingsThreshold([]model.Finding{{Severity: model.SeverityLow}})
	if err != nil || hit {
		t.Fatalf("hit=%v err=%v", hit, err)
	}
	g.FailOn = "bogus"
	if err := g.Validate(); err == nil {
		t.Fatal("invalid fail-on accepted")
	}
}

func TestGlobalFlagsFormats(t *testing.T) {
	for input, want := range map[string]string{"yml": "yaml", "markdown": "md", "JSON": "json"} {
		g := GlobalFlags{Format: input}
		if got := g.EffectiveFormat(); got != want {
			t.Errorf("EffectiveFormat(%q)=%q want %q", input, got, want)
		}
	}
	g := GlobalFlags{Format: "yaml", JSON: true}
	if got := g.EffectiveFormat(); got != "json" {
		t.Fatalf("json precedence=%q", got)
	}
}

func TestSensitiveFlagClassification(t *testing.T) {
	for _, name := range []string{"password", "pfx-password", "bootkey", "key", "pkinit-key", "aes-key", "nt-hash", "stub", "command", "data", "binpath"} {
		if !isSensitiveFlag(name) {
			t.Errorf("%s should be sensitive", name)
		}
	}
	for _, name := range []string{"workspace", "dc", "include-keycred", "format", "output"} {
		if isSensitiveFlag(name) {
			t.Errorf("%s should not be sensitive", name)
		}
	}
	got := strings.Join(RedactArgs([]string{"--PFX-PASSWORD=secret", "--include-keycred", "x"}), "|")
	if strings.Contains(got, "secret") || !strings.Contains(got, "include-keycred") {
		t.Fatalf("redaction=%s", got)
	}
}
