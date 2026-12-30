// Package scenarios implements the adioe-scenarios CLI: YAML-driven adversary
// emulation over the shared operate capability registry.
package scenarios

import (
	"bytes"
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"sort"
	"strings"
	"time"

	"gopkg.in/yaml.v3"

	"github.com/Ganron007/AD-IOE/internal/cli"
	"github.com/Ganron007/AD-IOE/internal/core/model"
	"github.com/Ganron007/AD-IOE/internal/core/policy"
	corews "github.com/Ganron007/AD-IOE/internal/core/workspace"
	"github.com/Ganron007/AD-IOE/internal/packs/operate/registry"
)

type Scenario struct {
	Name        string `yaml:"name"`
	Description string `yaml:"description"`
	Steps       []Step `yaml:"steps"`
}

type Step struct {
	Name       string         `yaml:"name"`
	Capability string         `yaml:"capability"`
	Args       map[string]any `yaml:"args"`
	Confirm    bool           `yaml:"confirm"`
	Assert     Assertion      `yaml:"assert"`
	Cleanup    []Step         `yaml:"cleanup"`
}

type Assertion struct {
	ExitCode *int   `yaml:"exit_code"`
	Contains string `yaml:"contains"`
}

func Run(args []string, stdout, stderr io.Writer) int {
	rest, ok := cli.PrepareGlobalArgs(args, stderr)
	if !ok {
		return cli.ExitUsage
	}
	args = rest
	if len(args) == 0 {
		usage(stderr)
		return cli.ExitUsage
	}
	switch args[0] {
	case "list":
		return runList(args[1:], stdout, stderr)
	case "run":
		return runScenario(args[1:], stdout, stderr)
	case "report":
		return runReport(args[1:], stdout, stderr)
	case "version", "--version", "-v":
		fmt.Fprintf(stdout, "adioe-scenarios %s\n", cli.Version)
		return cli.ExitOK
	case "help", "-h", "--help":
		usage(stdout)
		return cli.ExitOK
	default:
		fmt.Fprintf(stderr, "unknown command %q\n\n", args[0])
		usage(stderr)
		return cli.ExitUsage
	}
}

func usage(w io.Writer) {
	fmt.Fprint(w, `adioe-scenarios — adversary emulation runner (emulate; engagement workspace required)

Usage:
  adioe-scenarios list [--json]
  adioe-scenarios run <scenario.yaml> -w <workspace> --authorized [--dry-run]
  adioe-scenarios report -w <workspace> [--json]
  adioe-scenarios version

Exit codes: 0 ok, 1 error, 2 usage, 3 policy denied, 4 verification failed.
`)
}

func newFlagSet(name, usageLine string, stderr io.Writer) *flag.FlagSet {
	fs := flag.NewFlagSet(name, flag.ContinueOnError)
	fs.SetOutput(stderr)
	fs.Usage = func() { fmt.Fprintln(stderr, usageLine) }
	return fs
}

func loadScenario(path string) (Scenario, error) {
	var s Scenario
	data, err := os.ReadFile(path)
	if err != nil {
		return s, err
	}
	if err := yaml.Unmarshal(data, &s); err != nil {
		return s, err
	}
	if strings.TrimSpace(s.Name) == "" || len(s.Steps) == 0 {
		return s, fmt.Errorf("scenario name and at least one step are required")
	}
	for i := range s.Steps {
		if err := validateStep(&s.Steps[i]); err != nil {
			return s, fmt.Errorf("step %d: %w", i+1, err)
		}
	}
	return s, nil
}

func validateStep(step *Step) error {
	if strings.TrimSpace(step.Capability) == "" {
		return fmt.Errorf("capability is required")
	}
	if _, err := registry.Get(step.Capability); err != nil {
		return err
	}
	for key := range step.Args {
		switch strings.ToLower(strings.TrimSpace(key)) {
		case "w", "workspace", "authorized", "confirm", "dry-run":
			return fmt.Errorf("args key %q is reserved and may not be set by a scenario", key)
		}
	}
	for i := range step.Cleanup {
		if err := validateStep(&step.Cleanup[i]); err != nil {
			return err
		}
	}
	return nil
}

func runList(args []string, stdout, stderr io.Writer) int {
	fs := newFlagSet("list", "usage: adioe-scenarios list [--json]", stderr)
	asJSON := fs.Bool("json", false, "output JSON")
	dir := fs.String("dir", "scenario-lib", "scenario library directory")
	if err := cli.ParseInterspersed(fs, args); err != nil {
		return cli.ExitUsage
	}
	if fs.NArg() != 0 {
		fmt.Fprintln(stderr, "error: unexpected positional arguments")
		return cli.ExitUsage
	}
	files, _ := filepath.Glob(filepath.Join(*dir, "*.yaml"))
	var scenarios []Scenario
	for _, file := range files {
		s, err := loadScenario(file)
		if err != nil {
			fmt.Fprintf(stderr, "error: %s: %v\n", file, err)
			return cli.ExitError
		}
		scenarios = append(scenarios, s)
	}
	sort.Slice(scenarios, func(i, j int) bool { return scenarios[i].Name < scenarios[j].Name })
	if *asJSON {
		_ = cli.WriteJSON(stdout, scenarios)
		return cli.ExitOK
	}
	for _, s := range scenarios {
		fmt.Fprintf(stdout, "%s (%d steps) — %s\n", s.Name, len(s.Steps), s.Description)
	}
	return cli.ExitOK
}

func runScenario(args []string, stdout, stderr io.Writer) (code int) {
	fs := newFlagSet("run", "usage: adioe-scenarios run <scenario.yaml> -w <workspace> --authorized [--dry-run]", stderr)
	wsDir := fs.String("workspace", "", "engagement workspace")
	fs.StringVar(wsDir, "w", "", "engagement workspace (alias)")
	authorized := fs.Bool("authorized", false, "explicit authorization")
	confirmed := fs.Bool("confirm", false, "allow YAML-confirmed destructive steps (flag-only)")
	dryRun := fs.Bool("dry-run", false, "validate and audit only")
	if err := cli.ParseInterspersed(fs, args); err != nil {
		return cli.ExitUsage
	}
	if fs.NArg() != 1 || strings.TrimSpace(*wsDir) == "" {
		fmt.Fprintln(stderr, "error: one scenario file and -w/--workspace are required")
		return cli.ExitUsage
	}
	scenario, err := loadScenario(fs.Arg(0))
	if err != nil {
		fmt.Fprintf(stderr, "error: %v\n", err)
		return cli.ExitUsage
	}
	if !*confirmed && scenarioNeedsConfirm(scenario) {
		fmt.Fprintln(stderr, "error: scenario contains confirm:true destructive steps; pass --confirm to allow them")
		return cli.ExitPolicyDenied
	}
	w, err := corews.Open(*wsDir)
	if err != nil {
		fmt.Fprintf(stderr, "error: %v\n", err)
		return cli.ExitError
	}
	targets := scenarioTargets(scenario)
	cap := policy.Capability{ID: "emulate.scenarios.run", Tool: "adioe-scenarios", Pillar: policy.PillarEmulate, Summary: "Run adversary emulation scenario " + scenario.Name, Mutation: model.MutationWrite, TargetKinds: []string{"ldap", "smb", "kdc"}, RequiresEngagement: true, RequiresScope: true, Risk: "high"}
	req := policy.Request{Capability: cap, Workspace: w, Authorized: *authorized, Targets: targets}
	if *dryRun {
		if _, err := (&policy.Gate{}).Preview(req); err != nil {
			fmt.Fprintf(stderr, "error: %v\n", err)
			if policy.IsDenial(err) {
				return cli.ExitPolicyDenied
			}
			return cli.ExitError
		}
	} else if _, err := (&policy.Gate{}).Authorize(req); err != nil {
		fmt.Fprintf(stderr, "error: %v\n", err)
		if policy.IsDenial(err) {
			return cli.ExitPolicyDenied
		}
		return cli.ExitError
	}
	if *dryRun {
		if _, err := w.AppendAudit(corews.AuditRecord{CapabilityID: cap.ID, Mutation: string(cap.Mutation), Profile: w.Profile, Targets: targets, ArgsRedacted: cli.RedactArgs(args), Result: "dry-run"}); err != nil {
			fmt.Fprintf(stderr, "error: audit: %v\n", err)
			return cli.ExitError
		}
		fmt.Fprintf(stdout, "dry-run: policy allowed %s (%d steps)\n", scenario.Name, len(scenario.Steps))
		return cli.ExitOK
	}
	store, err := corews.OpenStore(w.DBPath())
	if err != nil {
		fmt.Fprintf(stderr, "error: %v\n", err)
		return cli.ExitError
	}
	defer store.Close()
	record := func(step Step, code int, result string) error {
		if err := store.InsertTimelineEvent(model.TimelineEvent{Timestamp: time.Now().UTC(), Source: "scenarios", EntityType: "scenario_step", EntityKey: scenario.Name + ":" + step.Name, Summary: fmt.Sprintf("%s %s exit=%d %s", step.Capability, step.Name, code, result)}); err != nil {
			return err
		}
		if _, err := w.AppendAudit(corews.AuditRecord{CapabilityID: "emulate.scenarios.step", Mutation: string(model.MutationWrite), Profile: w.Profile, Targets: targets, ArgsRedacted: []string{step.Capability, step.Name}, Result: fmt.Sprintf("exit=%d", code)}); err != nil {
			return err
		}
		return nil
	}
	failed := false
	var executed []Step
	cleanupRan := false
	runCleanups := func() error {
		cleanupRan = true
		var cleanupErr error
		// Cleanup only the cleanup steps of steps that actually ran, in
		// reverse order. Never re-execute the attack/mutation step itself.
		for i := len(executed) - 1; i >= 0; i-- {
			for j := len(executed[i].Cleanup) - 1; j >= 0; j-- {
				if err := runCleanup(executed[i].Cleanup[j], *wsDir, *confirmed, stderr, record); err != nil {
					cleanupErr = errors.Join(cleanupErr, err)
				}
			}
		}
		return cleanupErr
	}
	defer func() {
		if cleanupRan {
			return
		}
		if err := runCleanups(); err != nil {
			fmt.Fprintf(stderr, "error: scenario cleanup failed: %v\n", err)
			if code == cli.ExitOK {
				code = cli.ExitError
			}
		}
	}()
	for _, step := range scenario.Steps {
		stepCode, out, _ := invokeStep(step, *wsDir, *confirmed, stderr)
		executed = append(executed, step)
		ok := assertStep(step, stepCode, out)
		result := "ok"
		if !ok {
			result = "fail"
		}
		if err := record(step, stepCode, result); err != nil {
			fmt.Fprintf(stderr, "error: record step: %v\n", err)
			return cli.ExitError
		}
		if !ok {
			failed = true
			fmt.Fprintf(stderr, "scenario step %q failed assertion (exit=%d)\n", step.Name, stepCode)
			break
		}
	}
	if cleanupErr := runCleanups(); cleanupErr != nil {
		fmt.Fprintf(stderr, "error: scenario cleanup failed: %v\n", cleanupErr)
		return cli.ExitError
	}
	if failed {
		return cli.ExitError
	}
	fmt.Fprintf(stdout, "scenario %s completed (%d steps)\n", scenario.Name, len(scenario.Steps))
	return cli.ExitOK
}

var invokeStep = executeStep

func scenarioNeedsConfirm(s Scenario) bool {
	var walk func([]Step) bool
	walk = func(steps []Step) bool {
		for _, step := range steps {
			if step.Confirm || walk(step.Cleanup) {
				return true
			}
		}
		return false
	}
	return walk(s.Steps)
}

func runCleanup(step Step, wsDir string, cliConfirmed bool, stderr io.Writer, record func(Step, int, string) error) error {
	var errs []error
	code, _, _ := invokeStep(step, wsDir, cliConfirmed, stderr)
	if err := record(step, code, "cleanup"); err != nil {
		errs = append(errs, err)
	}
	if code != cli.ExitOK {
		errs = append(errs, fmt.Errorf("cleanup %q exited %d", step.Name, code))
	}
	for i := len(step.Cleanup) - 1; i >= 0; i-- {
		if err := runCleanup(step.Cleanup[i], wsDir, cliConfirmed, stderr, record); err != nil {
			errs = append(errs, err)
		}
	}
	return errors.Join(errs...)
}

func executeStep(step Step, wsDir string, cliConfirmed bool, stderr io.Writer) (int, string, string) {
	entry, err := registry.Get(step.Capability)
	if err != nil {
		return cli.ExitError, err.Error(), ""
	}
	args := mapToFlags(step.Args)
	args = append(args, "-w", wsDir, "--authorized")
	if step.Confirm && cliConfirmed {
		args = append(args, "--confirm")
	}
	var out, errOut bytes.Buffer
	code := entry.Run(args, &out, &errOut)
	if errOut.Len() > 0 {
		fmt.Fprint(stderr, errOut.String())
	}
	return code, out.String(), errOut.String()
}

func assertStep(step Step, code int, out string) bool {
	want := 0
	if step.Assert.ExitCode != nil {
		want = *step.Assert.ExitCode
	}
	if code != want {
		return false
	}
	return step.Assert.Contains == "" || strings.Contains(out, step.Assert.Contains)
}

func mapToFlags(values map[string]any) []string {
	keys := make([]string, 0, len(values))
	for k := range values {
		keys = append(keys, k)
	}
	sort.Strings(keys)
	var out []string
	for _, key := range keys {
		switch v := values[key].(type) {
		case []any:
			for _, item := range v {
				out = append(out, "--"+key, fmt.Sprint(item))
			}
		case []string:
			for _, item := range v {
				out = append(out, "--"+key, item)
			}
		case bool:
			if v {
				out = append(out, "--"+key)
			}
		default:
			out = append(out, "--"+key, fmt.Sprint(v))
		}
	}
	return out
}

func scenarioTargets(s Scenario) []string {
	set := map[string]bool{}
	add := func(v string) {
		if v = strings.TrimSpace(v); v != "" {
			set[v] = true
		}
	}
	var walk func([]Step)
	walk = func(steps []Step) {
		for _, step := range steps {
			for _, key := range []string{"target", "targets", "dc", "host", "listen"} {
				switch v := step.Args[key].(type) {
				case string:
					add(v)
				case []string:
					for _, item := range v {
						add(item)
					}
				case []any:
					for _, item := range v {
						add(fmt.Sprint(item))
					}
				}
			}
			walk(step.Cleanup)
		}
	}
	walk(s.Steps)
	out := make([]string, 0, len(set))
	for target := range set {
		out = append(out, target)
	}
	sort.Strings(out)
	return out
}

func runReport(args []string, stdout, stderr io.Writer) int {
	fs := newFlagSet("report", "usage: adioe-scenarios report -w <workspace> [--json]", stderr)
	wsDir := fs.String("workspace", "", "workspace")
	fs.StringVar(wsDir, "w", "", "workspace (alias)")
	asJSON := fs.Bool("json", false, "output JSON")
	if err := cli.ParseInterspersed(fs, args); err != nil {
		return cli.ExitUsage
	}
	if fs.NArg() != 0 || strings.TrimSpace(*wsDir) == "" {
		fmt.Fprintln(stderr, "error: -w/--workspace is required")
		return cli.ExitUsage
	}
	w, err := corews.Open(*wsDir)
	if err != nil {
		fmt.Fprintf(stderr, "error: %v\n", err)
		return cli.ExitError
	}
	store, err := corews.OpenStore(w.DBPath())
	if err != nil {
		fmt.Fprintf(stderr, "error: %v\n", err)
		return cli.ExitError
	}
	defer store.Close()
	events, err := store.TimelineEvents()
	if err != nil {
		fmt.Fprintf(stderr, "error: %v\n", err)
		return cli.ExitError
	}
	var out []model.TimelineEvent
	for _, e := range events {
		if e.Source == "scenarios" {
			out = append(out, e)
		}
	}
	if *asJSON {
		_ = json.NewEncoder(stdout).Encode(out)
		return cli.ExitOK
	}
	for _, e := range out {
		fmt.Fprintf(stdout, "%s %s\n", e.Timestamp.Format(time.RFC3339), e.Summary)
	}
	return cli.ExitOK
}
