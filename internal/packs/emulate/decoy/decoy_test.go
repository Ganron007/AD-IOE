package decoy

import (
	"bytes"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/Ganron007/AD-IOE/internal/cli"
	corews "github.com/Ganron007/AD-IOE/internal/core/workspace"
	"github.com/Ganron007/AD-IOE/internal/testutil"
)

func run(t *testing.T, args ...string) (int, string, string) {
	t.Helper()
	var out, errOut bytes.Buffer
	code := Run(args, &out, &errOut)
	return code, out.String(), errOut.String()
}

func engagementWS(t *testing.T) *corews.Workspace {
	t.Helper()
	w, err := corews.Init(filepath.Join(t.TempDir(), "eng.adioe"), corews.InitOptions{
		Name: "eng", Kind: corews.KindEngagement, Profile: "operate",
		Authorization: testutil.ValidAuthorization("ENG-DECOY"),
		Scope:         corews.Scope{Hosts: []string{"127.0.0.1"}},
	})
	if err != nil {
		t.Fatal(err)
	}
	return w
}

func TestDecoyConfigAndDryRun(t *testing.T) {
	dir := t.TempDir()
	valid := filepath.Join(dir, "decoy.yaml")
	data := []byte("server_name: DECOY\ndomain_name: LAB\nsmb:\n  enabled: true\n  addr: 127.0.0.1:0\n  shares:\n    Public:\n      readme.txt: decoy\n")
	if err := os.WriteFile(valid, data, 0o600); err != nil {
		t.Fatal(err)
	}
	if code, out, errOut := run(t, "config", "validate", valid); code != cli.ExitOK || out == "" {
		t.Fatalf("validate exit=%d out=%q err=%q", code, out, errOut)
	}
	invalid := filepath.Join(dir, "invalid.yaml")
	_ = os.WriteFile(invalid, []byte("server_name: DECOY\n"), 0o600)
	if code, _, _ := run(t, "config", "validate", invalid); code != cli.ExitError {
		t.Fatalf("invalid config exit=%d", code)
	}
	ws := engagementWS(t)
	if code, _, _ := run(t, "serve", "-w", ws.Path(), "--authorized", "--dry-run", "--config", valid); code != cli.ExitOK {
		t.Fatalf("dry-run exit=%d", code)
	}
	if code, _, _ := run(t, "serve", "-w", ws.Path(), "--dry-run", "--config", valid); code != cli.ExitPolicyDenied {
		t.Fatalf("missing authorized exit=%d", code)
	}
	w, _ := corews.Open(ws.Path())
	audit, err := w.AuditEntries()
	if err != nil || len(audit) != 1 || audit[0].Result != "dry-run" {
		t.Fatalf("audit=%+v err=%v", audit, err)
	}
}

func TestDecoyExportHashesAndGlobalFlagsDryRun(t *testing.T) {
	dir := t.TempDir()
	valid := filepath.Join(dir, "decoy.yaml")
	data := []byte("server_name: DECOY\ndomain_name: LAB\nsmb:\n  enabled: true\n  addr: 127.0.0.1:0\n  shares:\n    Public:\n      readme.txt: decoy\n")
	if err := os.WriteFile(valid, data, 0o600); err != nil {
		t.Fatal(err)
	}
	ws := engagementWS(t)
	if code, _, errOut := run(t, "serve", "-w", ws.Path(), "--authorized", "--dry-run", "--export-hashes", "--config", valid); code != cli.ExitOK {
		t.Fatalf("dry-run --export-hashes exit=%d err=%q", code, errOut)
	}
	if code, _, errOut := run(t, "serve", "-w", ws.Path(), "--authorized", "--dry-run", "--config", valid, "--debug", "--quiet", "--no-color"); code != cli.ExitOK {
		t.Fatalf("dry-run global flags exit=%d err=%q", code, errOut)
	}
}

func TestDecoyRequiresLLMNRBindAddressAndNames(t *testing.T) {
	dir := t.TempDir()
	for name, cfg := range map[string]string{
		"missing bind": "server_name: DECOY\nllmnr:\n  enabled: true\n  spoof_ip: 127.0.0.1\n  names: [printer]\n",
		"empty names":  "server_name: DECOY\nllmnr:\n  enabled: true\n  addr: 127.0.0.1\n  spoof_ip: 127.0.0.1\n  names: []\n",
		"empty nbns":   "server_name: DECOY\nnbns:\n  enabled: true\n  addr: 127.0.0.1:137\n  spoof_ip: 127.0.0.1\n  names: []\n",
	} {
		path := filepath.Join(dir, strings.ReplaceAll(name, " ", "-")+".yaml")
		if err := os.WriteFile(path, []byte(cfg), 0o600); err != nil {
			t.Fatal(err)
		}
		if code, _, _ := run(t, "config", "validate", path); code != cli.ExitError {
			t.Fatalf("%s config exit=%d want error", name, code)
		}
	}
}

func TestDecoyServeStartStop(t *testing.T) {
	dir := t.TempDir()
	cfgPath := filepath.Join(dir, "decoy.yaml")
	output := filepath.Join(dir, "events.jsonl")
	cfg := []byte("server_name: DECOY\ndomain_name: LAB\noutput: " + output + "\nsmb:\n  enabled: true\n  addr: 127.0.0.1:0\n  shares:\n    Public:\n      readme.txt: decoy\n")
	if err := os.WriteFile(cfgPath, cfg, 0o600); err != nil {
		t.Fatal(err)
	}
	ws := engagementWS(t)
	code, out, errOut := run(t, "serve", "-w", ws.Path(), "--authorized", "--config", cfgPath, "--duration", "30ms")
	if code != cli.ExitOK {
		t.Fatalf("serve exit=%d out=%q err=%q", code, out, errOut)
	}
	w, _ := corews.Open(ws.Path())
	audit, err := w.AuditEntries()
	if err != nil || len(audit) != 2 || audit[0].Result != "started" || audit[1].Result != "stopped" {
		t.Fatalf("audit=%+v err=%v", audit, err)
	}
	if res, err := w.Verify(); err != nil || !res.OK {
		t.Fatalf("verify: res=%+v err=%v", res, err)
	}
}

func TestDecoyServeFailsClosedWhenAuditCannotBeWritten(t *testing.T) {
	dir := t.TempDir()
	cfgPath := filepath.Join(dir, "decoy.yaml")
	cfg := []byte("server_name: DECOY\ndomain_name: LAB\nsmb:\n  enabled: true\n  addr: 127.0.0.1:0\n  shares:\n    Public:\n      readme.txt: decoy\n")
	if err := os.WriteFile(cfgPath, cfg, 0o600); err != nil {
		t.Fatal(err)
	}
	ws := engagementWS(t)
	if err := os.Remove(ws.AuditPath()); err != nil {
		t.Fatal(err)
	}
	if err := os.Mkdir(ws.AuditPath(), 0o700); err != nil {
		t.Fatal(err)
	}
	code, out, _ := run(t, "serve", "-w", ws.Path(), "--authorized", "--config", cfgPath, "--duration", "1ms")
	if code != cli.ExitError {
		t.Fatalf("serve exit=%d, want audit failure", code)
	}
	if bytes.Contains([]byte(out), []byte("listeners started")) {
		t.Fatalf("listener start was reported despite audit failure: %q", out)
	}
}
