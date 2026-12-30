package adsnap

import (
	"bytes"
	"encoding/json"
	"strings"
	"testing"
	"time"

	"github.com/Ganron007/AD-IOE/internal/cli"
	"github.com/Ganron007/AD-IOE/internal/core/model"
	corews "github.com/Ganron007/AD-IOE/internal/core/workspace"
)

func addTestArtifact(t *testing.T, w *corews.Workspace, id string) {
	t.Helper()
	a := corews.Artifact{ArtifactID: id, Kind: "ldap_snapshot", SHA256: strings.Repeat("a", 64)}
	if err := w.AppendArtifact(&a); err != nil {
		t.Fatalf("append artifact %s: %v", id, err)
	}
}

func extEntity(typ, key string, data map[string]any) model.Entity {
	return model.Entity{
		Type: typ, Key: key, Name: key, Data: data,
		EvidenceRefs: []model.EvidenceRef{{ArtifactID: "art-test", Locator: "ldap:" + key}},
	}
}

func TestExtendedSnapshotCommands(t *testing.T) {
	w := testWS(t, "extended", corews.Scope{Hosts: []string{"dc01.lab.local"}})
	addTestArtifact(t, w, "art-test")
	entities := []model.Entity{
		extEntity("account", "S-1-5-21-1-2-3-1105", map[string]any{
			"sam_account_name": "alice", "sid": "S-1-5-21-1-2-3-1105", "enabled": true, "account_type": "user",
		}),
		extEntity("domain", "S-1-5-21-1-2-3-1000", map[string]any{
			"name": "lab.local", "sid": "S-1-5-21-1-2-3-1000", "dn": "DC=lab,DC=local",
		}),
		extEntity("ace", "ace:1", map[string]any{
			"object_dn": "DC=lab,DC=local", "object_name": "lab.local", "object_type": "domain",
			"trustee_sid": "S-1-5-21-1-2-3-1105", "trustee_name": "alice", "type_value": uint8(0),
			"mask": uint32(0x10000000), "rights": []string{"GenericAll"}, "dangerous": true, "dcsync": true,
		}),
		extEntity("key_credential", "keycred:1", map[string]any{
			"owner_name": "WS01$", "identifier": "id-1", "usage": "AdminKey", "source": "AzureAD",
			"integrity_valid": false, "anomalous": true, "anomaly_reasons": []string{"admin-key", "azuread-source"},
		}),
		extEntity("ca", "CN=LAB-CA", map[string]any{
			"name": "LAB-CA", "dn": "CN=LAB-CA,CN=Enrollment Services,CN=Configuration,DC=lab,DC=local",
			"dns_host_name": "ca01.lab.local", "edit_flags": uint32(0x40000), "http_enrollment": true,
		}),
		extEntity("replication_metadata", "repl:1", map[string]any{
			"dn": "DC=lab,DC=local", "attribute": "unicodePwd", "version": uint32(42),
			"last_originating_change": "2026-12-20T10:00:00Z", "last_originating_dsa_dn": "CN=DC01,CN=Servers,CN=Configuration,DC=lab,DC=local",
		}),
	}
	if _, err := SaveSnapshot(w, "snap-ext", "ldap_snapshot", "dc01.lab.local", entities, time.Date(2026, 12, 20, 10, 0, 0, 0, time.UTC)); err != nil {
		t.Fatalf("SaveSnapshot: %v", err)
	}

	code, out, errOut := run(t, "acl", "check", "-w", w.Path(), "--json", "alice")
	if code != cli.ExitOK {
		t.Fatalf("acl check exit=%d err=%q", code, errOut)
	}
	var rights []map[string]any
	if err := json.Unmarshal([]byte(out), &rights); err != nil {
		t.Fatalf("acl check JSON: %v\n%s", err, out)
	}
	if len(rights) != 1 || rights[0]["object_dn"] != "DC=lab,DC=local" {
		t.Fatalf("unexpected effective rights: %+v", rights)
	}

	code, out, errOut = run(t, "acl", "paths", "-w", w.Path(), "--from", "alice", "--to", "lab.local", "--json")
	if code != cli.ExitOK {
		t.Fatalf("acl paths exit=%d err=%q", code, errOut)
	}
	if !strings.Contains(out, "ace") && !strings.Contains(out, "GenericAll") {
		t.Fatalf("unexpected path output: %s", out)
	}

	code, out, errOut = run(t, "keycred", "list", "-w", w.Path(), "--json")
	if code != cli.ExitOK || !strings.Contains(out, "AdminKey") {
		t.Fatalf("keycred list exit=%d out=%q err=%q", code, out, errOut)
	}
	code, out, errOut = run(t, "adcs", "enumerate", "-w", w.Path(), "--json")
	if code != cli.ExitOK || !strings.Contains(out, "LAB-CA") {
		t.Fatalf("adcs enumerate exit=%d out=%q err=%q", code, out, errOut)
	}
	code, out, errOut = run(t, "adcs", "posture", "-w", w.Path(), "--json")
	if code != cli.ExitOK || !strings.Contains(out, "ADCS-006") || !strings.Contains(out, "ADCS-008") {
		t.Fatalf("adcs posture exit=%d out=%q err=%q", code, out, errOut)
	}
	code, out, errOut = run(t, "replication", "-w", w.Path(), "--json")
	if code != cli.ExitOK || !strings.Contains(out, "unicodePwd") {
		t.Fatalf("replication exit=%d out=%q err=%q", code, out, errOut)
	}
	code, out, errOut = run(t, "report", "-w", w.Path(), "--format", "json")
	if code != cli.ExitOK || !strings.Contains(out, "ADCS-006") {
		t.Fatalf("report exit=%d out=%q err=%q", code, out, errOut)
	}
}

func TestDiffSavePersistsBaselineFindings(t *testing.T) {
	base := testWS(t, "baseline", corews.Scope{Hosts: []string{"dc01.lab.local"}})
	current := testWS(t, "current", corews.Scope{Hosts: []string{"dc01.lab.local"}})
	addTestArtifact(t, base, "art-test")
	addTestArtifact(t, current, "art-test")
	acct := extEntity("account", "S-1-5-21-1-2-3-1105", map[string]any{
		"sam_account_name": "alice", "sid": "S-1-5-21-1-2-3-1105", "enabled": true, "account_type": "user",
	})
	if _, err := SaveSnapshot(base, "snap-base", "ldap_snapshot", "dc01.lab.local", []model.Entity{acct}, time.Date(2026, 12, 19, 10, 0, 0, 0, time.UTC)); err != nil {
		t.Fatal(err)
	}
	newACE := extEntity("ace", "ace:new", map[string]any{
		"object_dn": "CN=alice,DC=lab,DC=local", "object_name": "alice", "object_type": "account",
		"trustee_sid": "S-1-5-21-1-2-3-1105", "trustee_name": "alice", "type_value": uint8(0),
		"mask": uint32(0x10000000), "rights": []string{"GenericAll"}, "dangerous": true,
	})
	if _, err := SaveSnapshot(current, "snap-current", "ldap_snapshot", "dc01.lab.local", []model.Entity{acct, newACE}, time.Date(2026, 12, 20, 10, 0, 0, 0, time.UTC)); err != nil {
		t.Fatal(err)
	}
	code, _, errOut := run(t, "diff", "--save", base.Path(), current.Path())
	if code != cli.ExitOK {
		t.Fatalf("diff --save exit=%d err=%q", code, errOut)
	}
	store, err := corews.OpenStore(current.DBPath())
	if err != nil {
		t.Fatal(err)
	}
	defer store.Close()
	findings, err := store.Findings()
	if err != nil {
		t.Fatal(err)
	}
	found := false
	for _, f := range findings {
		if f.RuleID == "AD-PER-002" {
			found = true
		}
	}
	if !found {
		t.Fatalf("AD-PER-002 not persisted after diff --save: %+v", findings)
	}
	sn, ok, err := store.LatestSnapshot()
	if err != nil || !ok {
		t.Fatalf("LatestSnapshot: %v %v", ok, err)
	}
	ents, err := store.EntitiesBySnapshot(sn.ID)
	if err != nil {
		t.Fatal(err)
	}
	for _, e := range ents {
		if e.Type == "ace" && e.Data["baseline_new"] != true {
			t.Fatalf("baseline_new not persisted: %+v", e.Data)
		}
	}
	if res, err := current.Verify(); err != nil || !res.OK {
		t.Fatalf("workspace verify after diff: res=%+v err=%v", res, err)
	}
}

func TestExtendedUsage(t *testing.T) {
	for _, args := range [][]string{
		{"acl"}, {"acl", "bad"}, {"acl", "check"}, {"acl", "paths"},
		{"keycred"}, {"keycred", "bad"}, {"adcs"}, {"adcs", "bad"},
		{"replication"}, {"report"},
	} {
		var out, errOut bytes.Buffer
		if code := Run(args, &out, &errOut); code != cli.ExitUsage {
			t.Errorf("%v exit=%d want %d", args, code, cli.ExitUsage)
		}
	}
}
