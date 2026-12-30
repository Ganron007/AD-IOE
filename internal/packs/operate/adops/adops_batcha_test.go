package adops

import (
	"errors"
	"strings"
	"testing"

	"github.com/Ganron007/AD-IOE/internal/adapters/kerberos"
	"github.com/Ganron007/AD-IOE/internal/cli"
)

type fakeRBCDClient struct {
	original    []string
	cleared     bool
	restoreErr  error
	writeErr    error
	readErr     error
	restoredSID []string
}

func (f *fakeRBCDClient) ReadRBCD(string) ([]string, error) {
	if f.readErr != nil {
		return nil, f.readErr
	}
	return f.original, nil
}
func (f *fakeRBCDClient) WriteRBCD(_ string, sids ...string) error {
	if f.writeErr != nil {
		return f.writeErr
	}
	f.restoredSID = append([]string(nil), sids...)
	return nil
}
func (f *fakeRBCDClient) ClearRBCD(string) error {
	f.cleared = true
	return f.restoreErr
}

func TestRBCDExploitJoinsS4UAndRestoreErrors(t *testing.T) {
	old := s4u2ProxyTicket
	defer func() { s4u2ProxyTicket = old }()
	s4uErr := errors.New("s4u2proxy denied")
	var gotOpts kerberos.ClientOptions
	s4u2ProxyTicket = func(opts kerberos.ClientOptions, _, _, _ string) (string, []byte, error) {
		gotOpts = opts
		return "", nil, s4uErr
	}
	client := &fakeRBCDClient{restoreErr: errors.New("write denied")}
	c := common{auth: cli.AuthFlags{Domain: "lab.local", DC: "dc01.lab.local", User: "alice", Password: "pw"}}
	_, _, err := runRBCDExploit(client, c, "CN=SQL01,DC=lab,DC=local", []string{"S-1-5-21-1-2-3-1105"}, "MSSQLSvc/sql.lab.local:1433", "administrator", "", nil)
	if err == nil {
		t.Fatal("expected joined error")
	}
	if !errors.Is(err, s4uErr) || !strings.Contains(err.Error(), "restore RBCD") {
		t.Fatalf("S4U and restore errors not joined: %v", err)
	}
	if !client.cleared {
		t.Fatal("RBCD restore was not attempted")
	}
	if gotOpts.PreferRC4 {
		t.Fatal("PreferRC4 must default to false")
	}

	// Explicit opt-in is forwarded.
	c.preferRC4 = true
	_, _, err = runRBCDExploit(&fakeRBCDClient{}, c, "CN=SQL01,DC=lab,DC=local", []string{"S-1-5-21-1-2-3-1105"}, "MSSQLSvc/sql.lab.local:1433", "administrator", "", nil)
	if !errors.Is(err, s4uErr) || !gotOpts.PreferRC4 {
		t.Fatalf("explicit PreferRC4 not forwarded: opts=%+v err=%v", gotOpts, err)
	}
}

func TestRBCDRestoreFailures(t *testing.T) {
	old := s4u2ProxyTicket
	defer func() { s4u2ProxyTicket = old }()
	s4u2ProxyTicket = func(kerberos.ClientOptions, string, string, string) (string, []byte, error) {
		return "ok", []byte("ticket"), nil
	}
	// S4U success but restore fails.
	client := &fakeRBCDClient{restoreErr: errors.New("restore failed")}
	_, _, err := runRBCDExploit(client, common{auth: cli.AuthFlags{Domain: "lab.local", DC: "dc01"}}, "CN=x", []string{"S-1-5-21-1-2-3-1105"}, "spn", "admin", "", nil)
	if err == nil || !strings.Contains(err.Error(), "restore") {
		t.Fatalf("expected restore error, got %v", err)
	}
	// Original descriptor is restored instead of cleared when present.
	client = &fakeRBCDClient{original: []string{"S-1-5-21-1-2-3-9999"}}
	if _, _, err := runRBCDExploit(client, common{auth: cli.AuthFlags{Domain: "lab.local", DC: "dc01"}}, "CN=x", []string{"S-1-5-21-1-2-3-1105"}, "spn", "admin", "", nil); err != nil {
		t.Fatal(err)
	}
	if client.cleared || len(client.restoredSID) != 1 || client.restoredSID[0] != "S-1-5-21-1-2-3-9999" {
		t.Fatalf("RBCD original not restored: %+v", client)
	}
}
