package relayops

import (
	"bytes"
	"path/filepath"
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
		Authorization: testutil.ValidAuthorization("ENG-RELAY"),
		Scope:         corews.Scope{Hosts: []string{"127.0.0.1"}},
	})
	if err != nil {
		t.Fatal(err)
	}
	return w
}

func TestRelayOpsDryRunAndUsage(t *testing.T) {
	ws := engagementWS(t)
	base := []string{"-w", ws.Path(), "--authorized", "--dry-run"}
	cases := [][]string{
		{"poison", "--llmnr-addr", "127.0.0.1", "--llmnr-ip", "127.0.0.1", "--name", "printer"},
		{"listen", "--listen", "127.0.0.1:0"},
		{"relay", "--confirm", "--listen", "127.0.0.1:0", "--target", "127.0.0.1", "--action", "shares"},
		{"relay", "--confirm", "--listen", "127.0.0.1:0", "--target", "127.0.0.1", "--action", "exec", "--command", "whoami"},
		{"relay", "--confirm", "--no-dedup", "--service-name", "CustomSvc", "--listen", "127.0.0.1:0", "--target", "127.0.0.1", "--action", "exec", "--command", "whoami"},
		{"relay", "--confirm", "--export-hashes", "--listen", "127.0.0.1:0", "--target", "127.0.0.1", "--action", "shares"},
		{"relay", "--confirm", "--transport", "rpc", "--listen", "127.0.0.1:0", "--target", "127.0.0.1", "--uuid", "12345678-1234-abcd-ef00-0123456789ab", "--opnum", "1", "--stub", "00"},
		{"listen", "--listen", "127.0.0.1:0", "--export-hashes"},
	}
	for _, args := range cases {
		full := append(append([]string(nil), args...), base...)
		if code, _, errOut := run(t, full...); code != cli.ExitOK {
			t.Fatalf("%v dry-run exit=%d err=%q", args, code, errOut)
		}
	}
	if code, _, _ := run(t, append([]string{"listen", "--listen", "127.0.0.1:0"}, "-w", ws.Path(), "--dry-run")...); code != cli.ExitPolicyDenied {
		t.Fatalf("missing authorized exit=%d", code)
	}
	for _, args := range [][]string{
		{}, {"bad"}, {"poison"},
		{"poison", "--llmnr-addr", "127.0.0.1", "--llmnr-ip", "127.0.0.1"},
		{"poison", "--llmnr-ip", "127.0.0.1", "--name", "printer"},
		{"listen"}, {"relay"}, {"relay", "--listen", "127.0.0.1:0", "--target", "bad"},
		{"relay", "--confirm", "--hashcat-output", "x.txt", "--listen", "127.0.0.1:0", "--target", "127.0.0.1", "--action", "shares"},
	} {
		if code, _, _ := run(t, args...); code != cli.ExitUsage {
			t.Errorf("%v exit=%d want 2", args, code)
		}
	}
}

func TestRelayListenersStartStop(t *testing.T) {
	ws := engagementWS(t)
	base := []string{"-w", ws.Path(), "--authorized", "--duration", "20ms"}
	if code, _, errOut := run(t, append([]string{"listen", "--listen", "127.0.0.1:0"}, base...)...); code != cli.ExitOK {
		t.Fatalf("listen exit=%d err=%q", code, errOut)
	}
	if code, _, errOut := run(t, append([]string{"relay", "--confirm", "--listen", "127.0.0.1:0", "--target", "127.0.0.1", "--action", "shares"}, base...)...); code != cli.ExitOK {
		t.Fatalf("relay exit=%d err=%q", code, errOut)
	}
	if code, _, errOut := run(t, append([]string{"relay", "--confirm", "--transport", "rpc", "--rpc-port", "1", "--listen", "127.0.0.1:0", "--target", "127.0.0.1", "--uuid", "12345678-1234-abcd-ef00-0123456789ab", "--opnum", "1", "--stub", "00"}, base...)...); code != cli.ExitOK {
		t.Fatalf("rpc relay exit=%d err=%q", code, errOut)
	}
	w, _ := corews.Open(ws.Path())
	if res, err := w.Verify(); err != nil || !res.OK {
		t.Fatalf("verify: res=%+v err=%v", res, err)
	}
}
