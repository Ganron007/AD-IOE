package cli

import (
	"flag"
	"io"
	"strings"
	"testing"
)

func TestRedactArgs(t *testing.T) {
	in := []string{"adops", "dcsync", "-u", "alice", "-p", "s3cret", "--password=other", "-H", "LM:NT", "--aes-key=deadbeef", "--pkinit-key", "key.pem", "--dc", "dc01.lab.local"}
	orig := append([]string(nil), in...)
	got := RedactArgs(in)
	want := []string{"adops", "dcsync", "-u", "alice", "-p", "***", "--password=***", "-H", "***", "--aes-key=***", "--pkinit-key", "***", "--dc", "dc01.lab.local"}
	if strings.Join(got, "|") != strings.Join(want, "|") {
		t.Fatalf("RedactArgs = %v, want %v", got, want)
	}
	for i := range in {
		if in[i] != orig[i] {
			t.Fatal("RedactArgs must not mutate its input")
		}
	}
}

func TestRedactArgsCoversOperateAndOfflineSecrets(t *testing.T) {
	in := []string{
		"forge", "--key", "0123456789abcdef", "--pfx-password=pw", "--bootkey", "00112233445566778899aabbccddeeff",
		"--nt-hash=0123456789abcdef0123456789abcdef", "--sha1-hash", "00112233445566778899aabbccddeeff00112233",
		"reg", "--data", "secret-value", "exec", "--command", "cmd.exe /c echo secret", "rpc", "--stub=deadbeef",
	}
	got := RedactArgs(in)
	joined := strings.Join(got, "|")
	for _, secret := range []string{"0123456789abcdef", "pw", "00112233445566778899aabbccddeeff", "secret-value", "cmd.exe /c echo secret", "deadbeef"} {
		if strings.Contains(joined, secret) {
			t.Fatalf("secret %q leaked in %v", secret, got)
		}
	}
}

func TestRedactArgsLeavesNonSensitiveAlone(t *testing.T) {
	in := []string{"--user", "alice", "--output", "-", "show", "--", "-p", "not-a-flag"}
	got := RedactArgs(in)
	for i := range in {
		if got[i] != in[i] {
			t.Fatalf("arg %d changed: %v -> %v", i, in[i], got[i])
		}
	}
}

func TestAuthFlagsParse(t *testing.T) {
	var a AuthFlags
	fs := flag.NewFlagSet("test", flag.ContinueOnError)
	fs.SetOutput(io.Discard)
	a.Register(fs)
	err := fs.Parse([]string{"-u", "alice", "--password", "pw", "-d", "lab.local", "-H", "LM:NT", "-k", "--ccache", "t.ccache", "--ldaps"})
	if err != nil {
		t.Fatal(err)
	}
	if a.User != "alice" || a.Password != "pw" || a.Domain != "lab.local" || a.Hashes != "LM:NT" || !a.Kerberos || a.CCache != "t.ccache" || !a.LDAPS {
		t.Fatalf("unexpected auth flags: %+v", a)
	}
}
