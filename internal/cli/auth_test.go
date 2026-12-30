package cli

import (
	"bytes"
	"flag"
	"io"
	"strings"
	"testing"
)

func TestAuthFlagsPasswordSources(t *testing.T) {
	t.Setenv("ADIOE_TEST_PASSWORD", "env-secret")
	var a AuthFlags
	fs := flag.NewFlagSet("test", flag.ContinueOnError)
	fs.SetOutput(io.Discard)
	a.Register(fs)
	if err := fs.Parse([]string{"--password-env", "ADIOE_TEST_PASSWORD"}); err != nil {
		t.Fatal(err)
	}
	if a.Password != "env-secret" {
		t.Fatalf("password-env = %q", a.Password)
	}

	oldStdin := authStdin
	authStdin = strings.NewReader("stdin-secret\n")
	defer func() { authStdin = oldStdin }()
	a = AuthFlags{}
	fs = flag.NewFlagSet("test", flag.ContinueOnError)
	fs.SetOutput(io.Discard)
	a.Register(fs)
	if err := ParseInterspersed(fs, []string{"--password-stdin", "-u", "alice"}); err != nil {
		t.Fatal(err)
	}
	if a.Password != "stdin-secret" || a.User != "alice" {
		t.Fatalf("password-stdin parse: %+v", a)
	}
	if fs.NArg() != 0 {
		t.Fatalf("boolean --password-stdin swallowed an argument: %v", fs.Args())
	}

	oldTerminal, oldRead := authIsTerminal, authReadPassword
	oldPrompt := authPromptOutput
	authIsTerminal = func() bool { return true }
	var promptBuf bytes.Buffer
	authPromptOutput = &promptBuf
	authReadPassword = func() ([]byte, error) { return []byte("prompt-secret"), nil }
	defer func() {
		authIsTerminal, authReadPassword, authPromptOutput = oldTerminal, oldRead, oldPrompt
	}()
	a = AuthFlags{}
	fs = flag.NewFlagSet("test", flag.ContinueOnError)
	fs.SetOutput(io.Discard)
	a.Register(fs)
	if err := fs.Parse([]string{"--password-prompt"}); err != nil {
		t.Fatal(err)
	}
	if a.Password != "prompt-secret" {
		t.Fatalf("password-prompt = %q", a.Password)
	}
	if strings.Contains(promptBuf.String(), "prompt-secret") {
		t.Fatalf("hidden prompt echoed the secret: %q", promptBuf.String())
	}
}

func TestAuthFlagsPasswordEnvMissingFails(t *testing.T) {
	var a AuthFlags
	fs := flag.NewFlagSet("test", flag.ContinueOnError)
	fs.SetOutput(io.Discard)
	a.Register(fs)
	if err := fs.Parse([]string{"--password-env", "ADIOE_MISSING_PASSWORD_VAR"}); err == nil {
		t.Fatal("missing password environment variable should fail parsing")
	}
}

func TestAuthFlagsPromptRequiresTerminal(t *testing.T) {
	old := authIsTerminal
	authIsTerminal = func() bool { return false }
	defer func() { authIsTerminal = old }()
	if _, err := ReadHiddenPassword("Password: ", io.Discard); err == nil {
		t.Fatal("hidden prompt without terminal must fail")
	}
}

func TestAuthFlagsRealmKDCList(t *testing.T) {
	var a AuthFlags
	fs := flag.NewFlagSet("test", flag.ContinueOnError)
	fs.SetOutput(io.Discard)
	a.Register(fs)
	if err := fs.Parse([]string{"--realm-kdc", "other.local=dc02.other.local", "--realm-kdc", "third.local=dc03.third.local"}); err != nil {
		t.Fatal(err)
	}
	if a.RealmKDCs["OTHER.LOCAL"] != "dc02.other.local" || a.RealmKDCs["THIRD.LOCAL"] != "dc03.third.local" {
		t.Fatalf("realm-kdc map = %+v", a.RealmKDCs)
	}
	if err := fs.Parse([]string{"--realm-kdc", "missing-host"}); err == nil {
		t.Fatal("malformed --realm-kdc should fail")
	}
}

func TestAuthConfirmDoesNotPrompt(t *testing.T) {
	oldTerminal, oldRead := authIsTerminal, authReadPassword
	prompted := false
	authIsTerminal = func() bool { prompted = true; return true }
	authReadPassword = func() ([]byte, error) { prompted = true; return nil, nil }
	defer func() { authIsTerminal, authReadPassword = oldTerminal, oldRead }()
	var a AuthFlags
	confirm := false
	fs := flag.NewFlagSet("test", flag.ContinueOnError)
	fs.SetOutput(io.Discard)
	a.Register(fs)
	boolAlias(fs, "confirm", "confirm", &confirm)
	if err := fs.Parse([]string{"--confirm"}); err != nil {
		t.Fatal(err)
	}
	if !confirm || prompted {
		t.Fatalf("--confirm unexpectedly prompted or failed: confirm=%v prompted=%v", confirm, prompted)
	}
}
