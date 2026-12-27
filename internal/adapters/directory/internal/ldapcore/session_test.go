package ldapcore

import "testing"

type fakeSessionConfigurer struct {
	spnHost      string
	ntlmSeal     bool
	startTLS     bool
	skipVerify   bool
	pageSize     uint32
	spnCallCount int
}

func (f *fakeSessionConfigurer) SetKerberosSPNHostname(host string) {
	f.spnHost = host
	f.spnCallCount++
}
func (f *fakeSessionConfigurer) SetNTLMSealing()         { f.ntlmSeal = true }
func (f *fakeSessionConfigurer) SetStartTLS(v bool)      { f.startTLS = v }
func (f *fakeSessionConfigurer) SetTLSSkipVerify(v bool) { f.skipVerify = v }
func (f *fakeSessionConfigurer) SetPageSize(n uint32)    { f.pageSize = n }

func TestConfigureSessionPinnedNTLMAndKerberosUseLogicalHostname(t *testing.T) {
	const logical = "dc01.lab.local"
	const pinned = "192.0.2.10"

	ntlm := ConnectOptions{Host: logical, DialHost: pinned, User: "alice", Password: "secret"}
	fs := &fakeSessionConfigurer{}
	configureSession(fs, ntlm, logical, pinned)
	if fs.spnHost != logical {
		t.Fatalf("pinned NTLM SPN/TargetName host = %q, want %q", fs.spnHost, logical)
	}
	if !fs.ntlmSeal {
		t.Fatal("pinned plain-TCP NTLM should enable sealing")
	}

	kerb := ConnectOptions{Host: logical, DialHost: pinned, UseKerberos: true, User: "alice"}
	fs = &fakeSessionConfigurer{}
	configureSession(fs, kerb, logical, pinned)
	if fs.spnHost != logical {
		t.Fatalf("pinned Kerberos SPN host = %q, want %q", fs.spnHost, logical)
	}
	if fs.ntlmSeal {
		t.Fatal("Kerberos session must not set NTLM sealing")
	}

	unpinned := ConnectOptions{Host: logical, User: "alice", Password: "secret"}
	fs = &fakeSessionConfigurer{}
	configureSession(fs, unpinned, logical, logical)
	if fs.spnCallCount != 0 {
		t.Fatalf("unpinned session unexpectedly set SPN override: %q", fs.spnHost)
	}
}
