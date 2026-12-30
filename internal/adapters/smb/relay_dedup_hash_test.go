package smb

import (
	"bytes"
	"encoding/json"
	"strings"
	"testing"

	"github.com/TheManticoreProject/Manticore/crypto/ntlmv2"
	smb1server "github.com/TheManticoreProject/Manticore/network/smb/smb_v10/server"
)

func TestRelayDuplicateAttemptDedup(t *testing.T) {
	r := &Relay{dedup: map[string]bool{}}
	if r.duplicateAttempt("LAB", "alice", "10.0.0.10:445") {
		t.Fatal("first attempt must not be considered duplicate")
	}
	if !r.duplicateAttempt("lab", "ALICE", "10.0.0.10:445") {
		t.Fatal("same lowercase-insensitive identity/target must be deduplicated")
	}
	if r.duplicateAttempt("LAB", "bob", "10.0.0.10:445") {
		t.Fatal("different username must not be deduplicated")
	}
	if r.duplicateAttempt("LAB", "alice", "10.0.0.11:445") {
		t.Fatal("different target must not be deduplicated")
	}
	noDedup := &Relay{dedup: map[string]bool{}, noDedup: true}
	if noDedup.duplicateAttempt("LAB", "alice", "10.0.0.10:445") || noDedup.duplicateAttempt("LAB", "alice", "10.0.0.10:445") {
		t.Fatal("NoDedup must disable deduplication")
	}
}

func TestCredentialViewHashcatExportGating(t *testing.T) {
	c := smb1server.Credential{
		Domain: "DOMAIN", Username: "user",
		ServerChallenge: [8]byte{1, 0x23, 0x45, 0x67, 0x89, 0xab, 0xcd, 0xef},
		LmResponse:      make([]byte, 24),
		NtResponse:      bytes.Repeat([]byte{0xAB}, 60),
	}
	hidden := credentialView(c, false)
	if hidden.HashcatLine != "" || hidden.HashcatMode != 0 {
		t.Fatalf("default view leaked hashcat material: %+v", hidden)
	}
	raw, err := json.Marshal(hidden)
	if err != nil {
		t.Fatal(err)
	}
	if strings.Contains(string(raw), "hashcat_line") || strings.Contains(string(raw), "hashcat_mode") {
		t.Fatalf("default JSON contains hashcat fields: %s", raw)
	}
	exported := credentialView(c, true)
	if exported.HashcatLine == "" || exported.HashcatMode != ntlmv2.HashcatMode {
		t.Fatalf("export view missing hashcat line/mode: %+v", exported)
	}
	rawEvent, err := json.Marshal(RelayEvent{Identity: "LAB\\alice", Result: "ok"})
	if err != nil {
		t.Fatal(err)
	}
	if strings.Contains(string(rawEvent), "hashcat_line") {
		t.Fatalf("default relay event contains hashcat field: %s", rawEvent)
	}
}
