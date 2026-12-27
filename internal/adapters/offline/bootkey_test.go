package offline

import (
	"encoding/hex"
	"testing"
)

func TestParseBootKeyHexPermutation(t *testing.T) {
	// Raw scrambled bytes 00..ff permuted with [8,5,4,2,11,9,13,3,0,6,1,12,14,10,15,7].
	got, err := parseBootKeyHex("00112233445566778899aabbccddeeff")
	if err != nil {
		t.Fatalf("parseBootKeyHex: %v", err)
	}
	want := "88554422bb99dd33006611cceeaaff77"
	if hex.EncodeToString(got) != want {
		t.Fatalf("boot key = %x, want %s", got, want)
	}
	if _, err := parseBootKeyHex("zzzz"); err == nil {
		t.Fatal("invalid hex must fail")
	}
	if _, err := parseBootKeyHex("00112233"); err == nil {
		t.Fatal("short scrambled key must fail")
	}
}

func TestDeriveBootKeyFromHive(t *testing.T) {
	for _, asUTF16 := range []bool{false, true} {
		path := writeTempHive(t, buildSystemHive("00112233445566778899aabbccddeeff", asUTF16))
		key, err := DeriveBootKey(path)
		if err != nil {
			t.Fatalf("DeriveBootKey(utf16=%v): %v", asUTF16, err)
		}
		if got, want := hex.EncodeToString(key), "88554422bb99dd33006611cceeaaff77"; got != want {
			t.Fatalf("DeriveBootKey(utf16=%v) = %s, want %s", asUTF16, got, want)
		}
	}
}

func TestDeriveBootKeyFallbackControlSet(t *testing.T) {
	// No Select\Current; ControlSet001 should be chosen as fallback.
	root := buildSystemHive("00112233445566778899aabbccddeeff", false)
	root.Subkeys = root.Subkeys[1:] // drop Select
	path := writeTempHive(t, root)
	key, err := DeriveBootKey(path)
	if err != nil {
		t.Fatalf("DeriveBootKey fallback: %v", err)
	}
	if len(key) != 16 {
		t.Fatalf("key length = %d", len(key))
	}
}
