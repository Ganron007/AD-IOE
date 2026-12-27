package keycred

import (
	"crypto/rand"
	"crypto/rsa"
	"strings"
	"testing"
	"time"

	"github.com/TheManticoreProject/Manticore/windows/cng/bcrypt/keys"

	"github.com/Ganron007/AD-IOE/internal/adapters/keycred/compose"
)

func farFuture() time.Time { return time.Now().UTC().Add(72 * time.Hour) }

func TestComposeParseRoundTrip(t *testing.T) {
	priv, err := rsa.GenerateKey(rand.Reader, 2048)
	if err != nil {
		t.Fatalf("GenerateKey: %v", err)
	}
	pubBlob, err := keys.NewBCRYPT_RSA_PUBLIC_KEY(&priv.PublicKey).Marshal()
	if err != nil {
		t.Fatalf("Marshal public blob: %v", err)
	}
	const target = "CN=WS01,CN=Computers,DC=lab,DC=local"
	value, err := compose.ComposeForComputer(target, pubBlob)
	if err != nil {
		t.Fatalf("ComposeForComputer: %v", err)
	}
	if !strings.HasPrefix(value, "B:") || !strings.HasSuffix(strings.ToUpper(value), strings.ToUpper(target)) && !strings.HasSuffix(value, target) {
		t.Fatalf("unexpected DNWithBinary: %.80s", value)
	}
	cred, err := ParseDNWithBinary(value)
	if err != nil {
		t.Fatalf("ParseDNWithBinary: %v", err)
	}
	if cred.IntegrityValid != true {
		t.Errorf("integrity invalid: %+v", cred)
	}
	if cred.UsageValue == 0 {
		t.Errorf("usage not parsed: %+v", cred)
	}
	if cred.KeyHash == "" || cred.KeyMaterialFP == "" {
		t.Errorf("key hash/fingerprint missing: %+v", cred)
	}
	if cred.Anomalous {
		// A composed computer key with a zero timestamp may trip future/other
		// checks; report what happened for debugging but only require no
		// invalid-integrity anomaly.
		for _, r := range cred.AnomalyReasons {
			if r == "invalid-integrity" {
				t.Errorf("unexpected integrity anomaly: %+v", cred)
			}
		}
	}
	all, err := ParseAll([]string{value})
	if err != nil || len(all) != 1 {
		t.Fatalf("ParseAll: len=%d err=%v", len(all), err)
	}
}

func TestParseDNWithBinaryRejectsGarbage(t *testing.T) {
	for _, in := range []string{"", "   ", "not-a-dnb", "B:zz:00:CN=x"} {
		if _, err := ParseDNWithBinary(in); err == nil {
			t.Errorf("ParseDNWithBinary(%q) accepted garbage", in)
		}
	}
}

func TestUsageNames(t *testing.T) {
	if UsageName(0) == "" || !strings.HasPrefix(UsageName(200), "Unknown(") {
		t.Errorf("unexpected usage names")
	}
}

func TestClassifyAnomalies(t *testing.T) {
	c := Credential{UsageValue: 0, IntegrityValid: false, SourceValue: 1, CreationTime: farFuture()}
	// UsageValue 0 is KeyUsage_AdminKey; source 1 is AzureAD.
	Classify(&c)
	if !c.Anomalous {
		t.Fatalf("expected anomalies: %+v", c)
	}
	joined := strings.Join(c.AnomalyReasons, ",")
	for _, want := range []string{"admin-key", "invalid-integrity", "azuread-source", "future-creation-time"} {
		if !strings.Contains(joined, want) {
			t.Errorf("reasons %q missing %q", joined, want)
		}
	}
	if !c.PrivilegedKey || !c.SuspiciousSource {
		t.Errorf("flags not set: %+v", c)
	}
	clean := Credential{UsageValue: 1, IntegrityValid: true, SourceValue: 0}
	Classify(&clean)
	if clean.Anomalous {
		t.Errorf("clean credential flagged: %+v", clean)
	}
}

func TestSHA256Hex(t *testing.T) {
	if got := SHA256Hex([]byte("abc")); got != "ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad" {
		t.Errorf("sha256 = %s", got)
	}
}
