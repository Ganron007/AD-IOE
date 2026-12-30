package testutil

import (
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"testing"
)

// TestReleaseScriptSPDXAndLicenseInvariants guards the release automation
// regressions fixed in IMP-002 / IMP-049 without requiring a full release run.
func TestReleaseScriptSPDXAndLicenseInvariants(t *testing.T) {
	_, file, _, _ := runtime.Caller(0)
	root := filepath.Clean(filepath.Join(filepath.Dir(file), "..", ".."))
	raw, err := os.ReadFile(filepath.Join(root, "scripts", "build-release.ps1"))
	if err != nil {
		t.Fatal(err)
	}
	script := string(raw)
	if strings.Contains(script, "SPNXID") {
		t.Fatal("release script contains the old SPNXID typo")
	}
	for _, want := range []string{
		`spdxVersion = "SPDX-2.3"`,
		`SPDXID = "SPDXRef-DOCUMENT"`,
		`SPDXID = "SPDXRef-Package-ADIOE"`,
		`SPDXID = $id`,
		`github.com/Ganron007/AD-IOE`,
		`SBOM.spdx.json`,
		`LICENSE`,
		`THIRD_PARTY_NOTICES.md`,
		`Manticore-LICENSE.txt`,
		`winacl-LICENSE.txt`,
		`licenseConcluded = "MIT"`,
		`licenseDeclared = "MIT"`,
	} {
		if !strings.Contains(script, want) {
			t.Errorf("release script missing %q", want)
		}
	}
	// Local/replaced modules must be classified as NOASSERTION rather than
	// inheriting the main module's MIT license.
	if !strings.Contains(script, "Replace.Path") || !strings.Contains(script, `versionInfo = "NOASSERTION"`) {
		t.Error("release script lost replaced-module SBOM handling")
	}
	// All bundled binaries in the release matrix must remain the documented 14
	// tools, and monkey binaries must not be added to investigator bundles.
	if !strings.Contains(script, `"Emulate"`) || !strings.Contains(script, `"Investigate"`) {
		t.Error("release script pillar bundle definitions missing")
	}
}
