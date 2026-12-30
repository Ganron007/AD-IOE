package directory

import (
	"testing"

	gldap "github.com/go-ldap/ldap/v3"

	"github.com/Ganron007/AD-IOE/internal/adapters/acl"
	aclmodify "github.com/Ganron007/AD-IOE/internal/adapters/acl/modify"
	"github.com/Ganron007/AD-IOE/internal/core/model"
)

func sdWithACEs(t *testing.T, baseSDDL string, add ...aclmodify.ACETemplate) string {
	t.Helper()
	raw, err := aclmodify.EncodeSDDL(baseSDDL)
	if err != nil {
		t.Fatalf("EncodeSDDL: %v", err)
	}
	for i := range add {
		raw, err = aclmodify.ModifyDACL(raw, &add[i], nil)
		if err != nil {
			t.Fatalf("ModifyDACL: %v", err)
		}
	}
	return string(raw)
}

func TestADCSInventoryFromEntries(t *testing.T) {
	const baseSDDL = "O:SYG:SYD:"
	tplSD := sdWithACEs(t, baseSDDL, aclmodify.ACETemplate{
		TrusteeSID: "S-1-5-21-1-2-3-1105", Mask: 0x00000100, ExtendedRightGUID: acl.GUIDCertificateEnrollment,
	})
	caSD := sdWithACEs(t, baseSDDL,
		aclmodify.ACETemplate{TrusteeSID: "S-1-5-21-1-2-3-1105", Mask: acl.CAManageCA},
		aclmodify.ACETemplate{TrusteeSID: "S-1-5-21-1-2-3-1106", Mask: acl.CAManageCertificates},
	)
	containerSD := sdWithACEs(t, baseSDDL, aclmodify.ACETemplate{TrusteeSID: "S-1-5-21-1-2-3-1105", Mask: 0x10000000})

	tpl := entry("CN=Vuln,CN=Certificate Templates,CN=Public Key Services,CN=Services,CN=Configuration,DC=lab,DC=local", map[string][]string{
		"objectClass":                   {"top", "pKICertificateTemplate"},
		"name":                          {"VulnTemplate"},
		"displayName":                   {"Vulnerable"},
		"msPKI-Certificate-Name-Flag":   {"1"},
		"msPKI-Enrollment-Flag":         {"524294"}, // CT_FLAG_NO_SECURITY_EXTENSION (0x80000) | CT_FLAG_PEND_ALL_REQUESTS (0x2)
		"msPKI-RA-Signature":            {"1"},
		"pKIExtendedKeyUsage":           {"1.3.6.1.5.5.7.3.2"},
		"msPKI-Template-Schema-Version": {"2"},
		"nTSecurityDescriptor":          {tplSD},
	})
	ca := entry("CN=LAB-CA,CN=Enrollment Services,CN=Public Key Services,CN=Services,CN=Configuration,DC=lab,DC=local", map[string][]string{
		"objectClass":          {"top", "pKIEnrollmentService"},
		"name":                 {"LAB-CA"},
		"dNSHostName":          {"ca01.lab.local"},
		"certificateTemplates": {"VulnTemplate"},
		"flags":                {"262144"}, // EDITF_ATTRIBUTESUBJECTALTNAME2 (0x40000)
		"nTSecurityDescriptor": {caSD},
	})
	container := entry("CN=NTAuthCertificates,CN=Public Key Services,CN=Services,CN=Configuration,DC=lab,DC=local", map[string][]string{
		"objectClass":          {"top", "certificationAuthority"},
		"name":                 {"NTAuthCertificates"},
		"nTSecurityDescriptor": {containerSD},
	})

	weak := uint32(0)
	enc := false
	ents := ADCSInventoryFromEntries([]*gldap.Entry{tpl}, []*gldap.Entry{ca}, []*gldap.Entry{container}, ADCSOptions{
		ArtifactID:                          "art-adcs",
		IncludeACLs:                         true,
		StrongCertificateBindingEnforcement: &weak,
		ICPREncryptionRequired:              &enc,
		HTTPEnrollmentCAs:                   []string{"LAB-CA"},
	})
	byType := map[string][]model.Entity{}
	for _, e := range ents {
		byType[e.Type] = append(byType[e.Type], e)
		if len(e.EvidenceRefs) == 0 {
			t.Errorf("entity %s|%s missing evidence", e.Type, e.Key)
		}
	}
	if len(byType["certificate_template"]) != 1 {
		t.Fatalf("templates: %+v", byType["certificate_template"])
	}
	tplEnt := byType["certificate_template"][0].Data
	if tplEnt["low_priv_enrollment"] != true || tplEnt["no_security_extension"] != true ||
		tplEnt["manager_approval"] != true || tplEnt["ra_signatures"] != uint32(1) {
		t.Errorf("template flags: %+v", tplEnt)
	}
	if ep, _ := tplEnt["enrollment_principals"].([]string); len(ep) != 1 {
		t.Errorf("enrollment_principals = %+v", tplEnt["enrollment_principals"])
	}
	if pub, _ := tplEnt["published_by"].([]string); len(pub) != 1 || pub[0] != "LAB-CA" {
		t.Errorf("published_by = %+v", tplEnt["published_by"])
	}
	if len(byType["ca"]) != 1 {
		t.Fatalf("ca entities: %+v", byType["ca"])
	}
	caData := byType["ca"][0].Data
	if caData["flags"] != uint32(0x40000) {
		t.Errorf("ca flags: %+v", caData)
	}
	if _, ok := caData["edit_flags"]; ok {
		t.Errorf("CA registry EditFlags must not be inferred from LDAP object flags: %+v", caData)
	}
	if caData["http_enrollment"] != true {
		t.Errorf("ca http_enrollment: %+v", caData)
	}
	if _, ok := caData["manage_ca_principals"]; ok {
		t.Errorf("CA management rights must not be derived from an AD object DACL: %+v", caData)
	}
	if _, ok := caData["manage_certificates_principals"]; ok {
		t.Errorf("CA management rights must not be derived from an AD object DACL: %+v", caData)
	}
	if len(byType["pki_container"]) != 1 || byType["pki_container"][0].Data["acl_dangerous_count"] != 1 {
		t.Errorf("pki_container: %+v", byType["pki_container"])
	}
	if len(byType["adcs_config"]) != 1 {
		t.Fatalf("adcs_config: %+v", byType["adcs_config"])
	}
	cfg := byType["adcs_config"][0].Data
	if cfg["weak_cert_binding"] != true || cfg["icpr_encryption_required"] != false {
		t.Errorf("adcs_config = %+v", cfg)
	}
	// ACEs: one template enrollment ACE, two CA ACEs, one container ACE.
	aces := byType["ace"]
	if len(aces) != 4 {
		t.Fatalf("got %d ACEs: %+v", len(aces), aces)
	}
	var sawEnroll, sawContainerDanger bool
	for _, a := range aces {
		if a.Data["ca_manage_ca"] == true || a.Data["ca_manage_certificates"] == true {
			t.Errorf("CA manage bits must not be projected from an AD object ACE: %+v", a.Data)
		}
		switch a.Data["object_type"] {
		case "certificate_template":
			if a.Data["enroll_right"] == true {
				sawEnroll = true
			}
			if a.Data["dangerous"] == true {
				t.Errorf("ordinary certificate-enrollment ACE must not be dangerous: %+v", a.Data)
			}
		case "pki_container":
			if a.Data["dangerous"] == true {
				sawContainerDanger = true
			}
		}
	}
	if !sawEnroll || !sawContainerDanger {
		t.Errorf("missing ACE flags: enroll=%v container=%v", sawEnroll, sawContainerDanger)
	}
}

func TestADCSInventoryWithoutACLs(t *testing.T) {
	tpl := entry("CN=Plain,CN=Certificate Templates,CN=Public Key Services,CN=Services,CN=Configuration,DC=lab,DC=local", map[string][]string{
		"objectClass": {"top", "pKICertificateTemplate"},
		"name":        {"Plain"},
		"flags":       {"0"},
	})
	ents := ADCSInventoryFromEntries([]*gldap.Entry{tpl}, nil, nil, ADCSOptions{ArtifactID: "art-1"})
	if len(ents) != 1 || ents[0].Type != "certificate_template" {
		t.Fatalf("unexpected entities: %+v", ents)
	}
	if _, ok := ents[0].Data["low_priv_enrollment"]; ok {
		t.Errorf("ACL-derived data present without IncludeACLs: %+v", ents[0].Data)
	}
	if v, ok := ents[0].Data["enrollee_supplies_subject"]; ok && v != false {
		t.Errorf("unexpected name flag: %+v", ents[0].Data)
	}
	if v, ok := ents[0].Data["no_security_extension"]; ok && v != false {
		t.Errorf("unexpected no_security_extension: %+v", ents[0].Data)
	}
}
