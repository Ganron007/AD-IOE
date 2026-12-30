package rules

import (
	"strings"

	"github.com/Ganron007/AD-IOE/internal/core/model"
)

// ADCSRules returns the ADCS certificate-template and CA exposure rules.
func ADCSRules() []Rule {
	return []Rule{
		NewRule(RuleSpec{
			ID:              "ADCS-001",
			Title:           "ESC1 — certificate template permits enrollee-supplied subject",
			Description:     "A certificate template allows the enrollee to supply a subject (msPKI-Certificate-Name-Flag ENROLLEE_SUPPLIES_SUBJECT) and permits client authentication, enabling impersonation of any account.",
			AttackTechnique: "T1649",
			Remediation:     "Remove the ENROLLEE_SUPPLIES_SUBJECT flag or require manager approval; restrict enrollment rights.",
			Severity:        model.SeverityHigh,
			Check: func(ctx Context) []Hit {
				var hits []Hit
				for _, e := range entitiesOfType(ctx, "certificate_template") {
					ens, _ := boolField(e, "enrollee_supplies_subject")
					clientAuth, _ := boolField(e, "client_auth")
					anyPurpose, _ := boolField(e, "any_purpose")
					if !ens || !(clientAuth || anyPurpose) {
						continue
					}
					emit, gated, lowPriv, managerApproval, raSignatures := adcsTemplateEnrollmentGate(e)
					if !emit {
						continue
					}
					details := map[string]any{
						"name":                      templateName(e),
						"enrollee_supplies_subject": true,
						"client_auth":               clientAuth,
						"any_purpose":               anyPurpose,
						"manager_approval":          managerApproval,
						"ra_signatures":             raSignatures,
					}
					if lp, ok := boolField(e, "low_priv_enrollment"); ok {
						details["low_priv_enrollment"] = lp && lowPriv
					}
					hit := Hit{Subject: e, Details: details}
					if gated {
						hit.Severity = model.SeverityLow
						details["gated"] = true
					}
					hits = append(hits, hit)
				}
				return hits
			},
		}),
		NewRule(RuleSpec{
			ID:              "ADCS-003",
			Title:           "ESC3 — certificate template has Certificate Request Agent EKU",
			Description:     "A template carries the Certificate Request Agent (enrollment agent) EKU, enabling on-behalf-of enrollment of other users.",
			AttackTechnique: "T1649",
			Remediation:     "Remove the Certificate Request Agent EKU from templates that do not require it and restrict enrollment.",
			Severity:        model.SeverityHigh,
			Check: func(ctx Context) []Hit {
				var hits []Hit
				for _, e := range entitiesOfType(ctx, "certificate_template") {
					agent, _ := boolField(e, "enrollment_agent")
					lowPriv, _ := boolField(e, "low_priv_enrollment")
					if agent && lowPriv {
						hits = append(hits, Hit{Subject: e, Details: map[string]any{"name": templateName(e), "enrollment_agent": true, "low_priv_enrollment": true}})
					}
				}
				return hits
			},
		}),
		NewRule(RuleSpec{
			ID:              "ADCS-002",
			Title:           "ESC2 — certificate template has Any Purpose EKU",
			Description:     "A certificate template includes the Any Purpose EKU (2.5.29.37.0), allowing the issued certificate to be used for any purpose including client authentication.",
			AttackTechnique: "T1649",
			Remediation:     "Remove the Any Purpose EKU or restrict enrollment to approved principals.",
			Severity:        model.SeverityHigh,
			Check: func(ctx Context) []Hit {
				var hits []Hit
				for _, e := range entitiesOfType(ctx, "certificate_template") {
					if v, _ := boolField(e, "any_purpose"); !v {
						continue
					}
					emit, gated, lowPriv, managerApproval, raSignatures := adcsTemplateEnrollmentGate(e)
					if !emit {
						continue
					}
					details := map[string]any{
						"name":             templateName(e),
						"any_purpose":      true,
						"manager_approval": managerApproval,
						"ra_signatures":    raSignatures,
					}
					if lp, ok := boolField(e, "low_priv_enrollment"); ok {
						details["low_priv_enrollment"] = lp && lowPriv
					}
					hit := Hit{Subject: e, Details: details}
					if gated {
						hit.Severity = model.SeverityLow
						details["gated"] = true
					}
					hits = append(hits, hit)
				}
				return hits
			},
		}),
		NewRule(RuleSpec{
			ID:              "ADCS-004",
			Title:           "ESC4 — certificate template ACL writable by a low-privileged principal",
			Description:     "A non-privileged principal holds dangerous write rights (GenericAll, GenericWrite, WriteDacl, WriteOwner or WriteProperty) over a certificate template, allowing modification of template flags to enable ESC1-style abuse.",
			AttackTechnique: "T1649",
			Remediation:     "Restrict write access to certificate templates to PKI administrators; review and remove unexpected ACEs.",
			Severity:        model.SeverityHigh,
			Check: func(ctx Context) []Hit {
				return objectACLHits(ctx, func(e model.Entity) bool {
					ot := strings.ToLower(strings.TrimSpace(strField(e, "object_type")))
					return ot == "certificate_template" || ot == "pki_certificate_template"
				}, "template")
			},
		}),
		NewRule(RuleSpec{
			ID:              "ADCS-005",
			Title:           "ESC5 — CA/PKI object ACL writable by a low-privileged principal",
			Description:     "A non-privileged principal holds dangerous write rights over a CA or PKI container object (pKIEnrollmentService, Certification Authorities, Enrollment Services, NTAuthCertificates or AIA), enabling PKI takeover.",
			AttackTechnique: "T1649",
			Remediation:     "Restrict write access to CA and PKI containers to PKI administrators and tier-0 accounts.",
			Severity:        model.SeverityHigh,
			Check: func(ctx Context) []Hit {
				return objectACLHits(ctx, func(e model.Entity) bool {
					switch strings.ToLower(strings.TrimSpace(strField(e, "object_type"))) {
					case "ca", "certificate_authority", "pki_object", "pki_container":
						return true
					}
					return false
				}, "pki_object")
			},
		}),
		NewRule(RuleSpec{
			ID:              "ADCS-006",
			Title:           "ESC6 — EDITF_ATTRIBUTESUBJECTALTNAME2 enabled on CA",
			Description:     "The Certification Authority has the EDITF_ATTRIBUTESUBJECTALTNAME2 (0x00040000) policy flag set, allowing any template to request an arbitrary subjectAltName.",
			AttackTechnique: "T1649",
			Remediation:     "Clear EDITF_ATTRIBUTESUBJECTALTNAME2 on the CA (certutil -setreg policy\\EditFlags -EDITF_ATTRIBUTESUBJECTALTNAME2) and restart the CA service.",
			Severity:        model.SeverityHigh,
			Check: func(ctx Context) []Hit {
				var hits []Hit
				for _, e := range entitiesOfType(ctx, "ca") {
					flags, ok := numericField(e, "edit_flags")
					if !ok || flags&CAEditFlagAttributeSubjectAltName2 == 0 {
						continue
					}
					hits = append(hits, Hit{Subject: e, Details: map[string]any{
						"ca":         caName(e),
						"edit_flags": flags,
					}})
				}
				return hits
			},
		}),
		NewRule(RuleSpec{
			ID:              "ADCS-007",
			Title:           "ESC7 — CA management rights held by a low-privileged principal",
			Description:     "A non-privileged principal holds ManageCA or ManageCertificates rights on a Certification Authority, enabling template/publication changes or certificate issuance/revocation abuse.",
			AttackTechnique: "T1649",
			Remediation:     "Remove CA management rights from non-PKI principals (CA security descriptor / certsrv roles).",
			Severity:        model.SeverityHigh,
			Check: func(ctx Context) []Hit {
				var hits []Hit
				for _, e := range entitiesOfType(ctx, "ca") {
					if principals := stringSliceField(e, "manage_ca_principals"); len(principals) > 0 {
						hits = append(hits, Hit{Subject: e, Details: map[string]any{
							"ca": caName(e), "right": "ManageCA", "principals": principals,
						}})
					}
					if principals := stringSliceField(e, "manage_certificates_principals"); len(principals) > 0 {
						hits = append(hits, Hit{Subject: e, Details: map[string]any{
							"ca": caName(e), "right": "ManageCertificates", "principals": principals,
						}})
					}
				}
				// CA-object ACEs carrying the CA ManageCA (0x1) or
				// ManageCertificates (0x2) bits flagged by the ADCS inventory.
				for _, e := range entitiesOfType(ctx, "ace") {
					ot := strings.ToLower(strField(e, "object_type"))
					if ot != "ca" && ot != "certificate_authority" {
						continue
					}
					if !aceAllowType(e) || isPrivilegedTrusteeEntity(e) {
						continue
					}
					var rights []string
					if v, _ := boolField(e, "ca_manage_ca"); v {
						rights = append(rights, "ManageCA")
					}
					if v, _ := boolField(e, "ca_manage_certificates"); v {
						rights = append(rights, "ManageCertificates")
					}
					if len(rights) == 0 {
						continue
					}
					hits = append(hits, Hit{Subject: e, Details: map[string]any{
						"ca":           strField(e, "object_name"),
						"trustee_sid":  strField(e, "trustee_sid"),
						"trustee_name": strField(e, "trustee_name"),
						"rights":       rights,
					}})
				}
				return hits
			},
		}),
		NewRule(RuleSpec{
			ID:              "ADCS-008",
			Title:           "ESC8 — ADCS HTTP enrollment endpoint exposed",
			Description:     "A CA/ADCS HTTP enrollment endpoint (web enrollment or CES) is marked as exposed over HTTP, providing an NTLM relay surface for certificate issuance.",
			AttackTechnique: "T1649",
			Remediation:     "Enable HTTPS with Extended Protection for Authentication and EPA/channel binding on ADCS web endpoints, or disable web enrollment.",
			Severity:        model.SeverityMedium,
			Check: func(ctx Context) []Hit {
				var hits []Hit
				for _, e := range ctx.Entities {
					if e.Type != "ca" && e.Type != "domain" && e.Type != "adcs_endpoint" {
						continue
					}
					http, _ := boolField(e, "http_enrollment")
					if !http {
						// webEnrollment=true only means the CA advertises a web
						// endpoint; it says nothing about HTTP or EPA. Require an
						// explicitly observed plaintext HTTP endpoint.
						continue
					}
					hits = append(hits, Hit{Subject: e, Details: map[string]any{
						"entity": entityLabel(e), "http_enrollment": true,
					}})
				}
				return hits
			},
		}),
		NewRule(RuleSpec{
			ID:              "ADCS-009",
			Title:           "ESC9/ESC10/ESC11 — newer ADCS escalation conditions (data-driven)",
			Description:     "Data-driven ADCS checks: ESC9 (NO_SECURITY_EXTENSION template with enrollee-supplied subject), ESC10 (weak certificate binding enforcement, StrongCertificateBindingEnforcement < 2) and ESC11 (ICP RPC interface without encryption).",
			AttackTechnique: "T1649",
			Remediation:     "Remove CT_FLAG_NO_SECURITY_EXTENSION from templates, set StrongCertificateBindingEnforcement to 2, and require encryption on the CA RPC interface (IF_ENFORCEENCRYPTICERTREQUEST).",
			Severity:        model.SeverityHigh,
			Check: func(ctx Context) []Hit {
				var hits []Hit
				for _, e := range entitiesOfType(ctx, "certificate_template") {
					ens, _ := boolField(e, "enrollee_supplies_subject")
					noSec, _ := boolField(e, "no_security_extension")
					flagNoSec := false
					if v, ok := numericField(e, "enrollment_flag"); ok && v&esc9NoSecurityExtensionFlag != 0 {
						flagNoSec = true
					}
					weakBinding, _ := boolField(e, "weak_cert_binding")
					// ESC9 also requires the template to allow client auth or
					// any purpose when the flag is set.
					authUse := false
					if v, _ := boolField(e, "client_auth"); v {
						authUse = true
					}
					if v, _ := boolField(e, "any_purpose"); v {
						authUse = true
					}
					if (noSec || flagNoSec) && ens && authUse {
						details := map[string]any{"name": templateName(e), "variant": "ESC9"}
						if weakBinding {
							details["weak_cert_binding"] = true
						}
						hits = append(hits, Hit{Subject: e, Details: details})
					}
				}
				for _, e := range ctx.Entities {
					if e.Type != "domain" && e.Type != "ca" && e.Type != "adcs_config" {
						continue
					}
					if v, ok := numericField(e, "strong_certificate_binding_enforcement"); ok && v < 2 {
						hits = append(hits, Hit{Subject: e, Details: map[string]any{
							"entity": entityLabel(e), "variant": "ESC10",
							"strong_certificate_binding_enforcement": v,
						}})
					}
					icpr, hasICPR := boolField(e, "icpr_encryption_required")
					rpcEnc, hasRPC := boolField(e, "rpc_encryption_required")
					if (hasICPR && !icpr) || (hasRPC && !rpcEnc) {
						details := map[string]any{"entity": entityLabel(e), "variant": "ESC11"}
						if hasICPR && !icpr {
							details["icpr_encryption_required"] = false
						}
						if hasRPC && !rpcEnc {
							details["rpc_encryption_required"] = false
						}
						hits = append(hits, Hit{Subject: e, Details: details})
					}
				}
				return hits
			},
		}),
	}
}

// adcsTemplateEnrollmentGate decides whether an ESC1/ESC2 template finding is
// actionable. Enrollment ACL data (low_priv_enrollment) is honored only when
// present; explicit false means enrollment is restricted to privileged or
// gated principals and no hit is emitted. Manager approval or required RA
// signatures downgrade the finding to low severity rather than High.
func adcsTemplateEnrollmentGate(e model.Entity) (emit, gated, lowPriv bool, managerApproval bool, raSignatures int64) {
	if lp, ok := boolField(e, "low_priv_enrollment"); ok {
		if !lp {
			return false, false, false, false, 0
		}
		lowPriv = true
	}
	managerApproval, _ = boolField(e, "manager_approval")
	raSignatures, _ = numericField(e, "ra_signatures")
	gated = managerApproval || raSignatures > 0
	return true, gated, lowPriv, managerApproval, raSignatures
}

// objectACLHits returns findings for dangerous allow ACEs on objects matching
// predicate whose trustee is not a privileged principal.
func objectACLHits(ctx Context, predicate func(model.Entity) bool, kind string) []Hit {
	var hits []Hit
	for _, e := range entitiesOfType(ctx, "ace") {
		if !predicate(e) {
			continue
		}
		dangerous, _ := boolField(e, "dangerous")
		if !dangerous || !aceAllowType(e) || isPrivilegedTrusteeEntity(e) {
			continue
		}
		if v, _ := boolField(e, "inherit_only"); v {
			continue
		}
		hits = append(hits, Hit{Subject: e, Details: map[string]any{
			"kind":              kind,
			"object_dn":         strField(e, "object_dn"),
			"object_name":       strField(e, "object_name"),
			"trustee_sid":       strField(e, "trustee_sid"),
			"trustee_name":      strField(e, "trustee_name"),
			"rights":            stringSliceField(e, "rights"),
			"dangerous_reasons": stringSliceField(e, "dangerous_reasons"),
		}})
	}
	return hits
}

func caName(e model.Entity) string {
	if n := strField(e, "name"); n != "" {
		return n
	}
	return e.Name
}

func templateName(e model.Entity) string {
	if n := strField(e, "name"); n != "" {
		return n
	}
	return e.Name
}
