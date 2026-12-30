package read

import (
	"fmt"
	"sort"
	"strconv"
	"strings"

	mldap "github.com/TheManticoreProject/Manticore/network/ldap"
	gldap "github.com/go-ldap/ldap/v3"

	"github.com/Ganron007/AD-IOE/internal/adapters/acl"
	"github.com/Ganron007/AD-IOE/internal/core/model"
)

const (
	ekuClientAuth      = "1.3.6.1.5.5.7.3.2"
	ekuAnyPurpose      = "2.5.29.37.0"
	ekuEnrollmentAgent = "1.3.6.1.4.1.311.20.2.1"

	// Template flags used by the ESC rules.
	templateFlagEnrolleeSuppliesSubject = 0x00000001
	templateFlagPendAllRequests         = 0x00000002 // CT_FLAG_PEND_ALL_REQUESTS (manager approval)
	templateFlagNoSecurityExtension     = 0x00080000
	caEditFlagSubjectAltName2           = 0x00040000
)

var templateAttributes = []string{
	"name", "displayName", "flags", "msPKI-Certificate-Name-Flag", "msPKI-Enrollment-Flag",
	"pKIExtendedKeyUsage", "msPKI-Template-Schema-Version", "msPKI-RA-Signature", "objectGUID",
	"nTSecurityDescriptor", "msPKI-Certificate-Application-Policy",
}

var caAttributes = []string{
	"name", "displayName", "dNSHostName", "certificateTemplates", "flags",
	"nTSecurityDescriptor", "objectGUID", "whenCreated", "webEnrollment",
}

var pkiContainerAttributes = []string{
	"name", "displayName", "nTSecurityDescriptor", "objectGUID",
}

// ADCSOptions controls ADCS inventory projection.
type ADCSOptions struct {
	ArtifactID string
	// IncludeACLs adds nTSecurityDescriptor-derived ACE entities for
	// templates, CAs and PKI containers and computes enrollment / CA
	// management principals.
	IncludeACLs bool
	// StrongCertificateBindingEnforcement (ESC10) and ICPREncryptionRequired
	// (ESC11) come from host/CA configuration rather than LDAP. When set
	// they are emitted on an "adcs_config" entity.
	StrongCertificateBindingEnforcement *uint32
	ICPREncryptionRequired              *bool
	// HTTPEnrollmentCAs lists CA names / hostnames whose HTTP web enrollment
	// endpoint is known to be exposed (ESC8).
	HTTPEnrollmentCAs []string
}

// ADCSInventory queries the Configuration naming context for certificate
// templates, enrollment-service (CA) objects and PKI container ACLs.
func (c *Client) ADCSInventory(opts ADCSOptions) ([]model.Entity, error) {
	if c == nil || c.sess == nil {
		return nil, fmt.Errorf("directory: not connected")
	}
	configDN, err := c.namingContext("CN=Configuration")
	if err != nil {
		return nil, err
	}
	attrs := append([]string(nil), templateAttributes...)
	if !opts.IncludeACLs {
		attrs = filterACLAttr(attrs)
		opts.IncludeACLs = false
	}
	var controls []gldap.Control
	if opts.IncludeACLs {
		controls = []gldap.Control{&mldap.ControlMicrosoftSDFlags{ControlValue: int32(mldap.SECURITY_INFORMATION_DEFAULT)}}
	}
	tplEntries, err := c.sess.QueryWithControls(configDN, "(objectClass=pKICertificateTemplate)", attrs, gldap.ScopeWholeSubtree, controls)
	if err != nil {
		return nil, fmt.Errorf("directory: query certificate templates: %w", err)
	}
	pkiBase := "CN=Public Key Services,CN=Services," + configDN
	caEntries, err := c.sess.QueryWithControls("CN=Enrollment Services,"+pkiBase, "(objectClass=pKIEnrollmentService)", caAttrs(opts.IncludeACLs), gldap.ScopeWholeSubtree, controls)
	if err != nil {
		return nil, fmt.Errorf("directory: query enrollment services: %w", err)
	}
	var containerEntries []*gldap.Entry
	for _, cn := range []string{"Enrollment Services", "Certification Authorities", "NTAuthCertificates", "AIA"} {
		entries, qerr := c.sess.QueryWithControls("CN="+cn+","+pkiBase, "(objectClass=*)", containerAttrs(opts.IncludeACLs), gldap.ScopeBaseObject, controls)
		if qerr != nil {
			continue // container may be absent or unreadable
		}
		containerEntries = append(containerEntries, entries...)
	}
	return ADCSInventoryFromEntries(tplEntries, caEntries, containerEntries, opts), nil
}

func filterACLAttr(attrs []string) []string {
	out := attrs[:0:0]
	for _, a := range attrs {
		if a != "nTSecurityDescriptor" {
			out = append(out, a)
		}
	}
	return out
}

func caAttrs(includeACL bool) []string {
	attrs := append([]string(nil), caAttributes...)
	if !includeACL {
		attrs = filterACLAttr(attrs)
	}
	return attrs
}

func containerAttrs(includeACL bool) []string {
	attrs := append([]string(nil), pkiContainerAttributes...)
	if !includeACL {
		attrs = filterACLAttr(attrs)
	}
	return attrs
}

// CertificateTemplates queries the Configuration naming context for ADCS
// certificate templates and returns normalized "certificate_template" entities.
func (c *Client) CertificateTemplates(artifactID string) ([]model.Entity, error) {
	if c == nil || c.sess == nil {
		return nil, fmt.Errorf("directory: not connected")
	}
	configDN, err := c.namingContext("CN=Configuration")
	if err != nil {
		return nil, err
	}
	entries, err := c.sess.QueryWholeSubtree(configDN, "(objectClass=pKICertificateTemplate)", filterACLAttr(templateAttributes))
	if err != nil {
		return nil, fmt.Errorf("directory: query certificate templates: %w", err)
	}
	return ADCSInventoryFromEntries(entries, nil, nil, ADCSOptions{ArtifactID: artifactID}), nil
}

// TemplateEntitiesFromEntries converts pKICertificateTemplate entries into
// entities carrying the flags used by the ADCS ESC rules. It is retained as a
// convenience wrapper around ADCSInventoryFromEntries.
func TemplateEntitiesFromEntries(entries []*gldap.Entry, artifactID string) []model.Entity {
	return ADCSInventoryFromEntries(entries, nil, nil, ADCSOptions{ArtifactID: artifactID})
}

// ADCSInventoryFromEntries projects certificate-template, CA and PKI-container
// LDAP entries into entities plus (optionally) ACL-derived ACE entities. It
// performs no network I/O and is unit-tested with in-memory entries.
func ADCSInventoryFromEntries(templateEntries, caEntries, containerEntries []*gldap.Entry, opts ADCSOptions) []model.Entity {
	// First pass: SID/name maps for trustee names.
	sidNames := map[string]string{}
	dnNames := map[string]string{}
	for _, group := range [][]*gldap.Entry{templateEntries, caEntries, containerEntries} {
		for _, e := range group {
			if e == nil {
				continue
			}
			name := firstNonEmpty(e.GetAttributeValue("sAMAccountName"), e.GetAttributeValue("displayName"), e.GetAttributeValue("name"), e.DN)
			dnNames[e.DN] = name
			if raw := firstRaw(e, "objectSid"); len(raw) > 0 {
				if sid, err := SIDString(raw); err == nil {
					sidNames[sid] = name
				}
			}
		}
	}

	httpCAs := map[string]bool{}
	for _, n := range opts.HTTPEnrollmentCAs {
		if n = strings.ToLower(strings.TrimSpace(n)); n != "" {
			httpCAs[n] = true
		}
	}

	out := make([]model.Entity, 0, len(templateEntries)+len(caEntries)+len(containerEntries))
	index := map[string]int{}
	addEntity := func(e model.Entity) {
		out = append(out, e)
		index[e.Type+"|"+e.Key] = len(out) - 1
	}
	evidenceFor := func(dn string) []model.EvidenceRef {
		if opts.ArtifactID == "" {
			return nil
		}
		return []model.EvidenceRef{{ArtifactID: opts.ArtifactID, Locator: "ldap:" + dn}}
	}

	// CA templates publication map (template name → CA names).
	publishedBy := map[string][]string{}
	caNames := map[string]string{}
	for _, e := range caEntries {
		if e == nil {
			continue
		}
		caName := e.GetAttributeValue("name")
		caNames[strings.ToLower(caName)] = caName
		if host := e.GetAttributeValue("dNSHostName"); host != "" {
			caNames[strings.ToLower(host)] = caName
		}
		for _, tpl := range e.GetAttributeValues("certificateTemplates") {
			t := strings.ToLower(strings.TrimSpace(tpl))
			if t != "" {
				publishedBy[t] = append(publishedBy[t], caName)
			}
		}
	}

	// Project security descriptors into ACE entities and collect per-object
	// summaries. returns (dangerousCount, enrollPrincipals, manageCA,
	// manageCerts).
	projectSD := func(e *gldap.Entry, objectType, objectName, objectDN string) (int, []string, []string, []string) {
		if !opts.IncludeACLs {
			return 0, nil, nil, nil
		}
		raw := firstRaw(e, "nTSecurityDescriptor")
		if len(raw) == 0 {
			return 0, nil, nil, nil
		}
		sd, err := acl.ParseRaw(raw)
		if err != nil {
			return 0, nil, nil, nil
		}
		if i, ok := index["ca|"+objectDN]; ok && objectType == "ca" {
			out[i].Data["owner_sid"] = sd.OwnerSID
			out[i].Data["group_sid"] = sd.GroupSID
		}
		dangerous := 0
		var enroll, manageCA, manageCerts []string
		for _, a := range sd.DACL {
			a.ObjectDN = objectDN
			a.ObjectName = objectName
			a.ObjectType = objectType
			if a.TrusteeName == "" {
				a.TrusteeName = sidNames[a.TrusteeSID]
			}
			a.Rights = acl.RightNames(a.Mask)
			a.ExtendedRightName = acl.ExtendedRightName(a.ExtendedRightGUID)
			allow := acl.ACEIsAllow(a.TypeValue)
			privileged := acl.IsPrivilegedTrustee(acl.ACE{TrusteeSID: a.TrusteeSID, TrusteeName: a.TrusteeName})
			label := a.TrusteeName
			if label == "" {
				label = a.TrusteeSID
			}
			if allow && !a.InheritOnly && !privileged {
				if objectType == "certificate_template" && acl.IsEnrollmentRight(a) {
					enroll = append(enroll, label+" ("+a.TrusteeSID+")")
				}
			}
			if a.Dangerous {
				dangerous++
			}
			data := aceData(a)
			data["enroll_right"] = objectType == "certificate_template" && acl.IsEnrollmentRight(a)
			ev := evidenceFor(objectDN)
			addEntity(model.Entity{Type: "ace", Key: a.Key(), Name: objectName, Data: data, EvidenceRefs: ev})
		}
		sort.Strings(enroll)
		sort.Strings(manageCA)
		sort.Strings(manageCerts)
		return dangerous, dedupeSorted(enroll), dedupeSorted(manageCA), dedupeSorted(manageCerts)
	}

	// PKI containers first so CA/templates that reference them are not
	// affected by index collisions.
	for _, e := range containerEntries {
		if e == nil {
			continue
		}
		name := firstNonEmpty(e.GetAttributeValue("name"), e.GetAttributeValue("displayName"), e.DN)
		key := "container:" + strings.ToLower(name)
		if e.DN != "" {
			key = e.DN
		}
		data := map[string]any{
			"name":       name,
			"dn":         e.DN,
			"pki_object": true,
		}
		addEntity(model.Entity{Type: "pki_container", Key: key, Name: name, Data: data, EvidenceRefs: evidenceFor(e.DN)})
		dangerous, _, _, _ := projectSD(e, "pki_container", name, e.DN)
		if i, ok := index["pki_container|"+key]; ok {
			out[i].Data["acl_dangerous_count"] = dangerous
		}
	}

	// Certificate templates.
	for _, e := range templateEntries {
		if e == nil {
			continue
		}
		name := e.GetAttributeValue("name")
		display := e.GetAttributeValue("displayName")
		if display == "" {
			display = name
		}
		data := map[string]any{
			"name":         name,
			"display_name": display,
			"dn":           e.DN,
		}
		if v, ok := parseUint32Attr(e.GetAttributeValue("msPKI-Template-Schema-Version")); ok {
			data["schema_version"] = v
		}
		nameFlag, hasNameFlag := parseUint32Attr(e.GetAttributeValue("msPKI-Certificate-Name-Flag"))
		if hasNameFlag {
			data["name_flag"] = nameFlag
			data["enrollee_supplies_subject"] = nameFlag&templateFlagEnrolleeSuppliesSubject != 0
		}
		if v, ok := parseUint32Attr(e.GetAttributeValue("msPKI-Enrollment-Flag")); ok {
			data["enrollment_flag"] = v
			data["no_security_extension"] = v&templateFlagNoSecurityExtension != 0
			data["manager_approval"] = v&templateFlagPendAllRequests != 0
		}
		if v, ok := parseUint32Attr(e.GetAttributeValue("msPKI-RA-Signature")); ok {
			data["ra_signatures"] = v
		}
		if v, ok := parseUint32Attr(e.GetAttributeValue("flags")); ok {
			data["flags"] = v
		}
		ekus := e.GetAttributeValues("pKIExtendedKeyUsage")
		if len(ekus) == 0 {
			ekus = e.GetAttributeValues("msPKI-Certificate-Application-Policy")
		}
		if len(ekus) > 0 {
			data["eku_oids"] = ekus
		}
		clientAuth, anyPurpose, enrollmentAgent := false, false, false
		if len(ekus) == 0 {
			// An absent EKU extension means "any purpose", which includes
			// client authentication.
			data["no_eku"] = true
			clientAuth, anyPurpose = true, true
		}
		for _, eku := range ekus {
			switch strings.TrimSpace(eku) {
			case ekuClientAuth:
				clientAuth = true
			case ekuAnyPurpose:
				anyPurpose = true
			case ekuEnrollmentAgent:
				enrollmentAgent = true
			}
		}
		data["client_auth"] = clientAuth
		data["any_purpose"] = anyPurpose
		data["enrollment_agent"] = enrollmentAgent
		if cas := publishedBy[strings.ToLower(name)]; len(cas) > 0 {
			sort.Strings(cas)
			data["published_by"] = dedupeSorted(cas)
		}
		key := e.DN
		if key == "" {
			key = name
		}
		addEntity(model.Entity{Type: "certificate_template", Key: key, Name: name, Data: data, EvidenceRefs: evidenceFor(e.DN)})
		if opts.IncludeACLs {
			dangerous, enroll, _, _ := projectSD(e, "certificate_template", name, e.DN)
			if i, ok := index["certificate_template|"+key]; ok {
				out[i].Data["acl_dangerous_count"] = dangerous
				if len(enroll) > 0 {
					out[i].Data["enrollment_principals"] = enroll
					out[i].Data["low_priv_enrollment"] = true
				}
			}
		}
	}

	// Certification Authority (pKIEnrollmentService) objects.
	for _, e := range caEntries {
		if e == nil {
			continue
		}
		name := firstNonEmpty(e.GetAttributeValue("name"), e.GetAttributeValue("displayName"), e.DN)
		display := firstNonEmpty(e.GetAttributeValue("displayName"), name)
		data := map[string]any{
			"name":         name,
			"display_name": display,
			"dn":           e.DN,
		}
		host := e.GetAttributeValue("dNSHostName")
		if host != "" {
			data["dns_host_name"] = host
		}
		if tpls := e.GetAttributeValues("certificateTemplates"); len(tpls) > 0 {
			sort.Strings(tpls)
			data["certificate_templates"] = tpls
		}
		if flags, ok := parseUint32Attr(e.GetAttributeValue("flags")); ok {
			// This is the pKIEnrollmentService object flag set, not the CA
			// registry Policy\EditFlags value. Do not infer ESC6 from it.
			data["flags"] = flags
		}
		if v, ok := parseBoolAttr(e.GetAttributeValue("webEnrollment")); ok {
			data["web_enrollment_http"] = v
		}
		if httpCAs[strings.ToLower(name)] || (host != "" && httpCAs[strings.ToLower(host)]) {
			data["http_enrollment"] = true
		}
		key := e.DN
		if key == "" {
			key = name
		}
		addEntity(model.Entity{Type: "ca", Key: key, Name: name, Data: data, EvidenceRefs: evidenceFor(e.DN)})
		if opts.IncludeACLs {
			dangerous, _, manageCA, manageCerts := projectSD(e, "ca", name, e.DN)
			if i, ok := index["ca|"+key]; ok {
				out[i].Data["acl_dangerous_count"] = dangerous
				if len(manageCA) > 0 {
					out[i].Data["manage_ca_principals"] = manageCA
				}
				if len(manageCerts) > 0 {
					out[i].Data["manage_certificates_principals"] = manageCerts
				}
			}
		}
	}

	// Data-driven ESC10 / ESC11 configuration entity.
	if opts.StrongCertificateBindingEnforcement != nil || opts.ICPREncryptionRequired != nil {
		data := map[string]any{"name": "adcs_config"}
		if opts.StrongCertificateBindingEnforcement != nil {
			data["strong_certificate_binding_enforcement"] = *opts.StrongCertificateBindingEnforcement
			data["weak_cert_binding"] = *opts.StrongCertificateBindingEnforcement < 2
		}
		if opts.ICPREncryptionRequired != nil {
			data["icpr_encryption_required"] = *opts.ICPREncryptionRequired
			data["rpc_encryption_required"] = *opts.ICPREncryptionRequired
		}
		ev := []model.EvidenceRef(nil)
		if opts.ArtifactID != "" {
			ev = []model.EvidenceRef{{ArtifactID: opts.ArtifactID, Locator: "config:adcs"}}
		}
		addEntity(model.Entity{Type: "adcs_config", Key: "adcs_config", Name: "adcs_config", Data: data, EvidenceRefs: ev})
	}
	return out
}

// CAEntitiesFromEntries exposes CA-only projection for callers that already
// hold enrollment-service entries (e.g. tests and adcsops enum).
func CAEntitiesFromEntries(caEntries []*gldap.Entry, opts ADCSOptions) []model.Entity {
	return ADCSInventoryFromEntries(nil, caEntries, nil, opts)
}

func appendUnique(in []string, s string) []string {
	for _, v := range in {
		if v == s {
			return in
		}
	}
	return append(in, s)
}

func dedupeSorted(in []string) []string {
	if len(in) == 0 {
		return in
	}
	out := make([]string, 0, len(in))
	for i, s := range in {
		if i == 0 || s != in[i-1] {
			out = append(out, s)
		}
	}
	return out
}

func firstNonEmpty(values ...string) string {
	for _, v := range values {
		if strings.TrimSpace(v) != "" {
			return v
		}
	}
	return ""
}

func parseBoolAttr(v string) (bool, bool) {
	switch strings.ToLower(strings.TrimSpace(v)) {
	case "true", "1", "yes":
		return true, true
	case "false", "0", "no":
		return false, true
	}
	return false, false
}

func parseUint32Attr(v string) (uint32, bool) {
	v = strings.TrimSpace(v)
	if v == "" {
		return 0, false
	}
	n, err := strconv.ParseUint(v, 0, 32)
	if err != nil {
		return 0, false
	}
	return uint32(n), true
}
