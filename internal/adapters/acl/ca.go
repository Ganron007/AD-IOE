package acl

import "strings"

// CA access mask bits used by Certification Authority security descriptors
// (certsrv.h): CA_ACCESS_ADMIN ("Manage CA") = 0x1 and CA_ACCESS_OFFICER
// ("Issue and Manage Certificates") = 0x2. These low bits may appear on the
// CA security descriptor read from the CA host registry (Security value) or
// from a CA object in LDAP.
const (
	CAManageCA           uint32 = 0x00000001
	CAManageCertificates uint32 = 0x00000002
)

// IsCAManageCA reports whether mask carries the CA ManageCA right.
func IsCAManageCA(mask uint32) bool { return mask&CAManageCA != 0 }

// IsCAManageCertificates reports whether mask carries the CA
// ManageCertificates right.
func IsCAManageCertificates(mask uint32) bool { return mask&CAManageCertificates != 0 }

// IsEnrollmentRight reports whether an allow ACE grants certificate enrollment
// to its trustee: the Certificate-Enrollment / Certificate-AutoEnrollment
// extended right, GenericAll, or control access without an object type
// (AllExtendedRights).
func IsEnrollmentRight(a ACE) bool {
	if !ACEIsAllow(a.TypeValue) {
		return false
	}
	if a.Mask&0x10000000 != 0 { // GenericAll
		return true
	}
	if a.ExtendedRightGUID != "" {
		return equalFoldGUID(a.ExtendedRightGUID, GUIDCertificateEnrollment) ||
			equalFoldGUID(a.ExtendedRightGUID, GUIDCertificateAutoEnrollment)
	}
	if a.Mask&0x00000100 != 0 { // control access (all extended rights when no object type)
		return true
	}
	return false
}

func equalFoldGUID(a, b string) bool {
	return strings.EqualFold(strings.TrimSpace(a), strings.TrimSpace(b))
}
