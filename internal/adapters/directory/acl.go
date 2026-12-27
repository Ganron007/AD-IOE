package directory

import (
	"fmt"
	"strings"

	mldap "github.com/TheManticoreProject/Manticore/network/ldap"
	goldapv3 "github.com/go-ldap/ldap/v3"

	"github.com/Ganron007/AD-IOE/internal/adapters/acl"
	aclmodify "github.com/Ganron007/AD-IOE/internal/adapters/acl/modify"
)

// GetSecurityDescriptor reads and parses the nTSecurityDescriptor of dn.
func (c *Client) GetSecurityDescriptor(dn string) (acl.SecurityDescriptor, error) {
	if c == nil || c.sess == nil {
		return acl.SecurityDescriptor{}, fmt.Errorf("directory: not connected")
	}
	if strings.TrimSpace(dn) == "" {
		return acl.SecurityDescriptor{}, fmt.Errorf("directory: DN is required")
	}
	raw, err := c.sess.GetNtSecurityDescriptorOf(dn)
	if err != nil {
		return acl.SecurityDescriptor{}, fmt.Errorf("directory: read nTSecurityDescriptor of %q: %w", dn, err)
	}
	if len(raw) == 0 {
		return acl.SecurityDescriptor{}, fmt.Errorf("directory: nTSecurityDescriptor of %q is empty or unreadable", dn)
	}
	sd, err := acl.ParseRaw([]byte(raw))
	if err != nil {
		return acl.SecurityDescriptor{}, fmt.Errorf("directory: parse nTSecurityDescriptor of %q: %w", dn, err)
	}
	return sd, nil
}

// GetRawSecurityDescriptor returns the binary self-relative security descriptor
// of dn. The caller must supply SECURITY_INFORMATION flags via Manticore's
// default (owner, group, DACL).
func (c *Client) GetRawSecurityDescriptor(dn string) ([]byte, error) {
	if c == nil || c.sess == nil {
		return nil, fmt.Errorf("directory: not connected")
	}
	raw, err := c.sess.GetNtSecurityDescriptorOf(dn)
	if err != nil {
		return nil, fmt.Errorf("directory: read nTSecurityDescriptor of %q: %w", dn, err)
	}
	if len(raw) == 0 {
		return nil, fmt.Errorf("directory: nTSecurityDescriptor of %q is empty or unreadable", dn)
	}
	return []byte(raw), nil
}

// WriteSecurityDescriptor replaces nTSecurityDescriptor on dn with raw.
func (c *Client) WriteSecurityDescriptor(dn string, raw []byte) error {
	if c == nil || c.sess == nil {
		return fmt.Errorf("directory: not connected")
	}
	if strings.TrimSpace(dn) == "" {
		return fmt.Errorf("directory: target DN is required")
	}
	if len(raw) == 0 {
		return fmt.Errorf("directory: security descriptor is empty")
	}
	req := mldap.NewModifyRequest(dn)
	// Replace only the DACL. Without the SD flags control the server may apply
	// the value to every part of the descriptor, clearing the SACL.
	req.Controls = []goldapv3.Control{&mldap.ControlMicrosoftSDFlags{Criticality: true, ControlValue: int32(mldap.DACL_SECURITY_INFORMATION)}}
	req.Replace("nTSecurityDescriptor", []string{string(raw)})
	if err := c.sess.Modify(req); err != nil {
		return fmt.Errorf("directory: write nTSecurityDescriptor of %q: %w", dn, err)
	}
	return nil
}

// ModifyDACL reads dn's security descriptor, applies add/remove to its DACL
// and writes the modified descriptor back. It returns the resulting parsed
// descriptor.
func (c *Client) ModifyDACL(dn string, add *aclmodify.ACETemplate, remove func(acl.ACE) bool) (acl.SecurityDescriptor, error) {
	raw, err := c.GetRawSecurityDescriptor(dn)
	if err != nil {
		return acl.SecurityDescriptor{}, err
	}
	updated, err := aclmodify.ModifyDACL(raw, add, remove)
	if err != nil {
		return acl.SecurityDescriptor{}, err
	}
	if err := c.WriteSecurityDescriptor(dn, updated); err != nil {
		return acl.SecurityDescriptor{}, err
	}
	return acl.ParseRaw(updated)
}
