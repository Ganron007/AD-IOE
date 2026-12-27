package read

import (
	"fmt"
	"strings"

	"github.com/Ganron007/AD-IOE/internal/adapters/acl"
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
