package directory

import (
	"fmt"
	"strings"

	mldap "github.com/TheManticoreProject/Manticore/network/ldap"

	"github.com/Ganron007/AD-IOE/internal/adapters/directory/internal/ldapcore"
)

// ConnectOptions configures a live LDAP connection.
type ConnectOptions = ldapcore.ConnectOptions

// Client is an ADIOE-owned wrapper around Manticore's LDAP session. Manticore
// types never leak out of this package.
type Client struct {
	sess *mldap.Session
	host string
}

// Connect opens an LDAP/LDAPS session and binds using the supplied credentials.
func Connect(opts ConnectOptions) (*Client, error) {
	sess, host, err := ldapcore.Connect(opts)
	if err != nil {
		return nil, err
	}
	return &Client{sess: sess, host: host}, nil
}

// Close releases the LDAP connection.
func (c *Client) Close() {
	if c != nil && c.sess != nil {
		c.sess.Close()
	}
}

// DefaultNamingContext returns the first domain naming context (DC=...) from
// the RootDSE naming contexts.
func (c *Client) DefaultNamingContext() (string, error) {
	if c == nil || c.sess == nil {
		return "", fmt.Errorf("directory: not connected")
	}
	contexts, err := c.sess.GetAllNamingContexts()
	if err != nil {
		return "", fmt.Errorf("directory: naming contexts: %w", err)
	}
	for _, nc := range contexts {
		upper := strings.ToUpper(strings.TrimSpace(nc))
		if strings.HasPrefix(upper, "DC=") {
			return nc, nil
		}
	}
	if len(contexts) > 0 {
		return "", fmt.Errorf("directory: no domain naming context found (%d naming contexts)", len(contexts))
	}
	return "", fmt.Errorf("directory: no naming contexts returned")
}

func (c *Client) namingContext(prefix string) (string, error) {
	contexts, err := c.sess.GetAllNamingContexts()
	if err != nil {
		return "", fmt.Errorf("directory: naming contexts: %w", err)
	}
	want := strings.ToUpper(prefix)
	for _, nc := range contexts {
		if strings.HasPrefix(strings.ToUpper(strings.TrimSpace(nc)), want) {
			return nc, nil
		}
	}
	return "", fmt.Errorf("directory: naming context %q not found", prefix)
}
