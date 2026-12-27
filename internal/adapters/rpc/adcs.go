package rpc

import (
	"crypto/rand"
	"crypto/rsa"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/pem"
	"fmt"
	"strings"

	ms_icpr "github.com/TheManticoreProject/Manticore/network/dcerpc/ms-protocols/ms-icpr"
	smbclient "github.com/TheManticoreProject/Manticore/network/smb/client"
	"github.com/TheManticoreProject/Manticore/windows/credentials"

	"github.com/Ganron007/AD-IOE/internal/core/fsutil"
)

// CertRequestOptions configures an ICertPassage certificate request.
type CertRequestOptions struct {
	Host        string
	Port        int
	Domain      string
	User        string
	Password    string
	Hashes      string
	CAName      string
	Template    string
	CommonName  string
	OutCertPath string
	OutKeyPath  string
}

// RequestCertificate generates an RSA key + CSR, submits it over ICertPassage
// on the \cert named pipe, and writes the issued certificate and private key as
// PEM files.
func RequestCertificate(opts CertRequestOptions) (string, error) {
	if strings.TrimSpace(opts.Host) == "" || strings.TrimSpace(opts.CAName) == "" || strings.TrimSpace(opts.Template) == "" {
		return "", fmt.Errorf("rpc: host, CA name and template are required")
	}
	if err := validateCertTemplate(opts.Template); err != nil {
		return "", err
	}
	if opts.OutCertPath == "" || opts.OutKeyPath == "" {
		return "", fmt.Errorf("rpc: certificate and key output paths are required")
	}
	port := opts.Port
	if port == 0 {
		port = 445
	}
	creds, err := credentials.NewCredentials(opts.Domain, opts.User, opts.Password, opts.Hashes)
	if err != nil {
		return "", fmt.Errorf("rpc: credentials: %w", err)
	}
	c, err := smbclient.Dial(opts.Host, port, smbclient.Options{})
	if err != nil {
		return "", fmt.Errorf("rpc: smb dial: %w", err)
	}
	defer c.Disconnect()
	if err := c.Login(creds); err != nil {
		return "", fmt.Errorf("rpc: smb login: %w", err)
	}
	if err := c.TreeConnect("IPC$"); err != nil {
		return "", fmt.Errorf("rpc: smb IPC$: %w", err)
	}
	defer c.TreeDisconnect()

	key, err := rsa.GenerateKey(rand.Reader, 2048)
	if err != nil {
		return "", fmt.Errorf("rpc: generate RSA key: %w", err)
	}
	cn := strings.TrimSpace(opts.CommonName)
	if cn == "" {
		cn = opts.User
	}
	if cn == "" {
		cn = "adioe"
	}
	csrDER, err := x509.CreateCertificateRequest(rand.Reader, &x509.CertificateRequest{
		Subject: pkix.Name{CommonName: cn},
	}, key)
	if err != nil {
		return "", fmt.Errorf("rpc: create CSR: %w", err)
	}
	attrs := fmt.Sprintf("CertificateTemplate:%s\x00", opts.Template)
	icpr := ms_icpr.New(c)
	res, err := icpr.Request(opts.CAName, csrDER, attrs)
	if err != nil {
		return "", fmt.Errorf("rpc: ICertPassage request: %w", err)
	}
	if len(res.Certificate) == 0 {
		return "", fmt.Errorf("rpc: CA returned no certificate (disposition %d, request %d)", res.Disposition, res.RequestID)
	}
	certPEM := pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: res.Certificate})
	keyPEM := pem.EncodeToMemory(&pem.Block{Type: "RSA PRIVATE KEY", Bytes: x509.MarshalPKCS1PrivateKey(key)})
	if err := fsutil.WriteFileAtomic0600(opts.OutCertPath, certPEM); err != nil {
		return "", fmt.Errorf("rpc: write certificate: %w", err)
	}
	if err := fsutil.WriteFileAtomic0600(opts.OutKeyPath, keyPEM); err != nil {
		return "", fmt.Errorf("rpc: write private key: %w", err)
	}
	return opts.OutCertPath, nil
}

func validateCertTemplate(template string) error {
	name := strings.TrimSpace(template)
	if name == "" {
		return fmt.Errorf("rpc: certificate template is required")
	}
	if strings.ContainsAny(name, "\r\n\x00:") {
		return fmt.Errorf("rpc: certificate template contains forbidden characters")
	}
	for _, r := range name {
		if r < 0x20 || r == 0x7f {
			return fmt.Errorf("rpc: certificate template contains control characters")
		}
	}
	return nil
}
