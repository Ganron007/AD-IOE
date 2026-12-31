package read

import (
	"fmt"
	"io"
	"os"
	"path"
	"strings"
	"time"

	mssrvs "github.com/TheManticoreProject/Manticore/network/dcerpc/ms-protocols/ms-srvs"
	smbclient "github.com/TheManticoreProject/Manticore/network/smb/client"
	"github.com/TheManticoreProject/Manticore/windows/credentials"
	"github.com/TheManticoreProject/Manticore/windows/fileflags"

	adkerb "github.com/Ganron007/AD-IOE/internal/adapters/kerberos/auth"
	"github.com/Ganron007/AD-IOE/internal/core/fsutil"
)

// Info is the result of an unauthenticated SMB negotiate probe.
type Info struct {
	Host            string `json:"host"`
	Port            int    `json:"port"`
	Dialect         string `json:"dialect"`
	SigningRequired bool   `json:"signing_required"`
	MaxReadSize     uint32 `json:"max_read_size"`
	MaxWriteSize    uint32 `json:"max_write_size"`
	SupportsNTLMv2  bool   `json:"supports_ntlmv2"`
}

// Probe connects, negotiates a dialect and returns SMB posture information.
func Probe(host string, port int, timeout time.Duration) (Info, error) {
	if port == 0 {
		port = 445
	}
	c, err := smbclient.Dial(host, port, smbclient.Options{DialTimeout: timeout})
	if err != nil {
		return Info{}, fmt.Errorf("smb: %w", err)
	}
	defer c.Disconnect()
	ci := c.ConnectionInfo()
	return Info{
		Host: host, Port: port, Dialect: fmt.Sprint(c.Dialect()),
		SigningRequired: ci.SigningRequired, MaxReadSize: ci.MaxReadSize,
		MaxWriteSize: ci.MaxWriteSize, SupportsNTLMv2: ci.SupportsNTLMv2,
	}, nil
}

// Credentials is the auth input shared by SMB enumeration helpers.
type Credentials struct {
	Domain   string
	User     string
	Password string
	Hashes   string

	Kerberos   bool
	KDC        string
	Realm      string
	CCache     string
	Kirbi      string
	Keytab     string
	AESKey     string
	SPN        string
	ServerName string
	RealmKDCs  map[string]string
}

func (c Credentials) build() (*credentials.Credentials, error) {
	creds, err := credentials.NewCredentials(c.Domain, c.User, c.Password, c.Hashes)
	if err != nil {
		return nil, fmt.Errorf("smb: credentials: %w", err)
	}
	return creds, nil
}

func (c Credentials) kerberosOptions(host string) adkerb.ClientOptions {
	realm := strings.ToUpper(strings.TrimSpace(c.Realm))
	if realm == "" {
		realm = strings.ToUpper(strings.TrimSpace(c.Domain))
	}
	kdc := strings.TrimSpace(c.KDC)
	if kdc == "" {
		if strings.TrimSpace(c.ServerName) != "" {
			kdc = strings.TrimSpace(c.ServerName)
		} else {
			kdc = host
		}
	}
	return adkerb.ClientOptions{
		Username: c.User, Realm: realm, KDC: kdc,
		Password: c.Password, NTHashHex: c.Hashes, AESKeyHex: c.AESKey,
		KeytabPath: c.Keytab, CCachePath: c.CCache, KirbiPath: c.Kirbi,
		RealmKDCs:   c.RealmKDCs,
		KDCResolver: adkerb.PinnedKDCResolver(realm, kdc, c.RealmKDCs),
	}
}

// Share is one SMB share summary.
type Share struct {
	Name    string `json:"name"`
	Type    uint32 `json:"type"`
	Comment string `json:"comment"`
}

func dialAuthed(host string, port int, creds Credentials, timeout time.Duration) (*smbclient.Client, error) {
	if port == 0 {
		port = 445
	}
	c, err := smbclient.Dial(host, port, smbclient.Options{DialTimeout: timeout})
	if err != nil {
		return nil, fmt.Errorf("smb: %w", err)
	}
	if creds.Kerberos {
		kc, kerr := adkerb.BuildClient(creds.kerberosOptions(host))
		if kerr != nil {
			_ = c.Disconnect()
			return nil, fmt.Errorf("smb: kerberos: %w", kerr)
		}
		spn := strings.TrimSpace(creds.SPN)
		if spn == "" && strings.TrimSpace(creds.ServerName) != "" {
			spn = "cifs/" + strings.TrimSpace(creds.ServerName)
		}
		if err := c.LoginKerberosWithClient(kc, spn); err != nil {
			_ = c.Disconnect()
			return nil, fmt.Errorf("smb: kerberos login: %w", err)
		}
		return c, nil
	}
	cr, err := creds.build()
	if err != nil {
		_ = c.Disconnect()
		return nil, err
	}
	if err := c.Login(cr); err != nil {
		_ = c.Disconnect()
		return nil, fmt.Errorf("smb: login: %w", err)
	}
	return c, nil
}

// ListShares enumerates shares via srvsvc over IPC$.
func ListShares(host string, port int, creds Credentials, timeout time.Duration) ([]Share, error) {
	c, err := dialAuthed(host, port, creds, timeout)
	if err != nil {
		return nil, err
	}
	defer c.Disconnect()
	if err := c.TreeConnect("IPC$"); err != nil {
		return nil, fmt.Errorf("smb: connect IPC$: %w", err)
	}
	defer c.TreeDisconnect()
	shares, err := mssrvs.New(c).ListShares()
	if err != nil {
		return nil, fmt.Errorf("smb: list shares: %w", err)
	}
	out := make([]Share, 0, len(shares))
	for _, s := range shares {
		out = append(out, Share{Name: s.Name, Type: s.Type, Comment: s.Comment})
	}
	return out, nil
}

// Session is one active SMB session reported by srvsvc.
type Session struct {
	ClientName string `json:"client_name"`
	UserName   string `json:"user_name"`
	ActiveSecs uint32 `json:"active_seconds"`
	IdleSecs   uint32 `json:"idle_seconds"`
}

// ListSessions enumerates active sessions via srvsvc over IPC$.
func ListSessions(host string, port int, creds Credentials, timeout time.Duration) ([]Session, error) {
	c, err := dialAuthed(host, port, creds, timeout)
	if err != nil {
		return nil, err
	}
	defer c.Disconnect()
	if err := c.TreeConnect("IPC$"); err != nil {
		return nil, fmt.Errorf("smb: connect IPC$: %w", err)
	}
	defer c.TreeDisconnect()
	sessions, err := mssrvs.New(c).ListSessions()
	if err != nil {
		return nil, fmt.Errorf("smb: list sessions: %w", err)
	}
	out := make([]Session, 0, len(sessions))
	for _, s := range sessions {
		out = append(out, Session{ClientName: s.ClientName, UserName: s.UserName, ActiveSecs: s.ActiveSecs, IdleSecs: s.IdleSecs})
	}
	return out, nil
}

// FileEntry is one directory entry.
type FileEntry struct {
	Name       string `json:"name"`
	Size       uint64 `json:"size"`
	IsDir      bool   `json:"is_dir"`
	Attributes uint32 `json:"attributes,omitempty"`
}

// ListDir lists entries on a share.
func ListDir(host string, port int, creds Credentials, share, path, pattern string, timeout time.Duration) ([]FileEntry, error) {
	c, err := dialAuthed(host, port, creds, timeout)
	if err != nil {
		return nil, err
	}
	defer c.Disconnect()
	if err := c.TreeConnect(share); err != nil {
		return nil, fmt.Errorf("smb: tree connect %q: %w", share, err)
	}
	defer c.TreeDisconnect()
	if pattern == "" {
		pattern = "*"
	}
	infos, err := c.ListDirectory(path, pattern)
	if err != nil {
		return nil, fmt.Errorf("smb: list directory: %w", err)
	}
	out := make([]FileEntry, 0, len(infos))
	for _, fi := range infos {
		out = append(out, FileEntry{Name: fi.Name, Size: fi.Size, IsDir: fi.IsDir(), Attributes: fi.FileAttributes})
	}
	return out, nil
}

// FileStat is metadata for one remote file or directory.
type FileStat struct {
	Path           string    `json:"path"`
	Size           uint64    `json:"size"`
	AllocationSize uint64    `json:"allocation_size"`
	IsDir          bool      `json:"is_dir"`
	DeletePending  bool      `json:"delete_pending"`
	NumberOfLinks  uint32    `json:"number_of_links"`
	Attributes     uint32    `json:"attributes"`
	CreationTime   time.Time `json:"creation_time,omitempty"`
	LastAccessTime time.Time `json:"last_access_time,omitempty"`
	LastWriteTime  time.Time `json:"last_write_time,omitempty"`
	LastChangeTime time.Time `json:"last_change_time,omitempty"`
}

// StatFile queries basic and standard information for a remote path.
func StatFile(host string, port int, creds Credentials, share, remotePath string, timeout time.Duration) (FileStat, error) {
	c, err := dialAuthed(host, port, creds, timeout)
	if err != nil {
		return FileStat{}, err
	}
	defer c.Disconnect()
	if err := c.TreeConnect(share); err != nil {
		return FileStat{}, fmt.Errorf("smb: tree connect %q: %w", share, err)
	}
	defer c.TreeDisconnect()
	normalized := strings.ReplaceAll(strings.TrimSpace(remotePath), `\`, "/")
	if normalized == "" || normalized == "/" || normalized == "." {
		return FileStat{Path: remotePath, IsDir: true}, nil
	}
	parent, name := path.Dir(normalized), path.Base(normalized)
	if parent == "." {
		parent = ""
	}
	entries, err := c.ListDirectory(parent, name)
	if err != nil {
		return FileStat{}, fmt.Errorf("smb: stat %q: %w", remotePath, err)
	}
	for _, entry := range entries {
		if strings.EqualFold(entry.Name, name) {
			return FileStat{
				Path: remotePath, Size: entry.Size, AllocationSize: entry.AllocationSize,
				IsDir: entry.IsDir(), Attributes: entry.FileAttributes,
				CreationTime: entry.CreationTime, LastAccessTime: entry.LastAccessTime,
				LastWriteTime: entry.LastWriteTime, LastChangeTime: entry.ChangeTime,
			}, nil
		}
	}
	return FileStat{}, fmt.Errorf("smb: path %q not found", remotePath)
}

// GetFile reads a remote file from a share and writes it to destPath (0644).
func GetFile(host string, port int, creds Credentials, share, remotePath, destPath string, timeout time.Duration) (int64, error) {
	c, err := dialAuthed(host, port, creds, timeout)
	if err != nil {
		return 0, err
	}
	defer c.Disconnect()
	if err := c.TreeConnect(share); err != nil {
		return 0, fmt.Errorf("smb: tree connect %q: %w", share, err)
	}
	defer c.TreeDisconnect()
	h, err := c.OpenFile(remotePath, smbclient.OpenOptions{
		DesiredAccess:     fileflags.GENERIC_READ,
		ShareAccess:       fileflags.FILE_SHARE_READ | fileflags.FILE_SHARE_WRITE,
		CreateDisposition: fileflags.FILE_OPEN,
		CreateOptions:     fileflags.FILE_NON_DIRECTORY_FILE,
	})
	if err != nil {
		return 0, fmt.Errorf("smb: open %q: %w", remotePath, err)
	}
	defer c.CloseFile(h)
	if strings.HasSuffix(destPath, string(os.PathSeparator)) {
		return 0, fmt.Errorf("smb: destination must be a file path")
	}
	atomic, err := fsutil.NewAtomicFile(destPath)
	if err != nil {
		return 0, fmt.Errorf("smb: create local file: %w", err)
	}
	defer atomic.Abort()
	var total int64
	var offset uint64
	const chunk = 1024 * 1024
	for {
		data, err := c.ReadFile(h, offset, chunk)
		if len(data) > 0 {
			if _, werr := atomic.Write(data); werr != nil {
				return total, fmt.Errorf("smb: write local file: %w", werr)
			}
			total += int64(len(data))
			offset += uint64(len(data))
		}
		if err == io.EOF || len(data) == 0 {
			break
		}
		if err != nil {
			return total, fmt.Errorf("smb: read %q: %w", remotePath, err)
		}
	}
	if err := atomic.Commit(); err != nil {
		return total, fmt.Errorf("smb: finalize local file: %w", err)
	}
	return total, nil
}
