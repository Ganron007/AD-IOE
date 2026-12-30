package smb

import (
	"encoding/hex"
	"fmt"
	"strings"
	"time"

	"github.com/TheManticoreProject/Manticore/network/dcerpc/syntax"
	"github.com/TheManticoreProject/Manticore/network/dcerpc/v5/rpcserver"
	smbtransport "github.com/TheManticoreProject/Manticore/network/smb/common/transport"
	smb1 "github.com/TheManticoreProject/Manticore/network/smb/smb_v10/server"
	"github.com/TheManticoreProject/Manticore/network/smb/smb_v10/server/rpcpipe"
	smb2 "github.com/TheManticoreProject/Manticore/network/smb/smb_v20/server"
	"github.com/TheManticoreProject/Manticore/windows/guid"
)

// CredentialView is one NTLM authentication attempt observed by a sensor.
type CredentialView struct {
	Timestamp       time.Time `json:"timestamp"`
	RemoteAddr      string    `json:"remote_addr"`
	Domain          string    `json:"domain"`
	Username        string    `json:"username"`
	Workstation     string    `json:"workstation"`
	ServerChallenge string    `json:"server_challenge_hex"`
	NTLMv2          bool      `json:"ntlmv2"`
	HashcatLine     string    `json:"hashcat_line,omitempty"`
	HashcatMode     int       `json:"hashcat_mode,omitempty"`
}

// SensorOptions configures decoy SMB1/SMB2 listeners.
type SensorOptions struct {
	SMB1Addr   string
	SMB2Addr   string
	ServerName string
	DomainName string
	Shares     map[string]map[string]string
	FakeRPC    []FakeRPCService
	// ExportHashes enables crackable Hashcat 5500/5600 lines on captured
	// credentials. It is off by default (metadata and challenge only).
	ExportHashes bool
	OnCredential func(CredentialView)
}

// FakeRPCService configures a minimal decoy RPC interface that returns a fixed
// stub for every opnum.
type FakeRPCService struct {
	UUID        string
	Major       uint16
	Minor       uint16
	Pipe        string
	ResponseHex string
}

// Sensor is a running SMB sensor.
type Sensor struct {
	smb1  *smb1.Server
	smb2  *smb2.Server
	errCh chan error
}

// Err reports runtime listener errors. A bind/startup error is returned
// synchronously by StartSensor; this channel is for later serve failures.
func credentialView(c smb1.Credential, exportHashes bool) CredentialView {
	remote := ""
	if c.RemoteAddr != nil {
		remote = c.RemoteAddr.String()
	}
	view := CredentialView{Timestamp: c.Time, RemoteAddr: remote, Domain: c.Domain, Username: c.Username, Workstation: c.Workstation, ServerChallenge: fmt.Sprintf("%x", c.ServerChallenge), NTLMv2: c.IsNTLMv2()}
	if exportHashes {
		if line, mode, err := c.Hashcat(); err == nil {
			view.HashcatLine, view.HashcatMode = line, mode
		}
	}
	return view
}

func (s *Sensor) Err() <-chan error {
	if s == nil {
		return nil
	}
	return s.errCh
}

// Close stops all SMB listeners.
func (s *Sensor) Close() error {
	if s == nil {
		return nil
	}
	var first error
	if s.smb1 != nil {
		first = s.smb1.Close()
	}
	if s.smb2 != nil {
		if err := s.smb2.Close(); first == nil {
			first = err
		}
	}
	return first
}

// StartSensor starts SMB1 and/or SMB2 decoy servers with in-memory shares and
// capture-only NTLM handlers.
func StartSensor(opts SensorOptions) (*Sensor, error) {
	if strings.TrimSpace(opts.SMB1Addr) == "" && strings.TrimSpace(opts.SMB2Addr) == "" {
		return nil, fmt.Errorf("smb: at least one SMB listen address is required")
	}
	if opts.ServerName == "" {
		opts.ServerName = "DECOY"
	}
	if opts.DomainName == "" {
		opts.DomainName = "LAB"
	}
	onCredential := func(c smb1.Credential) {
		if opts.OnCredential == nil {
			return
		}
		opts.OnCredential(credentialView(c, opts.ExportHashes))
	}
	shareEntries := make([]rpcpipe.ShareEntry, 0, len(opts.Shares)+1)
	for name := range opts.Shares {
		shareEntries = append(shareEntries, rpcpipe.ShareEntry{Name: name, Type: 0})
	}
	services := map[string][]rpcserver.Service{}
	for _, fake := range opts.FakeRPC {
		g, err := guid.FromFormatD(fake.UUID)
		if err != nil {
			return nil, fmt.Errorf("smb: invalid fake RPC UUID: %w", err)
		}
		response, err := hex.DecodeString(fake.ResponseHex)
		if err != nil {
			return nil, fmt.Errorf("smb: invalid fake RPC response hex: %w", err)
		}
		pipe := fake.Pipe
		if pipe == "" {
			pipe = `\` + strings.ToLower(fake.UUID)
		}
		services[pipe] = append(services[pipe], &fakeRPCServer{sid: syntax.SyntaxID{UUID: *g, MajorVersion: fake.Major, MinorVersion: fake.Minor}, response: response})
	}
	pipes := rpcpipe.New(rpcpipe.Options{ServerName: opts.ServerName, DomainName: opts.DomainName, Shares: func() []rpcpipe.ShareEntry { return shareEntries }, Services: services})
	out := &Sensor{errCh: make(chan error, 2)}
	var ln2, ln1 smbtransport.Listener
	if opts.SMB2Addr != "" {
		var err error
		ln2, err = smbtransport.ListenTCP(opts.SMB2Addr)
		if err != nil {
			return nil, err
		}
		srv, err := smb2.NewServer(smb2.Config{ServerName: opts.ServerName, DomainName: opts.DomainName, AllowGuest: true, AllowAnonymous: true, Pipes: pipes})
		if err != nil {
			_ = ln2.Close()
			return nil, err
		}
		capture, err := smb2.NewCaptureHandler(smb2.CaptureConfig{CaptureConfig: smb1.CaptureConfig{OnCredential: onCredential, UniquePerUser: true}, PassThrough: true})
		if err != nil {
			_ = ln2.Close()
			return nil, err
		}
		srv.RegisterHandler(capture)
		for name, files := range opts.Shares {
			fs := smb1.NewMemoryFileSystem(name)
			for path, content := range files {
				if err := fs.AddFile(path, []byte(content)); err != nil {
					_ = ln2.Close()
					return nil, err
				}
			}
			if err := srv.AddShare(&smb2.Share{Name: name, FS: fs, ReadOnly: true}); err != nil {
				_ = ln2.Close()
				return nil, err
			}
		}
		out.smb2 = srv
	}
	if opts.SMB1Addr != "" {
		var err error
		ln1, err = smbtransport.ListenTCP(opts.SMB1Addr)
		if err != nil {
			if ln2 != nil {
				_ = ln2.Close()
			}
			return nil, err
		}
		srv, err := smb1.NewServer(smb1.Config{ServerName: opts.ServerName, DomainName: opts.DomainName, AllowGuest: true, AllowAnonymous: true})
		if err != nil {
			_ = ln1.Close()
			if ln2 != nil {
				_ = ln2.Close()
			}
			return nil, err
		}
		capture, err := smb1.NewCaptureHandler(smb1.CaptureConfig{OnCredential: onCredential, UniquePerUser: true})
		if err != nil {
			_ = ln1.Close()
			if ln2 != nil {
				_ = ln2.Close()
			}
			return nil, err
		}
		srv.RegisterHandler(capture)
		for name, files := range opts.Shares {
			fs := smb1.NewMemoryFileSystem(name)
			for path, content := range files {
				if err := fs.AddFile(path, []byte(content)); err != nil {
					_ = ln1.Close()
					if ln2 != nil {
						_ = ln2.Close()
					}
					return nil, err
				}
			}
			if err := srv.AddShare(&smb1.Share{Name: name, FS: fs}); err != nil {
				_ = ln1.Close()
				if ln2 != nil {
					_ = ln2.Close()
				}
				return nil, err
			}
		}
		if err := srv.AddShare(&smb1.Share{Name: "IPC$", FS: smb1.NewMemoryFileSystem("IPC$"), Pipes: pipes}); err != nil {
			_ = ln1.Close()
			if ln2 != nil {
				_ = ln2.Close()
			}
			return nil, err
		}
		out.smb1 = srv
	}
	serve := func(name string, fn func() error) {
		go func() {
			if err := fn(); err != nil {
				select {
				case out.errCh <- fmt.Errorf("smb %s listener: %w", name, err):
				default:
				}
			}
		}()
	}
	if out.smb2 != nil {
		serve("smb2", func() error { return out.smb2.Serve(ln2) })
	}
	if out.smb1 != nil {
		serve("smb1", func() error { return out.smb1.Serve(ln1) })
	}
	return out, nil
}

type fakeRPCServer struct {
	sid      syntax.SyntaxID
	response []byte
}

func (f *fakeRPCServer) AbstractSyntax() syntax.SyntaxID { return f.sid }
func (f *fakeRPCServer) Call(opnum uint16, stub []byte) ([]byte, error) {
	return append([]byte(nil), f.response...), nil
}

var _ rpcserver.Service = (*fakeRPCServer)(nil)
