// Package decoy implements the adioe-decoy CLI: configured SMB/RPC/LLMNR/NBNS
// deception listeners with JSONL event output.
package decoy

import (
	"encoding/hex"
	"encoding/json"
	"flag"
	"fmt"
	"io"
	"net"
	"os"
	"strconv"
	"strings"
	"sync"

	"gopkg.in/yaml.v3"

	"github.com/Ganron007/AD-IOE/internal/adapters/naming"
	"github.com/Ganron007/AD-IOE/internal/adapters/smb"
	"github.com/Ganron007/AD-IOE/internal/cli"
	"github.com/Ganron007/AD-IOE/internal/core/fsutil"
	"github.com/Ganron007/AD-IOE/internal/core/model"
	"github.com/Ganron007/AD-IOE/internal/core/policy"
	corews "github.com/Ganron007/AD-IOE/internal/core/workspace"
)

type Config struct {
	ServerName  string `yaml:"server_name"`
	DomainName  string `yaml:"domain_name"`
	Output      string `yaml:"output"`
	RPCServices []struct {
		UUID        string `yaml:"uuid"`
		Major       uint16 `yaml:"major"`
		Minor       uint16 `yaml:"minor"`
		Pipe        string `yaml:"pipe"`
		ResponseHex string `yaml:"response_hex"`
	} `yaml:"rpc_services"`
	SMB struct {
		Enabled bool                         `yaml:"enabled"`
		Addr    string                       `yaml:"addr"`
		Shares  map[string]map[string]string `yaml:"shares"`
	} `yaml:"smb"`
	LLMNR struct {
		Enabled bool     `yaml:"enabled"`
		Addr    string   `yaml:"addr"`
		SpoofIP string   `yaml:"spoof_ip"`
		Names   []string `yaml:"names"`
	} `yaml:"llmnr"`
	NBNS struct {
		Enabled bool     `yaml:"enabled"`
		Addr    string   `yaml:"addr"`
		SpoofIP string   `yaml:"spoof_ip"`
		Names   []string `yaml:"names"`
	} `yaml:"nbns"`
}

func Run(args []string, stdout, stderr io.Writer) int {
	rest, ok := cli.PrepareGlobalArgs(args, stderr)
	if !ok {
		return cli.ExitUsage
	}
	args = rest
	if len(args) == 0 {
		usage(stderr)
		return cli.ExitUsage
	}
	switch args[0] {
	case "serve":
		return runServe(args[1:], stdout, stderr)
	case "config":
		if len(args) < 2 || args[1] != "validate" {
			fmt.Fprintln(stderr, "error: usage: adioe-decoy config validate <file>")
			return cli.ExitUsage
		}
		return runConfigValidate(args[2:], stdout, stderr)
	case "version", "--version", "-v":
		fmt.Fprintf(stdout, "adioe-decoy %s\n", cli.Version)
		return cli.ExitOK
	case "help", "-h", "--help":
		usage(stdout)
		return cli.ExitOK
	default:
		fmt.Fprintf(stderr, "unknown command %q\n\n", args[0])
		usage(stderr)
		return cli.ExitUsage
	}
}

func usage(w io.Writer) {
	fmt.Fprint(w, `adioe-decoy — deception sensor (emulate; engagement workspace required)

Usage:
  adioe-decoy serve -w <workspace> --authorized --config <file> [--duration <duration>] [--export-hashes] [--dry-run]
  adioe-decoy config validate <file>
  adioe-decoy version

Exit codes: 0 ok, 1 error, 2 usage, 3 policy denied, 4 verification failed.
`)
}

func newFlagSet(name, usageLine string, stderr io.Writer) *flag.FlagSet {
	fs := flag.NewFlagSet(name, flag.ContinueOnError)
	fs.SetOutput(stderr)
	fs.Usage = func() { fmt.Fprintln(stderr, usageLine) }
	return fs
}

func loadConfig(path string) (Config, error) {
	var cfg Config
	data, err := os.ReadFile(path)
	if err != nil {
		return cfg, err
	}
	if err := yaml.Unmarshal(data, &cfg); err != nil {
		return cfg, err
	}
	if cfg.ServerName == "" {
		cfg.ServerName = "DECOY"
	}
	if cfg.DomainName == "" {
		cfg.DomainName = "LAB"
	}
	return cfg, cfg.Validate()
}

func (c Config) Validate() error {
	if !c.SMB.Enabled && !c.LLMNR.Enabled && !c.NBNS.Enabled {
		return fmt.Errorf("at least one listener (smb, llmnr, nbns) must be enabled")
	}
	if c.SMB.Enabled && strings.TrimSpace(c.SMB.Addr) == "" {
		return fmt.Errorf("smb.addr is required")
	}
	if c.LLMNR.Enabled {
		if ip := net.ParseIP(c.LLMNR.Addr); ip == nil || ip.To4() == nil {
			return fmt.Errorf("llmnr.addr must be a local IPv4 bind address")
		}
		if ip := net.ParseIP(c.LLMNR.SpoofIP); ip == nil || ip.To4() == nil {
			return fmt.Errorf("llmnr.spoof_ip must be an IPv4 address")
		}
		if len(naming.NormalizeNames(c.LLMNR.Names)) == 0 {
			return fmt.Errorf("llmnr.names must contain at least one name")
		}
	}
	if c.NBNS.Enabled {
		if strings.TrimSpace(c.NBNS.Addr) == "" {
			return fmt.Errorf("nbns.addr is required")
		}
		if ip := net.ParseIP(c.NBNS.SpoofIP); ip == nil || ip.To4() == nil {
			return fmt.Errorf("nbns.spoof_ip must be an IPv4 address")
		}
		if len(naming.NormalizeNames(c.NBNS.Names)) == 0 {
			return fmt.Errorf("nbns.names must contain at least one name")
		}
	}
	for _, svc := range c.RPCServices {
		if len(strings.ReplaceAll(strings.TrimSpace(svc.UUID), "-", "")) != 32 {
			return fmt.Errorf("rpc_services.uuid must be a UUID")
		}
		if _, err := hex.DecodeString(strings.TrimSpace(svc.ResponseHex)); err != nil {
			return fmt.Errorf("rpc_services.response_hex is invalid: %w", err)
		}
	}
	return nil
}

func runConfigValidate(args []string, stdout, stderr io.Writer) int {
	fs := newFlagSet("config validate", "usage: adioe-decoy config validate <file>", stderr)
	if err := cli.ParseInterspersed(fs, args); err != nil {
		return cli.ExitUsage
	}
	if fs.NArg() != 1 {
		fmt.Fprintln(stderr, "error: one config file is required")
		return cli.ExitUsage
	}
	if _, err := loadConfig(fs.Arg(0)); err != nil {
		fmt.Fprintf(stderr, "error: %v\n", err)
		return cli.ExitError
	}
	fmt.Fprintln(stdout, "configuration valid")
	return cli.ExitOK
}

func runServe(args []string, stdout, stderr io.Writer) (code int) {
	fs := newFlagSet("serve", "usage: adioe-decoy serve -w <workspace> --authorized --config <file> [--duration <duration>] [--dry-run]", stderr)
	wsDir := fs.String("workspace", "", "engagement workspace")
	fs.StringVar(wsDir, "w", "", "engagement workspace (alias)")
	authorized := fs.Bool("authorized", false, "explicit authorization")
	dryRun := fs.Bool("dry-run", false, "policy check only")
	configPath := fs.String("config", "", "YAML configuration")
	duration := fs.Duration("duration", 0, "run duration (0 = until signal)")
	exportHashes := fs.Bool("export-hashes", false, "include crackable NTLM hashcat lines (5500/5600) in JSONL output")
	if err := cli.ParseInterspersed(fs, args); err != nil {
		return cli.ExitUsage
	}
	if fs.NArg() != 0 || strings.TrimSpace(*wsDir) == "" || strings.TrimSpace(*configPath) == "" {
		fmt.Fprintln(stderr, "error: -w/--workspace and --config are required")
		return cli.ExitUsage
	}
	cfg, err := loadConfig(*configPath)
	if err != nil {
		fmt.Fprintf(stderr, "error: %v\n", err)
		return cli.ExitError
	}
	w, err := corews.Open(*wsDir)
	if err != nil {
		fmt.Fprintf(stderr, "error: %v\n", err)
		return cli.ExitError
	}
	target := listenerTarget(cfg)
	endpoints := listenerEndpoints(cfg)
	cap := policy.Capability{ID: "emulate.decoy.serve", Tool: "adioe-decoy", Pillar: policy.PillarEmulate, Summary: "Run deception listeners", Mutation: model.MutationWrite, TargetKinds: []string{"smb", "udp"}, RequiresEngagement: true, RequiresScope: true, Risk: "high"}
	req := policy.Request{Capability: cap, Workspace: w, Authorized: *authorized, Targets: []string{target}, Endpoints: endpoints}
	var decision policy.Decision
	var gateErr error
	if *dryRun {
		decision, gateErr = (&policy.Gate{}).Preview(req)
	} else {
		decision, gateErr = (&policy.Gate{}).Authorize(req)
	}
	if gateErr != nil {
		fmt.Fprintf(stderr, "error: %v\n", gateErr)
		if policy.IsDenial(gateErr) {
			return cli.ExitPolicyDenied
		}
		return cli.ExitError
	}
	smbAddr, llmnrAddr, llmnrSpoof, nbnsAddr, nbnsSpoof := cfg.SMB.Addr, cfg.LLMNR.Addr, cfg.LLMNR.SpoofIP, cfg.NBNS.Addr, cfg.NBNS.SpoofIP
	if !*dryRun {
		if addr, ok := approvedListenAddr(decision.Endpoints, smbAddr, 445); ok {
			smbAddr = addr
		}
		if host, ok := approvedHost(decision.Endpoints, llmnrAddr); ok {
			llmnrAddr = host
		}
		if addr, ok := approvedListenAddr(decision.Endpoints, nbnsAddr, 137); ok {
			nbnsAddr = addr
		}
	}
	authRef := ""
	if w.Authorization != nil {
		authRef = w.Authorization.Reference
	}
	audit := func(result string) error {
		_, err := w.AppendAudit(corews.AuditRecord{CapabilityID: cap.ID, Mutation: string(cap.Mutation), Profile: w.Profile, Targets: []string{target}, ArgsRedacted: cli.RedactArgs(args), AuthorizationRef: authRef, Result: result})
		return err
	}
	if *dryRun {
		if err := audit("dry-run"); err != nil {
			fmt.Fprintf(stderr, "error: audit: %v\n", err)
			return cli.ExitError
		}
		fmt.Fprintln(stdout, "dry-run: policy allowed emulate.decoy.serve")
		return cli.ExitOK
	}
	if err := audit("started"); err != nil {
		fmt.Fprintf(stderr, "error: audit: %v\n", err)
		return cli.ExitError
	}
	finalResult := "error"
	defer func() {
		if err := audit(finalResult); err != nil {
			fmt.Fprintf(stderr, "error: audit: %v\n", err)
			if code == cli.ExitOK {
				code = cli.ExitError
			}
		}
	}()
	var file *os.File
	if cfg.Output != "" {
		file, err = fsutil.OpenPrivateAppend(cfg.Output)
		if err != nil {
			fmt.Fprintf(stderr, "error: output: %v\n", err)
			return cli.ExitError
		}
		defer file.Close()
	}
	var mu sync.Mutex
	var auditMu sync.Mutex
	droppedAudit := 0
	var lastAuditErr error
	writeEvent := func(event any) {
		mu.Lock()
		defer mu.Unlock()
		if file != nil {
			_ = json.NewEncoder(file).Encode(event)
		}
	}
	recordAudit := func(rec corews.AuditRecord) {
		if _, err := w.AppendAudit(rec); err != nil {
			auditMu.Lock()
			droppedAudit++
			lastAuditErr = err
			fmt.Fprintf(stderr, "error: audit write failed: %v\n", err)
			auditMu.Unlock()
		}
	}
	var sensor *smb.Sensor
	if cfg.SMB.Enabled {
		sensor, err = smb.StartSensor(smb.SensorOptions{
			SMB1Addr: "", SMB2Addr: smbAddr, ServerName: cfg.ServerName, DomainName: cfg.DomainName, Shares: cfg.SMB.Shares, ExportHashes: *exportHashes,
			FakeRPC: func() []smb.FakeRPCService {
				var out []smb.FakeRPCService
				for _, svc := range cfg.RPCServices {
					out = append(out, smb.FakeRPCService{UUID: svc.UUID, Major: svc.Major, Minor: svc.Minor, Pipe: svc.Pipe, ResponseHex: svc.ResponseHex})
				}
				return out
			}(),
			OnCredential: func(c smb.CredentialView) {
				writeEvent(map[string]any{"type": "ntlm_capture", "credential": c})
				recordAudit(corews.AuditRecord{CapabilityID: "emulate.decoy.ntlm_capture", Mutation: string(model.MutationRead), Profile: w.Profile, Targets: []string{c.RemoteAddr}, Result: "captured " + c.Domain + "\\" + c.Username})
			},
		})
		if err != nil {
			fmt.Fprintf(stderr, "error: start SMB sensor: %v\n", err)
			return cli.ExitError
		}
		defer sensor.Close()
	}
	var listeners []*naming.Listener
	if cfg.LLMNR.Enabled {
		l, err := naming.StartLLMNR(net.ParseIP(llmnrSpoof), net.ParseIP(llmnrAddr), naming.NormalizeNames(cfg.LLMNR.Names), func(e naming.NameEvent) { writeEvent(e) })
		if err != nil {
			fmt.Fprintf(stderr, "error: start LLMNR: %v\n", err)
			return cli.ExitError
		}
		listeners = append(listeners, l)
		defer l.Close()
	}
	if cfg.NBNS.Enabled {
		l, err := naming.StartNBNS(nbnsAddr, net.ParseIP(nbnsSpoof), naming.NormalizeNames(cfg.NBNS.Names), func(e naming.NameEvent) { writeEvent(e) })
		if err != nil {
			fmt.Fprintf(stderr, "error: start NBNS: %v\n", err)
			return cli.ExitError
		}
		listeners = append(listeners, l)
		defer l.Close()
	}
	cli.Statusf(stdout, "decoy listeners started on %s\n", target)
	cli.WaitDuration(*duration)
	auditMu.Lock()
	auditDropped := droppedAudit
	auditErr := lastAuditErr
	auditMu.Unlock()
	finalResult = "stopped"
	if auditDropped > 0 {
		finalResult = fmt.Sprintf("stopped (audit_errors=%d)", auditDropped)
		cli.Statusf(stdout, "decoy listeners stopped (audit_errors=%d)\n", auditDropped)
		if auditErr != nil {
			fmt.Fprintf(stderr, "error: audit: %v\n", auditErr)
		}
		return cli.ExitError
	}
	cli.Statusf(stdout, "decoy listeners stopped\n")
	return cli.ExitOK
}

func approvedHost(approved []policy.Endpoint, host string) (string, bool) {
	target := strings.Trim(strings.TrimSpace(host), "[]")
	for _, ep := range approved {
		if strings.EqualFold(ep.Host, target) {
			return ep.DialHost(), true
		}
	}
	return "", false
}

func approvedListenAddr(approved []policy.Endpoint, addr string, defaultPort int) (string, bool) {
	host, port := addr, defaultPort
	if h, p, err := net.SplitHostPort(addr); err == nil {
		host = h
		if parsed, perr := strconv.Atoi(p); perr == nil {
			port = parsed
		}
	}
	for _, ep := range approved {
		if strings.EqualFold(ep.Host, host) && ep.Port == port {
			if ep.Port == 0 {
				return addr, true
			}
			return ep.DialAddress(), true
		}
	}
	return "", false
}

func listenerTarget(cfg Config) string {
	endpoints := listenerEndpoints(cfg)
	if len(endpoints) == 0 {
		return ""
	}
	return endpoints[0].Host
}

func listenerEndpoints(cfg Config) []policy.Endpoint {
	var out []policy.Endpoint
	addAddr := func(addr string, defaultPort int) {
		addr = strings.TrimSpace(addr)
		if addr == "" {
			return
		}
		if host, portText, err := net.SplitHostPort(addr); err == nil {
			port := defaultPort
			if parsed, perr := strconv.Atoi(portText); perr == nil {
				port = parsed
			}
			out = append(out, policy.Endpoint{Host: host, Port: port})
			return
		}
		out = append(out, policy.Endpoint{Host: addr, Port: defaultPort})
	}
	if cfg.SMB.Enabled {
		addAddr(cfg.SMB.Addr, 445)
	}
	if cfg.LLMNR.Enabled {
		out = append(out, policy.Endpoint{Host: cfg.LLMNR.Addr, Port: 5355})
	}
	if cfg.NBNS.Enabled {
		addAddr(cfg.NBNS.Addr, 137)
	}
	return out
}
