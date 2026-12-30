// Package naming wraps Manticore LLMNR/NBNS listeners behind ADIOE-owned
// configuration and event types.
package naming

import (
	"fmt"
	"net"
	"strings"
	"time"

	llmnrmessage "github.com/TheManticoreProject/Manticore/network/llmnr/message"
	llmnrserver "github.com/TheManticoreProject/Manticore/network/llmnr/server"
	"github.com/TheManticoreProject/Manticore/network/netbios/nbns"
)

// NameEvent is one observed name-service query.
type NameEvent struct {
	Protocol string `json:"protocol"`
	Query    string `json:"query"`
	Source   string `json:"source"`
	Dest     string `json:"dest"`
}

// Listener is a running name-service listener.
type Listener struct {
	llmnr *llmnrserver.Server
	nbns  *nbns.UDPServer
	errCh chan error
}

// Err reports runtime listener errors for listeners that run asynchronously.
func (l *Listener) Err() <-chan error {
	if l == nil {
		return nil
	}
	return l.errCh
}

// Close stops the listener.
func (l *Listener) Close() error {
	if l == nil {
		return nil
	}
	var first error
	if l.llmnr != nil {
		first = l.llmnr.Close()
	}
	if l.nbns != nil {
		l.nbns.Stop()
	}
	return first
}

// StartLLMNR starts an LLMNR listener on the interface carrying bindIP and
// answers only the supplied names with spoofIP.
func StartLLMNR(spoofIP, bindIP net.IP, names []string, onEvent func(NameEvent)) (*Listener, error) {
	if spoofIP == nil || spoofIP.To4() == nil {
		return nil, fmt.Errorf("naming: LLMNR spoof address must be IPv4")
	}
	if bindIP == nil || bindIP.To4() == nil {
		return nil, fmt.Errorf("naming: LLMNR bind address must be IPv4")
	}
	names = NormalizeNames(names)
	if len(names) == 0 {
		return nil, fmt.Errorf("naming: at least one LLMNR name is required")
	}
	iface, err := interfaceForIPv4(bindIP)
	if err != nil {
		return nil, err
	}
	logging := llmnrserver.HandlerFunc(func(_ *llmnrserver.Server, remote net.Addr, _ llmnrserver.ResponseWriter, msg *llmnrmessage.Message) bool {
		if onEvent != nil {
			query := ""
			if len(msg.Questions) > 0 {
				query = string(msg.Questions[0].Name)
			}
			onEvent(NameEvent{Protocol: "llmnr", Query: query, Source: remote.String(), Dest: "224.0.0.251:5355"})
		}
		return false
	})
	cfg := llmnrserver.SpoofConfig{SpoofIPv4: spoofIP, AnswerA: true, TTL: 30, Mode: llmnrserver.MatchList, Names: names}
	spoof, err := llmnrserver.NewSpoofHandler(cfg)
	if err != nil {
		return nil, err
	}
	srv, err := llmnrserver.NewIPv4ServerWithHandlers([]llmnrserver.Handler{logging, spoof})
	if err != nil {
		return nil, err
	}
	srv.Interface = iface
	errCh := make(chan error, 1)
	go func() {
		errCh <- srv.ListenAndServe()
	}()
	deadline := time.Now().Add(2 * time.Second)
	for !srv.Listening() {
		select {
		case err := <-errCh:
			_ = srv.Close()
			return nil, fmt.Errorf("naming: LLMNR listener failed to start: %w", err)
		default:
		}
		if time.Now().After(deadline) {
			_ = srv.Close()
			return nil, fmt.Errorf("naming: LLMNR listener did not become ready")
		}
		time.Sleep(5 * time.Millisecond)
	}
	return &Listener{llmnr: srv, errCh: errCh}, nil
}

// StartNBNS starts an NBNS UDP listener that answers matched names with spoofIP.
func StartNBNS(addr string, spoofIP net.IP, names []string, onEvent func(NameEvent)) (*Listener, error) {
	if spoofIP == nil || spoofIP.To4() == nil {
		return nil, fmt.Errorf("naming: NBNS requires an IPv4 spoof address")
	}
	if strings.TrimSpace(addr) == "" {
		return nil, fmt.Errorf("naming: NBNS bind address is required")
	}
	names = NormalizeNames(names)
	if len(names) == 0 {
		return nil, fmt.Errorf("naming: at least one NBNS name is required")
	}
	cfg := nbns.SpoofConfig{SpoofIP: spoofIP, Mode: nbns.MatchList, Names: names}
	spoof, err := nbns.NewSpoofHandler(cfg)
	if err != nil {
		return nil, err
	}
	srv, err := nbns.NewUDPServer(addr, nbns.NewNetBIOSNameServer(false))
	if err != nil {
		return nil, err
	}
	srv.SetSpoofHandler(spoof)
	if err := srv.Start(); err != nil {
		return nil, err
	}
	_ = onEvent // NBNS handler hooks are not exposed by the upstream server yet.
	return &Listener{nbns: srv}, nil
}

func interfaceForIPv4(ip net.IP) (*net.Interface, error) {
	ip = ip.To4()
	if ip == nil {
		return nil, fmt.Errorf("naming: bind address must be IPv4")
	}
	interfaces, err := net.Interfaces()
	if err != nil {
		return nil, fmt.Errorf("naming: enumerate interfaces: %w", err)
	}
	for i := range interfaces {
		addrs, err := interfaces[i].Addrs()
		if err != nil {
			continue
		}
		for _, addr := range addrs {
			var candidate net.IP
			switch value := addr.(type) {
			case *net.IPNet:
				candidate = value.IP
			case *net.IPAddr:
				candidate = value.IP
			}
			if candidate != nil && candidate.Equal(ip) {
				return &interfaces[i], nil
			}
		}
	}
	return nil, fmt.Errorf("naming: no local interface has address %s", ip)
}

// NormalizeNames trims and lower-cases a name allowlist.
func NormalizeNames(names []string) []string {
	out := make([]string, 0, len(names))
	for _, n := range names {
		if n = strings.ToLower(strings.TrimSpace(n)); n != "" {
			out = append(out, n)
		}
	}
	return out
}
