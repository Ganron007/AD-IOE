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

// StartLLMNR starts an LLMNR listener that answers matched names with spoofIP.
func StartLLMNR(spoofIP net.IP, names []string, onEvent func(NameEvent)) (*Listener, error) {
	if spoofIP == nil {
		return nil, fmt.Errorf("naming: LLMNR spoof address is required")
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
	cfg := llmnrserver.SpoofConfig{SpoofIPv4: spoofIP, AnswerA: true, TTL: 30}
	if len(names) > 0 {
		cfg.Mode = llmnrserver.MatchList
		cfg.Names = names
	}
	spoof, err := llmnrserver.NewSpoofHandler(cfg)
	if err != nil {
		return nil, err
	}
	srv, err := llmnrserver.NewIPv4ServerWithHandlers([]llmnrserver.Handler{logging, spoof})
	if err != nil {
		return nil, err
	}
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
	cfg := nbns.SpoofConfig{SpoofIP: spoofIP}
	if len(names) > 0 {
		cfg.Mode = nbns.MatchList
		cfg.Names = names
	}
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
