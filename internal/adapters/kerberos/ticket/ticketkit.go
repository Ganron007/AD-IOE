package ticket

import (
	"fmt"
	"path/filepath"
	"strings"
	"time"

	"github.com/Ganron007/AD-IOE/internal/core/fsutil"
	mkerberos "github.com/TheManticoreProject/Manticore/network/kerberos/v5"
	"github.com/TheManticoreProject/Manticore/network/kerberos/v5/credcache/ccache"
	"github.com/TheManticoreProject/Manticore/network/kerberos/v5/credcache/keytab"
	"github.com/TheManticoreProject/Manticore/network/kerberos/v5/credcache/kirbi"
)

// TicketCredential is one summary row of a ccache/kirbi ticket.
type TicketCredential struct {
	Client    string `json:"client"`
	Server    string `json:"server"`
	EType     int    `json:"etype,omitempty"`
	AuthTime  string `json:"auth_time,omitempty"`
	StartTime string `json:"start_time,omitempty"`
	EndTime   string `json:"end_time,omitempty"`
}

// KeytabKey is one keytab entry summary (never includes the raw key).
type KeytabKey struct {
	Principal string `json:"principal"`
	KVNO      uint32 `json:"kvno"`
	EType     int    `json:"etype"`
}

// TicketInspect is the format-neutral inspection result for a ticket file.
type TicketInspect struct {
	Format           string             `json:"format"`
	DefaultPrincipal string             `json:"default_principal,omitempty"`
	Credentials      []TicketCredential `json:"credentials,omitempty"`
	Keys             []KeytabKey        `json:"keys,omitempty"`
	TicketCount      int                `json:"ticket_count,omitempty"`
}

// InspectTicketFile inspects a .ccache, .kirbi or .keytab file by extension.
func InspectTicketFile(path string) (*TicketInspect, error) {
	switch strings.ToLower(filepath.Ext(path)) {
	case ".ccache":
		return inspectCCache(path)
	case ".kirbi":
		return inspectKirbi(path)
	case ".keytab":
		return inspectKeytab(path)
	default:
		return nil, fmt.Errorf("kerberos: unknown ticket file extension %q (expected .ccache, .kirbi or .keytab)", filepath.Ext(path))
	}
}

func inspectCCache(path string) (*TicketInspect, error) {
	cc, err := ccache.Load(path)
	if err != nil {
		return nil, fmt.Errorf("kerberos: load ccache: %w", err)
	}
	out := &TicketInspect{
		Format:           "ccache",
		DefaultPrincipal: ccachePrincipal(cc.DefaultPrincipal),
		TicketCount:      len(cc.Credentials),
	}
	for _, c := range cc.Credentials {
		out.Credentials = append(out.Credentials, TicketCredential{
			Client:    ccachePrincipal(c.Client),
			Server:    ccachePrincipal(c.Server),
			EType:     int(c.Key.EType),
			AuthTime:  unixTimeString(c.AuthTime),
			StartTime: unixTimeString(c.StartTime),
			EndTime:   unixTimeString(c.EndTime),
		})
	}
	return out, nil
}

func ccachePrincipal(p ccache.Principal) string {
	return strings.Join(p.Components, "/") + "@" + p.Realm
}

func unixTimeString(v uint32) string {
	if v == 0 {
		return ""
	}
	return time.Unix(int64(v), 0).UTC().Format(time.RFC3339)
}

func inspectKirbi(path string) (*TicketInspect, error) {
	cred, err := kirbi.Load(path)
	if err != nil {
		return nil, fmt.Errorf("kerberos: load kirbi: %w", err)
	}
	out := &TicketInspect{Format: "kirbi", TicketCount: len(cred.Tickets)}
	infos, err := kirbi.TicketInfo(cred)
	if err != nil {
		return nil, fmt.Errorf("kerberos: parse kirbi ticket info: %w", err)
	}
	for _, info := range infos {
		client := strings.Join(info.PName.NameString, "/") + "@" + info.PRealm
		server := strings.Join(info.SName.NameString, "/") + "@" + info.SRealm
		tc := TicketCredential{Client: client, Server: server, EType: info.Key.KeyType}
		if !info.AuthTime.IsZero() {
			tc.AuthTime = info.AuthTime.UTC().Format(time.RFC3339)
		}
		if !info.StartTime.IsZero() {
			tc.StartTime = info.StartTime.UTC().Format(time.RFC3339)
		}
		if !info.EndTime.IsZero() {
			tc.EndTime = info.EndTime.UTC().Format(time.RFC3339)
		}
		out.Credentials = append(out.Credentials, tc)
	}
	return out, nil
}

func inspectKeytab(path string) (*TicketInspect, error) {
	kt, err := keytab.Load(path)
	if err != nil {
		return nil, fmt.Errorf("kerberos: load keytab: %w", err)
	}
	out := &TicketInspect{Format: "keytab"}
	for _, e := range kt.Entries {
		kvno := e.KVNO
		if kvno == 0 {
			kvno = uint32(e.KVNO8)
		}
		out.Keys = append(out.Keys, KeytabKey{
			Principal: e.Principal.String(),
			KVNO:      kvno,
			EType:     int(e.EType),
		})
	}
	return out, nil
}

// ConvertCCacheToKirbi converts a TGT ccache to a kirbi ticket file.
func ConvertCCacheToKirbi(inPath, outPath string) error {
	kc := mkerberos.NewClient("", "", "")
	if err := kc.LoadTGTFromCCacheFile(inPath); err != nil {
		return fmt.Errorf("kerberos: load ccache TGT: %w", err)
	}
	data, err := kc.ExportTGTKirbi()
	if err != nil {
		return fmt.Errorf("kerberos: export kirbi: %w", err)
	}
	if err := fsutil.WriteFileAtomic0600(outPath, data); err != nil {
		return fmt.Errorf("kerberos: write kirbi: %w", err)
	}
	return nil
}

// ConvertKirbiToCCache converts a TGT kirbi ticket file to a ccache.
func ConvertKirbiToCCache(inPath, outPath string) error {
	kc := mkerberos.NewClient("", "", "")
	if err := kc.LoadTGTFromKirbiFile(inPath); err != nil {
		return fmt.Errorf("kerberos: load kirbi TGT: %w", err)
	}
	cc, err := kc.ExportTGTCCache()
	if err != nil {
		return fmt.Errorf("kerberos: export ccache: %w", err)
	}
	if err := fsutil.MkdirPrivate(filepath.Dir(outPath)); err != nil {
		return fmt.Errorf("kerberos: prepare ccache directory: %w", err)
	}
	if err := cc.Save(outPath); err != nil {
		return fmt.Errorf("kerberos: write ccache: %w", err)
	}
	if err := fsutil.SecureExistingFile(outPath); err != nil {
		return fmt.Errorf("kerberos: secure ccache: %w", err)
	}
	return nil
}
