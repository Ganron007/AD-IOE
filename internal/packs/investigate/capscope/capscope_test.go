package capscope

import (
	"bytes"
	"encoding/binary"
	"net"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/Ganron007/AD-IOE/internal/cli"
	"github.com/Ganron007/AD-IOE/internal/core/model"
	corews "github.com/Ganron007/AD-IOE/internal/core/workspace"
)

func run(t *testing.T, args ...string) (int, string, string) {
	t.Helper()
	var out, errOut bytes.Buffer
	code := Run(args, &out, &errOut)
	return code, out.String(), errOut.String()
}

func TestCapscopeIngestEventsFindAndReport(t *testing.T) {
	ws, err := corews.Init(filepath.Join(t.TempDir(), "capture.adioe"), corews.InitOptions{Name: "capture"})
	if err != nil {
		t.Fatal(err)
	}
	pcap := filepath.Join(t.TempDir(), "sample.pcap")
	if err := writeSamplePCAP(pcap); err != nil {
		t.Fatal(err)
	}
	code, out, errOut := run(t, "pcap", "ingest", "-w", ws.Path(), "--json", pcap)
	if code != cli.ExitOK || !strings.Contains(out, "snapshot_id") {
		t.Fatalf("ingest exit=%d out=%q err=%q", code, out, errOut)
	}
	code, out, errOut = run(t, "events", "-w", ws.Path(), "--json")
	if code != cli.ExitOK || !strings.Contains(out, "smb2") || !strings.Contains(out, "write") {
		t.Fatalf("events exit=%d out=%q err=%q", code, out, errOut)
	}
	code, out, errOut = run(t, "find", "-w", ws.Path(), "--protocol", "smb2", "--json")
	if code != cli.ExitOK || !strings.Contains(out, "write") {
		t.Fatalf("find exit=%d out=%q err=%q", code, out, errOut)
	}
	code, out, errOut = run(t, "sessions", "-w", ws.Path(), "--json")
	if code != cli.ExitOK || !strings.Contains(out, "network_stream") {
		t.Fatalf("sessions exit=%d out=%q err=%q", code, out, errOut)
	}
	code, out, errOut = run(t, "report", "-w", ws.Path(), "--format", "json")
	if code != cli.ExitOK || !strings.Contains(out, "findings") {
		t.Fatalf("report exit=%d out=%q err=%q", code, out, errOut)
	}
	w, _ := corews.Open(ws.Path())
	if res, err := w.Verify(); err != nil || !res.OK {
		t.Fatalf("verify: res=%+v err=%v", res, err)
	}
}

func TestCapscopeReportYAMLAndFailOn(t *testing.T) {
	ws, err := corews.Init(filepath.Join(t.TempDir(), "report.adioe"), corews.InitOptions{Name: "report"})
	if err != nil {
		t.Fatal(err)
	}
	artifact := corews.Artifact{ArtifactID: "art-1", Kind: "pcap", SHA256: strings.Repeat("a", 64)}
	if err := ws.AppendArtifact(&artifact); err != nil {
		t.Fatal(err)
	}
	store, err := corews.OpenStore(ws.DBPath())
	if err != nil {
		t.Fatal(err)
	}
	_, err = store.InsertFinding(model.Finding{
		RuleID: "ACT-009", Title: "Event log clearing observed", Severity: model.SeverityHigh,
		Confidence:   model.ConfidenceHigh,
		Entities:     []model.EntityRef{{Type: "activity_event", Key: "event:0"}},
		EvidenceRefs: []model.EvidenceRef{{ArtifactID: "art-1", Locator: "pcap:event:0"}},
	})
	_ = store.Close()
	if err != nil {
		t.Fatal(err)
	}
	code, out, errOut := run(t, "report", "-w", ws.Path(), "--format", "yaml")
	if code != cli.ExitOK || !strings.Contains(out, "rule_id: ACT-009") {
		t.Fatalf("yaml report exit=%d out=%q err=%q", code, out, errOut)
	}
	code, _, errOut = run(t, "report", "-w", ws.Path(), "--format", "json", "--fail-on", "high")
	if code != cli.ExitFindingsThreshold {
		t.Fatalf("fail-on high exit=%d want %d err=%q", code, cli.ExitFindingsThreshold, errOut)
	}
}

func TestCapscopeUsage(t *testing.T) {
	for _, args := range [][]string{{}, {"pcap"}, {"pcap", "bad"}, {"pcap", "ingest"}, {"sessions"}, {"events"}, {"timeline"}, {"find"}, {"report"}} {
		if code, _, _ := run(t, args...); code != cli.ExitUsage {
			t.Errorf("%v exit=%d want 2", args, code)
		}
	}
}

func writeSamplePCAP(path string) error {
	smb := make([]byte, 64)
	copy(smb, []byte{0xfe, 'S', 'M', 'B'})
	binary.LittleEndian.PutUint16(smb[12:14], 9)
	payload := smb
	src := net.ParseIP("10.0.0.5").To4()
	dst := net.ParseIP("10.0.0.10").To4()
	ip := make([]byte, 20)
	ip[0] = 0x45
	binary.BigEndian.PutUint16(ip[2:4], uint16(20+20+len(payload)))
	ip[9] = 6
	copy(ip[12:16], src)
	copy(ip[16:20], dst)
	tcp := make([]byte, 20+len(payload))
	binary.BigEndian.PutUint16(tcp[0:2], 49200)
	binary.BigEndian.PutUint16(tcp[2:4], 445)
	binary.BigEndian.PutUint32(tcp[4:8], 1000)
	tcp[12] = 5 << 4
	tcp[13] = 0x18
	binary.BigEndian.PutUint16(tcp[14:16], 65535)
	copy(tcp[20:], payload)
	frame := make([]byte, 14+len(ip)+len(tcp))
	binary.BigEndian.PutUint16(frame[12:14], 0x0800)
	copy(frame[14:], ip)
	copy(frame[14+len(ip):], tcp)
	data := make([]byte, 24+16+len(frame))
	binary.LittleEndian.PutUint32(data[0:4], 0xa1b2c3d4)
	binary.LittleEndian.PutUint16(data[4:6], 2)
	binary.LittleEndian.PutUint16(data[6:8], 4)
	binary.LittleEndian.PutUint32(data[16:20], 65535)
	binary.LittleEndian.PutUint32(data[20:24], 1)
	binary.LittleEndian.PutUint32(data[24:28], 1700000000)
	binary.LittleEndian.PutUint32(data[32:36], uint32(len(frame)))
	binary.LittleEndian.PutUint32(data[36:40], uint32(len(frame)))
	copy(data[40:], frame)
	return os.WriteFile(path, data, 0o600)
}
