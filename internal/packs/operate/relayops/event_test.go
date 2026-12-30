package relayops

import (
	"bytes"
	"encoding/json"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"testing"

	corews "github.com/Ganron007/AD-IOE/internal/core/workspace"
)

func TestEventWriterConcurrentJSONL(t *testing.T) {
	path := filepath.Join(t.TempDir(), "events.jsonl")
	f, err := os.OpenFile(path, os.O_CREATE|os.O_WRONLY|os.O_TRUNC, 0o600)
	if err != nil {
		t.Fatal(err)
	}
	var stderr bytes.Buffer
	w := &eventWriter{file: f, stderr: &stderr}
	var wg sync.WaitGroup
	for i := 0; i < 16; i++ {
		wg.Add(1)
		go func(n int) {
			defer wg.Done()
			for j := 0; j < 10; j++ {
				w.encode(map[string]any{"goroutine": n, "seq": j})
			}
		}(i)
	}
	wg.Wait()
	if err := w.err(); err != nil {
		t.Fatalf("writer errors: %v (stderr=%q)", err, stderr.String())
	}
	if err := f.Close(); err != nil {
		t.Fatal(err)
	}
	raw, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	lines := strings.Split(strings.TrimSpace(string(raw)), "\n")
	if len(lines) != 160 {
		t.Fatalf("got %d JSONL lines, want 160", len(lines))
	}
	for i, line := range lines {
		var v map[string]any
		if err := json.Unmarshal([]byte(line), &v); err != nil {
			t.Fatalf("line %d invalid JSON: %v (%q)", i+1, err, line)
		}
	}
}

func TestEventAuditSurfacesFailure(t *testing.T) {
	w := engagementWS(t)
	if err := os.Remove(w.AuditPath()); err != nil {
		t.Fatal(err)
	}
	if err := os.Mkdir(w.AuditPath(), 0o700); err != nil {
		t.Fatal(err)
	}
	var stderr bytes.Buffer
	audits := &eventAudit{stderr: &stderr}
	audits.append(w, corews.AuditRecord{CapabilityID: "operate.relayops.poison.event", Mutation: "write", Result: "query"})
	if audits.err() == nil {
		t.Fatal("failed AppendAudit must surface an error")
	}
	if !strings.Contains(audits.result("stopped"), "audit_errors=1") {
		t.Fatalf("summary missing audit error count: %q", audits.result("stopped"))
	}
	if !strings.Contains(stderr.String(), "audit write failed") {
		t.Fatalf("audit failure not logged to stderr: %q", stderr.String())
	}
}
