package audit

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func TestAuditHashChainAndTamperDetection(t *testing.T) {
	logPath := filepath.Join(t.TempDir(), "audit.jsonl")

	l1, err := NewFileLogger(logPath)
	if err != nil {
		t.Fatalf("NewFileLogger: %v", err)
	}
	_ = l1.Record(Entry{SessionID: "s1", Server: "demo", Direction: "request", Method: "tools/call", Tool: "read_file", Action: "allow"})
	_ = l1.Record(Entry{SessionID: "s1", Server: "demo", Direction: "request", Method: "tools/call", Tool: "run_shell", Action: "deny", Rule: "tools.run_shell"})
	_ = l1.Close()

	// Reopen and append a third entry; chain should seamlessly continue.
	l2, err := NewFileLogger(logPath)
	if err != nil {
		t.Fatalf("reopen NewFileLogger: %v", err)
	}
	_ = l2.Record(Entry{SessionID: "s1", Server: "demo", Direction: "response", Method: "tools/call", Tool: "read_file", Action: "redact"})
	_ = l2.Close()

	vr := VerifyFile(logPath)
	if !vr.OK || vr.Entries != 3 {
		t.Fatalf("expected valid 3-entry chain, got %+v", vr)
	}

	// Tamper with line 2 (change "deny" to "allow").
	raw, err := os.ReadFile(logPath)
	if err != nil {
		t.Fatal(err)
	}
	tampered := strings.Replace(string(raw), `"action":"deny"`, `"action":"allow"`, 1)
	if err := os.WriteFile(logPath, []byte(tampered), 0o600); err != nil {
		t.Fatal(err)
	}

	vr2 := VerifyFile(logPath)
	if vr2.OK {
		t.Fatal("expected tamper detection to fail verification, but it passed")
	}
	if vr2.BrokenLine != 2 {
		t.Fatalf("expected broken line 2, got %d (%s)", vr2.BrokenLine, vr2.ErrorDetail)
	}
}
