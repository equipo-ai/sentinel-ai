package storage

import (
	"path/filepath"
	"testing"

	"github.com/sentinel-ai/sentinel/internal/protocol"
)

func TestJSONLAuditLogAppendAndRead(t *testing.T) {
	path := filepath.Join(t.TempDir(), "audit.jsonl")
	log, err := NewJSONLAuditLog(path)
	if err != nil {
		t.Fatalf("NewJSONLAuditLog failed: %v", err)
	}

	entry := AuditEntry{
		EnvelopeID: "env-1",
		Actor:      protocol.RoleCoreEngineer,
		Request: protocol.PolicyRequest{
			RequestID:     "req-1",
			TargetOS:      "macos",
			ExecutionMode: "native_sandbox",
			Intent:        protocol.ActionIntent{Command: "ls"},
		},
		Decision: protocol.PolicyDecision{
			RequestID: "req-1",
			Allowed:   true,
			RuleID:    "RULE_ALLOWED",
		},
	}

	if err := log.Append(entry); err != nil {
		t.Fatalf("Append failed: %v", err)
	}

	got, err := log.ReadAll()
	if err != nil {
		t.Fatalf("ReadAll failed: %v", err)
	}
	if len(got) != 1 || got[0].EnvelopeID != "env-1" || !got[0].Decision.Allowed {
		t.Fatalf("unexpected audit entries: %+v", got)
	}
}
