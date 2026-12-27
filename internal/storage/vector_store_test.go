package storage

import (
	"context"
	"path/filepath"
	"strings"
	"testing"
)

func TestVectorStorePersistenceAndSemanticSearch(t *testing.T) {
	dbPath := filepath.Join(t.TempDir(), "memory.db")
	vs, err := NewVectorStore(dbPath)
	if err != nil {
		t.Fatalf("NewVectorStore failed: %v", err)
	}

	embedder := NewLocalHashEmbedder(DefaultEmbeddingDim)
	ctx := context.Background()

	samples := []struct {
		summary string
		meta    map[string]string
	}{
		{"Scanned 203.0.113.10 port 80 nginx 1.24 HTTP server", map[string]string{"target": "203.0.113.10", "port": "80"}},
		{"Blocked destructive rm -rf / command by Rust policy engine", map[string]string{"rule_id": "RULE_DESTRUCTIVE_OR_PRIVILEGED_CMD"}},
		{"Configured isolated docker-kali-ebpf bridge network sentinel-net", map[string]string{"runtime": "docker-kali-ebpf"}},
	}

	for _, s := range samples {
		if _, err := vs.AddTextMemory(ctx, embedder, s.summary, s.meta); err != nil {
			t.Fatalf("AddTextMemory failed: %v", err)
		}
	}

	count, err := vs.Count()
	if err != nil || count != 3 {
		t.Fatalf("expected count=3, got %d err=%v", count, err)
	}

	// Reopen DB to verify real SQLite disk persistence
	if err := vs.Close(); err != nil {
		t.Fatalf("Close failed: %v", err)
	}
	vs2, err := NewVectorStore(dbPath)
	if err != nil {
		t.Fatalf("reopen NewVectorStore failed: %v", err)
	}
	defer vs2.Close()

	results, err := vs2.SearchText(ctx, embedder, "¿Qué IPs escaneamos en puerto 80?", 2)
	if err != nil {
		t.Fatalf("SearchText failed: %v", err)
	}
	if len(results) != 2 || !strings.Contains(results[0].Record.Summary, "203.0.113.10") {
		t.Fatalf("expected 203.0.113.10 port 80 record ranked #1, got %+v", results)
	}

	resultsIP, err := vs2.SearchText(ctx, embedder, "203.0.113.10", 1)
	if err != nil || len(resultsIP) != 1 || !strings.Contains(resultsIP[0].Record.Summary, "203.0.113.10") {
		t.Fatalf("expected exact IP query to match #1, got %+v err=%v", resultsIP, err)
	}

	recent, err := vs2.Recent(2)
	if err != nil || len(recent) != 2 {
		t.Fatalf("expected 2 recent records, got %d err=%v", len(recent), err)
	}
}
