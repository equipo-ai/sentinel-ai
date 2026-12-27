package storage

import (
	"bufio"
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"
	"sync"
	"time"

	"github.com/sentinel-ai/sentinel/internal/protocol"
)

type AuditEntry struct {
	Timestamp  time.Time               `json:"timestamp"`
	EnvelopeID string                  `json:"envelope_id"`
	Actor      protocol.Role           `json:"actor"`
	Request    protocol.PolicyRequest  `json:"request"`
	Decision   protocol.PolicyDecision `json:"decision"`
}

type AuditStore interface {
	Append(entry AuditEntry) error
	ReadAll() ([]AuditEntry, error)
}

type JSONLAuditLog struct {
	path string
	mu   sync.Mutex
}

func NewJSONLAuditLog(path string) (*JSONLAuditLog, error) {
	dir := filepath.Dir(path)
	if err := os.MkdirAll(dir, 0o700); err != nil {
		return nil, fmt.Errorf("create audit dir: %w", err)
	}
	return &JSONLAuditLog{path: path}, nil
}

func (l *JSONLAuditLog) Path() string { return l.path }

func (l *JSONLAuditLog) Append(entry AuditEntry) error {
	if entry.Timestamp.IsZero() {
		entry.Timestamp = time.Now().UTC()
	}
	b, err := json.Marshal(entry)
	if err != nil {
		return fmt.Errorf("marshal audit entry: %w", err)
	}

	l.mu.Lock()
	defer l.mu.Unlock()
	f, err := os.OpenFile(l.path, os.O_CREATE|os.O_APPEND|os.O_WRONLY, 0o600)
	if err != nil {
		return fmt.Errorf("open audit log: %w", err)
	}
	defer f.Close()
	if _, err := fmt.Fprintf(f, "%s\n", b); err != nil {
		return fmt.Errorf("write audit entry: %w", err)
	}
	return nil
}

func (l *JSONLAuditLog) ReadAll() ([]AuditEntry, error) {
	l.mu.Lock()
	defer l.mu.Unlock()
	f, err := os.Open(l.path)
	if err != nil {
		if os.IsNotExist(err) {
			return nil, nil
		}
		return nil, fmt.Errorf("open audit log: %w", err)
	}
	defer f.Close()

	var entries []AuditEntry
	scanner := bufio.NewScanner(f)
	scanner.Buffer(make([]byte, 0, 64*1024), 4*1024*1024)
	for scanner.Scan() {
		line := scanner.Bytes()
		if len(line) == 0 {
			continue
		}
		var e AuditEntry
		if err := json.Unmarshal(line, &e); err != nil {
			return nil, fmt.Errorf("decode audit entry: %w", err)
		}
		entries = append(entries, e)
	}
	if err := scanner.Err(); err != nil {
		return nil, fmt.Errorf("scan audit log: %w", err)
	}
	return entries, nil
}

// MemoryRecord and MemoryStore define the Phase 4 SQLite vector search contract.
type MemoryRecord struct {
	ID        string            `json:"id"`
	Summary   string            `json:"summary"`
	Embedding []float32         `json:"embedding,omitempty"`
	Metadata  map[string]string `json:"metadata,omitempty"`
	CreatedAt time.Time         `json:"created_at"`
}

type MemoryStore interface {
	Store(rec MemoryRecord) error
	SearchSimilar(queryEmbedding []float32, topK int) ([]MemoryRecord, error)
}
