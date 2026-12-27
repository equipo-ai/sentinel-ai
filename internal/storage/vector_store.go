package storage

/*
#cgo LDFLAGS: -lsqlite3
#include <sqlite3.h>
#include <stdlib.h>

static int sentinel_bind_text(sqlite3_stmt *stmt, int idx, const char *val, int len) {
    return sqlite3_bind_text(stmt, idx, val, len, SQLITE_TRANSIENT);
}

static int sentinel_bind_blob(sqlite3_stmt *stmt, int idx, const void *val, int len) {
    return sqlite3_bind_blob(stmt, idx, val, len, SQLITE_TRANSIENT);
}
*/
import "C"

import (
	"context"
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"
	"sort"
	"sync"
	"sync/atomic"
	"time"
	"unsafe"
)

// ScoredMemory pairs a persisted MemoryRecord with its cosine similarity score.
type ScoredMemory struct {
	Record MemoryRecord `json:"record"`
	Score  float64      `json:"score"`
}

// VectorStore implements MemoryStore backed by Apple's built-in libsqlite3 via CGo.
// Embeddings are stored as little-endian float32 BLOBs and ranked by exact cosine similarity.
// Note: Upgradeable to sqlite-vec (vec0 virtual table) when running with a custom libsqlite3 build
// that supports loadable extensions.
type VectorStore struct {
	db   *C.sqlite3
	path string
	mu   sync.Mutex
	seq  atomic.Uint64
}

func NewVectorStore(path string) (*VectorStore, error) {
	if path != ":memory:" {
		if err := os.MkdirAll(filepath.Dir(path), 0o700); err != nil {
			return nil, fmt.Errorf("create memory db dir: %w", err)
		}
	}
	cPath := C.CString(path)
	defer C.free(unsafe.Pointer(cPath))

	var db *C.sqlite3
	if rc := C.sqlite3_open(cPath, &db); rc != C.SQLITE_OK {
		var msg string
		if db != nil {
			msg = C.GoString(C.sqlite3_errmsg(db))
			C.sqlite3_close(db)
		}
		return nil, fmt.Errorf("sqlite3_open %s failed: %s", path, msg)
	}

	vs := &VectorStore{db: db, path: path}
	if err := vs.initSchema(); err != nil {
		_ = vs.Close()
		return nil, err
	}
	return vs, nil
}

func (v *VectorStore) Path() string { return v.path }

func (v *VectorStore) initSchema() error {
	schema := `
CREATE TABLE IF NOT EXISTS memories (
	id TEXT PRIMARY KEY,
	summary TEXT NOT NULL,
	embedding BLOB NOT NULL,
	dim INTEGER NOT NULL,
	metadata_json TEXT NOT NULL,
	created_at TEXT NOT NULL
);
CREATE INDEX IF NOT EXISTS idx_memories_created_at ON memories(created_at DESC);
`
	cSQL := C.CString(schema)
	defer C.free(unsafe.Pointer(cSQL))

	var errMsg *C.char
	if rc := C.sqlite3_exec(v.db, cSQL, nil, nil, &errMsg); rc != C.SQLITE_OK {
		msg := ""
		if errMsg != nil {
			msg = C.GoString(errMsg)
			C.sqlite3_free(unsafe.Pointer(errMsg))
		}
		return fmt.Errorf("init memories schema failed: %s", msg)
	}
	return nil
}

func (v *VectorStore) Close() error {
	v.mu.Lock()
	defer v.mu.Unlock()
	if v.db == nil {
		return nil
	}
	rc := C.sqlite3_close(v.db)
	v.db = nil
	if rc != C.SQLITE_OK {
		return fmt.Errorf("sqlite3_close failed (code %d)", int(rc))
	}
	return nil
}

func (v *VectorStore) Store(rec MemoryRecord) error {
	if rec.ID == "" {
		rec.ID = fmt.Sprintf("mem-%d-%04d", time.Now().UTC().UnixNano(), v.seq.Add(1))
	}
	if rec.CreatedAt.IsZero() {
		rec.CreatedAt = time.Now().UTC()
	}
	metaJSON := "{}"
	if len(rec.Metadata) > 0 {
		b, err := json.Marshal(rec.Metadata)
		if err != nil {
			return fmt.Errorf("marshal memory metadata: %w", err)
		}
		metaJSON = string(b)
	}
	blob := EncodeFloat32s(rec.Embedding)

	v.mu.Lock()
	defer v.mu.Unlock()
	if v.db == nil {
		return fmt.Errorf("vector store is closed")
	}

	sqlStr := `INSERT OR REPLACE INTO memories (id, summary, embedding, dim, metadata_json, created_at) VALUES (?, ?, ?, ?, ?, ?);`
	cSQL := C.CString(sqlStr)
	defer C.free(unsafe.Pointer(cSQL))

	var stmt *C.sqlite3_stmt
	if rc := C.sqlite3_prepare_v2(v.db, cSQL, -1, &stmt, nil); rc != C.SQLITE_OK {
		return fmt.Errorf("prepare insert failed: %s", C.GoString(C.sqlite3_errmsg(v.db)))
	}
	defer C.sqlite3_finalize(stmt)

	if err := bindText(v.db, stmt, 1, rec.ID); err != nil {
		return err
	}
	if err := bindText(v.db, stmt, 2, rec.Summary); err != nil {
		return err
	}
	if err := bindBlob(v.db, stmt, 3, blob); err != nil {
		return err
	}
	if rc := C.sqlite3_bind_int(stmt, 4, C.int(len(rec.Embedding))); rc != C.SQLITE_OK {
		return fmt.Errorf("bind dim failed: %s", C.GoString(C.sqlite3_errmsg(v.db)))
	}
	if err := bindText(v.db, stmt, 5, metaJSON); err != nil {
		return err
	}
	if err := bindText(v.db, stmt, 6, rec.CreatedAt.UTC().Format(time.RFC3339Nano)); err != nil {
		return err
	}

	if rc := C.sqlite3_step(stmt); rc != C.SQLITE_DONE {
		return fmt.Errorf("insert memory failed: %s", C.GoString(C.sqlite3_errmsg(v.db)))
	}
	return nil
}

func (v *VectorStore) AddTextMemory(ctx context.Context, embedder Embedder, summary string, metadata map[string]string) (MemoryRecord, error) {
	if embedder == nil {
		embedder = NewLocalHashEmbedder(DefaultEmbeddingDim)
	}
	vec, err := embedder.Embed(ctx, summary)
	if err != nil {
		return MemoryRecord{}, fmt.Errorf("embed memory: %w", err)
	}
	rec := MemoryRecord{
		ID:        fmt.Sprintf("mem-%d-%04d", time.Now().UTC().UnixNano(), v.seq.Add(1)),
		Summary:   summary,
		Embedding: vec,
		Metadata:  metadata,
		CreatedAt: time.Now().UTC(),
	}
	if err := v.Store(rec); err != nil {
		return MemoryRecord{}, err
	}
	return rec, nil
}

func (v *VectorStore) SearchSimilar(queryEmbedding []float32, topK int) ([]MemoryRecord, error) {
	scored, err := v.searchScored(queryEmbedding, topK)
	if err != nil {
		return nil, err
	}
	out := make([]MemoryRecord, len(scored))
	for i, s := range scored {
		out[i] = s.Record
	}
	return out, nil
}

func (v *VectorStore) SearchText(ctx context.Context, embedder Embedder, query string, topK int) ([]ScoredMemory, error) {
	if embedder == nil {
		embedder = NewLocalHashEmbedder(DefaultEmbeddingDim)
	}
	vec, err := embedder.Embed(ctx, query)
	if err != nil {
		return nil, fmt.Errorf("embed query: %w", err)
	}
	return v.searchScored(vec, topK)
}

func (v *VectorStore) searchScored(queryEmbedding []float32, topK int) ([]ScoredMemory, error) {
	if topK <= 0 {
		topK = 5
	}
	all, err := v.loadAll()
	if err != nil {
		return nil, err
	}
	scored := make([]ScoredMemory, 0, len(all))
	for _, rec := range all {
		score := CosineSimilarity(queryEmbedding, rec.Embedding)
		scored = append(scored, ScoredMemory{Record: rec, Score: score})
	}
	sort.Slice(scored, func(i, j int) bool {
		if scored[i].Score == scored[j].Score {
			return scored[i].Record.CreatedAt.After(scored[j].Record.CreatedAt)
		}
		return scored[i].Score > scored[j].Score
	})
	if len(scored) > topK {
		scored = scored[:topK]
	}
	return scored, nil
}

func (v *VectorStore) Recent(limit int) ([]MemoryRecord, error) {
	if limit <= 0 {
		limit = 20
	}
	v.mu.Lock()
	defer v.mu.Unlock()
	if v.db == nil {
		return nil, fmt.Errorf("vector store is closed")
	}

	cSQL := C.CString(`SELECT id, summary, embedding, metadata_json, created_at FROM memories ORDER BY created_at DESC LIMIT ?;`)
	defer C.free(unsafe.Pointer(cSQL))

	var stmt *C.sqlite3_stmt
	if rc := C.sqlite3_prepare_v2(v.db, cSQL, -1, &stmt, nil); rc != C.SQLITE_OK {
		return nil, fmt.Errorf("prepare recent query failed: %s", C.GoString(C.sqlite3_errmsg(v.db)))
	}
	defer C.sqlite3_finalize(stmt)

	C.sqlite3_bind_int(stmt, 1, C.int(limit))
	return scanMemoryRows(stmt)
}

func (v *VectorStore) Count() (int, error) {
	v.mu.Lock()
	defer v.mu.Unlock()
	if v.db == nil {
		return 0, fmt.Errorf("vector store is closed")
	}

	cSQL := C.CString(`SELECT COUNT(*) FROM memories;`)
	defer C.free(unsafe.Pointer(cSQL))

	var stmt *C.sqlite3_stmt
	if rc := C.sqlite3_prepare_v2(v.db, cSQL, -1, &stmt, nil); rc != C.SQLITE_OK {
		return 0, fmt.Errorf("prepare count query failed: %s", C.GoString(C.sqlite3_errmsg(v.db)))
	}
	defer C.sqlite3_finalize(stmt)

	if rc := C.sqlite3_step(stmt); rc != C.SQLITE_ROW {
		return 0, fmt.Errorf("count query step failed: %s", C.GoString(C.sqlite3_errmsg(v.db)))
	}
	return int(C.sqlite3_column_int(stmt, 0)), nil
}

func (v *VectorStore) loadAll() ([]MemoryRecord, error) {
	v.mu.Lock()
	defer v.mu.Unlock()
	if v.db == nil {
		return nil, fmt.Errorf("vector store is closed")
	}

	cSQL := C.CString(`SELECT id, summary, embedding, metadata_json, created_at FROM memories ORDER BY created_at DESC;`)
	defer C.free(unsafe.Pointer(cSQL))

	var stmt *C.sqlite3_stmt
	if rc := C.sqlite3_prepare_v2(v.db, cSQL, -1, &stmt, nil); rc != C.SQLITE_OK {
		return nil, fmt.Errorf("prepare select failed: %s", C.GoString(C.sqlite3_errmsg(v.db)))
	}
	defer C.sqlite3_finalize(stmt)

	return scanMemoryRows(stmt)
}

func scanMemoryRows(stmt *C.sqlite3_stmt) ([]MemoryRecord, error) {
	var records []MemoryRecord
	for {
		rc := C.sqlite3_step(stmt)
		if rc == C.SQLITE_DONE {
			break
		}
		if rc != C.SQLITE_ROW {
			return nil, fmt.Errorf("sqlite3_step failed (code %d)", int(rc))
		}
		id := colText(stmt, 0)
		summary := colText(stmt, 1)
		blob := colBlob(stmt, 2)
		metaRaw := colText(stmt, 3)
		createdRaw := colText(stmt, 4)

		var meta map[string]string
		if metaRaw != "" && metaRaw != "{}" {
			_ = json.Unmarshal([]byte(metaRaw), &meta)
		}
		ts, _ := time.Parse(time.RFC3339Nano, createdRaw)
		records = append(records, MemoryRecord{
			ID:        id,
			Summary:   summary,
			Embedding: DecodeFloat32s(blob),
			Metadata:  meta,
			CreatedAt: ts,
		})
	}
	return records, nil
}

func bindText(db *C.sqlite3, stmt *C.sqlite3_stmt, idx int, val string) error {
	cVal := C.CString(val)
	defer C.free(unsafe.Pointer(cVal))
	if rc := C.sentinel_bind_text(stmt, C.int(idx), cVal, C.int(len(val))); rc != C.SQLITE_OK {
		return fmt.Errorf("bind text col %d failed: %s", idx, C.GoString(C.sqlite3_errmsg(db)))
	}
	return nil
}

func bindBlob(db *C.sqlite3, stmt *C.sqlite3_stmt, idx int, data []byte) error {
	var ptr unsafe.Pointer
	if len(data) > 0 {
		ptr = unsafe.Pointer(&data[0])
	}
	if rc := C.sentinel_bind_blob(stmt, C.int(idx), ptr, C.int(len(data))); rc != C.SQLITE_OK {
		return fmt.Errorf("bind blob col %d failed: %s", idx, C.GoString(C.sqlite3_errmsg(db)))
	}
	return nil
}

func colText(stmt *C.sqlite3_stmt, idx int) string {
	ptr := C.sqlite3_column_text(stmt, C.int(idx))
	if ptr == nil {
		return ""
	}
	n := C.sqlite3_column_bytes(stmt, C.int(idx))
	return C.GoStringN((*C.char)(unsafe.Pointer(ptr)), n)
}

func colBlob(stmt *C.sqlite3_stmt, idx int) []byte {
	ptr := C.sqlite3_column_blob(stmt, C.int(idx))
	if ptr == nil {
		return nil
	}
	n := C.sqlite3_column_bytes(stmt, C.int(idx))
	if n <= 0 {
		return nil
	}
	return C.GoBytes(ptr, n)
}
