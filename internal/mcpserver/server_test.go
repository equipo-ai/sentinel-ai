package mcpserver

import (
	"bytes"
	"context"
	"encoding/json"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/sentinel-ai/sentinel/internal/integrations"
)

func sendRPC(t *testing.T, srv *Server, input string) []map[string]any {
	t.Helper()
	var out bytes.Buffer
	if err := srv.Serve(context.Background(), strings.NewReader(input), &out); err != nil {
		t.Fatalf("Serve failed: %v", err)
	}
	var res []map[string]any
	for _, line := range strings.Split(strings.TrimSpace(out.String()), "\n") {
		if strings.TrimSpace(line) == "" {
			continue
		}
		var m map[string]any
		if err := json.Unmarshal([]byte(line), &m); err != nil {
			t.Fatalf("invalid JSON-RPC response %q: %v", line, err)
		}
		res = append(res, m)
	}
	return res
}

func TestMCPServerProtocolAndTools(t *testing.T) {
	dir := t.TempDir()
	sample := filepath.Join(dir, "app.go")
	if err := os.WriteFile(sample, []byte("package app\n// TO"+"DO: tighten checks\n"), 0o600); err != nil {
		t.Fatalf("write app.go: %v", err)
	}

	srv := New(Config{
		AuditLogPath:    filepath.Join(dir, "audit.jsonl"),
		MemoryDBPath:    filepath.Join(dir, "memory.db"),
		LicensePath:     filepath.Join(dir, "license.key"),
		AllowedGardens:  []string{dir},
		DebtRadarClient: integrations.NewDebtRadarClient(integrations.DebtRadarConfig{BinaryPath: "/nonexistent/debt-radar"}, nil),
	})

	requests := strings.Join([]string{
		`{"jsonrpc":"2.0","id":1,"method":"initialize","params":{}}`,
		`{"jsonrpc":"2.0","method":"notifications/initialized"}`,
		`{"jsonrpc":"2.0","id":2,"method":"ping"}`,
		`{"jsonrpc":"2.0","id":3,"method":"tools/list"}`,
		`{"jsonrpc":"2.0","id":4,"method":"tools/call","params":{"name":"sentinel_debt_radar_scan","arguments":{"path":"` + sample + `","save_memory":true}}}`,
		`{"jsonrpc":"2.0","id":5,"method":"tools/call","params":{"name":"sentinel_memory_search","arguments":{"query":"Debt-Radar","limit":3}}}`,
		`{"jsonrpc":"2.0","id":6,"method":"tools/call","params":{"name":"sentinel_license_status","arguments":{}}}`,
		`{"jsonrpc":"2.0","id":7,"method":"tools/call","params":{"name":"sentinel_evaluate_policy","arguments":{"command":"rm","args":["-rf","/"],"cwd":"` + dir + `","allowed_gardens":["` + dir + `"]}}}`,
		`{"jsonrpc":"2.0","id":8,"method":"tools/call","params":{"name":"sentinel_evaluate_policy","arguments":{"command":"ls","args":["-la"],"cwd":"` + dir + `","allowed_gardens":["` + dir + `"]}}}`,
		`{"jsonrpc":"2.0","id":9,"method":"nonexistent/method"}`,
	}, "\n") + "\n"

	resps := sendRPC(t, srv, requests)
	if len(resps) != 9 {
		t.Fatalf("expected 9 responses (notification produces none), got %d: %+v", len(resps), resps)
	}

	// initialize
	initRes := resps[0]["result"].(map[string]any)
	if initRes["protocolVersion"] != protocolVersion {
		t.Fatalf("unexpected protocolVersion: %+v", initRes)
	}

	// tools/list -> 5 tools
	toolsList := resps[2]["result"].(map[string]any)["tools"].([]any)
	if len(toolsList) != 5 {
		t.Fatalf("expected 5 tools, got %d", len(toolsList))
	}

	// debt-radar scan returned findings
	drText := resps[3]["result"].(map[string]any)["content"].([]any)[0].(map[string]any)["text"].(string)
	if !strings.Contains(drText, "DEBT_MARKER") {
		t.Fatalf("expected DEBT_MARKER in debt-radar output: %s", drText)
	}

	// memory search found saved scan
	memText := resps[4]["result"].(map[string]any)["content"].([]any)[0].(map[string]any)["text"].(string)
	if !strings.Contains(memText, "Debt-Radar scan") {
		t.Fatalf("expected saved Debt-Radar memory hit: %s", memText)
	}

	// license status defaults to community
	licText := resps[5]["result"].(map[string]any)["content"].([]any)[0].(map[string]any)["text"].(string)
	if !strings.Contains(licText, `"edition": "community"`) {
		t.Fatalf("expected community edition: %s", licText)
	}

	// policy denies rm -rf /
	denyText := resps[6]["result"].(map[string]any)["content"].([]any)[0].(map[string]any)["text"].(string)
	if !strings.Contains(denyText, `"allowed": false`) {
		t.Fatalf("expected rm -rf / denied: %s", denyText)
	}

	// policy allows ls -la inside garden
	allowText := resps[7]["result"].(map[string]any)["content"].([]any)[0].(map[string]any)["text"].(string)
	if !strings.Contains(allowText, `"allowed": true`) {
		t.Fatalf("expected ls -la allowed: %s", allowText)
	}

	// unknown method -> -32601
	errObj := resps[8]["error"].(map[string]any)
	if int(errObj["code"].(float64)) != -32601 {
		t.Fatalf("expected -32601 for unknown method, got %+v", errObj)
	}
}
