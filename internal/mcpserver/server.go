package mcpserver

import (
	"bufio"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"os"
	"strings"
	"time"

	"github.com/sentinel-ai/sentinel/internal/agent"
	"github.com/sentinel-ai/sentinel/internal/integrations"
	"github.com/sentinel-ai/sentinel/internal/licensing"
	"github.com/sentinel-ai/sentinel/internal/protocol"
	"github.com/sentinel-ai/sentinel/internal/security"
	"github.com/sentinel-ai/sentinel/internal/storage"
)

const (
	protocolVersion = "2024-11-05"
	serverName      = "sentinel-ia"
	serverVersion   = "1.0.0"
)

type Config struct {
	AuditLogPath    string
	MemoryDBPath    string
	LicensePath     string
	LicensePubKey   string
	AllowedGardens  []string
	DebtRadarClient *integrations.DebtRadarClient
}

type Server struct {
	cfg Config
}

func New(cfg Config) *Server {
	if cfg.AuditLogPath == "" {
		cfg.AuditLogPath = ".sentinel/audit.jsonl"
	}
	if cfg.MemoryDBPath == "" {
		cfg.MemoryDBPath = ".sentinel/memory.db"
	}
	if cfg.LicensePath == "" {
		cfg.LicensePath = ".sentinel/license.key"
	}
	if cfg.DebtRadarClient == nil {
		cfg.DebtRadarClient = integrations.NewDebtRadarClient(integrations.DefaultDebtRadarConfig(), nil)
	}
	return &Server{cfg: cfg}
}

type rpcRequest struct {
	JSONRPC string          `json:"jsonrpc"`
	ID      json.RawMessage `json:"id,omitempty"`
	Method  string          `json:"method"`
	Params  json.RawMessage `json:"params,omitempty"`
}

type rpcError struct {
	Code    int    `json:"code"`
	Message string `json:"message"`
}

type rpcResponse struct {
	JSONRPC string          `json:"jsonrpc"`
	ID      json.RawMessage `json:"id,omitempty"`
	Result  any             `json:"result,omitempty"`
	Error   *rpcError       `json:"error,omitempty"`
}

type toolDefinition struct {
	Name        string         `json:"name"`
	Description string         `json:"description"`
	InputSchema map[string]any `json:"inputSchema"`
}

type toolCallParams struct {
	Name      string          `json:"name"`
	Arguments json.RawMessage `json:"arguments"`
}

type toolContent struct {
	Type string `json:"type"`
	Text string `json:"text"`
}

type toolCallResult struct {
	Content []toolContent `json:"content"`
	IsError bool          `json:"isError"`
}

func toolDefinitions() []toolDefinition {
	return []toolDefinition{
		{
			Name:        "sentinel_evaluate_policy",
			Description: "Evaluate a command through Sentinel-IA's fail-closed Rust Policy Engine (The Conclave) without executing it.",
			InputSchema: map[string]any{
				"type": "object",
				"properties": map[string]any{
					"command":         map[string]any{"type": "string", "description": "Binary name to evaluate (e.g. ls, nmap)"},
					"args":            map[string]any{"type": "array", "items": map[string]any{"type": "string"}, "description": "Command arguments"},
					"cwd":             map[string]any{"type": "string", "description": "Working directory"},
					"target_os":       map[string]any{"type": "string", "description": "auto | macos | linux"},
					"allowed_targets": map[string]any{"type": "array", "items": map[string]any{"type": "string"}},
					"allowed_gardens": map[string]any{"type": "array", "items": map[string]any{"type": "string"}},
				},
				"required": []string{"command"},
			},
		},
		{
			Name:        "sentinel_debt_radar_scan",
			Description: "Scan a local file or repository for technical debt, dynamic shell execution, and hardcoded secrets with zero telemetry.",
			InputSchema: map[string]any{
				"type": "object",
				"properties": map[string]any{
					"path":        map[string]any{"type": "string", "description": "Local file or directory path to scan"},
					"save_memory": map[string]any{"type": "boolean", "description": "Persist a summary of findings into local SQLite vector memory"},
				},
				"required": []string{"path"},
			},
		},
		{
			Name:        "sentinel_memory_search",
			Description: "Search Sentinel-IA's local SQLite vector memory offline.",
			InputSchema: map[string]any{
				"type": "object",
				"properties": map[string]any{
					"query": map[string]any{"type": "string", "description": "Search query text"},
					"limit": map[string]any{"type": "integer", "description": "Maximum results (default 5)"},
				},
				"required": []string{"query"},
			},
		},
		{
			Name:        "sentinel_memory_add",
			Description: "Store a text note or finding into Sentinel-IA's local SQLite vector memory.",
			InputSchema: map[string]any{
				"type": "object",
				"properties": map[string]any{
					"text":   map[string]any{"type": "string", "description": "Summary text to store"},
					"source": map[string]any{"type": "string", "description": "Optional source tag (default mcp)"},
				},
				"required": []string{"text"},
			},
		},
		{
			Name:        "sentinel_license_status",
			Description: "Check Sentinel-IA's offline Ed25519 license status (fails closed to Community Edition AGPL-3.0-only).",
			InputSchema: map[string]any{
				"type":       "object",
				"properties": map[string]any{},
			},
		},
	}
}

// Serve runs the stdio JSON-RPC 2.0 MCP loop until EOF or context cancellation.
func (s *Server) Serve(ctx context.Context, r io.Reader, w io.Writer) error {
	scanner := bufio.NewScanner(r)
	scanner.Buffer(make([]byte, 0, 64*1024), 4*1024*1024)
	enc := json.NewEncoder(w)

	for scanner.Scan() {
		select {
		case <-ctx.Done():
			return ctx.Err()
		default:
		}
		line := strings.TrimSpace(scanner.Text())
		if line == "" {
			continue
		}
		resp := s.handleLine(ctx, []byte(line))
		if resp == nil {
			continue
		}
		if err := enc.Encode(resp); err != nil {
			return err
		}
	}
	return scanner.Err()
}

func (s *Server) handleLine(ctx context.Context, line []byte) *rpcResponse {
	var req rpcRequest
	if err := json.Unmarshal(line, &req); err != nil {
		return &rpcResponse{
			JSONRPC: "2.0",
			Error:   &rpcError{Code: -32700, Message: "parse error"},
		}
	}
	// Notifications have no id and expect no response.
	if len(req.ID) == 0 || string(req.ID) == "null" {
		return nil
	}

	switch req.Method {
	case "initialize":
		return &rpcResponse{
			JSONRPC: "2.0",
			ID:      req.ID,
			Result: map[string]any{
				"protocolVersion": protocolVersion,
				"capabilities":    map[string]any{"tools": map[string]any{}},
				"serverInfo": map[string]string{
					"name":    serverName,
					"version": serverVersion,
				},
			},
		}
	case "ping":
		return &rpcResponse{
			JSONRPC: "2.0",
			ID:      req.ID,
			Result:  map[string]any{},
		}
	case "tools/list":
		return &rpcResponse{
			JSONRPC: "2.0",
			ID:      req.ID,
			Result:  map[string]any{"tools": toolDefinitions()},
		}
	case "tools/call":
		var params toolCallParams
		if err := json.Unmarshal(req.Params, &params); err != nil || strings.TrimSpace(params.Name) == "" {
			return &rpcResponse{
				JSONRPC: "2.0",
				ID:      req.ID,
				Error:   &rpcError{Code: -32602, Message: "invalid tools/call params"},
			}
		}
		result, rpcErr := s.callTool(ctx, params.Name, params.Arguments)
		if rpcErr != nil {
			return &rpcResponse{
				JSONRPC: "2.0",
				ID:      req.ID,
				Error:   rpcErr,
			}
		}
		return &rpcResponse{
			JSONRPC: "2.0",
			ID:      req.ID,
			Result:  result,
		}
	default:
		return &rpcResponse{
			JSONRPC: "2.0",
			ID:      req.ID,
			Error:   &rpcError{Code: -32601, Message: fmt.Sprintf("method not found: %s", req.Method)},
		}
	}
}

func jsonToolResult(v any, isErr bool) toolCallResult {
	raw, err := json.MarshalIndent(v, "", "  ")
	if err != nil {
		return toolCallResult{
			Content: []toolContent{{Type: "text", Text: err.Error()}},
			IsError: true,
		}
	}
	return toolCallResult{
		Content: []toolContent{{Type: "text", Text: string(raw)}},
		IsError: isErr,
	}
}

func errToolResult(err error) toolCallResult {
	return toolCallResult{
		Content: []toolContent{{Type: "text", Text: err.Error()}},
		IsError: true,
	}
}

func (s *Server) callTool(ctx context.Context, name string, rawArgs json.RawMessage) (toolCallResult, *rpcError) {
	if len(rawArgs) == 0 {
		rawArgs = []byte("{}")
	}
	switch name {
	case "sentinel_evaluate_policy":
		var args struct {
			Command        string   `json:"command"`
			Args           []string `json:"args"`
			Cwd            string   `json:"cwd"`
			TargetOS       string   `json:"target_os"`
			AllowedTargets []string `json:"allowed_targets"`
			AllowedGardens []string `json:"allowed_gardens"`
		}
		if err := json.Unmarshal(rawArgs, &args); err != nil || strings.TrimSpace(args.Command) == "" {
			return toolCallResult{}, &rpcError{Code: -32602, Message: "command is required"}
		}
		if args.TargetOS == "" {
			args.TargetOS = "auto"
		}
		gardens := args.AllowedGardens
		if len(gardens) == 0 {
			gardens = s.cfg.AllowedGardens
		}
		if len(gardens) == 0 {
			if cwd, err := os.Getwd(); err == nil {
				gardens = []string{cwd}
			}
		}
		if args.Cwd == "" && len(gardens) > 0 {
			args.Cwd = gardens[0]
		}
		bridge, err := security.NewPolicyBridge("")
		if err != nil {
			return errToolResult(err), nil
		}
		auditLog, err := storage.NewJSONLAuditLog(s.cfg.AuditLogPath)
		if err != nil {
			return errToolResult(err), nil
		}
		conclave := security.NewConclave(agent.NewMessageBus(), bridge, auditLog)
		rep, err := conclave.Review(ctx, protocol.RoleCoreEngineer, protocol.PolicyRequest{
			TargetOS: args.TargetOS,
			Intent: protocol.ActionIntent{
				Command: args.Command,
				Args:    args.Args,
				Cwd:     args.Cwd,
			},
			Scope: protocol.ScopeConfig{
				AllowedTargets:     args.AllowedTargets,
				AllowedGardenPaths: gardens,
			},
		})
		if err != nil {
			return errToolResult(err), nil
		}
		return jsonToolResult(rep.Decision, false), nil

	case "sentinel_debt_radar_scan":
		var args struct {
			Path       string `json:"path"`
			SaveMemory bool   `json:"save_memory"`
		}
		if err := json.Unmarshal(rawArgs, &args); err != nil || strings.TrimSpace(args.Path) == "" {
			return toolCallResult{}, &rpcError{Code: -32602, Message: "path is required"}
		}
		rep, err := s.cfg.DebtRadarClient.Scan(ctx, args.Path)
		if err != nil {
			return errToolResult(err), nil
		}
		if args.SaveMemory {
			vs, merr := storage.NewVectorStore(s.cfg.MemoryDBPath)
			if merr == nil {
				summary := fmt.Sprintf("Debt-Radar scan %s (mode=%s, score=%d, files=%d, critical=%d, high=%d, medium=%d, low=%d)",
					rep.TargetPath, rep.Mode, rep.Score, rep.ScannedFiles, rep.Summary.Critical, rep.Summary.High, rep.Summary.Medium, rep.Summary.Low)
				_, _ = vs.AddTextMemory(ctx, storage.NewLocalHashEmbedder(storage.DefaultEmbeddingDim), summary, map[string]string{"source": "debt-radar"})
				_ = vs.Close()
			}
		}
		return jsonToolResult(rep, false), nil

	case "sentinel_memory_search":
		var args struct {
			Query string `json:"query"`
			Limit int    `json:"limit"`
		}
		if err := json.Unmarshal(rawArgs, &args); err != nil || strings.TrimSpace(args.Query) == "" {
			return toolCallResult{}, &rpcError{Code: -32602, Message: "query is required"}
		}
		if args.Limit <= 0 {
			args.Limit = 5
		}
		vs, err := storage.NewVectorStore(s.cfg.MemoryDBPath)
		if err != nil {
			return errToolResult(err), nil
		}
		defer vs.Close()
		hits, err := vs.SearchText(ctx, storage.NewLocalHashEmbedder(storage.DefaultEmbeddingDim), args.Query, args.Limit)
		if err != nil {
			return errToolResult(err), nil
		}
		if hits == nil {
			hits = []storage.ScoredMemory{}
		}
		return jsonToolResult(hits, false), nil

	case "sentinel_memory_add":
		var args struct {
			Text   string `json:"text"`
			Source string `json:"source"`
		}
		if err := json.Unmarshal(rawArgs, &args); err != nil || strings.TrimSpace(args.Text) == "" {
			return toolCallResult{}, &rpcError{Code: -32602, Message: "text is required"}
		}
		if strings.TrimSpace(args.Source) == "" {
			args.Source = "mcp"
		}
		vs, err := storage.NewVectorStore(s.cfg.MemoryDBPath)
		if err != nil {
			return errToolResult(err), nil
		}
		defer vs.Close()
		rec, err := vs.AddTextMemory(ctx, storage.NewLocalHashEmbedder(storage.DefaultEmbeddingDim), args.Text, map[string]string{"source": args.Source})
		if err != nil {
			return errToolResult(err), nil
		}
		return jsonToolResult(rec, false), nil

	case "sentinel_license_status":
		var pubKeyB64 = strings.TrimSpace(s.cfg.LicensePubKey)
		if pubKeyB64 == "" {
			return jsonToolResult(licensing.LoadFromFile(s.cfg.LicensePath, nil, time.Now().UTC()), false), nil
		}
		pub, err := licensing.ParsePublicKeyBase64(pubKeyB64)
		if err != nil {
			return jsonToolResult(licensing.CommunityStatus("invalid public key; running Community Edition (AGPL-3.0-only)"), false), nil
		}
		return jsonToolResult(licensing.LoadFromFile(s.cfg.LicensePath, pub, time.Now().UTC()), false), nil

	default:
		return toolCallResult{}, &rpcError{Code: -32601, Message: errors.New("unknown tool: " + name).Error()}
	}
}
