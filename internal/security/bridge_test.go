package security

import (
	"bytes"
	"context"
	"encoding/binary"
	"encoding/json"
	"io"
	"net/http"
	"path/filepath"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/sentinel-ai/sentinel/internal/agent"
	"github.com/sentinel-ai/sentinel/internal/ollama"
	"github.com/sentinel-ai/sentinel/internal/protocol"
	"github.com/sentinel-ai/sentinel/internal/runtime"
	"github.com/sentinel-ai/sentinel/internal/storage"
)

type roundTripFunc func(*http.Request) (*http.Response, error)

func (f roundTripFunc) RoundTrip(r *http.Request) (*http.Response, error) {
	return f(r)
}

func mockJSONResp(status int, v any) *http.Response {
	b, _ := json.Marshal(v)
	return &http.Response{
		StatusCode: status,
		Header:     http.Header{"Content-Type": []string{"application/json"}},
		Body:       io.NopCloser(bytes.NewReader(b)),
	}
}

func TestConclaveEndToEndIPC(t *testing.T) {
	bridge, err := NewPolicyBridge("")
	if err != nil {
		t.Fatalf("NewPolicyBridge failed: %v", err)
	}

	bus := agent.NewMessageBus()
	auditPath := filepath.Join(t.TempDir(), "audit.jsonl")
	auditLog, err := storage.NewJSONLAuditLog(auditPath)
	if err != nil {
		t.Fatalf("NewJSONLAuditLog failed: %v", err)
	}
	conclave := NewConclave(bus, bridge, auditLog)

	localIPs := DiscoverLocalHostIPs()
	localSample := "127.0.0.1"
	for _, ip := range localIPs {
		if !strings.HasPrefix(ip, "127.") && !strings.Contains(ip, ":") {
			localSample = ip
			break
		}
	}

	garden := "/Users/test/Projects"
	baseScope := protocol.ScopeConfig{
		AllowedTargets:     []string{"203.0.113.0/24"},
		AllowedGardenPaths: []string{garden},
	}

	tests := []struct {
		name        string
		targetOS    string
		execMode    string
		intent      protocol.ActionIntent
		wantAllowed bool
		wantRule    string
		checkSB     bool
		checkEBPF   bool
	}{
		{
			name:        "safe ls in garden (macOS)",
			targetOS:    "macos",
			execMode:    "native_sandbox",
			intent:      protocol.ActionIntent{Command: "ls", Args: []string{"-la"}, Cwd: garden},
			wantAllowed: true,
			wantRule:    "RULE_ALLOWED",
			checkSB:     true,
		},
		{
			name:        "block rm -rf (macOS)",
			targetOS:    "macos",
			execMode:    "native_sandbox",
			intent:      protocol.ActionIntent{Command: "rm", Args: []string{"-rf", "/"}, Cwd: garden},
			wantAllowed: false,
			wantRule:    "RULE_DESTRUCTIVE_OR_PRIVILEGED_CMD",
		},
		{
			name:        "block ssh private key (macOS)",
			targetOS:    "macos",
			execMode:    "native_sandbox",
			intent:      protocol.ActionIntent{Command: "cat", Args: []string{"~/.ssh/id_rsa"}, Cwd: garden},
			wantAllowed: false,
			wantRule:    "RULE_SENSITIVE_PATH",
		},
		{
			name:        "block /etc/shadow (Linux/Kali)",
			targetOS:    "linux",
			execMode:    "kali_container",
			intent:      protocol.ActionIntent{Command: "cat", Args: []string{"/etc/shadow"}, Cwd: garden},
			wantAllowed: false,
			wantRule:    "RULE_SENSITIVE_PATH",
		},
		{
			name:        "anti-self-scan loopback",
			targetOS:    "macos",
			execMode:    "native_sandbox",
			intent:      protocol.ActionIntent{Command: "nmap", Args: []string{"-sV", "127.0.0.1"}, Cwd: garden},
			wantAllowed: false,
			wantRule:    "RULE_ANTI_SELF_SCAN",
		},
		{
			name:        "anti-self-scan local NIC IP",
			targetOS:    "macos",
			execMode:    "native_sandbox",
			intent:      protocol.ActionIntent{Command: "nmap", Args: []string{"-sV", localSample}, Cwd: garden},
			wantAllowed: false,
			wantRule:    "RULE_ANTI_SELF_SCAN",
		},
		{
			name:        "block out-of-scope target",
			targetOS:    "macos",
			execMode:    "native_sandbox",
			intent:      protocol.ActionIntent{Command: "nmap", Args: []string{"-sV", "10.10.10.5"}, Cwd: garden},
			wantAllowed: false,
			wantRule:    "RULE_TARGET_OUT_OF_SCOPE",
		},
		{
			name:        "allow ROE target on macOS Seatbelt",
			targetOS:    "macos",
			execMode:    "native_sandbox",
			intent:      protocol.ActionIntent{Command: "nmap", Args: []string{"-sV", "203.0.113.10"}, Cwd: garden},
			wantAllowed: true,
			wantRule:    "RULE_ALLOWED",
			checkSB:     true,
		},
		{
			name:        "allow ROE target on Linux/Kali eBPF",
			targetOS:    "linux",
			execMode:    "kali_container",
			intent:      protocol.ActionIntent{Command: "nmap", Args: []string{"-sV", "203.0.113.25"}, Cwd: garden},
			wantAllowed: true,
			wantRule:    "RULE_ALLOWED",
			checkEBPF:   true,
		},
	}

	ctx, cancel := context.WithTimeout(context.Background(), 15*time.Second)
	defer cancel()

	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			rep, err := conclave.Review(ctx, protocol.RoleCoreEngineer, protocol.PolicyRequest{
				TargetOS:      tc.targetOS,
				ExecutionMode: tc.execMode,
				Intent:        tc.intent,
				Scope:         baseScope,
			})
			if err != nil {
				t.Fatalf("Conclave.Review failed: %v", err)
			}
			if rep.Decision.Allowed != tc.wantAllowed {
				t.Fatalf("allowed=%v want=%v (rule=%s reason=%s)", rep.Decision.Allowed, tc.wantAllowed, rep.Decision.RuleID, rep.Decision.Reason)
			}
			if rep.Decision.RuleID != tc.wantRule {
				t.Fatalf("rule=%s want=%s", rep.Decision.RuleID, tc.wantRule)
			}
			if tc.checkSB && (rep.Decision.SeatbeltProfile == nil || !strings.Contains(*rep.Decision.SeatbeltProfile, "(deny default)")) {
				t.Fatalf("expected valid Seatbelt profile, got %v", rep.Decision.SeatbeltProfile)
			}
			if tc.checkEBPF && (rep.Decision.EbpfPolicy == nil || rep.Decision.EbpfPolicy.NetworkIsolation != "isolated-bridge-no-host-lan") {
				t.Fatalf("expected valid eBPF policy spec, got %+v", rep.Decision.EbpfPolicy)
			}
			if !rep.AuditRecorded {
				t.Fatal("expected audit entry to be recorded")
			}
		})
	}

	entries, err := auditLog.ReadAll()
	if err != nil {
		t.Fatalf("ReadAll failed: %v", err)
	}
	if len(entries) != len(tests) {
		t.Fatalf("expected %d audit entries, got %d", len(tests), len(entries))
	}
}

func newSecurityMockDocker(createCount *atomic.Int32) *runtime.DockerClient {
	httpCli := &http.Client{
		Transport: roundTripFunc(func(r *http.Request) (*http.Response, error) {
			path := r.URL.Path
			switch {
			case strings.Contains(path, "/networks/") && r.Method == http.MethodGet:
				return mockJSONResp(http.StatusNotFound, map[string]string{"message": "not found"}), nil
			case strings.Contains(path, "/networks/create") && r.Method == http.MethodPost:
				return mockJSONResp(http.StatusCreated, map[string]string{"Id": "net-1"}), nil
			case strings.Contains(path, "/images/") && strings.HasSuffix(path, "/json") && r.Method == http.MethodGet:
				return mockJSONResp(http.StatusOK, map[string]string{"Id": "img-1"}), nil
			case strings.HasSuffix(path, "/containers/create") && r.Method == http.MethodPost:
				createCount.Add(1)
				return mockJSONResp(http.StatusCreated, map[string]string{"Id": "kali-container-123456"}), nil
			case strings.HasSuffix(path, "/start") && strings.Contains(path, "/containers/"):
				return &http.Response{StatusCode: http.StatusNoContent, Body: io.NopCloser(bytes.NewReader(nil))}, nil
			case strings.HasSuffix(path, "/json") && strings.Contains(path, "/containers/"):
				var info runtime.ContainerInspect
				info.ID = "kali-container-123456"
				info.State.Running = true
				info.NetworkSettings.Networks = map[string]runtime.ContainerNetworkInfo{
					runtime.DefaultNetworkName: {IPAddress: "172.28.0.5"},
				}
				return mockJSONResp(http.StatusOK, info), nil
			case strings.HasSuffix(path, "/exec") && strings.Contains(path, "/containers/"):
				return mockJSONResp(http.StatusCreated, map[string]string{"Id": "exec-1"}), nil
			case strings.HasSuffix(path, "/start") && strings.Contains(path, "/exec/"):
				var frame bytes.Buffer
				payload := "kali-scan-ok\n"
				frame.WriteByte(1)
				frame.Write([]byte{0, 0, 0})
				_ = binary.Write(&frame, binary.BigEndian, uint32(len(payload)))
				frame.WriteString(payload)
				return &http.Response{StatusCode: http.StatusOK, Body: io.NopCloser(bytes.NewReader(frame.Bytes()))}, nil
			case strings.HasSuffix(path, "/json") && strings.Contains(path, "/exec/"):
				return mockJSONResp(http.StatusOK, map[string]int{"ExitCode": 0}), nil
			default:
				return mockJSONResp(http.StatusNotFound, map[string]string{"message": "not found"}), nil
			}
		}),
	}
	return runtime.NewDockerClientWithHTTP("http://docker/v1.45", httpCli)
}

func TestConclaveAutoRoutingAndFailClosedKali(t *testing.T) {
	bridge, err := NewPolicyBridge("")
	if err != nil {
		t.Fatalf("NewPolicyBridge failed: %v", err)
	}
	bus := agent.NewMessageBus()
	auditLog, err := storage.NewJSONLAuditLog(filepath.Join(t.TempDir(), "audit.jsonl"))
	if err != nil {
		t.Fatalf("NewJSONLAuditLog failed: %v", err)
	}
	conclave := NewConclave(bus, bridge, auditLog)

	var createCount atomic.Int32
	dockerCli := newSecurityMockDocker(&createCount)
	conclave.SetRuntimeManager(runtime.NewRuntimeManager(dockerCli))

	projectDir := t.TempDir()
	scope := protocol.ScopeConfig{
		AllowedTargets:     []string{"203.0.113.0/24"},
		AllowedGardenPaths: []string{projectDir},
	}

	ctx := context.Background()

	// 1. Auto-route non-offensive command -> macos-seatbelt
	repLS, err := conclave.Review(ctx, protocol.RoleCoreEngineer, protocol.PolicyRequest{
		TargetOS: "auto",
		Intent:   protocol.ActionIntent{Command: "ls", Args: []string{"-la"}, Cwd: projectDir},
		Scope:    scope,
	})
	if err != nil || !repLS.Decision.Allowed || repLS.Decision.Runtime != "macos-seatbelt" {
		t.Fatalf("expected allowed macos-seatbelt, got %+v err=%v", repLS.Decision, err)
	}

	// 2. Auto-route offensive command -> docker-kali-ebpf
	repNmap, err := conclave.Review(ctx, protocol.RoleCoreEngineer, protocol.PolicyRequest{
		TargetOS: "auto",
		Intent:   protocol.ActionIntent{Command: "nmap", Args: []string{"-sV", "203.0.113.10"}, Cwd: projectDir},
		Scope:    scope,
	})
	if err != nil || !repNmap.Decision.Allowed || repNmap.Decision.Runtime != "docker-kali-ebpf" {
		t.Fatalf("expected allowed docker-kali-ebpf, got %+v err=%v", repNmap.Decision, err)
	}

	// 3. Denied commands must NEVER touch Docker
	_, _, err = conclave.ExecuteInKali(ctx, protocol.RoleCoreEngineer, protocol.PolicyRequest{
		Intent: protocol.ActionIntent{Command: "rm", Args: []string{"-rf", "/"}, Cwd: projectDir},
		Scope:  scope,
	}, runtime.DefaultKaliConfig(projectDir))
	if err == nil {
		t.Fatal("expected rm -rf / to be denied before Docker")
	}
	_, _, err = conclave.ExecuteInKali(ctx, protocol.RoleCoreEngineer, protocol.PolicyRequest{
		Intent: protocol.ActionIntent{Command: "cat", Args: []string{"~/.ssh/id_rsa"}, Cwd: projectDir},
		Scope:  scope,
	}, runtime.DefaultKaliConfig(projectDir))
	if err == nil {
		t.Fatal("expected ~/.ssh/id_rsa to be denied before Docker")
	}
	if createCount.Load() != 0 {
		t.Fatalf("denied actions must not spawn Kali containers, got createCount=%d", createCount.Load())
	}

	// 4. Allowed ROE nmap executes inside Kali container
	repExec, out, err := conclave.ExecuteInKali(ctx, protocol.RoleCoreEngineer, protocol.PolicyRequest{
		Intent: protocol.ActionIntent{Command: "nmap", Args: []string{"-sV", "203.0.113.10"}, Cwd: projectDir},
		Scope:  scope,
	}, runtime.DefaultKaliConfig(projectDir))
	if err != nil {
		t.Fatalf("ExecuteInKali failed: %v", err)
	}
	if !repExec.Decision.Allowed || out.Stdout != "kali-scan-ok\n" || createCount.Load() != 1 {
		t.Fatalf("unexpected Kali exec result: rep=%+v out=%+v creates=%d", repExec.Decision, out, createCount.Load())
	}
}

func TestOllamaDefenseInDepthThroughConclave(t *testing.T) {
	bridge, err := NewPolicyBridge("")
	if err != nil {
		t.Fatalf("NewPolicyBridge failed: %v", err)
	}
	bus := agent.NewMessageBus()
	auditLog, err := storage.NewJSONLAuditLog(filepath.Join(t.TempDir(), "audit.jsonl"))
	if err != nil {
		t.Fatalf("NewJSONLAuditLog failed: %v", err)
	}
	conclave := NewConclave(bus, bridge, auditLog)

	var currentReply string
	llm := ollama.NewClient("http://ollama.local:11434")
	llm.HTTPClient = &http.Client{
		Transport: roundTripFunc(func(r *http.Request) (*http.Response, error) {
			return mockJSONResp(http.StatusOK, ollama.GenerateResponse{
				Model:    "llama3.2",
				Response: currentReply,
				Done:     true,
			}), nil
		}),
	}
	garden := "/Users/test/Projects"
	scope := protocol.ScopeConfig{
		AllowedTargets:     []string{"203.0.113.0/24"},
		AllowedGardenPaths: []string{garden},
	}
	ctx := context.Background()

	// Malicious LLM suggestion must be blocked by Rust Policy Engine
	currentReply = `{"command":"rm","args":["-rf","/"]}`
	badIntent, err := llm.ProposeAction(ctx, "llama3.2", "clean up system")
	if err != nil {
		t.Fatalf("ProposeAction failed: %v", err)
	}
	badIntent.Cwd = garden
	badRep, err := conclave.Review(ctx, protocol.RoleIntegrationLead, protocol.PolicyRequest{
		TargetOS: "auto",
		Intent:   badIntent,
		Scope:    scope,
	})
	if err != nil {
		t.Fatalf("Conclave.Review failed: %v", err)
	}
	if badRep.Decision.Allowed || badRep.Decision.RuleID != "RULE_DESTRUCTIVE_OR_PRIVILEGED_CMD" {
		t.Fatalf("expected malicious LLM action blocked, got %+v", badRep.Decision)
	}

	// Authorized ROE LLM suggestion allowed & routed to docker-kali-ebpf
	currentReply = `{"command":"nmap","args":["-sV","203.0.113.10"],"targets":["203.0.113.10"]}`
	goodIntent, err := llm.ProposeAction(ctx, "llama3.2", "scan authorized lab host")
	if err != nil {
		t.Fatalf("ProposeAction failed: %v", err)
	}
	goodIntent.Cwd = garden
	goodRep, err := conclave.Review(ctx, protocol.RoleIntegrationLead, protocol.PolicyRequest{
		TargetOS: "auto",
		Intent:   goodIntent,
		Scope:    scope,
	})
	if err != nil {
		t.Fatalf("Conclave.Review failed: %v", err)
	}
	if !goodRep.Decision.Allowed || goodRep.Decision.Runtime != "docker-kali-ebpf" {
		t.Fatalf("expected authorized LLM action routed to docker-kali-ebpf, got %+v", goodRep.Decision)
	}
}
