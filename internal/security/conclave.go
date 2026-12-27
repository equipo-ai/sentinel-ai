package security

import (
	"context"
	"fmt"
	"path/filepath"
	"strconv"
	"strings"
	"sync/atomic"
	"time"

	"github.com/sentinel-ai/sentinel/internal/agent"
	"github.com/sentinel-ai/sentinel/internal/protocol"
	"github.com/sentinel-ai/sentinel/internal/runtime"
	"github.com/sentinel-ai/sentinel/internal/storage"
)

var offensiveTools = map[string]struct{}{
	"nmap":       {},
	"sqlmap":     {},
	"gobuster":   {},
	"ffuf":       {},
	"nuclei":     {},
	"nikto":      {},
	"httpx":      {},
	"nc":         {},
	"hydra":      {},
	"msfconsole": {},
	"metasploit": {},
}

func IsOffensiveTool(cmd string) bool {
	base := filepath.Base(strings.TrimSpace(cmd))
	_, ok := offensiveTools[strings.ToLower(base)]
	return ok
}

type ConclaveReport struct {
	ProposalEnvelope protocol.TaskEnvelope
	VerdictEnvelope  protocol.TaskEnvelope
	Decision         protocol.PolicyDecision
	AuditRecorded    bool
}

type Conclave struct {
	bus            *agent.MessageBus
	bridge         *PolicyBridge
	audit          storage.AuditStore
	memory         *storage.VectorStore
	embedder       storage.Embedder
	runtimeManager *runtime.RuntimeManager
	seq            atomic.Uint64
}

func NewConclave(bus *agent.MessageBus, bridge *PolicyBridge, audit storage.AuditStore) *Conclave {
	return &Conclave{
		bus:    bus,
		bridge: bridge,
		audit:  audit,
	}
}

func (c *Conclave) SetRuntimeManager(rm *runtime.RuntimeManager) {
	c.runtimeManager = rm
}

func (c *Conclave) SetMemoryStore(store *storage.VectorStore, embedder storage.Embedder) {
	c.memory = store
	c.embedder = embedder
}

func (c *Conclave) nextID(prefix string) string {
	n := c.seq.Add(1)
	return fmt.Sprintf("%s-%04d", prefix, n)
}

func RouteRequest(req protocol.PolicyRequest) (protocol.PolicyRequest, string) {
	osVal := strings.ToLower(strings.TrimSpace(req.TargetOS))
	if osVal == "" || osVal == "auto" {
		if IsOffensiveTool(req.Intent.Command) {
			req.TargetOS = "linux"
			req.ExecutionMode = "kali_container"
			return req, "docker-kali-ebpf"
		}
		req.TargetOS = "macos"
		req.ExecutionMode = "native_sandbox"
		return req, "macos-seatbelt"
	}
	if osVal == "linux" || osVal == "kali" || req.ExecutionMode == "kali_container" {
		return req, "docker-kali-ebpf"
	}
	return req, "macos-seatbelt"
}

func (c *Conclave) Review(ctx context.Context, actor protocol.Role, req protocol.PolicyRequest) (ConclaveReport, error) {
	req, selectedRuntime := RouteRequest(req)
	if req.RequestID == "" {
		req.RequestID = c.nextID("req")
	}

	proposalID := c.nextID("prop")
	proposalEnv, err := protocol.NewEnvelope(
		proposalID,
		protocol.MsgActionProposal,
		actor,
		protocol.RoleSecuritySpecialist,
		req.RequestID,
		req,
	)
	if err != nil {
		return ConclaveReport{}, err
	}
	if err := c.bus.Publish(proposalEnv); err != nil {
		return ConclaveReport{}, err
	}

	decision, err := c.bridge.Evaluate(ctx, req)
	if err != nil {
		return ConclaveReport{}, err
	}
	decision.Runtime = selectedRuntime

	recorded := false
	if c.audit != nil {
		entry := storage.AuditEntry{
			Timestamp:  time.Now().UTC(),
			EnvelopeID: proposalID,
			Actor:      actor,
			Request:    req,
			Decision:   decision,
		}
		if err := c.audit.Append(entry); err != nil {
			return ConclaveReport{}, fmt.Errorf("append audit log: %w", err)
		}
		recorded = true
	}

	if c.memory != nil {
		verdict := "DENY"
		if decision.Allowed {
			verdict = "ALLOW"
		}
		cmdLine := strings.TrimSpace(req.Intent.Command + " " + strings.Join(req.Intent.Args, " "))
		summary := fmt.Sprintf("[%s] %s %s (rule=%s)", verdict, selectedRuntime, cmdLine, decision.RuleID)
		meta := map[string]string{
			"rule_id":   decision.RuleID,
			"runtime":   selectedRuntime,
			"allowed":   strconv.FormatBool(decision.Allowed),
			"command":   req.Intent.Command,
			"target_os": decision.TargetOS,
		}
		_, _ = c.memory.AddTextMemory(ctx, c.embedder, summary, meta)
	}

	verdictEnv, err := protocol.NewEnvelope(
		c.nextID("verd"),
		protocol.MsgAuditVerdict,
		protocol.RoleSecuritySpecialist,
		actor,
		req.RequestID,
		decision,
	)
	if err != nil {
		return ConclaveReport{}, err
	}
	if err := c.bus.Publish(verdictEnv); err != nil {
		return ConclaveReport{}, err
	}

	return ConclaveReport{
		ProposalEnvelope: proposalEnv,
		VerdictEnvelope:  verdictEnv,
		Decision:         decision,
		AuditRecorded:    recorded,
	}, nil
}

// ExecuteInKali enforces Rust policy evaluation FIRST (fail-closed) before ever
// touching Docker or spawning a Kali container.
func (c *Conclave) ExecuteInKali(
	ctx context.Context,
	actor protocol.Role,
	req protocol.PolicyRequest,
	kaliCfg runtime.KaliConfig,
) (ConclaveReport, *runtime.ExecOutput, error) {
	req.TargetOS = "linux"
	req.ExecutionMode = "kali_container"

	rep, err := c.Review(ctx, actor, req)
	if err != nil {
		return rep, nil, err
	}
	if !rep.Decision.Allowed {
		return rep, nil, fmt.Errorf("policy denied (%s): %s", rep.Decision.RuleID, rep.Decision.Reason)
	}
	if c.runtimeManager == nil {
		return rep, nil, fmt.Errorf("docker runtime manager is not configured")
	}

	kc, err := c.runtimeManager.GetOrCreateKaliContainer(ctx, kaliCfg)
	if err != nil {
		return rep, nil, fmt.Errorf("failed to acquire Kali sandbox: %w", err)
	}

	cmd := append([]string{req.Intent.Command}, req.Intent.Args...)
	out, err := c.runtimeManager.ExecInKali(ctx, kc, cmd)
	if err != nil {
		return rep, nil, fmt.Errorf("kali exec failed: %w", err)
	}
	return rep, out, nil
}
