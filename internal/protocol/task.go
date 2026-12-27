package protocol

import (
	"encoding/json"
	"errors"
	"fmt"
	"time"
)

type Role string

const (
	RoleArchitect           Role = "architect"
	RoleCoreEngineer        Role = "core_engineer"
	RoleSecuritySpecialist  Role = "security_specialist"
	RoleInterfaceDesigner   Role = "interface_designer"
	RoleIntegrationLead     Role = "integration_lead"
)

type MessageType string

const (
	MsgTaskAssign     MessageType = "task_assign"
	MsgActionProposal MessageType = "action_proposal"
	MsgAuditVerdict   MessageType = "audit_verdict"
	MsgWorkerPing     MessageType = "worker_ping"
	MsgWorkerPong     MessageType = "worker_pong"
	MsgStatusUpdate   MessageType = "status_update"
	MsgError          MessageType = "error"
)

type TaskEnvelope struct {
	ID            string          `json:"id"`
	Type          MessageType     `json:"type"`
	From          Role            `json:"from"`
	To            Role            `json:"to"`
	Timestamp     time.Time       `json:"timestamp"`
	CorrelationID string          `json:"correlation_id,omitempty"`
	Payload       json.RawMessage `json:"payload,omitempty"`
}

func NewEnvelope(id string, msgType MessageType, from, to Role, correlationID string, payload any) (TaskEnvelope, error) {
	var raw json.RawMessage
	if payload != nil {
		b, err := json.Marshal(payload)
		if err != nil {
			return TaskEnvelope{}, fmt.Errorf("marshal payload: %w", err)
		}
		raw = b
	}
	return TaskEnvelope{
		ID:            id,
		Type:          msgType,
		From:          from,
		To:            to,
		Timestamp:     time.Now().UTC(),
		CorrelationID: correlationID,
		Payload:       raw,
	}, nil
}

func (e TaskEnvelope) Validate() error {
	if e.ID == "" {
		return errors.New("envelope id is required")
	}
	if e.Type == "" {
		return errors.New("envelope type is required")
	}
	if e.From == "" || e.To == "" {
		return errors.New("envelope from and to roles are required")
	}
	return nil
}

type ActionIntent struct {
	Command    string   `json:"command"`
	Args       []string `json:"args,omitempty"`
	Cwd        string   `json:"cwd,omitempty"`
	Targets    []string `json:"targets,omitempty"`
	ReadPaths  []string `json:"read_paths,omitempty"`
	WritePaths []string `json:"write_paths,omitempty"`
}

type ScopeConfig struct {
	AllowedTargets     []string `json:"allowed_targets,omitempty"`
	AllowedGardenPaths []string `json:"allowed_garden_paths,omitempty"`
	AllowedTools       []string `json:"allowed_tools,omitempty"`
	LocalHostIPs       []string `json:"local_host_ips,omitempty"`
}

type PolicyRequest struct {
	RequestID     string       `json:"request_id"`
	TargetOS      string       `json:"target_os"`
	ExecutionMode string       `json:"execution_mode"`
	Intent        ActionIntent `json:"intent"`
	Scope         ScopeConfig  `json:"scope"`
}

type EbpfPolicySpec struct {
	BlockedSyscalls   []string `json:"blocked_syscalls"`
	MonitoredSyscalls []string `json:"monitored_syscalls"`
	DeniedPaths       []string `json:"denied_paths"`
	LSMHooks          []string `json:"lsm_hooks"`
	AllowedBinaries   []string `json:"allowed_binaries"`
	NetworkIsolation  string   `json:"network_isolation"`
}

type PolicyDecision struct {
	RequestID       string          `json:"request_id"`
	Allowed         bool            `json:"allowed"`
	TargetOS        string          `json:"target_os"`
	ExecutionMode   string          `json:"execution_mode"`
	Runtime         string          `json:"runtime,omitempty"`
	RuleID          string          `json:"rule_id"`
	RiskLevel       string          `json:"risk_level"`
	Reason          string          `json:"reason"`
	SeatbeltProfile *string         `json:"seatbelt_profile"`
	EbpfPolicy      *EbpfPolicySpec `json:"ebpf_policy"`
}

type ExecResult struct {
	Decision PolicyDecision `json:"decision"`
	ExitCode int            `json:"exit_code"`
	Stdout   string         `json:"stdout"`
	Stderr   string         `json:"stderr"`
}
