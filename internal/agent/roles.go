package agent

import (
	"context"
	"sync"

	"github.com/sentinel-ai/sentinel/internal/protocol"
)

type RoleSpec struct {
	Role           protocol.Role
	Title          string
	Responsibility string
	Stack          string
}

func DefaultRoles() []RoleSpec {
	return []RoleSpec{
		{
			Role:           protocol.RoleArchitect,
			Title:          "The Architect",
			Responsibility: "Defines architecture, JSON Task Protocol, and scope invariants.",
			Stack:          "Go, Rust",
		},
		{
			Role:           protocol.RoleCoreEngineer,
			Title:          "The Core Engineer",
			Responsibility: "Implements MessageBus, AgentManager, storage, and process execution.",
			Stack:          "Go, SQLite (Phase 4)",
		},
		{
			Role:           protocol.RoleSecuritySpecialist,
			Title:          "The Security Specialist (El Auditor)",
			Responsibility: "Owns Unified Policy Engine (macOS Seatbelt + Linux/Kali eBPF) and Conclave audits.",
			Stack:          "Rust, Seatbelt, eBPF/CO-RE",
		},
		{
			Role:           protocol.RoleInterfaceDesigner,
			Title:          "The Interface Designer",
			Responsibility: "Builds real-time native macOS control panel subscribing to MessageBus.",
			Stack:          "Tauri, Svelte (Phase 4)",
		},
		{
			Role:           protocol.RoleIntegrationLead,
			Title:          "The Integration Lead",
			Responsibility: "Connects isolated Docker Kali containers and local Ollama models.",
			Stack:          "Docker API, Ollama (Phase 3)",
		},
	}
}

type SecuritySpecialistAgent struct {
	mu        sync.Mutex
	proposals []protocol.TaskEnvelope
	verdicts  []protocol.TaskEnvelope
}

func NewSecuritySpecialistAgent() *SecuritySpecialistAgent {
	return &SecuritySpecialistAgent{}
}

func (s *SecuritySpecialistAgent) Role() protocol.Role { return protocol.RoleSecuritySpecialist }
func (s *SecuritySpecialistAgent) Name() string        { return "The Security Specialist" }

func (s *SecuritySpecialistAgent) Start(_ context.Context, bus *MessageBus) error {
	bus.Subscribe(protocol.RoleSecuritySpecialist, func(env protocol.TaskEnvelope) {
		if env.Type == protocol.MsgActionProposal {
			s.mu.Lock()
			s.proposals = append(s.proposals, env)
			s.mu.Unlock()
		}
	})
	bus.SubscribeAll(func(env protocol.TaskEnvelope) {
		if env.Type == protocol.MsgAuditVerdict {
			s.mu.Lock()
			s.verdicts = append(s.verdicts, env)
			s.mu.Unlock()
		}
	})
	return nil
}

func (s *SecuritySpecialistAgent) Stop() error { return nil }

func (s *SecuritySpecialistAgent) Counts() (proposals int, verdicts int) {
	s.mu.Lock()
	defer s.mu.Unlock()
	return len(s.proposals), len(s.verdicts)
}
