package agent

import (
	"context"
	"strings"
	"testing"
	"time"

	"github.com/sentinel-ai/sentinel/internal/protocol"
)

func TestMessageBusPubSub(t *testing.T) {
	bus := NewMessageBus()
	mgr := NewAgentManager(bus)
	auditor := NewSecuritySpecialistAgent()
	mgr.Register(auditor)

	ctx := context.Background()
	if err := mgr.StartAll(ctx); err != nil {
		t.Fatalf("StartAll failed: %v", err)
	}

	env, err := protocol.NewEnvelope(
		"e-1",
		protocol.MsgActionProposal,
		protocol.RoleCoreEngineer,
		protocol.RoleSecuritySpecialist,
		"c-1",
		protocol.ActionIntent{Command: "ls"},
	)
	if err != nil {
		t.Fatalf("NewEnvelope failed: %v", err)
	}
	if err := bus.Publish(env); err != nil {
		t.Fatalf("Publish failed: %v", err)
	}

	proposals, verdicts := auditor.Counts()
	if proposals != 1 || verdicts != 0 {
		t.Fatalf("expected 1 proposal and 0 verdicts, got %d/%d", proposals, verdicts)
	}
	if len(bus.History()) != 1 {
		t.Fatalf("expected 1 history item, got %d", len(bus.History()))
	}
	_ = mgr.StopAll()
}

func TestSpawnProcessMessaging(t *testing.T) {
	bus := NewMessageBus()
	mgr := NewAgentManager(bus)

	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()

	// Use /bin/cat as a deterministic line-echo child process
	proc, err := mgr.SpawnProcess(ctx, "/bin/cat")
	if err != nil {
		t.Fatalf("SpawnProcess failed: %v", err)
	}

	env, err := protocol.NewEnvelope(
		"ping-1",
		protocol.MsgWorkerPing,
		protocol.RoleArchitect,
		protocol.RoleCoreEngineer,
		"corr-ping",
		map[string]string{"msg": "hello-worker"},
	)
	if err != nil {
		t.Fatalf("NewEnvelope failed: %v", err)
	}
	if err := proc.SendMessage(env); err != nil {
		t.Fatalf("SendMessage failed: %v", err)
	}

	line, err := proc.ReadLine()
	if err != nil {
		t.Fatalf("ReadLine failed: %v", err)
	}
	if !strings.Contains(line, "hello-worker") {
		t.Fatalf("unexpected child echo: %q", line)
	}
	if err := proc.Close(); err != nil {
		t.Fatalf("Close failed: %v", err)
	}
}
