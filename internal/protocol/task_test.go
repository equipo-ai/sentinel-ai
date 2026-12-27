package protocol

import (
	"encoding/json"
	"testing"
)

func TestEnvelopeRoundTripAndValidation(t *testing.T) {
	env, err := NewEnvelope(
		"env-1",
		MsgActionProposal,
		RoleCoreEngineer,
		RoleSecuritySpecialist,
		"corr-1",
		ActionIntent{Command: "ls", Args: []string{"-la"}},
	)
	if err != nil {
		t.Fatalf("NewEnvelope failed: %v", err)
	}
	if err := env.Validate(); err != nil {
		t.Fatalf("Validate failed: %v", err)
	}

	b, err := json.Marshal(env)
	if err != nil {
		t.Fatalf("Marshal failed: %v", err)
	}

	var got TaskEnvelope
	if err := json.Unmarshal(b, &got); err != nil {
		t.Fatalf("Unmarshal failed: %v", err)
	}
	if got.ID != env.ID || got.From != RoleCoreEngineer || got.To != RoleSecuritySpecialist {
		t.Fatalf("unexpected round-trip envelope: %+v", got)
	}

	invalid := TaskEnvelope{}
	if err := invalid.Validate(); err == nil {
		t.Fatal("expected error for empty envelope")
	}
}
