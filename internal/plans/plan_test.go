package plans

import (
	"context"
	"errors"
	"path/filepath"
	"testing"
	"time"

	"github.com/sentinel-ai/sentinel/internal/agent"
	"github.com/sentinel-ai/sentinel/internal/licensing"
	"github.com/sentinel-ai/sentinel/internal/protocol"
	"github.com/sentinel-ai/sentinel/internal/security"
	"github.com/sentinel-ai/sentinel/internal/storage"
)

func TestLoadAndRunPlansWithLicenseGating(t *testing.T) {
	bridge, err := security.NewPolicyBridge("")
	if err != nil {
		t.Fatalf("NewPolicyBridge failed: %v", err)
	}
	auditLog, err := storage.NewJSONLAuditLog(filepath.Join(t.TempDir(), "audit.jsonl"))
	if err != nil {
		t.Fatalf("NewJSONLAuditLog failed: %v", err)
	}
	conclave := security.NewConclave(agent.NewMessageBus(), bridge, auditLog)

	plansDir := filepath.Join("..", "..", "plans")
	list, err := ListPlans(plansDir)
	if err != nil {
		t.Fatalf("ListPlans failed: %v", err)
	}
	if len(list) < 2 {
		t.Fatalf("expected at least 2 starter plans, got %d", len(list))
	}

	garden := "/Users/demo/Projects"
	scope := protocol.ScopeConfig{
		AllowedTargets:     []string{"203.0.113.0/24"},
		AllowedGardenPaths: []string{garden},
	}
	ctx := context.Background()

	// Community plan runs cleanly on Community Edition
	commPlan, err := LoadPlan(filepath.Join(plansDir, "recon-baseline.json"))
	if err != nil {
		t.Fatalf("LoadPlan community failed: %v", err)
	}
	rep, err := RunPlan(ctx, commPlan, conclave, scope, licensing.CommunityStatus(""))
	if err != nil {
		t.Fatalf("RunPlan community failed: %v", err)
	}
	if rep.Allowed != len(commPlan.Steps) || rep.Denied != 0 {
		t.Fatalf("expected all community plan steps allowed, got %+v", rep)
	}

	// Enterprise plan MUST fail closed on Community Edition
	entPlan, err := LoadPlan(filepath.Join(plansDir, "soc2-audit-enterprise.json"))
	if err != nil {
		t.Fatalf("LoadPlan enterprise failed: %v", err)
	}
	_, err = RunPlan(ctx, entPlan, conclave, scope, licensing.CommunityStatus(""))
	if !errors.Is(err, ErrEnterpriseLicenseRequired) {
		t.Fatalf("expected ErrEnterpriseLicenseRequired, got %v", err)
	}

	// Enterprise plan runs with a valid Ed25519-signed Enterprise license
	pub, priv, err := licensing.GenerateKeypair()
	if err != nil {
		t.Fatalf("GenerateKeypair failed: %v", err)
	}
	now := time.Now().UTC()
	token, err := licensing.SignLicense(priv, licensing.LicensePayload{
		LicenseID: "ENT-TEST-1",
		Customer:  "Test Corp",
		Edition:   licensing.EditionEnterprise,
		Features:  []string{"conclave_plans"},
		IssuedAt:  now,
		ExpiresAt: now.Add(time.Hour),
	})
	if err != nil {
		t.Fatalf("SignLicense failed: %v", err)
	}
	licStatus := licensing.VerifyLicense(pub, token, now)
	entRep, err := RunPlan(ctx, entPlan, conclave, scope, licStatus)
	if err != nil {
		t.Fatalf("RunPlan enterprise failed with valid license: %v", err)
	}
	if entRep.Allowed != len(entPlan.Steps) || entRep.Denied != 0 {
		t.Fatalf("expected all enterprise plan steps allowed, got %+v", entRep)
	}
}
