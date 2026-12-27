package plans

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"sort"
	"strings"

	"github.com/sentinel-ai/sentinel/internal/licensing"
	"github.com/sentinel-ai/sentinel/internal/protocol"
	"github.com/sentinel-ai/sentinel/internal/security"
)

type PlanStep struct {
	ID             string                `json:"id"`
	Title          string                `json:"title"`
	Role           protocol.Role         `json:"role"`
	Intent         protocol.ActionIntent `json:"intent"`
	ContinueOnDeny bool                  `json:"continue_on_deny,omitempty"`
}

type ConclavePlan struct {
	ID              string     `json:"id"`
	Name            string     `json:"name"`
	Version         string     `json:"version"`
	Tier            string     `json:"tier"` // "community" | "enterprise"
	Description     string     `json:"description"`
	Author          string     `json:"author,omitempty"`
	DefaultTargetOS string     `json:"default_target_os,omitempty"`
	Steps           []PlanStep `json:"steps"`
}

type StepResult struct {
	StepID   string                  `json:"step_id"`
	Title    string                  `json:"title"`
	Decision protocol.PolicyDecision `json:"decision"`
}

type PlanReport struct {
	PlanID   string       `json:"plan_id"`
	PlanName string       `json:"plan_name"`
	Tier     string       `json:"tier"`
	Allowed  int          `json:"allowed"`
	Denied   int          `json:"denied"`
	Steps    []StepResult `json:"steps"`
}

func (p *ConclavePlan) Validate() error {
	if strings.TrimSpace(p.ID) == "" {
		return errors.New("plan id is required")
	}
	if strings.TrimSpace(p.Name) == "" {
		return errors.New("plan name is required")
	}
	tier := strings.ToLower(strings.TrimSpace(p.Tier))
	if tier != "community" && tier != "enterprise" {
		return fmt.Errorf("invalid plan tier %q (expected community or enterprise)", p.Tier)
	}
	if len(p.Steps) == 0 {
		return errors.New("plan must define at least one step")
	}
	for i, s := range p.Steps {
		if strings.TrimSpace(s.ID) == "" || strings.TrimSpace(s.Intent.Command) == "" {
			return fmt.Errorf("step %d requires id and intent.command", i)
		}
	}
	return nil
}

func LoadPlan(path string) (*ConclavePlan, error) {
	data, err := os.ReadFile(path)
	if err != nil {
		return nil, fmt.Errorf("read plan %s: %w", path, err)
	}
	var plan ConclavePlan
	if err := json.Unmarshal(data, &plan); err != nil {
		return nil, fmt.Errorf("decode plan %s: %w", path, err)
	}
	if err := plan.Validate(); err != nil {
		return nil, fmt.Errorf("invalid plan %s: %w", path, err)
	}
	return &plan, nil
}

func ListPlans(dir string) ([]*ConclavePlan, error) {
	entries, err := os.ReadDir(dir)
	if err != nil {
		if os.IsNotExist(err) {
			return nil, nil
		}
		return nil, err
	}
	var plans []*ConclavePlan
	for _, entry := range entries {
		if entry.IsDir() || !strings.HasSuffix(entry.Name(), ".json") {
			continue
		}
		p, err := LoadPlan(filepath.Join(dir, entry.Name()))
		if err != nil {
			continue
		}
		plans = append(plans, p)
	}
	sort.Slice(plans, func(i, j int) bool { return plans[i].ID < plans[j].ID })
	return plans, nil
}

var ErrEnterpriseLicenseRequired = errors.New("enterprise license required for this Conclave Plan")

// RunPlan evaluates every step of a ConclavePlan through Conclave.Review (Rust sentinel-policy).
// Enterprise-tier plans fail closed unless a valid Enterprise/White Label license is active.
func RunPlan(
	ctx context.Context,
	plan *ConclavePlan,
	conclave *security.Conclave,
	scope protocol.ScopeConfig,
	lic licensing.LicenseStatus,
) (*PlanReport, error) {
	if plan == nil {
		return nil, errors.New("plan is nil")
	}
	if err := plan.Validate(); err != nil {
		return nil, err
	}
	if strings.EqualFold(plan.Tier, "enterprise") {
		if lic.Edition == licensing.EditionCommunity && !lic.HasFeature("conclave_plans") {
			return nil, fmt.Errorf("%w: plan %q requires Enterprise Edition (see COMMERCIAL_LICENSE.md)", ErrEnterpriseLicenseRequired, plan.ID)
		}
	}

	targetOS := plan.DefaultTargetOS
	if targetOS == "" {
		targetOS = "auto"
	}

	report := &PlanReport{
		PlanID:   plan.ID,
		PlanName: plan.Name,
		Tier:     plan.Tier,
		Steps:    make([]StepResult, 0, len(plan.Steps)),
	}

	for _, step := range plan.Steps {
		role := step.Role
		if role == "" {
			role = protocol.RoleCoreEngineer
		}
		intent := step.Intent
		if intent.Cwd == "" && len(scope.AllowedGardenPaths) > 0 {
			intent.Cwd = scope.AllowedGardenPaths[0]
		}
		rep, err := conclave.Review(ctx, role, protocol.PolicyRequest{
			TargetOS: targetOS,
			Intent:   intent,
			Scope:    scope,
		})
		if err != nil {
			return report, fmt.Errorf("step %s failed: %w", step.ID, err)
		}
		report.Steps = append(report.Steps, StepResult{
			StepID:   step.ID,
			Title:    step.Title,
			Decision: rep.Decision,
		})
		if rep.Decision.Allowed {
			report.Allowed++
		} else {
			report.Denied++
			if !step.ContinueOnDeny {
				break
			}
		}
	}

	return report, nil
}
