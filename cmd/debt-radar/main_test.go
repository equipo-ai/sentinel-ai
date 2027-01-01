package main

import (
	"encoding/json"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/sentinel-ai/sentinel/internal/integrations"
)

func TestBuildSARIFAndSummary(t *testing.T) {
	rep := integrations.DebtRadarReport{
		Tool:         "debt-radar",
		Mode:         "builtin_offline",
		ScannedFiles: 12,
		Score:        65,
		Summary: integrations.DebtRadarSummary{
			Critical: 1,
			High:     1,
			Medium:   0,
			Low:      0,
			Total:    2,
		},
		Findings: []integrations.DebtFinding{
			{
				Category: "security",
				Severity: "critical",
				File:     "src/config.ts",
				Line:     7,
				RuleID:   "SEC_HARDCODED_SECRET",
				Message:  "Potential hardcoded secret detected",
			},
			{
				Category: "security",
				Severity: "high",
				File:     "scripts/run.sh",
				Line:     12,
				RuleID:   "SEC_SHELL_EXEC",
				Message:  "Dynamic shell execution detected",
			},
		},
	}

	sarif := buildSARIF(rep)
	if sarif.Version != "2.1.0" || len(sarif.Runs) != 1 {
		t.Fatalf("unexpected SARIF envelope: %+v", sarif)
	}
	runObj := sarif.Runs[0]
	if runObj.Tool.Driver.Name != "Sentinel-IA debt-radar" {
		t.Fatalf("unexpected driver name: %q", runObj.Tool.Driver.Name)
	}
	if len(runObj.Results) != 2 || len(runObj.Tool.Driver.Rules) != 2 {
		t.Fatalf("expected 2 results and 2 rules, got %d results / %d rules", len(runObj.Results), len(runObj.Tool.Driver.Rules))
	}
	if runObj.Results[0].Level != "error" || runObj.Results[0].Locations[0].PhysicalLocation.Region.StartLine != 7 {
		t.Fatalf("unexpected first SARIF result: %+v", runObj.Results[0])
	}

	summary := formatSummaryMarkdown(rep)
	for _, want := range []string{"Sentinel-IA Debt & Secret Radar", "65/100", "SEC_HARDCODED_SECRET", "src/config.ts:7"} {
		if !strings.Contains(summary, want) {
			t.Fatalf("summary missing %q:\n%s", want, summary)
		}
	}
}

func TestRunCLIOutputsAndThresholds(t *testing.T) {
	cleanDir := t.TempDir()
	if err := os.WriteFile(filepath.Join(cleanDir, "clean.go"), []byte("package main\nfunc ok() int { return 1 }\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	outDir := t.TempDir()
	sarifFile := filepath.Join(outDir, "report.sarif")
	summaryFile := filepath.Join(outDir, "summary.md")
	ghOutput := filepath.Join(outDir, "gh_output.txt")

	code := run([]string{
		"--path", cleanDir,
		"--sarif", sarifFile,
		"--summary-file", summaryFile,
		"--github-output", ghOutput,
		"--fail-on-critical",
		"--min-score", "90",
	})
	if code != 0 {
		t.Fatalf("expected exit 0 on clean repo, got %d", code)
	}

	rawSARIF, err := os.ReadFile(sarifFile)
	if err != nil {
		t.Fatal(err)
	}
	var parsed sarifLog
	if err := json.Unmarshal(rawSARIF, &parsed); err != nil || parsed.Version != "2.1.0" {
		t.Fatalf("invalid SARIF output: err=%v version=%q", err, parsed.Version)
	}

	ghBytes, err := os.ReadFile(ghOutput)
	if err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(string(ghBytes), "score=100\n") || !strings.Contains(string(ghBytes), "critical=0\n") {
		t.Fatalf("unexpected github output: %s", string(ghBytes))
	}

	dirtyDir := t.TempDir()
	fakeToken := "gh" + "p_" + strings.Repeat("Z", 36)
	if err := os.WriteFile(filepath.Join(dirtyDir, "leak.ts"), []byte("export const t = \""+fakeToken+"\";\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	if failCode := run([]string{"--path", dirtyDir, "--fail-on-critical=true"}); failCode != 1 {
		t.Fatalf("expected exit 1 on critical secret, got %d", failCode)
	}
	if passCode := run([]string{"--path", dirtyDir, "--fail-on-critical=false"}); passCode != 0 {
		t.Fatalf("expected exit 0 when fail-on-critical=false, got %d", passCode)
	}
	if scoreCode := run([]string{"--path", dirtyDir, "--fail-on-critical=false", "--min-score", "90"}); scoreCode != 1 {
		t.Fatalf("expected exit 1 when score < min-score, got %d", scoreCode)
	}
}
