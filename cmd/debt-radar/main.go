package main

import (
	"context"
	"encoding/json"
	"flag"
	"fmt"
	"os"
	"path/filepath"
	"sort"
	"strings"

	"github.com/sentinel-ai/sentinel/internal/integrations"
)

type sarifLog struct {
	Schema  string     `json:"$schema"`
	Version string     `json:"version"`
	Runs    []sarifRun `json:"runs"`
}

type sarifRun struct {
	Tool    sarifTool     `json:"tool"`
	Results []sarifResult `json:"results"`
}

type sarifTool struct {
	Driver sarifDriver `json:"driver"`
}

type sarifDriver struct {
	Name           string      `json:"name"`
	InformationURI string      `json:"informationUri"`
	Version        string      `json:"version"`
	Rules          []sarifRule `json:"rules"`
}

type sarifRule struct {
	ID               string           `json:"id"`
	ShortDescription sarifMessage     `json:"shortDescription"`
	DefaultConfig    sarifDefaultConf `json:"defaultConfiguration"`
}

type sarifDefaultConf struct {
	Level string `json:"level"`
}

type sarifResult struct {
	RuleID    string          `json:"ruleId"`
	Level     string          `json:"level"`
	Message   sarifMessage    `json:"message"`
	Locations []sarifLocation `json:"locations,omitempty"`
}

type sarifMessage struct {
	Text string `json:"text"`
}

type sarifLocation struct {
	PhysicalLocation sarifPhysical `json:"physicalLocation"`
}

type sarifPhysical struct {
	ArtifactLocation sarifArtifact `json:"artifactLocation"`
	Region           *sarifRegion  `json:"region,omitempty"`
}

type sarifArtifact struct {
	URI string `json:"uri"`
}

type sarifRegion struct {
	StartLine int `json:"startLine"`
}

func severityToSARIFLevel(sev string) string {
	switch strings.ToLower(sev) {
	case "critical", "high":
		return "error"
	case "medium":
		return "warning"
	default:
		return "note"
	}
}

func buildSARIF(rep integrations.DebtRadarReport) sarifLog {
	ruleMap := map[string]sarifRule{}
	results := make([]sarifResult, 0, len(rep.Findings))
	for _, f := range rep.Findings {
		lvl := severityToSARIFLevel(f.Severity)
		if _, ok := ruleMap[f.RuleID]; !ok {
			ruleMap[f.RuleID] = sarifRule{
				ID:               f.RuleID,
				ShortDescription: sarifMessage{Text: f.Message},
				DefaultConfig:    sarifDefaultConf{Level: lvl},
			}
		}
		res := sarifResult{
			RuleID:  f.RuleID,
			Level:   lvl,
			Message: sarifMessage{Text: f.Message},
		}
		if f.File != "" {
			phys := sarifPhysical{
				ArtifactLocation: sarifArtifact{URI: filepath.ToSlash(f.File)},
			}
			if f.Line > 0 {
				phys.Region = &sarifRegion{StartLine: f.Line}
			}
			res.Locations = []sarifLocation{{PhysicalLocation: phys}}
		}
		results = append(results, res)
	}

	rules := make([]sarifRule, 0, len(ruleMap))
	for _, r := range ruleMap {
		rules = append(rules, r)
	}
	sort.Slice(rules, func(i, j int) bool { return rules[i].ID < rules[j].ID })

	return sarifLog{
		Schema:  "https://json.schemastore.org/sarif-2.1.0.json",
		Version: "2.1.0",
		Runs: []sarifRun{
			{
				Tool: sarifTool{
					Driver: sarifDriver{
						Name:           "Sentinel-IA debt-radar",
						InformationURI: "https://github.com/equipo-ai/sentinel-ai",
						Version:        "1.2.0",
						Rules:          rules,
					},
				},
				Results: results,
			},
		},
	}
}

func formatSummaryMarkdown(rep integrations.DebtRadarReport) string {
	var b strings.Builder
	b.WriteString("## Sentinel-IA Debt & Secret Radar\n\n")
	fmt.Fprintf(&b, "- **Mode:** `%s` (zero-telemetry, offline)\n", rep.Mode)
	fmt.Fprintf(&b, "- **Files scanned:** %d\n", rep.ScannedFiles)
	fmt.Fprintf(&b, "- **Score:** **%d/100**\n\n", rep.Score)
	b.WriteString("| Severity | Count |\n| :--- | :---: |\n")
	fmt.Fprintf(&b, "| Critical | %d |\n| High | %d |\n| Medium | %d |\n| Low | %d |\n| **Total** | **%d** |\n\n",
		rep.Summary.Critical, rep.Summary.High, rep.Summary.Medium, rep.Summary.Low, rep.Summary.Total)

	if len(rep.Findings) == 0 {
		b.WriteString("Clean scan — no hardcoded secrets, unsafe shell calls, or oversized production files detected.\n")
	} else {
		sevRank := func(s string) int {
			switch strings.ToLower(s) {
			case "critical":
				return 0
			case "high":
				return 1
			case "medium":
				return 2
			default:
				return 3
			}
		}
		sorted := make([]integrations.DebtFinding, len(rep.Findings))
		copy(sorted, rep.Findings)
		sort.SliceStable(sorted, func(i, j int) bool {
			return sevRank(sorted[i].Severity) < sevRank(sorted[j].Severity)
		})
		limit := len(sorted)
		if limit > 15 {
			limit = 15
		}
		b.WriteString("### Top Findings\n\n| Severity | Rule | Location | Message |\n| :--- | :--- | :--- | :--- |\n")
		for i := 0; i < limit; i++ {
			f := sorted[i]
			loc := filepath.ToSlash(f.File)
			if f.Line > 0 {
				loc = fmt.Sprintf("%s:%d", loc, f.Line)
			}
			msg := strings.ReplaceAll(f.Message, "|", "\\|")
			fmt.Fprintf(&b, "| `%s` | `%s` | `%s` | %s |\n", strings.ToUpper(f.Severity), f.RuleID, loc, msg)
		}
		b.WriteString("\n")
	}
	b.WriteString("\n> Powered by [Sentinel-IA](https://github.com/equipo-ai/sentinel-ai) — need a private-repo deep audit or commercial license without AGPL? See [sentinel.nexusaiholding.com](https://sentinel.nexusaiholding.com/?lang=en).\n")
	return b.String()
}

func appendFile(path, content string) error {
	if strings.TrimSpace(path) == "" {
		return nil
	}
	if dir := filepath.Dir(path); dir != "" && dir != "." {
		if err := os.MkdirAll(dir, 0o755); err != nil {
			return err
		}
	}
	f, err := os.OpenFile(path, os.O_CREATE|os.O_APPEND|os.O_WRONLY, 0o644)
	if err != nil {
		return err
	}
	defer f.Close()
	_, err = f.WriteString(content)
	return err
}

func checkThresholds(rep integrations.DebtRadarReport, failCrit, failHigh bool, minScore int) string {
	if failCrit && rep.Summary.Critical > 0 {
		return fmt.Sprintf("threshold failed: %d critical finding(s) detected", rep.Summary.Critical)
	}
	if failHigh && rep.Summary.High > 0 {
		return fmt.Sprintf("threshold failed: %d high finding(s) detected", rep.Summary.High)
	}
	if minScore > 0 && rep.Score < minScore {
		return fmt.Sprintf("threshold failed: score %d < min-score %d", rep.Score, minScore)
	}
	return ""
}

func run(args []string) int {
	fs := flag.NewFlagSet("debt-radar", flag.ContinueOnError)
	targetPath := fs.String("path", ".", "Path to scan")
	jsonOut := fs.Bool("json", false, "Print full JSON report to stdout")
	sarifPath := fs.String("sarif", "", "Write SARIF 2.1.0 report to file")
	summaryFile := fs.String("summary-file", "", "Append Markdown summary to file (e.g. GITHUB_STEP_SUMMARY)")
	ghOutput := fs.String("github-output", "", "Append key=value outputs to file (e.g. GITHUB_OUTPUT)")
	failCrit := fs.Bool("fail-on-critical", true, "Exit 1 if any critical finding is detected")
	failHigh := fs.Bool("fail-on-high", false, "Exit 1 if any high finding is detected")
	minScore := fs.Int("min-score", 0, "Exit 1 if score is below this threshold (0 disables)")
	if err := fs.Parse(args); err != nil {
		return 2
	}

	cli := integrations.NewDebtRadarClient(integrations.DebtRadarConfig{
		BinaryPath: "/nonexistent/debt-radar",
	}, nil)
	rep, err := cli.Scan(context.Background(), *targetPath)
	if err != nil {
		fmt.Fprintf(os.Stderr, "sentinel-debt-radar: scan error: %v\n", err)
		return 2
	}

	if *sarifPath != "" {
		sarif := buildSARIF(rep)
		b, err := json.MarshalIndent(sarif, "", "  ")
		if err != nil {
			fmt.Fprintf(os.Stderr, "sentinel-debt-radar: marshal SARIF error: %v\n", err)
			return 2
		}
		if dir := filepath.Dir(*sarifPath); dir != "" && dir != "." {
			if err := os.MkdirAll(dir, 0o755); err != nil {
				fmt.Fprintf(os.Stderr, "sentinel-debt-radar: mkdir SARIF dir error: %v\n", err)
				return 2
			}
		}
		if err := os.WriteFile(*sarifPath, append(b, '\n'), 0o644); err != nil {
			fmt.Fprintf(os.Stderr, "sentinel-debt-radar: write SARIF error: %v\n", err)
			return 2
		}
	}

	if *summaryFile != "" {
		if err := appendFile(*summaryFile, formatSummaryMarkdown(rep)); err != nil {
			fmt.Fprintf(os.Stderr, "sentinel-debt-radar: write summary error: %v\n", err)
			return 2
		}
	}

	if *ghOutput != "" {
		lines := fmt.Sprintf("score=%d\ncritical=%d\nhigh=%d\nmedium=%d\nlow=%d\ntotal=%d\nsarif-file=%s\n",
			rep.Score, rep.Summary.Critical, rep.Summary.High, rep.Summary.Medium, rep.Summary.Low, rep.Summary.Total, *sarifPath)
		if err := appendFile(*ghOutput, lines); err != nil {
			fmt.Fprintf(os.Stderr, "sentinel-debt-radar: write github-output error: %v\n", err)
			return 2
		}
	}

	if *jsonOut {
		b, err := json.MarshalIndent(rep, "", "  ")
		if err != nil {
			fmt.Fprintf(os.Stderr, "sentinel-debt-radar: marshal JSON error: %v\n", err)
			return 2
		}
		fmt.Println(string(b))
	} else {
		fmt.Printf("sentinel-debt-radar: score=%d/100 files=%d critical=%d high=%d medium=%d low=%d\n",
			rep.Score, rep.ScannedFiles, rep.Summary.Critical, rep.Summary.High, rep.Summary.Medium, rep.Summary.Low)
	}

	if reason := checkThresholds(rep, *failCrit, *failHigh, *minScore); reason != "" {
		fmt.Fprintf(os.Stderr, "sentinel-debt-radar: %s\n", reason)
		return 1
	}
	return 0
}

func main() {
	os.Exit(run(os.Args[1:]))
}
