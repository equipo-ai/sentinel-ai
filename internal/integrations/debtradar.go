package integrations

import (
	"bufio"
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"io/fs"
	"net"
	"net/http"
	"net/url"
	"os"
	"os/exec"
	"path/filepath"
	"regexp"
	"strings"
	"time"
)

const (
	defaultDebtRadarMaxFiles     = 500
	defaultDebtRadarMaxFileBytes = 512 * 1024
	debtRadarLargeFileLines      = 600
)

type DebtFinding struct {
	Category string `json:"category"`
	Severity string `json:"severity"`
	File     string `json:"file"`
	Line     int    `json:"line,omitempty"`
	RuleID   string `json:"rule_id"`
	Message  string `json:"message"`
}

type DebtRadarSummary struct {
	Critical int `json:"critical"`
	High     int `json:"high"`
	Medium   int `json:"medium"`
	Low      int `json:"low"`
	Total    int `json:"total"`
}

type DebtRadarReport struct {
	Tool           string           `json:"tool"`
	Mode           string           `json:"mode"`
	TargetPath     string           `json:"target_path"`
	ScannedFiles   int              `json:"scanned_files"`
	Score          int              `json:"score"`
	Summary        DebtRadarSummary `json:"summary"`
	Findings       []DebtFinding    `json:"findings"`
	ScannedAt      time.Time        `json:"scanned_at"`
	ExternalOutput string           `json:"external_output,omitempty"`
}

type DebtRadarConfig struct {
	BinaryPath   string
	BaseURL      string
	AllowRemote  bool
	MaxFiles     int
	MaxFileBytes int64
}

func DefaultDebtRadarConfig() DebtRadarConfig {
	return DebtRadarConfig{
		BinaryPath:   strings.TrimSpace(os.Getenv("DEBT_RADAR_BIN")),
		BaseURL:      strings.TrimSpace(os.Getenv("DEBT_RADAR_URL")),
		AllowRemote:  false,
		MaxFiles:     defaultDebtRadarMaxFiles,
		MaxFileBytes: defaultDebtRadarMaxFileBytes,
	}
}

type DebtRadarClient struct {
	cfg        DebtRadarConfig
	httpClient *http.Client
}

func NewDebtRadarClient(cfg DebtRadarConfig, httpClient *http.Client) *DebtRadarClient {
	if cfg.MaxFiles <= 0 {
		cfg.MaxFiles = defaultDebtRadarMaxFiles
	}
	if cfg.MaxFileBytes <= 0 {
		cfg.MaxFileBytes = defaultDebtRadarMaxFileBytes
	}
	if httpClient == nil {
		httpClient = &http.Client{Timeout: 15 * time.Second}
	}
	return &DebtRadarClient{
		cfg:        cfg,
		httpClient: httpClient,
	}
}

func isLoopbackHost(host string) bool {
	h := strings.TrimSpace(strings.ToLower(host))
	if h == "localhost" {
		return true
	}
	ip := net.ParseIP(h)
	return ip != nil && ip.IsLoopback()
}

func (c *DebtRadarClient) validateBaseURL(raw string) (string, error) {
	u, err := url.Parse(strings.TrimSpace(raw))
	if err != nil || (u.Scheme != "http" && u.Scheme != "https") || u.Hostname() == "" {
		return "", fmt.Errorf("invalid debt-radar URL: %q", raw)
	}
	if !c.cfg.AllowRemote && !isLoopbackHost(u.Hostname()) {
		return "", fmt.Errorf("remote debt-radar URL %q blocked by zero-telemetry policy (loopback only)", u.Hostname())
	}
	return strings.TrimRight(u.String(), "/"), nil
}

func (c *DebtRadarClient) resolveBinary() string {
	if c.cfg.BinaryPath != "" {
		if info, err := os.Stat(c.cfg.BinaryPath); err == nil && !info.IsDir() {
			return c.cfg.BinaryPath
		}
		return ""
	}
	if bin, err := exec.LookPath("debt-radar"); err == nil {
		return bin
	}
	return ""
}

// Scan inspects targetPath using local debt-radar CLI, loopback HTTP API, or the built-in offline scanner.
func (c *DebtRadarClient) Scan(ctx context.Context, targetPath string) (DebtRadarReport, error) {
	if strings.TrimSpace(targetPath) == "" {
		return DebtRadarReport{}, errors.New("target path is required")
	}
	absPath, err := filepath.Abs(targetPath)
	if err != nil {
		return DebtRadarReport{}, fmt.Errorf("resolve path: %w", err)
	}
	if _, err := os.Stat(absPath); err != nil {
		return DebtRadarReport{}, fmt.Errorf("target path not accessible: %w", err)
	}

	// Mode 1: Local CLI binary (never invoked via sh -c)
	if bin := c.resolveBinary(); bin != "" {
		rep, err := c.scanLocalCLI(ctx, bin, absPath)
		if err == nil {
			return rep, nil
		}
		// Fall through to offline scanner while surfacing external error note
		offline, oerr := c.scanOffline(absPath)
		if oerr != nil {
			return DebtRadarReport{}, err
		}
		offline.ExternalOutput = "local_cli fallback: " + err.Error()
		return offline, nil
	}

	// Mode 2: Loopback HTTP service (fail-closed on remote URLs unless AllowRemote is true)
	if c.cfg.BaseURL != "" {
		base, err := c.validateBaseURL(c.cfg.BaseURL)
		if err != nil {
			return DebtRadarReport{}, err
		}
		return c.scanLocalHTTP(ctx, base, absPath)
	}

	// Mode 3: Built-in zero-telemetry offline scanner
	return c.scanOffline(absPath)
}

func (c *DebtRadarClient) scanLocalCLI(ctx context.Context, bin, absPath string) (DebtRadarReport, error) {
	cmd := exec.CommandContext(ctx, bin, "--json", absPath)
	out, err := cmd.Output()
	if err != nil {
		return DebtRadarReport{}, fmt.Errorf("debt-radar CLI failed: %w", err)
	}
	var rep DebtRadarReport
	if err := json.Unmarshal(out, &rep); err == nil && rep.Tool != "" {
		if rep.Mode == "" {
			rep.Mode = "local_cli"
		}
		if rep.TargetPath == "" {
			rep.TargetPath = absPath
		}
		if rep.ScannedAt.IsZero() {
			rep.ScannedAt = time.Now().UTC()
		}
		return finalizeReport(rep), nil
	}
	// If the external CLI emitted non-standard JSON/text, combine with offline baseline
	rep, oerr := c.scanOffline(absPath)
	if oerr != nil {
		return DebtRadarReport{}, oerr
	}
	rep.Mode = "local_cli"
	rep.ExternalOutput = strings.TrimSpace(string(out))
	return rep, nil
}

func (c *DebtRadarClient) scanLocalHTTP(ctx context.Context, baseURL, absPath string) (DebtRadarReport, error) {
	body, err := json.Marshal(map[string]string{"path": absPath})
	if err != nil {
		return DebtRadarReport{}, err
	}
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, baseURL+"/api/scan", bytes.NewReader(body))
	if err != nil {
		return DebtRadarReport{}, err
	}
	req.Header.Set("Content-Type", "application/json")
	req.Header.Set("Accept", "application/json")

	resp, err := c.httpClient.Do(req)
	if err != nil {
		return DebtRadarReport{}, fmt.Errorf("debt-radar HTTP request failed: %w", err)
	}
	defer resp.Body.Close()

	respBody, err := io.ReadAll(io.LimitReader(resp.Body, 2*1024*1024))
	if err != nil {
		return DebtRadarReport{}, err
	}
	if resp.StatusCode < 200 || resp.StatusCode >= 300 {
		return DebtRadarReport{}, fmt.Errorf("debt-radar HTTP returned %d", resp.StatusCode)
	}

	var rep DebtRadarReport
	if err := json.Unmarshal(respBody, &rep); err != nil {
		return DebtRadarReport{}, fmt.Errorf("decode debt-radar HTTP response: %w", err)
	}
	if rep.Tool == "" {
		rep.Tool = "debt-radar"
	}
	rep.Mode = "local_http"
	if rep.TargetPath == "" {
		rep.TargetPath = absPath
	}
	if rep.ScannedAt.IsZero() {
		rep.ScannedAt = time.Now().UTC()
	}
	return finalizeReport(rep), nil
}

var (
	skipDirNames = map[string]bool{
		".git":         true,
		"node_modules": true,
		"target":       true,
		"dist":         true,
		".sentinel":    true,
		"vendor":       true,
		"bin":          true,
		"build":        true,
	}
	codeExtensions = map[string]bool{
		".go":     true,
		".rs":     true,
		".js":     true,
		".ts":     true,
		".svelte": true,
		".py":     true,
		".sh":     true,
		".yml":    true,
		".yaml":   true,
		".json":   true,
		".c":      true,
		".h":      true,
	}
	debtMarkerRegex = regexp.MustCompile(`\b(TODO|FIXME|HACK|XXX|DEPRECATED)\b`)
	shellExecRegex  = regexp.MustCompile(`\b(sh\s+-c|bash\s+-c|eval\()`)
	awsKeyRegex     = regexp.MustCompile(`\bAKIA[0-9A-Z]{16}\b`)
	privKeyRegex    = regexp.MustCompile(`-----BEGIN (?:RSA |EC |OPENSSH )?PRIVATE KEY-----`)
	openRouterRegex = regexp.MustCompile(`\bsk-or-v1-[A-Za-z0-9]{16,}\b`)
	hfTokenRegex    = regexp.MustCompile(`\bhf_[A-Za-z0-9]{20,}\b`)
	ghTokenRegex    = regexp.MustCompile(`\b(?:ghp_[A-Za-z0-9]{36}|github_pat_[A-Za-z0-9_]{50,})\b`)
	stripeLiveRegex = regexp.MustCompile(`\bsk_live_[A-Za-z0-9]{20,}\b`)
	slackTokenRegex = regexp.MustCompile(`\bxox[baprs]-[A-Za-z0-9-]{20,}\b`)
	lockfileNames   = map[string]bool{
		"package-lock.json": true,
		"pnpm-lock.yaml":    true,
		"yarn.lock":         true,
		"cargo.lock":        true,
		"go.sum":            true,
		"composer.lock":     true,
		"poetry.lock":       true,
		"bun.lock":          true,
		"bun.lockb":         true,
	}
)

func isLockfile(relPath string) bool {
	return lockfileNames[strings.ToLower(filepath.Base(relPath))]
}

func isTestFile(relPath string) bool {
	lower := strings.ToLower(filepath.ToSlash(relPath))
	return strings.Contains(lower, "_test.") ||
		strings.Contains(lower, ".test.") ||
		strings.Contains(lower, ".spec.") ||
		strings.Contains(lower, "/test/") ||
		strings.HasPrefix(lower, "test/") ||
		strings.Contains(lower, "/tests/") ||
		strings.HasPrefix(lower, "tests/") ||
		strings.Contains(lower, "/__tests__/") ||
		strings.HasPrefix(lower, "__tests__/") ||
		strings.Contains(lower, "/fixtures/") ||
		strings.Contains(lower, "/mocks/")
}

func isGeneratedOrDataFile(relPath string) bool {
	lower := strings.ToLower(filepath.ToSlash(relPath))
	ext := strings.ToLower(filepath.Ext(lower))
	if ext == ".json" || ext == ".yaml" || ext == ".yml" {
		return true
	}
	return strings.Contains(lower, ".gen.") ||
		strings.Contains(lower, ".generated.") ||
		strings.HasSuffix(lower, ".pb.go") ||
		strings.HasSuffix(lower, ".min.js") ||
		strings.HasSuffix(lower, ".min.css") ||
		strings.Contains(lower, "/translations/") ||
		strings.HasPrefix(lower, "translations/") ||
		strings.Contains(lower, "/locales/") ||
		strings.HasPrefix(lower, "locales/") ||
		strings.Contains(lower, "/i18n/") ||
		strings.HasPrefix(lower, "i18n/")
}

func (c *DebtRadarClient) scanOffline(absPath string) (DebtRadarReport, error) {
	rep := DebtRadarReport{
		Tool:       "debt-radar",
		Mode:       "builtin_offline",
		TargetPath: absPath,
		Findings:   []DebtFinding{},
		ScannedAt:  time.Now().UTC(),
	}

	info, err := os.Stat(absPath)
	if err != nil {
		return rep, err
	}

	scanOne := func(fullPath, displayPath string, size int64) error {
		if size > c.cfg.MaxFileBytes {
			return nil
		}
		if isLockfile(displayPath) {
			return nil
		}
		ext := strings.ToLower(filepath.Ext(fullPath))
		if !codeExtensions[ext] {
			return nil
		}
		f, err := os.Open(fullPath)
		if err != nil {
			return nil
		}
		defer f.Close()

		rep.ScannedFiles++
		isTest := isTestFile(displayPath)
		isGenOrData := isGeneratedOrDataFile(displayPath)
		// Avoid self-flagging regex rule definitions inside this file itself
		isRuleSource := filepath.Base(fullPath) == "debtradar.go"

		scanner := bufio.NewScanner(f)
		scanner.Buffer(make([]byte, 0, 64*1024), int(c.cfg.MaxFileBytes))
		lineNo := 0
		for scanner.Scan() {
			lineNo++
			line := scanner.Text()

			if !isRuleSource {
				if privKeyRegex.MatchString(line) || awsKeyRegex.MatchString(line) || openRouterRegex.MatchString(line) || hfTokenRegex.MatchString(line) || ghTokenRegex.MatchString(line) || stripeLiveRegex.MatchString(line) || slackTokenRegex.MatchString(line) {
					rep.Findings = append(rep.Findings, DebtFinding{
						Category: "security",
						Severity: "critical",
						File:     displayPath,
						Line:     lineNo,
						RuleID:   "SEC_HARDCODED_SECRET",
						Message:  "Potential hardcoded secret or private key detected",
					})
				}
			}

			if !isTest && !isRuleSource && shellExecRegex.MatchString(line) {
				rep.Findings = append(rep.Findings, DebtFinding{
					Category: "security",
					Severity: "high",
					File:     displayPath,
					Line:     lineNo,
					RuleID:   "SEC_SHELL_EXEC",
					Message:  "Dynamic shell or eval execution detected; prefer structured argv",
				})
			}

			if !isRuleSource && !isGenOrData {
				if m := debtMarkerRegex.FindString(line); m != "" {
					sev := "low"
					if m == "FIXME" || m == "HACK" || m == "XXX" {
						sev = "medium"
					}
					rep.Findings = append(rep.Findings, DebtFinding{
						Category: "tech_debt",
						Severity: sev,
						File:     displayPath,
						Line:     lineNo,
						RuleID:   "DEBT_MARKER",
						Message:  fmt.Sprintf("Technical debt marker %s found", m),
					})
				}
			}
		}

		if !isTest && !isGenOrData && lineNo > debtRadarLargeFileLines {
			rep.Findings = append(rep.Findings, DebtFinding{
				Category: "maintainability",
				Severity: "medium",
				File:     displayPath,
				Line:     lineNo,
				RuleID:   "DEBT_LARGE_FILE",
				Message:  fmt.Sprintf("File has %d lines (> %d threshold)", lineNo, debtRadarLargeFileLines),
			})
		}
		return nil
	}

	if !info.IsDir() {
		if err := scanOne(absPath, filepath.Base(absPath), info.Size()); err != nil {
			return rep, err
		}
		return finalizeReport(rep), nil
	}

	errStop := errors.New("max files reached")
	walkErr := filepath.WalkDir(absPath, func(p string, d fs.DirEntry, err error) error {
		if err != nil {
			return nil
		}
		if d.IsDir() {
			if skipDirNames[d.Name()] {
				return filepath.SkipDir
			}
			return nil
		}
		if rep.ScannedFiles >= c.cfg.MaxFiles {
			return errStop
		}
		fi, ferr := d.Info()
		if ferr != nil || !fi.Mode().IsRegular() {
			return nil
		}
		rel, rerr := filepath.Rel(absPath, p)
		if rerr != nil {
			rel = p
		}
		return scanOne(p, filepath.ToSlash(rel), fi.Size())
	})
	if walkErr != nil && !errors.Is(walkErr, errStop) {
		return rep, walkErr
	}

	return finalizeReport(rep), nil
}

func finalizeReport(rep DebtRadarReport) DebtRadarReport {
	var sum DebtRadarSummary
	penalty := 0
	for _, f := range rep.Findings {
		switch strings.ToLower(f.Severity) {
		case "critical":
			sum.Critical++
			penalty += 25
		case "high":
			sum.High++
			penalty += 10
		case "medium":
			sum.Medium++
			penalty += 4
		default:
			sum.Low++
			penalty += 1
		}
	}
	sum.Total = sum.Critical + sum.High + sum.Medium + sum.Low
	rep.Summary = sum
	score := 100 - penalty
	if score < 0 {
		score = 0
	}
	rep.Score = score
	if rep.Findings == nil {
		rep.Findings = []DebtFinding{}
	}
	return rep
}
