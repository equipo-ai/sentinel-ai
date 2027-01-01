package integrations

import (
	"bytes"
	"context"
	"io"
	"net/http"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

type rtFunc func(*http.Request) (*http.Response, error)

func (f rtFunc) RoundTrip(r *http.Request) (*http.Response, error) {
	return f(r)
}

func TestDebtRadarOfflineScannerDetectsIssuesAndSkipsDirs(t *testing.T) {
	dir := t.TempDir()

	// Build secret test tokens dynamically so scanning this repository never triggers a false positive.
	fakeOR := "sk-or-" + "v1-" + strings.Repeat("a", 24)
	sample := strings.Join([]string{
		"package sample",
		"// TO" + "DO: refactor module",
		"// FIX" + "ME: fragile branch",
		"const leaked = \"" + fakeOR + "\"",
		"const cmd = \"sh " + "-c ls\"",
	}, "\n")
	if err := os.WriteFile(filepath.Join(dir, "main.go"), []byte(sample), 0o600); err != nil {
		t.Fatalf("write main.go: %v", err)
	}

	// Large file (> 600 lines)
	var longBuf strings.Builder
	for i := 0; i < 620; i++ {
		longBuf.WriteString("// line\n")
	}
	if err := os.WriteFile(filepath.Join(dir, "big.go"), []byte(longBuf.String()), 0o600); err != nil {
		t.Fatalf("write big.go: %v", err)
	}

	// Skipped directory must be ignored
	nmDir := filepath.Join(dir, "node_modules")
	if err := os.MkdirAll(nmDir, 0o700); err != nil {
		t.Fatalf("mkdir node_modules: %v", err)
	}
	if err := os.WriteFile(filepath.Join(nmDir, "ignored.js"), []byte("// FIX"+"ME: ignored\n"), 0o600); err != nil {
		t.Fatalf("write ignored.js: %v", err)
	}

	cli := NewDebtRadarClient(DebtRadarConfig{BinaryPath: "/nonexistent/debt-radar"}, nil)
	rep, err := cli.Scan(context.Background(), dir)
	if err != nil {
		t.Fatalf("offline scan failed: %v", err)
	}
	if rep.Mode != "builtin_offline" {
		t.Fatalf("expected builtin_offline, got %s", rep.Mode)
	}
	if rep.ScannedFiles != 2 {
		t.Fatalf("expected 2 scanned files (skipping node_modules), got %d", rep.ScannedFiles)
	}
	if rep.Summary.Critical != 1 || rep.Summary.High != 1 {
		t.Fatalf("expected 1 critical and 1 high finding, got %+v (%+v)", rep.Summary, rep.Findings)
	}
	hasLarge := false
	for _, f := range rep.Findings {
		if f.RuleID == "DEBT_LARGE_FILE" && f.File == "big.go" {
			hasLarge = true
		}
		if strings.Contains(f.File, "node_modules") {
			t.Fatalf("node_modules should be skipped, saw %s", f.File)
		}
	}
	if !hasLarge {
		t.Fatalf("expected DEBT_LARGE_FILE finding for big.go, got %+v", rep.Findings)
	}
	if rep.Score >= 100 || rep.Score < 0 {
		t.Fatalf("expected penalized score in [0,100), got %d", rep.Score)
	}
}

func TestDebtRadarBlocksRemoteURLAndSupportsLoopbackHTTP(t *testing.T) {
	dir := t.TempDir()

	// 1. Remote URL rejected fail-closed by default
	remoteCli := NewDebtRadarClient(DebtRadarConfig{
		BinaryPath: "/nonexistent/debt-radar",
		BaseURL:    "https://remote.evil.example",
	}, nil)
	if _, err := remoteCli.Scan(context.Background(), dir); err == nil || !strings.Contains(err.Error(), "zero-telemetry") {
		t.Fatalf("expected remote URL to be blocked by zero-telemetry policy, got err=%v", err)
	}

	// 2. Loopback HTTP allowed
	httpCli := &http.Client{
		Transport: rtFunc(func(r *http.Request) (*http.Response, error) {
			if r.URL.Host != "127.0.0.1:9999" || r.URL.Path != "/api/scan" {
				t.Errorf("unexpected HTTP target: %s", r.URL.String())
			}
			body := `{"tool":"debt-radar","scanned_files":7,"findings":[{"category":"tech_debt","severity":"medium","file":"a.go","line":10,"rule_id":"DEBT_MARKER","message":"sample"}]}`
			return &http.Response{
				StatusCode: http.StatusOK,
				Header:     http.Header{"Content-Type": []string{"application/json"}},
				Body:       io.NopCloser(bytes.NewBufferString(body)),
			}, nil
		}),
	}
	localCli := NewDebtRadarClient(DebtRadarConfig{
		BinaryPath: "/nonexistent/debt-radar",
		BaseURL:    "http://127.0.0.1:9999",
	}, httpCli)
	rep, err := localCli.Scan(context.Background(), dir)
	if err != nil {
		t.Fatalf("loopback HTTP scan failed: %v", err)
	}
	if rep.Mode != "local_http" || rep.ScannedFiles != 7 || rep.Score != 96 {
		t.Fatalf("unexpected loopback HTTP report: %+v", rep)
	}
}

func TestDebtRadarSkipsNoisyLargeFilesAndDetectsExtraSecrets(t *testing.T) {
	dir := t.TempDir()
	var bigBuf strings.Builder
	for i := 0; i < 650; i++ {
		bigBuf.WriteString("// line\n")
	}
	big := []byte(bigBuf.String())

	// Files that MUST NOT trigger DEBT_LARGE_FILE
	noisy := []string{
		"package-lock.json",
		"app.spec.ts",
		"routeTree.gen.ts",
		"translations/en.admin.json",
	}
	for _, rel := range noisy {
		full := filepath.Join(dir, rel)
		if err := os.MkdirAll(filepath.Dir(full), 0o700); err != nil {
			t.Fatalf("mkdir %s: %v", rel, err)
		}
		if err := os.WriteFile(full, big, 0o600); err != nil {
			t.Fatalf("write %s: %v", rel, err)
		}
	}

	// Real production oversized file MUST trigger DEBT_LARGE_FILE
	if err := os.WriteFile(filepath.Join(dir, "conversation-host.ts"), big, 0o600); err != nil {
		t.Fatalf("write conversation-host.ts: %v", err)
	}

	// Dynamically constructed fake tokens so repo self-scan stays clean
	fakeGH := "gh" + "p_" + strings.Repeat("A", 36)
	fakeStripe := "sk_li" + "ve_" + strings.Repeat("B", 24)
	secContent := "const a = \"" + fakeGH + "\"\nconst b = \"" + fakeStripe + "\"\n"
	if err := os.WriteFile(filepath.Join(dir, "secrets.ts"), []byte(secContent), 0o600); err != nil {
		t.Fatalf("write secrets.ts: %v", err)
	}

	cli := NewDebtRadarClient(DebtRadarConfig{BinaryPath: "/nonexistent/debt-radar"}, nil)
	rep, err := cli.Scan(context.Background(), dir)
	if err != nil {
		t.Fatalf("scan failed: %v", err)
	}

	largeFiles := []string{}
	critCount := 0
	for _, f := range rep.Findings {
		if f.RuleID == "DEBT_LARGE_FILE" {
			largeFiles = append(largeFiles, f.File)
		}
		if f.RuleID == "SEC_HARDCODED_SECRET" && f.Severity == "critical" {
			critCount++
		}
		if filepath.Base(f.File) == "package-lock.json" {
			t.Fatalf("lockfile should be completely skipped, saw %+v", f)
		}
	}
	if len(largeFiles) != 1 || largeFiles[0] != "conversation-host.ts" {
		t.Fatalf("expected only conversation-host.ts as DEBT_LARGE_FILE, got %v", largeFiles)
	}
	if critCount != 2 {
		t.Fatalf("expected 2 critical secrets (ghp + sk_live), got %d (%+v)", critCount, rep.Findings)
	}
}
