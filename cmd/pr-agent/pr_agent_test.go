package main

import (
	"context"
	"encoding/json"
	"io"
	"net/http"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"testing"
)

type rtFunc func(*http.Request) (*http.Response, error)

func (f rtFunc) RoundTrip(r *http.Request) (*http.Response, error) {
	return f(r)
}

func jsonResp(status int, body string) *http.Response {
	return &http.Response{
		StatusCode: status,
		Header:     http.Header{"Content-Type": []string{"application/json"}},
		Body:       io.NopCloser(strings.NewReader(body)),
	}
}

func TestValidateGitHubRepoURLRejectsSSRFAndInjection(t *testing.T) {
	valid := []struct {
		in   string
		want string
	}{
		{"https://github.com/equipo-ai/sentinel-ai", "https://github.com/equipo-ai/sentinel-ai"},
		{"https://github.com/equipo-ai/sentinel-ai.git", "https://github.com/equipo-ai/sentinel-ai"},
		{"https://github.com/owner/repo/", "https://github.com/owner/repo"},
	}
	for _, tc := range valid {
		got, err := ValidateGitHubRepoURL(tc.in)
		if err != nil || got != tc.want {
			t.Fatalf("ValidateGitHubRepoURL(%q) = (%q, %v), want (%q, nil)", tc.in, got, err, tc.want)
		}
	}

	invalid := []string{
		"http://github.com/owner/repo",
		"https://evil.example/owner/repo",
		"http://127.0.0.1:8787/api/health",
		"https://github.com/owner/repo;rm -rf /",
		"https://github.com/../repo",
		"file:///etc/passwd",
		"--upload-pack=sh",
	}
	for _, bad := range invalid {
		if _, err := ValidateGitHubRepoURL(bad); err == nil {
			t.Fatalf("expected error for invalid repo URL %q", bad)
		}
	}
}

func TestScrubAIClichesAndFailClosedTelegramAuth(t *testing.T) {
	raw := "Espero que este mensaje te encuentre bien. Esta herramienta es revolucionaria — un game-changer — de verdad."
	cleaned := ScrubAICliches(raw)
	for _, banned := range []string{"espero que este mensaje", "revolucionari", "game-changer"} {
		if strings.Contains(strings.ToLower(cleaned), banned) {
			t.Fatalf("scrubber left banned phrase %q in %q", banned, cleaned)
		}
	}

	tg := NewTelegramClient("https://example.invalid", "tok", 123456, nil)
	if !tg.IsAuthorizedChat(123456) {
		t.Fatal("expected owner chat ID to be authorized")
	}
	if tg.IsAuthorizedChat(999999) || tg.IsAuthorizedChat(0) {
		t.Fatal("expected non-owner chat IDs to be rejected fail-closed")
	}
	tgEmpty := NewTelegramClient("https://example.invalid", "tok", 0, nil)
	if tgEmpty.IsAuthorizedChat(0) {
		t.Fatal("expected chat ID 0 to never be authorized")
	}
}

func TestWatcherProcessesLeadOrderMailIdempotently(t *testing.T) {
	dir := t.TempDir()
	leadsPath := filepath.Join(dir, "leads.jsonl")
	ordersPath := filepath.Join(dir, "orders.jsonl")
	mailsPath := filepath.Join(dir, "mail_triage.jsonl")

	var mu sync.Mutex
	var tgMsgs []string
	var resendCalls int

	mockHTTP := &http.Client{
		Transport: rtFunc(func(r *http.Request) (*http.Response, error) {
			switch r.URL.Host {
			case "tg.mock":
				var body map[string]any
				_ = json.NewDecoder(r.Body).Decode(&body)
				mu.Lock()
				if txt, ok := body["text"].(string); ok {
					tgMsgs = append(tgMsgs, txt)
				}
				mu.Unlock()
				return jsonResp(http.StatusOK, `{"ok":true}`), nil
			case "resend.mock":
				mu.Lock()
				resendCalls++
				mu.Unlock()
				return jsonResp(http.StatusOK, `{"id":"em_test"}`), nil
			default:
				return jsonResp(http.StatusNotFound, `{}`), nil
			}
		}),
	}

	leadLine := `{"id":"lead-1","name":"Ana","email":"ana@example.com","plan":"express_scan","repo_url":"","message":"Hola quiero escaneo"}` + "\n"
	orderLine := `{"event":"LICENSE_ISSUED","order_id":"ORD-1","capture_id":"CAP-1","sku":"enterprise-solo","amount":"149.00","currency":"EUR","capture_status":"COMPLETED","license_id":"LIC-1","buyer_email":"ana@example.com"}` + "\n"
	mailLine := `{"timestamp":"2026-12-31T20:00:00Z","action":"ESCALATED_TO_HERMES","mail":{"uid":"1","message_id":"m1","from":"cto@example.com","subject":"Custom quote","text":"Hey, looking for pricing on a private repo audit."},"classification":{"project":"sentinel-ia","category":"custom_or_escalate","priority":"high","summary":"Private audit quote"}}` + "\n"

	if err := os.WriteFile(leadsPath, []byte(leadLine), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(ordersPath, []byte(orderLine), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(mailsPath, []byte(mailLine), 0o600); err != nil {
		t.Fatal(err)
	}

	st, err := loadState(filepath.Join(dir, "state"))
	if err != nil {
		t.Fatal(err)
	}
	cfg := Config{
		TelegramBotToken: "bot-token",
		TelegramChatID:   42,
		TelegramAPIBase:  "https://tg.mock",
		ResendAPIKey:     "re_test",
		ResendURL:        "https://resend.mock/emails",
		LeadFrom:         "Sentinel-IA <sentinel@nexusaiholding.com>",
		PublicBaseURL:    "https://sentinel.nexusaiholding.com",
		AutoReplyEmail:   true,
		LeadsFile:        leadsPath,
		OrdersFile:       ordersPath,
		MailTriageFile:   mailsPath,
		StateDir:         filepath.Join(dir, "state"),
		DailyLimit:       5,
	}
	agent := NewAgent(cfg, st, mockHTTP)
	if err := agent.PollOnce(context.Background()); err != nil {
		t.Fatalf("PollOnce #1 failed: %v", err)
	}
	if err := agent.PollOnce(context.Background()); err != nil {
		t.Fatalf("PollOnce #2 failed: %v", err)
	}

	mu.Lock()
	defer mu.Unlock()
	if resendCalls != 1 {
		t.Fatalf("expected exactly 1 Resend auto-reply, got %d", resendCalls)
	}
	if len(tgMsgs) != 3 {
		t.Fatalf("expected 3 Telegram notifications (lead, order, mail), got %d: %v", len(tgMsgs), tgMsgs)
	}
}

func TestRadarDeduplicatesAndEnforcesDailyLimit(t *testing.T) {
	dir := t.TempDir()
	mockHTTP := &http.Client{
		Transport: rtFunc(func(r *http.Request) (*http.Response, error) {
			switch r.URL.Host {
			case "gh.mock":
				return jsonResp(http.StatusOK, `{"items":[
					{"full_name":"a/one","html_url":"https://github.com/a/one","description":"SaaS app","stargazers_count":20,"language":"Go"},
					{"full_name":"b/two","html_url":"https://github.com/b/two","description":"MCP tool","stargazers_count":30,"language":"Rust"},
					{"full_name":"c/three","html_url":"https://github.com/c/three","description":"AI agent","stargazers_count":40,"language":"TypeScript"}
				]}`), nil
			case "hn.mock":
				return jsonResp(http.StatusOK, `{"hits":[{"objectID":"123","title":"Show HN: SaaS security tool","url":"https://github.com/d/four"}]}`), nil
			case "reddit.mock":
				return &http.Response{
					StatusCode: http.StatusOK,
					Header:     http.Header{"Content-Type": []string{"application/atom+xml"}},
					Body:       io.NopCloser(strings.NewReader(`<feed><entry><title>Launched my SaaS today</title><link href="https://www.reddit.com/r/SaaS/comments/1/test/"/></entry></feed>`)),
				}, nil
			default:
				return jsonResp(http.StatusNotFound, `{}`), nil
			}
		}),
	}

	st, err := loadState(dir)
	if err != nil {
		t.Fatal(err)
	}
	cfg := Config{
		StateDir:      dir,
		GitHubAPIBase: "https://gh.mock",
		HNAlgoliaBase: "https://hn.mock",
		RedditBaseURL: "https://reddit.mock",
		DailyLimit:    2,
	}
	agent := NewAgent(cfg, st, mockHTTP)
	digest1, count1, err := agent.RunRadar(context.Background())
	if err != nil {
		t.Fatalf("RunRadar #1 failed: %v", err)
	}
	if count1 != 2 || !strings.Contains(digest1, "sin link/precio") {
		t.Fatalf("expected 2 capped prospects on first run, got count=%d digest=%s", count1, digest1)
	}
	_, count2, err := agent.RunRadar(context.Background())
	if err != nil {
		t.Fatalf("RunRadar #2 failed: %v", err)
	}
	if count2 != 2 {
		t.Fatalf("expected next 2 deduplicated prospects on second run, got %d", count2)
	}
}
