package main

import (
	"bytes"
	"encoding/json"
	"io"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"testing"
)

type roundTripFunc func(*http.Request) (*http.Response, error)

func (f roundTripFunc) RoundTrip(r *http.Request) (*http.Response, error) {
	return f(r)
}

func TestLeadServerFlowHoneypotAndRateLimit(t *testing.T) {
	var mu sync.Mutex
	var sent []resendEmailRequest
	var idemKeys []string

	httpCli := &http.Client{
		Transport: roundTripFunc(func(r *http.Request) (*http.Response, error) {
			if r.Header.Get("Authorization") != "Bearer re_test_key" {
				t.Errorf("missing bearer auth header: %q", r.Header.Get("Authorization"))
			}
			var msg resendEmailRequest
			_ = json.NewDecoder(r.Body).Decode(&msg)
			mu.Lock()
			sent = append(sent, msg)
			idemKeys = append(idemKeys, r.Header.Get("Idempotency-Key"))
			mu.Unlock()
			return &http.Response{
				StatusCode: http.StatusOK,
				Header:     http.Header{"Content-Type": []string{"application/json"}},
				Body:       io.NopCloser(bytes.NewBufferString(`{"id":"email_123"}`)),
			}, nil
		}),
	}

	leadsPath := filepath.Join(t.TempDir(), "leads.jsonl")
	srv := NewServer(Config{
		ResendAPIKey: "re_test_key",
		ResendURL:    "https://api.resend.test/emails",
		From:         "Sentinel-IA <sentinel@nexusaiholding.com>",
		NotifyTo:     []string{"contacto@nexusaiholding.com"},
		ReplyTo:      "contacto@nexusaiholding.com",
		LeadsFile:    leadsPath,
	}, httpCli)
	handler := srv.Handler()

	// 1. Health check
	recH := httptest.NewRecorder()
	handler.ServeHTTP(recH, httptest.NewRequest(http.MethodGet, "/api/health", nil))
	if recH.Code != http.StatusOK {
		t.Fatalf("health expected 200, got %d", recH.Code)
	}

	// 2. Honeypot silently ignored
	hpBody := `{"name":"Bot","email":"bot@example.com","website":"http://spam.test"}`
	recHP := httptest.NewRecorder()
	reqHP := httptest.NewRequest(http.MethodPost, "/api/lead", strings.NewReader(hpBody))
	reqHP.Header.Set("X-Forwarded-For", "198.51.100.1")
	handler.ServeHTTP(recHP, reqHP)
	if recHP.Code != http.StatusOK {
		t.Fatalf("honeypot expected 200, got %d", recHP.Code)
	}
	if len(sent) != 0 {
		t.Fatalf("honeypot must not send emails, sent=%d", len(sent))
	}

	// 3. Invalid email rejected
	badBody := `{"name":"Bad","email":"not-an-email"}`
	recBad := httptest.NewRecorder()
	reqBad := httptest.NewRequest(http.MethodPost, "/api/lead", strings.NewReader(badBody))
	reqBad.Header.Set("X-Forwarded-For", "198.51.100.2")
	handler.ServeHTTP(recBad, reqBad)
	if recBad.Code != http.StatusBadRequest {
		t.Fatalf("invalid email expected 400, got %d", recBad.Code)
	}

	// 4. Valid lead persists and sends notification + confirmation
	validBody := `{"name":"Ada <Admin>","email":"ada@example.com","company":"Acme","plan":"Enterprise License","message":"Need air-gapped demo"}`
	recOK := httptest.NewRecorder()
	reqOK := httptest.NewRequest(http.MethodPost, "/api/lead", strings.NewReader(validBody))
	reqOK.Header.Set("X-Forwarded-For", "203.0.113.5")
	handler.ServeHTTP(recOK, reqOK)
	if recOK.Code != http.StatusOK {
		t.Fatalf("valid lead expected 200, got %d body=%s", recOK.Code, recOK.Body.String())
	}

	data, err := os.ReadFile(leadsPath)
	if err != nil || !strings.Contains(string(data), "ada@example.com") {
		t.Fatalf("expected lead persisted in jsonl, err=%v data=%s", err, string(data))
	}
	if len(sent) != 2 {
		t.Fatalf("expected 2 emails (notify + confirm), got %d", len(sent))
	}
	if sent[0].To[0] != "contacto@nexusaiholding.com" || sent[0].ReplyTo != "ada@example.com" {
		t.Fatalf("unexpected notify email: %+v", sent[0])
	}
	if strings.Contains(sent[0].HTML, "<Admin>") || !strings.Contains(sent[0].HTML, "&lt;Admin&gt;") {
		t.Fatalf("expected HTML escaping in notify email: %s", sent[0].HTML)
	}
	if sent[1].To[0] != "ada@example.com" || sent[1].From != "Sentinel-IA <sentinel@nexusaiholding.com>" || sent[1].ReplyTo != "contacto@nexusaiholding.com" {
		t.Fatalf("unexpected confirmation email: %+v", sent[1])
	}
	if idemKeys[0] == "" || idemKeys[1] == "" || idemKeys[0] == idemKeys[1] {
		t.Fatalf("expected distinct idempotency keys, got %v", idemKeys)
	}

	// 5. Rate limit triggers on 6th request from same IP
	var lastCode int
	for range 5 {
		recRL := httptest.NewRecorder()
		reqRL := httptest.NewRequest(http.MethodPost, "/api/lead", strings.NewReader(hpBody))
		reqRL.Header.Set("X-Forwarded-For", "203.0.113.5")
		handler.ServeHTTP(recRL, reqRL)
		lastCode = recRL.Code
	}
	if lastCode != http.StatusTooManyRequests {
		t.Fatalf("expected 429 after rate limit, got %d", lastCode)
	}
}

func TestExpressRepoScanLeadValidation(t *testing.T) {
	var sent []resendEmailRequest
	httpCli := &http.Client{
		Transport: roundTripFunc(func(r *http.Request) (*http.Response, error) {
			var msg resendEmailRequest
			_ = json.NewDecoder(r.Body).Decode(&msg)
			sent = append(sent, msg)
			return &http.Response{
				StatusCode: http.StatusOK,
				Header:     http.Header{"Content-Type": []string{"application/json"}},
				Body:       io.NopCloser(bytes.NewBufferString(`{"id":"email_express"}`)),
			}, nil
		}),
	}

	leadsPath := filepath.Join(t.TempDir(), "leads.jsonl")
	srv := NewServer(Config{
		ResendAPIKey: "re_test_key",
		ResendURL:    "https://api.resend.test/emails",
		From:         "Sentinel-IA <sentinel@nexusaiholding.com>",
		NotifyTo:     []string{"contacto@nexusaiholding.com"},
		ReplyTo:      "contacto@nexusaiholding.com",
		LeadsFile:    leadsPath,
	}, httpCli)
	handler := srv.Handler()

	// 1. Reject dangerous javascript: URL
	badReq := httptest.NewRequest(http.MethodPost, "/api/lead", strings.NewReader(`{"repo_url":"javascript:alert(1)","email":"founder@startup.test"}`))
	badReq.Header.Set("X-Forwarded-For", "198.51.100.40")
	recBad := httptest.NewRecorder()
	handler.ServeHTTP(recBad, badReq)
	if recBad.Code != http.StatusBadRequest {
		t.Fatalf("expected 400 for javascript: repo_url, got %d", recBad.Code)
	}

	// 2. Accept 2-field express scan (repo_url + email, no name)
	okReq := httptest.NewRequest(http.MethodPost, "/api/lead", strings.NewReader(`{"repo_url":"https://github.com/acme/webapp","email":"founder@startup.test"}`))
	okReq.Header.Set("X-Forwarded-For", "198.51.100.41")
	recOK := httptest.NewRecorder()
	handler.ServeHTTP(recOK, okReq)
	if recOK.Code != http.StatusOK {
		t.Fatalf("expected 200 for express scan, got %d body=%s", recOK.Code, recOK.Body.String())
	}
	data, err := os.ReadFile(leadsPath)
	if err != nil || !strings.Contains(string(data), "https://github.com/acme/webapp") {
		t.Fatalf("expected repo_url persisted, err=%v data=%s", err, string(data))
	}
	if len(sent) != 2 || !strings.Contains(sent[0].Text, "https://github.com/acme/webapp") || !strings.Contains(sent[1].Text, "https://github.com/acme/webapp") {
		t.Fatalf("expected both emails to include repo_url, got %+v", sent)
	}
}
