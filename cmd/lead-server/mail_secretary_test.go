package main

import (
	"context"
	"encoding/json"
	"errors"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"testing"
)

func TestMailSecretaryAuthRoutingAndHermesEscalation(t *testing.T) {
	dir := t.TempDir()
	triagePath := filepath.Join(dir, "mail_triage.jsonl")

	var mu sync.Mutex
	var ownerAlerts []resendEmailRequest
	var hostingerReplies []string
	var openRouterCalls int

	cli := &http.Client{
		Transport: roundTripFunc(func(r *http.Request) (*http.Response, error) {
			switch {
			case r.URL.Host == "api.resend.test":
				var msg resendEmailRequest
				_ = json.NewDecoder(r.Body).Decode(&msg)
				mu.Lock()
				ownerAlerts = append(ownerAlerts, msg)
				mu.Unlock()
				return jsonResp(http.StatusOK, `{"id":"em_alert"}`), nil
			case r.URL.Host == "mail.hostinger.test":
				var payload map[string]any
				_ = json.NewDecoder(r.Body).Decode(&payload)
				mu.Lock()
				hostingerReplies = append(hostingerReplies, payload["to"].([]any)[0].(string))
				mu.Unlock()
				return jsonResp(http.StatusOK, `{"status":"queued"}`), nil
			case r.URL.Host == "openrouter.test":
				mu.Lock()
				openRouterCalls++
				mu.Unlock()
				return jsonResp(http.StatusOK, `{"choices":[{"message":{"content":"{\"project\":\"sentinel-ia\",\"summary\":\"White Label 25 seats air-gapped\",\"requirements\":[\"NDA\",\"25 seats\",\"SIEM\"]}"}}]}`), nil
			default:
				return jsonResp(http.StatusNotFound, `{}`), nil
			}
		}),
	}

	var escalated []MailEscalationBrief
	var hermesErr error

	srv := NewServer(Config{
		ResendAPIKey:           "re_test",
		ResendURL:              "https://api.resend.test/emails",
		NotifyTo:               []string{"contacto@nexusaiholding.com"},
		ReplyTo:                "contacto@nexusaiholding.com",
		MailTriageFile:         triagePath,
		HostingerMailAPIBase:   "https://mail.hostinger.test",
		HostingerMailToken:     "hm_tok",
		HostingerMailboxID:     "AC123",
		HostingerWebhookSecret: "wh_secret_ok",
		ExtraProjects:          []string{"acme-portal"},
		OpenRouterAPIKey:       "or_test_dummy",
		OpenRouterBaseURL:      "https://openrouter.test/api/v1/chat/completions",
	}, cli)
	srv.hermesEscalator = func(ctx context.Context, brief MailEscalationBrief) (string, error) {
		mu.Lock()
		escalated = append(escalated, brief)
		err := hermesErr
		mu.Unlock()
		if err != nil {
			return "", err
		}
		return "Hermes plan prepared for " + brief.Classification.Project, nil
	}
	h := srv.Handler()

	// 1. Missing/wrong bearer token -> 401
	recNoAuth := httptest.NewRecorder()
	h.ServeHTTP(recNoAuth, httptest.NewRequest(http.MethodPost, "/api/mail/webhook", strings.NewReader(`{}`)))
	if recNoAuth.Code != http.StatusUnauthorized {
		t.Fatalf("expected 401 without auth, got %d", recNoAuth.Code)
	}
	reqBadAuth := httptest.NewRequest(http.MethodPost, "/api/mail/webhook", strings.NewReader(`{}`))
	reqBadAuth.Header.Set("Authorization", "Bearer wrong")
	recBadAuth := httptest.NewRecorder()
	h.ServeHTTP(recBadAuth, reqBadAuth)
	if recBadAuth.Code != http.StatusUnauthorized {
		t.Fatalf("expected 401 with bad auth, got %d", recBadAuth.Code)
	}

	// 2. PayPal email notice NEVER issues a license and is logged for reconciliation
	paypalEvt := `{"event":"message.received","data":{"uid":"1","message_id":"m1","from":"service@intl.paypal.com","to":"contacto@nexusaiholding.com","subject":"Notification of payment received","text":"You received a payment of 149.00 EUR for Sentinel-IA"}}`
	reqPP := httptest.NewRequest(http.MethodPost, "/api/mail/webhook", strings.NewReader(paypalEvt))
	reqPP.Header.Set("Authorization", "Bearer wh_secret_ok")
	recPP := httptest.NewRecorder()
	h.ServeHTTP(recPP, reqPP)
	if recPP.Code != http.StatusOK || !strings.Contains(recPP.Body.String(), `"action":"PAYPAL_EMAIL_RECEIVED"`) {
		t.Fatalf("unexpected PayPal email triage response: %d %s", recPP.Code, recPP.Body.String())
	}
	mu.Lock()
	if len(escalated) != 0 || openRouterCalls != 0 {
		t.Fatalf("PayPal email must stay deterministic and never call Hermes/OpenRouter")
	}
	mu.Unlock()

	// 3. White Label email returns 202 ESCALATION_QUEUED immediately and finishes asynchronously with OpenRouter enrichment
	wlEvt := `{"event":"message.received","data":{"uid":"2","message_id":"m2","from":"ciso@acme.example","to":"contacto@nexusaiholding.com","subject":"Presupuesto White Label Sentinel-IA","text":"Necesitamos 25 seats, NDA y modo air-gapped con SIEM"}}`
	reqWL := httptest.NewRequest(http.MethodPost, "/api/mail/webhook", strings.NewReader(wlEvt))
	reqWL.Header.Set("Authorization", "Bearer wh_secret_ok")
	recWL := httptest.NewRecorder()
	h.ServeHTTP(recWL, reqWL)
	if recWL.Code != http.StatusAccepted || !strings.Contains(recWL.Body.String(), `"action":"ESCALATION_QUEUED"`) {
		t.Fatalf("expected 202 ESCALATION_QUEUED, got %d %s", recWL.Code, recWL.Body.String())
	}
	srv.WaitBackground()

	mu.Lock()
	if len(escalated) != 1 || escalated[0].Classification.Project != "sentinel-ia" || !escalated[0].Classification.EnrichedByAI {
		t.Fatalf("unexpected escalated brief: %+v", escalated)
	}
	mu.Unlock()

	// 4. Multi-project routing: debt-radar escalates asynchronously
	drEvt := `{"event":"message.received","data":{"uid":"3","message_id":"m3","from":"dev@corp.example","to":"debt-radar@nexusaiholding.com","subject":"Integracion debt-radar CI","text":"Como conectamos debt-radar en local?"}}`
	reqDR := httptest.NewRequest(http.MethodPost, "/api/mail/webhook", strings.NewReader(drEvt))
	reqDR.Header.Set("Authorization", "Bearer wh_secret_ok")
	recDR := httptest.NewRecorder()
	h.ServeHTTP(recDR, reqDR)
	if recDR.Code != http.StatusAccepted || !strings.Contains(recDR.Body.String(), `"project":"debt-radar"`) {
		t.Fatalf("unexpected debt-radar routing: %d %s", recDR.Code, recDR.Body.String())
	}
	srv.WaitBackground()

	// 5. Hermes failure triggers ESCALATION_FALLBACK_OWNER cleanly
	mu.Lock()
	hermesErr = errors.New("hermes unavailable")
	mu.Unlock()
	acmeEvt := `{"event":"message.received","data":{"uid":"4","message_id":"m4","from":"ops@acme.example","to":"acme-portal@nexusaiholding.com","subject":"Duda Acme Portal","text":"Consulta personalizada"}}`
	reqAcme := httptest.NewRequest(http.MethodPost, "/api/mail/webhook", strings.NewReader(acmeEvt))
	reqAcme.Header.Set("Authorization", "Bearer wh_secret_ok")
	recAcme := httptest.NewRecorder()
	h.ServeHTTP(recAcme, reqAcme)
	if recAcme.Code != http.StatusAccepted || !strings.Contains(recAcme.Body.String(), `"project":"acme-portal"`) {
		t.Fatalf("expected 202 ESCALATION_QUEUED for acme-portal, got %d %s", recAcme.Code, recAcme.Body.String())
	}
	srv.WaitBackground()

	data, err := os.ReadFile(triagePath)
	if err != nil {
		t.Fatalf("read mail_triage.jsonl: %v", err)
	}
	for _, needle := range []string{"PAYPAL_EMAIL_RECEIVED", "ESCALATION_QUEUED", "ESCALATED_TO_HERMES", "ESCALATION_FALLBACK_OWNER"} {
		if !strings.Contains(string(data), needle) {
			t.Fatalf("mail_triage.jsonl missing %q:\n%s", needle, string(data))
		}
	}
	mu.Lock()
	if len(ownerAlerts) < 4 {
		t.Fatalf("expected owner alerts sent, got %d", len(ownerAlerts))
	}
	_ = hostingerReplies
	mu.Unlock()
}
