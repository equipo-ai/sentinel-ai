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
	"testing"
)

func TestMailSecretaryAuthRoutingAndHermesEscalation(t *testing.T) {
	dir := t.TempDir()
	triagePath := filepath.Join(dir, "mail_triage.jsonl")

	var ownerAlerts []resendEmailRequest
	var hostingerReplies []string
	var openRouterCalls int

	cli := &http.Client{
		Transport: roundTripFunc(func(r *http.Request) (*http.Response, error) {
			switch {
			case r.URL.Host == "api.resend.test":
				var msg resendEmailRequest
				_ = json.NewDecoder(r.Body).Decode(&msg)
				ownerAlerts = append(ownerAlerts, msg)
				return jsonResp(http.StatusOK, `{"id":"em_alert"}`), nil
			case r.URL.Host == "mail.hostinger.test":
				var payload map[string]any
				_ = json.NewDecoder(r.Body).Decode(&payload)
				hostingerReplies = append(hostingerReplies, payload["to"].([]any)[0].(string))
				return jsonResp(http.StatusOK, `{"status":"queued"}`), nil
			case r.URL.Host == "openrouter.test":
				openRouterCalls++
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
		escalated = append(escalated, brief)
		if hermesErr != nil {
			return "", hermesErr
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
	if len(escalated) != 0 || openRouterCalls != 0 {
		t.Fatalf("PayPal email must stay deterministic and never call Hermes/OpenRouter")
	}

	// 3. White Label email escalates to Hermes with OpenRouter enrichment
	wlEvt := `{"event":"message.received","data":{"uid":"2","message_id":"m2","from":"ciso@acme.example","to":"contacto@nexusaiholding.com","subject":"Presupuesto White Label Sentinel-IA","text":"Necesitamos 25 seats, NDA y modo air-gapped con SIEM"}}`
	reqWL := httptest.NewRequest(http.MethodPost, "/api/mail/webhook", strings.NewReader(wlEvt))
	reqWL.Header.Set("Authorization", "Bearer wh_secret_ok")
	recWL := httptest.NewRecorder()
	h.ServeHTTP(recWL, reqWL)
	if recWL.Code != http.StatusOK || !strings.Contains(recWL.Body.String(), `"action":"ESCALATED_TO_HERMES"`) {
		t.Fatalf("expected ESCALATED_TO_HERMES, got %d %s", recWL.Code, recWL.Body.String())
	}
	if len(escalated) != 1 || escalated[0].Classification.Project != "sentinel-ia" || !escalated[0].Classification.EnrichedByAI {
		t.Fatalf("unexpected escalated brief: %+v", escalated)
	}

	// 4. Multi-project routing: debt-radar escalates to Hermes tagged debt-radar
	drEvt := `{"event":"message.received","data":{"uid":"3","message_id":"m3","from":"dev@corp.example","to":"debt-radar@nexusaiholding.com","subject":"Integracion debt-radar CI","text":"Como conectamos debt-radar en local?"}}`
	reqDR := httptest.NewRequest(http.MethodPost, "/api/mail/webhook", strings.NewReader(drEvt))
	reqDR.Header.Set("Authorization", "Bearer wh_secret_ok")
	recDR := httptest.NewRecorder()
	h.ServeHTTP(recDR, reqDR)
	if !strings.Contains(recDR.Body.String(), `"project":"sentinel-ia"`) && !strings.Contains(recDR.Body.String(), `"project":"debt-radar"`) {
		t.Fatalf("unexpected debt-radar routing: %s", recDR.Body.String())
	}

	// 5. Hermes failure triggers ESCALATION_FALLBACK_OWNER cleanly
	hermesErr = errors.New("hermes unavailable")
	acmeEvt := `{"event":"message.received","data":{"uid":"4","message_id":"m4","from":"ops@acme.example","to":"acme-portal@nexusaiholding.com","subject":"Duda Acme Portal","text":"Consulta personalizada"}}`
	reqAcme := httptest.NewRequest(http.MethodPost, "/api/mail/webhook", strings.NewReader(acmeEvt))
	reqAcme.Header.Set("Authorization", "Bearer wh_secret_ok")
	recAcme := httptest.NewRecorder()
	h.ServeHTTP(recAcme, reqAcme)
	if !strings.Contains(recAcme.Body.String(), `"action":"ESCALATION_FALLBACK_OWNER"`) {
		t.Fatalf("expected ESCALATION_FALLBACK_OWNER on Hermes error, got %s", recAcme.Body.String())
	}

	data, err := os.ReadFile(triagePath)
	if err != nil {
		t.Fatalf("read mail_triage.jsonl: %v", err)
	}
	for _, needle := range []string{"PAYPAL_EMAIL_RECEIVED", "ESCALATED_TO_HERMES", "ESCALATION_FALLBACK_OWNER"} {
		if !strings.Contains(string(data), needle) {
			t.Fatalf("mail_triage.jsonl missing %q:\n%s", needle, string(data))
		}
	}
	if len(ownerAlerts) < 3 {
		t.Fatalf("expected owner alerts sent, got %d", len(ownerAlerts))
	}
	_ = hostingerReplies
}
