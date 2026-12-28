package main

import (
	"bytes"
	"crypto/ed25519"
	"encoding/base64"
	"encoding/json"
	"io"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"regexp"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/sentinel-ai/sentinel/internal/licensing"
)

func newTestPayPalEnv(t *testing.T) (ed25519.PublicKey, string, string) {
	t.Helper()
	pub, priv, err := licensing.GenerateKeypair()
	if err != nil {
		t.Fatalf("generate keypair: %v", err)
	}
	dir := t.TempDir()
	privPath := filepath.Join(dir, "license_ed25519.key")
	if err := os.WriteFile(privPath, []byte(base64.StdEncoding.EncodeToString(priv)+"\n"), 0o600); err != nil {
		t.Fatalf("write priv key: %v", err)
	}
	ordersPath := filepath.Join(dir, "orders.jsonl")
	return pub, privPath, ordersPath
}

func jsonResp(status int, body string) *http.Response {
	return &http.Response{
		StatusCode: status,
		Header:     http.Header{"Content-Type": []string{"application/json"}},
		Body:       io.NopCloser(bytes.NewBufferString(body)),
	}
}

func extractTokenFromEmail(t *testing.T, text string) string {
	t.Helper()
	re := regexp.MustCompile(`Token de licencia offline Ed25519:\n([A-Za-z0-9_-]+\.[A-Za-z0-9_-]+)`)
	m := re.FindStringSubmatch(text)
	if len(m) != 2 {
		t.Fatalf("could not extract license token from email:\n%s", text)
	}
	return m[1]
}

func TestPayPalConfigAndCreateOrderValidation(t *testing.T) {
	_, privPath, ordersPath := newTestPayPalEnv(t)

	var lastCreate paypalCreateOrderPayload
	cli := &http.Client{
		Transport: roundTripFunc(func(r *http.Request) (*http.Response, error) {
			switch {
			case r.Method == http.MethodPost && r.URL.Path == "/v1/oauth2/token":
				return jsonResp(http.StatusOK, `{"access_token":"tok_123","expires_in":3600}`), nil
			case r.Method == http.MethodPost && r.URL.Path == "/v2/checkout/orders":
				if err := json.NewDecoder(r.Body).Decode(&lastCreate); err != nil {
					t.Errorf("decode create order payload: %v", err)
				}
				return jsonResp(http.StatusCreated, `{"id":"ORDER123456","status":"CREATED","links":[{"rel":"approve","href":"https://www.sandbox.paypal.com/checkoutnow?token=ORDER123456"}]}`), nil
			default:
				return jsonResp(http.StatusNotFound, `{}`), nil
			}
		}),
	}

	srv := NewServer(Config{
		ResendAPIKey:          "re_test",
		ResendURL:             "https://api.resend.test/emails",
		NotifyTo:              []string{"contacto@nexusaiholding.com"},
		ReplyTo:               "contacto@nexusaiholding.com",
		OrdersFile:            ordersPath,
		PayPalMode:            "sandbox",
		PayPalAPIBase:         "https://paypal.test",
		PayPalClientID:        "cid_secret",
		PayPalClientSecret:    "csec_secret",
		PayPalPaymentLinkSolo:     "https://www.paypal.com/ncp/payment/SOLO",
		PayPalPaymentLinkAudit199: "https://www.paypal.com/ncp/payment/AUDIT199",
		LicensePrivKeyFile:        privPath,
	}, cli)
	h := srv.Handler()

	// 1. Config exposes prices & no secrets
	recCfg := httptest.NewRecorder()
	h.ServeHTTP(recCfg, httptest.NewRequest(http.MethodGet, "/api/paypal/config", nil))
	if recCfg.Code != http.StatusOK {
		t.Fatalf("config expected 200, got %d", recCfg.Code)
	}
	cfgBody := recCfg.Body.String()
	if strings.Contains(cfgBody, "csec_secret") || strings.Contains(cfgBody, "cid_secret") {
		t.Fatalf("config leaked secrets: %s", cfgBody)
	}
	if !strings.Contains(cfgBody, "149.00") || !strings.Contains(cfgBody, "490.00") || !strings.Contains(cfgBody, "199.00") || !strings.Contains(cfgBody, "deep-audit-199") || !strings.Contains(cfgBody, "AUDIT199") || !strings.Contains(cfgBody, "EUR") {
		t.Fatalf("config missing catalog pricing: %s", cfgBody)
	}

	// 2. Reject invalid SKU
	recBadSKU := httptest.NewRecorder()
	h.ServeHTTP(recBadSKU, httptest.NewRequest(http.MethodPost, "/api/paypal/create-order", strings.NewReader(`{"sku":"fake","customer_name":"Ada","customer_email":"ada@example.com","accepted_terms":true}`)))
	if recBadSKU.Code != http.StatusBadRequest {
		t.Fatalf("invalid SKU expected 400, got %d", recBadSKU.Code)
	}

	// 3. Reject missing terms acceptance
	recNoTerms := httptest.NewRecorder()
	h.ServeHTTP(recNoTerms, httptest.NewRequest(http.MethodPost, "/api/paypal/create-order", strings.NewReader(`{"sku":"enterprise-solo","customer_name":"Ada","customer_email":"ada@example.com","accepted_terms":false}`)))
	if recNoTerms.Code != http.StatusBadRequest {
		t.Fatalf("missing terms expected 400, got %d", recNoTerms.Code)
	}

	// 4. Reject bad email
	recBadEmail := httptest.NewRecorder()
	h.ServeHTTP(recBadEmail, httptest.NewRequest(http.MethodPost, "/api/paypal/create-order", strings.NewReader(`{"sku":"enterprise-solo","customer_name":"Ada","customer_email":"not-email","accepted_terms":true}`)))
	if recBadEmail.Code != http.StatusBadRequest {
		t.Fatalf("bad email expected 400, got %d", recBadEmail.Code)
	}

	// 5. Valid create-order enforces server-side price and custom_id even if client sends bogus amount
	recOK := httptest.NewRecorder()
	h.ServeHTTP(recOK, httptest.NewRequest(http.MethodPost, "/api/paypal/create-order", strings.NewReader(`{"sku":"enterprise-solo","amount":"0.01","customer_name":"Ada","customer_email":"ada@example.com","company":"Acme","accepted_terms":true}`)))
	if recOK.Code != http.StatusOK {
		t.Fatalf("valid create-order expected 200, got %d body=%s", recOK.Code, recOK.Body.String())
	}
	if len(lastCreate.PurchaseUnits) != 1 || lastCreate.PurchaseUnits[0].Amount.Value != "149.00" || lastCreate.PurchaseUnits[0].Amount.CurrencyCode != "EUR" || lastCreate.PurchaseUnits[0].CustomID != "sentinel-ia:enterprise-solo" {
		t.Fatalf("server-side pricing/custom_id not enforced: %+v", lastCreate)
	}
}

func TestPayPalCaptureHappyPathAndIdempotency(t *testing.T) {
	pub, privPath, ordersPath := newTestPayPalEnv(t)

	var mu sync.Mutex
	var emails []resendEmailRequest
	var captureLookupCalls int

	cli := &http.Client{
		Transport: roundTripFunc(func(r *http.Request) (*http.Response, error) {
			switch {
			case r.Method == http.MethodPost && r.URL.Path == "/v1/oauth2/token":
				return jsonResp(http.StatusOK, `{"access_token":"tok_ok","expires_in":3600}`), nil
			case r.Method == http.MethodPost && r.URL.Path == "/v2/checkout/orders":
				return jsonResp(http.StatusCreated, `{"id":"ORDER_HAPPY_01","status":"CREATED","links":[{"rel":"approve","href":"https://www.sandbox.paypal.com/approve"}]}`), nil
			case r.Method == http.MethodPost && r.URL.Path == "/v2/checkout/orders/ORDER_HAPPY_01/capture":
				return jsonResp(http.StatusCreated, `{"id":"ORDER_HAPPY_01","status":"COMPLETED","payer":{"email_address":"buyer@acme.test","name":{"given_name":"Ada","surname":"Lovelace"}},"purchase_units":[{"reference_id":"enterprise-solo","custom_id":"sentinel-ia:enterprise-solo","payments":{"captures":[{"id":"CAP_HAPPY_01","status":"COMPLETED"}]}}]}`), nil
			case r.Method == http.MethodGet && r.URL.Path == "/v2/payments/captures/CAP_HAPPY_01":
				mu.Lock()
				captureLookupCalls++
				mu.Unlock()
				return jsonResp(http.StatusOK, `{"id":"CAP_HAPPY_01","status":"COMPLETED","final_capture":true,"custom_id":"sentinel-ia:enterprise-solo","amount":{"currency_code":"EUR","value":"149.00"},"payee":{"merchant_id":"MERCH123"}}`), nil
			case r.Method == http.MethodPost && r.URL.Host == "api.resend.test":
				var msg resendEmailRequest
				_ = json.NewDecoder(r.Body).Decode(&msg)
				mu.Lock()
				emails = append(emails, msg)
				mu.Unlock()
				return jsonResp(http.StatusOK, `{"id":"email_ok"}`), nil
			default:
				t.Errorf("unexpected HTTP call: %s %s", r.Method, r.URL.String())
				return jsonResp(http.StatusNotFound, `{}`), nil
			}
		}),
	}

	srv := NewServer(Config{
		ResendAPIKey:       "re_test",
		ResendURL:          "https://api.resend.test/emails",
		NotifyTo:           []string{"contacto@nexusaiholding.com"},
		ReplyTo:            "contacto@nexusaiholding.com",
		OrdersFile:         ordersPath,
		PayPalMode:         "sandbox",
		PayPalAPIBase:      "https://paypal.test",
		PayPalClientID:     "cid",
		PayPalClientSecret: "csec",
		PayPalMerchantID:   "MERCH123",
		LicensePrivKeyFile: privPath,
	}, cli)
	h := srv.Handler()

	// Create order
	recCreate := httptest.NewRecorder()
	h.ServeHTTP(recCreate, httptest.NewRequest(http.MethodPost, "/api/paypal/create-order", strings.NewReader(`{"sku":"enterprise-solo","customer_name":"Ada Lovelace","customer_email":"buyer@acme.test","company":"Acme","accepted_terms":true}`)))
	if recCreate.Code != http.StatusOK {
		t.Fatalf("create failed: %d %s", recCreate.Code, recCreate.Body.String())
	}

	// Capture order
	recCap := httptest.NewRecorder()
	h.ServeHTTP(recCap, httptest.NewRequest(http.MethodPost, "/api/paypal/capture", strings.NewReader(`{"order_id":"ORDER_HAPPY_01"}`)))
	if recCap.Code != http.StatusOK {
		t.Fatalf("capture expected 200, got %d body=%s", recCap.Code, recCap.Body.String())
	}
	if captureLookupCalls != 1 {
		t.Fatalf("expected authoritative GET /v2/payments/captures lookup, got %d", captureLookupCalls)
	}
	if len(emails) != 2 {
		t.Fatalf("expected buyer + owner emails, got %d", len(emails))
	}
	token := extractTokenFromEmail(t, emails[0].Text)
	status := licensing.VerifyLicense(pub, token, time.Now().UTC())
	if status.Edition != licensing.EditionEnterprise || !status.HasFeature("offline_ed25519") {
		t.Fatalf("issued Ed25519 token failed verification: %+v", status)
	}

	// Second capture call must be idempotent (no duplicate emails)
	recCap2 := httptest.NewRecorder()
	h.ServeHTTP(recCap2, httptest.NewRequest(http.MethodPost, "/api/paypal/capture", strings.NewReader(`{"order_id":"ORDER_HAPPY_01"}`)))
	if recCap2.Code != http.StatusOK {
		t.Fatalf("idempotent capture expected 200, got %d", recCap2.Code)
	}
	if len(emails) != 2 {
		t.Fatalf("idempotent capture sent duplicate emails: %d", len(emails))
	}
	if !strings.Contains(recCap2.Body.String(), `"idempotent":true`) {
		t.Fatalf("expected idempotent=true in response: %s", recCap2.Body.String())
	}
}

func TestPayPalCapturePendingAndTamperFailClosed(t *testing.T) {
	cases := []struct {
		name         string
		captureBody  string
		expectedCode int
		expectAlert  bool
	}{
		{
			name:         "pending echeck",
			captureBody:  `{"id":"CAP_TEST_01","status":"PENDING","status_details":{"reason":"ECHECK"},"custom_id":"sentinel-ia:enterprise-solo","amount":{"currency_code":"EUR","value":"149.00"},"payee":{"merchant_id":"MERCH123"}}`,
			expectedCode: http.StatusAccepted,
			expectAlert:  true,
		},
		{
			name:         "tampered amount",
			captureBody:  `{"id":"CAP_TEST_01","status":"COMPLETED","final_capture":true,"custom_id":"sentinel-ia:enterprise-solo","amount":{"currency_code":"EUR","value":"1.00"},"payee":{"merchant_id":"MERCH123"}}`,
			expectedCode: http.StatusConflict,
			expectAlert:  true,
		},
		{
			name:         "wrong currency",
			captureBody:  `{"id":"CAP_TEST_01","status":"COMPLETED","final_capture":true,"custom_id":"sentinel-ia:enterprise-solo","amount":{"currency_code":"USD","value":"149.00"},"payee":{"merchant_id":"MERCH123"}}`,
			expectedCode: http.StatusConflict,
			expectAlert:  true,
		},
		{
			name:         "wrong merchant_id",
			captureBody:  `{"id":"CAP_TEST_01","status":"COMPLETED","final_capture":true,"custom_id":"sentinel-ia:enterprise-solo","amount":{"currency_code":"EUR","value":"149.00"},"payee":{"merchant_id":"EVIL999"}}`,
			expectedCode: http.StatusConflict,
			expectAlert:  true,
		},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			_, privPath, ordersPath := newTestPayPalEnv(t)
			var emails []resendEmailRequest
			cli := &http.Client{
				Transport: roundTripFunc(func(r *http.Request) (*http.Response, error) {
					switch {
					case r.Method == http.MethodPost && r.URL.Path == "/v1/oauth2/token":
						return jsonResp(http.StatusOK, `{"access_token":"tok","expires_in":3600}`), nil
					case r.Method == http.MethodPost && r.URL.Path == "/v2/checkout/orders/ORDER_TEST_01/capture":
						return jsonResp(http.StatusCreated, `{"id":"ORDER_TEST_01","purchase_units":[{"payments":{"captures":[{"id":"CAP_TEST_01"}]}}]}`), nil
					case r.Method == http.MethodGet && r.URL.Path == "/v2/payments/captures/CAP_TEST_01":
						return jsonResp(http.StatusOK, tc.captureBody), nil
					case r.Method == http.MethodPost && r.URL.Host == "api.resend.test":
						var msg resendEmailRequest
						_ = json.NewDecoder(r.Body).Decode(&msg)
						emails = append(emails, msg)
						return jsonResp(http.StatusOK, `{"id":"email_alert"}`), nil
					default:
						return jsonResp(http.StatusNotFound, `{}`), nil
					}
				}),
			}
			srv := NewServer(Config{
				ResendAPIKey:       "re_test",
				ResendURL:          "https://api.resend.test/emails",
				NotifyTo:           []string{"contacto@nexusaiholding.com"},
				ReplyTo:            "contacto@nexusaiholding.com",
				OrdersFile:         ordersPath,
				PayPalAPIBase:      "https://paypal.test",
				PayPalClientID:     "cid",
				PayPalClientSecret: "csec",
				PayPalMerchantID:   "MERCH123",
				LicensePrivKeyFile: privPath,
			}, cli)
			h := srv.Handler()

			rec := httptest.NewRecorder()
			h.ServeHTTP(rec, httptest.NewRequest(http.MethodPost, "/api/paypal/capture", strings.NewReader(`{"order_id":"ORDER_TEST_01"}`)))
			if rec.Code != tc.expectedCode {
				t.Fatalf("%s expected HTTP %d, got %d body=%s", tc.name, tc.expectedCode, rec.Code, rec.Body.String())
			}
			for _, em := range emails {
				if em.To[0] != "contacto@nexusaiholding.com" {
					t.Fatalf("fail-closed violation: emailed non-owner %v", em.To)
				}
			}
			if tc.expectAlert && len(emails) != 1 {
				t.Fatalf("expected 1 owner alert, got %d", len(emails))
			}
		})
	}
}

func addPayPalSigHeaders(req *http.Request) {
	req.Header.Set("PAYPAL-TRANSMISSION-ID", "tx-1")
	req.Header.Set("PAYPAL-TRANSMISSION-TIME", "2026-12-27T05:00:00Z")
	req.Header.Set("PAYPAL-CERT-URL", "https://api.sandbox.paypal.com/v1/notifications/certs/CERT-1")
	req.Header.Set("PAYPAL-AUTH-ALGO", "SHA256withRSA")
	req.Header.Set("PAYPAL-TRANSMISSION-SIG", "sig-base64")
}

func TestPayPalWebhookVerificationRoutingAndAlerts(t *testing.T) {
	pub, privPath, ordersPath := newTestPayPalEnv(t)

	var verifyStatus = "SUCCESS"
	var emails []resendEmailRequest

	cli := &http.Client{
		Transport: roundTripFunc(func(r *http.Request) (*http.Response, error) {
			switch {
			case r.Method == http.MethodPost && r.URL.Path == "/v1/oauth2/token":
				return jsonResp(http.StatusOK, `{"access_token":"tok","expires_in":3600}`), nil
			case r.Method == http.MethodPost && r.URL.Path == "/v1/notifications/verify-webhook-signature":
				return jsonResp(http.StatusOK, `{"verification_status":"`+verifyStatus+`"}`), nil
			case r.Method == http.MethodGet && r.URL.Path == "/v2/payments/captures/CAP_TEAM_01":
				return jsonResp(http.StatusOK, `{"id":"CAP_TEAM_01","status":"COMPLETED","final_capture":true,"custom_id":"sentinel-ia:enterprise-team","amount":{"currency_code":"EUR","value":"490.00"},"payee":{"merchant_id":"MERCH123"}}`), nil
			case r.Method == http.MethodPost && r.URL.Host == "api.resend.test":
				var msg resendEmailRequest
				_ = json.NewDecoder(r.Body).Decode(&msg)
				emails = append(emails, msg)
				return jsonResp(http.StatusOK, `{"id":"em_1"}`), nil
			default:
				return jsonResp(http.StatusNotFound, `{}`), nil
			}
		}),
	}

	srv := NewServer(Config{
		ResendAPIKey:       "re_test",
		ResendURL:          "https://api.resend.test/emails",
		NotifyTo:           []string{"contacto@nexusaiholding.com"},
		ReplyTo:            "contacto@nexusaiholding.com",
		OrdersFile:         ordersPath,
		PayPalAPIBase:      "https://paypal.test",
		PayPalClientID:     "cid",
		PayPalClientSecret: "csec",
		PayPalWebhookID:    "WH_ID_1",
		PayPalMerchantID:   "MERCH123",
		LicensePrivKeyFile: privPath,
	}, cli)
	h := srv.Handler()

	// 1. Missing headers -> 401
	recNoHdr := httptest.NewRecorder()
	h.ServeHTTP(recNoHdr, httptest.NewRequest(http.MethodPost, "/api/paypal/webhook", strings.NewReader(`{"id":"WH-1"}`)))
	if recNoHdr.Code != http.StatusUnauthorized {
		t.Fatalf("missing headers expected 401, got %d", recNoHdr.Code)
	}

	// 2. Invalid signature -> 401
	verifyStatus = "FAILURE"
	reqBadSig := httptest.NewRequest(http.MethodPost, "/api/paypal/webhook", strings.NewReader(`{"id":"WH-2","event_type":"PAYMENT.CAPTURE.COMPLETED"}`))
	addPayPalSigHeaders(reqBadSig)
	recBadSig := httptest.NewRecorder()
	h.ServeHTTP(recBadSig, reqBadSig)
	if recBadSig.Code != http.StatusUnauthorized {
		t.Fatalf("invalid sig expected 401, got %d", recBadSig.Code)
	}

	// 3. Valid webhook for sentinel-ia:enterprise-team -> fulfills 5 seats + idempotent replay
	verifyStatus = "SUCCESS"
	teamEvent := `{"id":"WH-TEAM","event_type":"PAYMENT.CAPTURE.COMPLETED","resource":{"id":"CAP_TEAM_01","status":"COMPLETED","custom_id":"sentinel-ia:enterprise-team","amount":{"currency_code":"EUR","value":"490.00"},"supplementary_data":{"related_ids":{"order_id":"ORD_TEAM_01"}}}}`
	reqTeam := httptest.NewRequest(http.MethodPost, "/api/paypal/webhook", strings.NewReader(teamEvent))
	addPayPalSigHeaders(reqTeam)
	recTeam := httptest.NewRecorder()
	h.ServeHTTP(recTeam, reqTeam)
	if recTeam.Code != http.StatusOK {
		t.Fatalf("team webhook expected 200, got %d body=%s", recTeam.Code, recTeam.Body.String())
	}
	if !strings.Contains(recTeam.Body.String(), `"status":"FULFILLED"`) {
		t.Fatalf("expected FULFILLED, got %s", recTeam.Body.String())
	}
	if len(emails) != 1 {
		t.Fatalf("expected 1 owner email (no buyer email in webhook), got %d", len(emails))
	}
	_ = pub

	// Replay same webhook -> idempotent
	reqTeam2 := httptest.NewRequest(http.MethodPost, "/api/paypal/webhook", strings.NewReader(teamEvent))
	addPayPalSigHeaders(reqTeam2)
	recTeam2 := httptest.NewRecorder()
	h.ServeHTTP(recTeam2, reqTeam2)
	if !strings.Contains(recTeam2.Body.String(), `"idempotent":true`) {
		t.Fatalf("expected idempotent replay, got %s", recTeam2.Body.String())
	}

	// 4. Other project custom_id -> routed without issuing Sentinel-IA license
	otherEvent := `{"id":"WH-OTHER","event_type":"PAYMENT.CAPTURE.COMPLETED","resource":{"id":"CAP_OTHER_01","status":"COMPLETED","custom_id":"acme-portal:pro","amount":{"currency_code":"EUR","value":"29.00"}}}`
	reqOther := httptest.NewRequest(http.MethodPost, "/api/paypal/webhook", strings.NewReader(otherEvent))
	addPayPalSigHeaders(reqOther)
	recOther := httptest.NewRecorder()
	h.ServeHTTP(recOther, reqOther)
	if recOther.Code != http.StatusOK || !strings.Contains(recOther.Body.String(), `"routed":"acme-portal"`) {
		t.Fatalf("other project expected routed=acme-portal, got %d %s", recOther.Code, recOther.Body.String())
	}

	// 5. Dispute alert -> owner alert emailed
	disputeEvent := `{"id":"WH-DISP","event_type":"CUSTOMER.DISPUTE.CREATED","resource":{"dispute_id":"PP-D-12345","custom_id":"sentinel-ia:enterprise-solo","amount":{"currency_code":"EUR","value":"149.00"}}}`
	reqDisp := httptest.NewRequest(http.MethodPost, "/api/paypal/webhook", strings.NewReader(disputeEvent))
	addPayPalSigHeaders(reqDisp)
	recDisp := httptest.NewRecorder()
	h.ServeHTTP(recDisp, reqDisp)
	if recDisp.Code != http.StatusOK {
		t.Fatalf("dispute webhook expected 200, got %d", recDisp.Code)
	}
	if !strings.Contains(emails[len(emails)-1].Subject, "CUSTOMER.DISPUTE.CREATED") {
		t.Fatalf("expected dispute alert subject, got %q", emails[len(emails)-1].Subject)
	}

	// 6. Refund alert -> owner alert emailed
	refundEvent := `{"id":"WH-REF","event_type":"PAYMENT.CAPTURE.REFUNDED","resource":{"id":"CAP_REF_01","custom_id":"sentinel-ia:enterprise-solo","amount":{"currency_code":"EUR","value":"149.00"}}}`
	reqRef := httptest.NewRequest(http.MethodPost, "/api/paypal/webhook", strings.NewReader(refundEvent))
	addPayPalSigHeaders(reqRef)
	recRef := httptest.NewRecorder()
	h.ServeHTTP(recRef, reqRef)
	if recRef.Code != http.StatusOK {
		t.Fatalf("refund webhook expected 200, got %d", recRef.Code)
	}
	if !strings.Contains(emails[len(emails)-1].Subject, "PAYMENT.CAPTURE.REFUNDED") {
		t.Fatalf("expected refund alert subject, got %q", emails[len(emails)-1].Subject)
	}

	// Ensure orders.jsonl persisted the events cleanly
	data, err := os.ReadFile(ordersPath)
	if err != nil {
		t.Fatalf("read orders.jsonl: %v", err)
	}
	content := string(data)
	for _, needle := range []string{"FULFILLED", "ROUTED_OTHER_PROJECT", "PAYMENT_ALERT", "CAP_TEAM_01", "acme-portal"} {
		if !strings.Contains(content, needle) {
			t.Fatalf("orders.jsonl missing %q:\n%s", needle, content)
		}
	}
}
