package main

import (
	"bufio"
	"bytes"
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"html"
	"io"
	"log"
	"net/http"
	"net/mail"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"time"

	"github.com/sentinel-ai/sentinel/internal/licensing"
)

const (
	sentinelProjectID       = "sentinel-ia"
	defaultOrdersFile       = "/var/lib/sentinel-leads/orders.jsonl"
	defaultPublicBaseURL    = "https://sentinel.nexusaiholding.com"
	defaultPayPalMode       = "sandbox"
	sandboxPayPalAPIBase    = "https://api-m.sandbox.paypal.com"
	livePayPalAPIBase       = "https://api-m.paypal.com"
	maxWebhookBodyBytes     = 256 * 1024
	defaultLicenseDurationD = 365
)

type ProductSKU struct {
	SKU          string            `json:"sku"`
	Project      string            `json:"project"`
	CustomID     string            `json:"custom_id"`
	Name         string            `json:"name"`
	Edition      licensing.Edition `json:"edition"`
	MaxSeats     int               `json:"max_seats"`
	DurationDays int               `json:"duration_days"`
	Features     []string          `json:"features"`
	Currency     string            `json:"currency"`
	Amount       string            `json:"amount"`
}

var catalogList = []ProductSKU{
	{
		SKU:          "enterprise-solo",
		Project:      sentinelProjectID,
		CustomID:     "sentinel-ia:enterprise-solo",
		Name:         "Sentinel-IA Enterprise Solo (1 seat · 12 meses)",
		Edition:      licensing.EditionEnterprise,
		MaxSeats:     1,
		DurationDays: defaultLicenseDurationD,
		Features:     []string{"commercial_use", "enterprise_plans", "offline_ed25519"},
		Currency:     "EUR",
		Amount:       "149.00",
	},
	{
		SKU:          "enterprise-team",
		Project:      sentinelProjectID,
		CustomID:     "sentinel-ia:enterprise-team",
		Name:         "Sentinel-IA Enterprise Team (5 seats · 12 meses)",
		Edition:      licensing.EditionEnterprise,
		MaxSeats:     5,
		DurationDays: defaultLicenseDurationD,
		Features:     []string{"commercial_use", "enterprise_plans", "offline_ed25519", "priority_support_sla"},
		Currency:     "EUR",
		Amount:       "490.00",
	},
	{
		SKU:          "deep-audit-199",
		Project:      sentinelProjectID,
		CustomID:     "sentinel-ia:deep-audit-199",
		Name:         "Sentinel-IA Auditoría Profunda + Plan de Remediación (Pago único)",
		Edition:      licensing.EditionEnterprise,
		MaxSeats:     1,
		DurationDays: defaultLicenseDurationD,
		Features:     []string{"deep_audit", "remediation_plan", "priority_email_support"},
		Currency:     "EUR",
		Amount:       "199.00",
	},
}

var catalogBySKU = func() map[string]ProductSKU {
	m := make(map[string]ProductSKU, len(catalogList))
	for _, p := range catalogList {
		m[p.SKU] = p
	}
	return m
}()

type PendingOrderMeta struct {
	OrderID       string    `json:"order_id"`
	SKU           string    `json:"sku"`
	CustomerName  string    `json:"customer_name"`
	CustomerEmail string    `json:"customer_email"`
	Company       string    `json:"company,omitempty"`
	CreatedAt     time.Time `json:"created_at"`
}

type OrderRecord struct {
	Event         string    `json:"event"`
	Timestamp     time.Time `json:"timestamp"`
	Project       string    `json:"project,omitempty"`
	OrderID       string    `json:"order_id,omitempty"`
	CaptureID     string    `json:"capture_id,omitempty"`
	SKU           string    `json:"sku,omitempty"`
	CustomID      string    `json:"custom_id,omitempty"`
	Amount        string    `json:"amount,omitempty"`
	Currency      string    `json:"currency,omitempty"`
	CaptureStatus string    `json:"capture_status,omitempty"`
	StatusReason  string    `json:"status_reason,omitempty"`
	LicenseID     string    `json:"license_id,omitempty"`
	ExpiresAt     time.Time `json:"expires_at,omitempty"`
	BuyerEmail    string    `json:"buyer_email,omitempty"`
	BuyerName     string    `json:"buyer_name,omitempty"`
	Company       string    `json:"company,omitempty"`
	Detail        string    `json:"detail,omitempty"`
}

func (s *Server) paypalAPIEnabled() bool {
	return strings.TrimSpace(s.cfg.PayPalClientID) != "" && strings.TrimSpace(s.cfg.PayPalClientSecret) != ""
}

func (s *Server) hydrateOrders() {
	if s.cfg.OrdersFile == "" {
		return
	}
	f, err := os.Open(s.cfg.OrdersFile)
	if err != nil {
		if !os.IsNotExist(err) {
			log.Printf("[paypal] warning: could not open orders file %s: %v", s.cfg.OrdersFile, err)
		}
		return
	}
	defer f.Close()

	s.orderMu.Lock()
	defer s.orderMu.Unlock()

	scanner := bufio.NewScanner(f)
	scanner.Buffer(make([]byte, 0, 64*1024), 512*1024)
	for scanner.Scan() {
		line := strings.TrimSpace(scanner.Text())
		if line == "" {
			continue
		}
		var rec OrderRecord
		if err := json.Unmarshal([]byte(line), &rec); err != nil {
			continue
		}
		switch rec.Event {
		case "ORDER_CREATED":
			if rec.OrderID != "" {
				s.pendingByOrder[rec.OrderID] = PendingOrderMeta{
					OrderID:       rec.OrderID,
					SKU:           rec.SKU,
					CustomerName:  rec.BuyerName,
					CustomerEmail: rec.BuyerEmail,
					Company:       rec.Company,
					CreatedAt:     rec.Timestamp,
				}
			}
		case "FULFILLED":
			if rec.CaptureID != "" {
				s.fulfilledByCapture[rec.CaptureID] = rec
			}
			if rec.OrderID != "" {
				s.fulfilledByOrder[rec.OrderID] = rec
			}
		}
	}
}

func (s *Server) appendOrderRecord(rec OrderRecord) error {
	b, err := json.Marshal(rec)
	if err != nil {
		return err
	}
	s.fileMu.Lock()
	defer s.fileMu.Unlock()
	if err := os.MkdirAll(filepath.Dir(s.cfg.OrdersFile), 0o700); err != nil {
		return err
	}
	f, err := os.OpenFile(s.cfg.OrdersFile, os.O_CREATE|os.O_APPEND|os.O_WRONLY, 0o600)
	if err != nil {
		return err
	}
	defer f.Close()
	_, err = fmt.Fprintf(f, "%s\n", b)
	return err
}

func isValidPayPalID(id string) bool {
	if len(id) < 8 || len(id) > 64 {
		return false
	}
	for i := 0; i < len(id); i++ {
		c := id[i]
		isAlphaNum := (c >= 'a' && c <= 'z') || (c >= 'A' && c <= 'Z') || (c >= '0' && c <= '9')
		if !isAlphaNum && c != '-' && c != '_' {
			return false
		}
	}
	return true
}

func normalizeAmount2dp(raw string) (string, error) {
	raw = strings.TrimSpace(raw)
	if raw == "" {
		return "", errors.New("empty amount")
	}
	v, err := strconv.ParseFloat(raw, 64)
	if err != nil || v <= 0 {
		return "", fmt.Errorf("invalid amount %q", raw)
	}
	return fmt.Sprintf("%.2f", v), nil
}

func parseCustomID(raw string) (project, skuKey string, ok bool) {
	project, skuKey, ok = strings.Cut(strings.TrimSpace(raw), ":")
	if !ok || project == "" || skuKey == "" {
		return "", "", false
	}
	return strings.ToLower(project), strings.ToLower(skuKey), true
}

func newLicenseID() string {
	var b [6]byte
	if _, err := rand.Read(b[:]); err != nil {
		return fmt.Sprintf("LIC-%d", time.Now().UTC().UnixNano())
	}
	return "LIC-" + strings.ToUpper(hex.EncodeToString(b[:]))
}

type paypalOAuthResponse struct {
	AccessToken string `json:"access_token"`
	ExpiresIn   int64  `json:"expires_in"`
}

func (s *Server) paypalOAuthToken(ctx context.Context) (string, error) {
	if !s.paypalAPIEnabled() {
		return "", errors.New("PayPal API credentials are not configured")
	}

	s.tokenMu.Lock()
	if s.cachedToken != "" && time.Now().UTC().Before(s.tokenExpiresAt) {
		tok := s.cachedToken
		s.tokenMu.Unlock()
		return tok, nil
	}
	s.tokenMu.Unlock()

	endpoint := strings.TrimRight(s.cfg.PayPalAPIBase, "/") + "/v1/oauth2/token"
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, endpoint, strings.NewReader("grant_type=client_credentials"))
	if err != nil {
		return "", err
	}
	req.SetBasicAuth(s.cfg.PayPalClientID, s.cfg.PayPalClientSecret)
	req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	req.Header.Set("Accept", "application/json")

	resp, err := s.httpClient.Do(req)
	if err != nil {
		return "", err
	}
	defer resp.Body.Close()

	body, _ := io.ReadAll(io.LimitReader(resp.Body, 16*1024))
	if resp.StatusCode < 200 || resp.StatusCode >= 300 {
		return "", fmt.Errorf("paypal oauth failed (%d)", resp.StatusCode)
	}
	var parsed paypalOAuthResponse
	if err := json.Unmarshal(body, &parsed); err != nil || parsed.AccessToken == "" {
		return "", errors.New("paypal oauth returned invalid token payload")
	}
	ttl := time.Duration(parsed.ExpiresIn-60) * time.Second
	if ttl < 30*time.Second {
		ttl = 30 * time.Second
	}

	s.tokenMu.Lock()
	s.cachedToken = parsed.AccessToken
	s.tokenExpiresAt = time.Now().UTC().Add(ttl)
	s.tokenMu.Unlock()

	return parsed.AccessToken, nil
}

func (s *Server) paypalDoJSON(ctx context.Context, method, path string, reqPayload any, out any) (int, []byte, error) {
	tok, err := s.paypalOAuthToken(ctx)
	if err != nil {
		return 0, nil, err
	}
	var bodyReader io.Reader
	if reqPayload != nil {
		raw, err := json.Marshal(reqPayload)
		if err != nil {
			return 0, nil, err
		}
		bodyReader = bytes.NewReader(raw)
	}
	url := strings.TrimRight(s.cfg.PayPalAPIBase, "/") + path
	req, err := http.NewRequestWithContext(ctx, method, url, bodyReader)
	if err != nil {
		return 0, nil, err
	}
	req.Header.Set("Authorization", "Bearer "+tok)
	req.Header.Set("Accept", "application/json")
	if reqPayload != nil {
		req.Header.Set("Content-Type", "application/json")
	}

	resp, err := s.httpClient.Do(req)
	if err != nil {
		return 0, nil, err
	}
	defer resp.Body.Close()

	respBody, err := io.ReadAll(io.LimitReader(resp.Body, 256*1024))
	if err != nil {
		return resp.StatusCode, nil, err
	}
	if out != nil && resp.StatusCode >= 200 && resp.StatusCode < 300 && len(respBody) > 0 {
		if err := json.Unmarshal(respBody, out); err != nil {
			return resp.StatusCode, respBody, err
		}
	}
	return resp.StatusCode, respBody, nil
}

type paypalMoney struct {
	CurrencyCode string `json:"currency_code"`
	Value        string `json:"value"`
}

type paypalStatusDetails struct {
	Reason string `json:"reason"`
}

type paypalPayee struct {
	MerchantID   string `json:"merchant_id"`
	EmailAddress string `json:"email_address"`
}

type paypalCaptureDetail struct {
	ID            string               `json:"id"`
	Status        string               `json:"status"`
	StatusDetails *paypalStatusDetails `json:"status_details"`
	Amount        paypalMoney          `json:"amount"`
	FinalCapture  *bool                `json:"final_capture"`
	CustomID      string               `json:"custom_id"`
	Payee         *paypalPayee         `json:"payee"`
}

type paypalCaptureVerificationResult struct {
	Settled bool
	Capture paypalCaptureDetail
	SKU     ProductSKU
	Reason  string
}

var errCaptureNotSettled = errors.New("payment capture is not settled")

// verifyAuthoritativeCapture queries PayPal directly and enforces fail-closed settlement invariants.
func (s *Server) verifyAuthoritativeCapture(ctx context.Context, captureID string, expectedSKU *ProductSKU) (paypalCaptureVerificationResult, error) {
	if !isValidPayPalID(captureID) {
		return paypalCaptureVerificationResult{}, errors.New("invalid capture_id format")
	}
	var capDetail paypalCaptureDetail
	code, _, err := s.paypalDoJSON(ctx, http.MethodGet, "/v2/payments/captures/"+captureID, nil, &capDetail)
	if err != nil {
		return paypalCaptureVerificationResult{}, fmt.Errorf("paypal capture lookup failed: %w", err)
	}
	if code != http.StatusOK {
		return paypalCaptureVerificationResult{}, fmt.Errorf("paypal capture lookup returned HTTP %d", code)
	}

	if capDetail.Status != "COMPLETED" {
		reason := capDetail.Status
		if capDetail.StatusDetails != nil && strings.TrimSpace(capDetail.StatusDetails.Reason) != "" {
			reason = reason + ":" + strings.TrimSpace(capDetail.StatusDetails.Reason)
		}
		return paypalCaptureVerificationResult{
			Settled: false,
			Capture: capDetail,
			Reason:  reason,
		}, errCaptureNotSettled
	}
	if capDetail.StatusDetails != nil && strings.TrimSpace(capDetail.StatusDetails.Reason) != "" {
		return paypalCaptureVerificationResult{
			Settled: false,
			Capture: capDetail,
			Reason:  "status_details:" + strings.TrimSpace(capDetail.StatusDetails.Reason),
		}, errCaptureNotSettled
	}
	if capDetail.FinalCapture != nil && !*capDetail.FinalCapture {
		return paypalCaptureVerificationResult{
			Settled: false,
			Capture: capDetail,
			Reason:  "final_capture=false",
		}, errors.New("capture is not final")
	}

	project, skuKey, ok := parseCustomID(capDetail.CustomID)
	if !ok {
		return paypalCaptureVerificationResult{Capture: capDetail}, errors.New("missing or invalid custom_id (<project>:<sku>)")
	}
	if project != sentinelProjectID {
		return paypalCaptureVerificationResult{Capture: capDetail}, fmt.Errorf("capture belongs to another project: %s", project)
	}
	sku, exists := catalogBySKU[skuKey]
	if !exists {
		return paypalCaptureVerificationResult{Capture: capDetail}, fmt.Errorf("unknown sentinel-ia SKU: %s", skuKey)
	}
	if expectedSKU != nil && expectedSKU.SKU != sku.SKU {
		return paypalCaptureVerificationResult{Capture: capDetail}, fmt.Errorf("SKU mismatch: expected %s, got %s", expectedSKU.SKU, sku.SKU)
	}

	if !strings.EqualFold(capDetail.Amount.CurrencyCode, sku.Currency) {
		return paypalCaptureVerificationResult{Capture: capDetail}, fmt.Errorf("currency mismatch: expected %s, got %s", sku.Currency, capDetail.Amount.CurrencyCode)
	}
	gotAmt, err := normalizeAmount2dp(capDetail.Amount.Value)
	if err != nil || gotAmt != sku.Amount {
		return paypalCaptureVerificationResult{Capture: capDetail}, fmt.Errorf("amount mismatch: expected %s, got %q", sku.Amount, capDetail.Amount.Value)
	}

	if strings.TrimSpace(s.cfg.PayPalMerchantID) != "" && capDetail.Payee != nil && strings.TrimSpace(capDetail.Payee.MerchantID) != "" {
		if capDetail.Payee.MerchantID != s.cfg.PayPalMerchantID {
			return paypalCaptureVerificationResult{Capture: capDetail}, fmt.Errorf("merchant_id mismatch: %s", capDetail.Payee.MerchantID)
		}
	}

	return paypalCaptureVerificationResult{
		Settled: true,
		Capture: capDetail,
		SKU:     sku,
	}, nil
}

func loadLicensePrivateKey(path string) (ed25519.PrivateKey, error) {
	if strings.TrimSpace(path) == "" {
		return nil, errors.New("SENTINEL_LICENSE_PRIVKEY_FILE is not configured")
	}
	raw, err := os.ReadFile(path)
	if err != nil {
		return nil, fmt.Errorf("read license private key: %w", err)
	}
	encoded := strings.TrimSpace(string(raw))
	decoded, err := base64.StdEncoding.DecodeString(encoded)
	if err != nil {
		decoded, err = base64.RawURLEncoding.DecodeString(encoded)
		if err != nil {
			return nil, fmt.Errorf("decode license private key: %w", err)
		}
	}
	if len(decoded) != ed25519.PrivateKeySize {
		return nil, fmt.Errorf("invalid Ed25519 private key length: %d", len(decoded))
	}
	return ed25519.PrivateKey(decoded), nil
}

func (s *Server) sendOwnerAlert(ctx context.Context, idemKey, subject, bodyText string) {
	if len(s.cfg.NotifyTo) == 0 {
		return
	}
	alertHTML := fmt.Sprintf(
		`<div style="font-family:-apple-system,BlinkMacSystemFont,sans-serif;background:#090d14;color:#e2e8f0;padding:24px;border-radius:10px;border:1px solid #334155;">`+
			`<h2 style="color:#f59e0b;margin:0 0 12px;">%s</h2>`+
			`<pre style="background:#111827;border:1px solid #334155;padding:12px;border-radius:6px;white-space:pre-wrap;color:#e2e8f0;">%s</pre>`+
			`</div>`,
		html.EscapeString(subject),
		html.EscapeString(bodyText),
	)
	if err := s.sendResendEmail(ctx, idemKey, resendEmailRequest{
		From:    s.cfg.From,
		To:      s.cfg.NotifyTo,
		ReplyTo: s.cfg.ReplyTo,
		Subject: subject,
		Text:    bodyText,
		HTML:    alertHTML,
	}); err != nil {
		log.Printf("[paypal] owner alert failed (%s): %v", idemKey, err)
	}
}

func (s *Server) fulfillVerifiedCapture(ctx context.Context, orderID string, verified paypalCaptureVerificationResult, buyerName, buyerEmail, company string) (OrderRecord, bool, error) {
	capID := verified.Capture.ID
	sku := verified.SKU

	s.orderMu.Lock()
	if existing, ok := s.fulfilledByCapture[capID]; ok {
		s.orderMu.Unlock()
		return existing, true, nil
	}
	if orderID != "" {
		if existing, ok := s.fulfilledByOrder[orderID]; ok {
			s.orderMu.Unlock()
			return existing, true, nil
		}
	}
	if meta, ok := s.pendingByOrder[orderID]; ok {
		if buyerName == "" {
			buyerName = meta.CustomerName
		}
		if buyerEmail == "" {
			buyerEmail = meta.CustomerEmail
		}
		if company == "" {
			company = meta.Company
		}
	}
	s.orderMu.Unlock()

	buyerName = strings.TrimSpace(buyerName)
	buyerEmail = strings.TrimSpace(buyerEmail)
	company = strings.TrimSpace(company)
	if buyerName == "" {
		switch {
		case company != "":
			buyerName = company
		case buyerEmail != "":
			buyerName = buyerEmail
		case orderID != "":
			buyerName = "PayPal Order " + orderID
		default:
			buyerName = "PayPal Capture " + capID
		}
	}

	now := time.Now().UTC()
	priv, err := loadLicensePrivateKey(s.cfg.LicensePrivKeyFile)
	if err != nil {
		pendingRec := OrderRecord{
			Event:         "PAID_PENDING_MANUAL_KEY",
			Timestamp:     now,
			Project:       sentinelProjectID,
			OrderID:       orderID,
			CaptureID:     capID,
			SKU:           sku.SKU,
			CustomID:      sku.CustomID,
			Amount:        sku.Amount,
			Currency:      sku.Currency,
			CaptureStatus: verified.Capture.Status,
			BuyerEmail:    buyerEmail,
			BuyerName:     buyerName,
			Company:       company,
			Detail:        err.Error(),
		}
		_ = s.appendOrderRecord(pendingRec)
		s.sendOwnerAlert(
			ctx,
			"order-"+capID+"-manual-key",
			"[Sentinel-IA ACCIÓN REQUERIDA] Pago verificado pendiente de licencia manual",
			fmt.Sprintf("Order ID: %s\nCapture ID: %s\nPlan: %s\nImporte: %s %s\nComprador: %s <%s>\nEmpresa: %s\nMotivo: %s\n", orderID, capID, sku.Name, sku.Amount, sku.Currency, buyerName, buyerEmail, company, err.Error()),
		)
		return pendingRec, false, fmt.Errorf("license signing unavailable: %w", err)
	}

	customerLabel := buyerName
	if company != "" && !strings.EqualFold(company, buyerName) {
		customerLabel = buyerName + " (" + company + ")"
	}
	licID := newLicenseID()
	expiresAt := now.AddDate(0, 0, sku.DurationDays)
	token, err := licensing.SignLicense(priv, licensing.LicensePayload{
		LicenseID: licID,
		Customer:  customerLabel,
		Edition:   sku.Edition,
		Features:  sku.Features,
		MaxSeats:  sku.MaxSeats,
		IssuedAt:  now,
		ExpiresAt: expiresAt,
	})
	if err != nil {
		log.Printf("[paypal] sign license failed for capture=%s: %v", capID, err)
		return OrderRecord{}, false, fmt.Errorf("sign license: %w", err)
	}

	rec := OrderRecord{
		Event:         "FULFILLED",
		Timestamp:     now,
		Project:       sentinelProjectID,
		OrderID:       orderID,
		CaptureID:     capID,
		SKU:           sku.SKU,
		CustomID:      sku.CustomID,
		Amount:        sku.Amount,
		Currency:      sku.Currency,
		CaptureStatus: verified.Capture.Status,
		LicenseID:     licID,
		ExpiresAt:     expiresAt,
		BuyerEmail:    buyerEmail,
		BuyerName:     buyerName,
		Company:       company,
	}

	s.orderMu.Lock()
	if existing, ok := s.fulfilledByCapture[capID]; ok {
		s.orderMu.Unlock()
		return existing, true, nil
	}
	if err := s.appendOrderRecord(rec); err != nil {
		s.orderMu.Unlock()
		return OrderRecord{}, false, fmt.Errorf("persist fulfilled order: %w", err)
	}
	s.fulfilledByCapture[capID] = rec
	if orderID != "" {
		s.fulfilledByOrder[orderID] = rec
	}
	s.orderMu.Unlock()

	if buyerEmail != "" {
		installCmd := fmt.Sprintf("mkdir -p ~/.sentinel && printf '%%s\\n' '%s' > ~/.sentinel/license.key && chmod 600 ~/.sentinel/license.key", token)
		buyerText := fmt.Sprintf(
			"Hola %s,\n\nTu pago de %s %s por %s ha sido confirmado y liquidado en PayPal.\n\n"+
				"License ID: %s\nCapture ID: %s\nOrder ID: %s\nSeats: %d\nValida hasta: %s\n\n"+
				"Token de licencia offline Ed25519:\n%s\n\n"+
				"Instalacion en tu equipo:\n%s\n\n"+
				"Documentacion: %s/docs/COMMERCIAL_LICENSE.md\nSoporte: %s\n\n— Equipo Sentinel-IA\n",
			buyerName, sku.Amount, sku.Currency, sku.Name,
			licID, capID, orderID, sku.MaxSeats, expiresAt.Format("2006-01-02"),
			token, installCmd, strings.TrimRight(s.cfg.PublicBaseURL, "/"), s.cfg.ReplyTo,
		)
		buyerHTML := fmt.Sprintf(
			`<div style="font-family:-apple-system,BlinkMacSystemFont,sans-serif;background:#090d14;color:#e2e8f0;padding:24px;border-radius:10px;border:1px solid #1e293b;max-width:640px;">`+
				`<h2 style="color:#10b981;margin:0 0 12px;">Licencia activada — Sentinel-IA</h2>`+
				`<p style="line-height:1.6;">Hola <strong>%s</strong>, tu pago de <strong>%s %s</strong> por <strong>%s</strong> ha sido verificado y liquidado en PayPal.</p>`+
				`<p style="line-height:1.6;font-size:14px;"><strong>License ID:</strong> <code>%s</code><br/><strong>Capture ID:</strong> <code>%s</code><br/><strong>Seats:</strong> %d<br/><strong>Válida hasta:</strong> %s</p>`+
				`<p style="margin:16px 0 6px;font-size:13px;color:#94a3b8;">Token de licencia offline Ed25519:</p>`+
				`<pre style="background:#06090f;border:1px solid #334155;padding:12px;border-radius:6px;white-space:pre-wrap;word-break:break-all;color:#22d3ee;font-size:12px;">%s</pre>`+
				`<p style="margin:16px 0 6px;font-size:13px;color:#94a3b8;">Instalación rápida:</p>`+
				`<pre style="background:#06090f;border:1px solid #334155;padding:12px;border-radius:6px;white-space:pre-wrap;word-break:break-all;color:#10b981;font-size:12px;">%s</pre>`+
				`<p style="margin-top:18px;font-size:12px;color:#94a3b8;">¿Necesitas soporte o ayuda con la instalación? Responde a este correo.</p>`+
				`</div>`,
			html.EscapeString(buyerName),
			html.EscapeString(sku.Amount),
			html.EscapeString(sku.Currency),
			html.EscapeString(sku.Name),
			html.EscapeString(licID),
			html.EscapeString(capID),
			sku.MaxSeats,
			html.EscapeString(expiresAt.Format("2006-01-02")),
			html.EscapeString(token),
			html.EscapeString(installCmd),
		)
		if err := s.sendResendEmail(ctx, "order-"+capID+"-buyer", resendEmailRequest{
			From:    s.cfg.From,
			To:      []string{buyerEmail},
			ReplyTo: s.cfg.ReplyTo,
			Subject: fmt.Sprintf("Tu licencia %s — Sentinel-IA (%s)", sku.Name, licID),
			Text:    buyerText,
			HTML:    buyerHTML,
		}); err != nil {
			log.Printf("[paypal] buyer license email failed for %s: %v", capID, err)
		}
	}

	s.sendOwnerAlert(
		ctx,
		"order-"+capID+"-owner",
		fmt.Sprintf("[Sentinel-IA Venta %s %s] %s — %s", sku.Amount, sku.Currency, sku.SKU, buyerName),
		fmt.Sprintf("Proyecto: %s\nPlan: %s\nImporte liquidado: %s %s (COMPLETED)\nOrder ID: %s\nCapture ID: %s\nLicense ID: %s\nSeats: %d\nExpira: %s\nComprador: %s <%s>\nEmpresa: %s\n",
			sentinelProjectID, sku.Name, sku.Amount, sku.Currency, orderID, capID, licID, sku.MaxSeats, expiresAt.Format("2006-01-02"), buyerName, buyerEmail, company),
	)

	return rec, false, nil
}

func (s *Server) handlePayPalConfig(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodGet && r.Method != http.MethodHead {
		writeJSON(w, http.StatusMethodNotAllowed, map[string]string{"error": "method not allowed"})
		return
	}
	links := map[string]string{}
	if strings.TrimSpace(s.cfg.PayPalPaymentLinkSolo) != "" {
		links["enterprise-solo"] = strings.TrimSpace(s.cfg.PayPalPaymentLinkSolo)
	}
	if strings.TrimSpace(s.cfg.PayPalPaymentLinkTeam) != "" {
		links["enterprise-team"] = strings.TrimSpace(s.cfg.PayPalPaymentLinkTeam)
	}
	if strings.TrimSpace(s.cfg.PayPalPaymentLinkAudit199) != "" {
		links["deep-audit-199"] = strings.TrimSpace(s.cfg.PayPalPaymentLinkAudit199)
	}
	writeJSON(w, http.StatusOK, map[string]any{
		"api_enabled":   s.paypalAPIEnabled(),
		"mode":          s.cfg.PayPalMode,
		"currency":      "EUR",
		"payment_links": links,
		"catalog":       catalogList,
	})
}

type createOrderRequest struct {
	SKU           string `json:"sku"`
	CustomerName  string `json:"customer_name"`
	CustomerEmail string `json:"customer_email"`
	Company       string `json:"company"`
	AcceptedTerms bool   `json:"accepted_terms"`
}

type paypalCreateOrderPayload struct {
	Intent             string              `json:"intent"`
	PurchaseUnits      []paypalPU          `json:"purchase_units"`
	ApplicationContext paypalAppContextReq `json:"application_context"`
}

type paypalPU struct {
	ReferenceID string      `json:"reference_id"`
	CustomID    string      `json:"custom_id"`
	Description string      `json:"description"`
	Amount      paypalMoney `json:"amount"`
}

type paypalAppContextReq struct {
	BrandName          string `json:"brand_name"`
	Locale             string `json:"locale"`
	LandingPage        string `json:"landing_page"`
	ShippingPreference string `json:"shipping_preference"`
	UserAction         string `json:"user_action"`
	ReturnURL          string `json:"return_url"`
	CancelURL          string `json:"cancel_url"`
}

type paypalOrderResponse struct {
	ID     string `json:"id"`
	Status string `json:"status"`
	Links  []struct {
		Href string `json:"href"`
		Rel  string `json:"rel"`
	} `json:"links"`
	Payer struct {
		EmailAddress string `json:"email_address"`
		Name         struct {
			GivenName string `json:"given_name"`
			Surname   string `json:"surname"`
		} `json:"name"`
	} `json:"payer"`
	PurchaseUnits []struct {
		ReferenceID string `json:"reference_id"`
		CustomID    string `json:"custom_id"`
		Payments    struct {
			Captures []paypalCaptureDetail `json:"captures"`
		} `json:"payments"`
	} `json:"purchase_units"`
}

func (s *Server) handlePayPalCreateOrder(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodPost {
		writeJSON(w, http.StatusMethodNotAllowed, map[string]string{"error": "method not allowed"})
		return
	}
	if !s.paypalAPIEnabled() {
		writeJSON(w, http.StatusServiceUnavailable, map[string]string{"error": "PayPal Orders API aún no está configurada en este servidor"})
		return
	}
	if !s.limiter.allow("paypal:"+extractClientIP(r), time.Now().UTC()) {
		writeJSON(w, http.StatusTooManyRequests, map[string]string{"error": "demasiadas solicitudes; inténtalo más tarde"})
		return
	}

	r.Body = http.MaxBytesReader(w, r.Body, maxBodyBytes)
	var req createOrderRequest
	if err := json.NewDecoder(r.Body).Decode(&req); err != nil {
		writeJSON(w, http.StatusBadRequest, map[string]string{"error": "JSON inválido"})
		return
	}

	req.SKU = strings.ToLower(strings.TrimSpace(req.SKU))
	req.CustomerName = strings.TrimSpace(req.CustomerName)
	req.CustomerEmail = strings.TrimSpace(req.CustomerEmail)
	req.Company = strings.TrimSpace(req.Company)

	sku, ok := catalogBySKU[req.SKU]
	if !ok {
		writeJSON(w, http.StatusBadRequest, map[string]string{"error": "edición / SKU inválido"})
		return
	}
	if !req.AcceptedTerms {
		writeJSON(w, http.StatusBadRequest, map[string]string{"error": "debes aceptar los Términos y la Política de Reembolsos"})
		return
	}
	if req.CustomerName == "" || len(req.CustomerName) > 120 || hasHeaderInjection(req.CustomerName) {
		writeJSON(w, http.StatusBadRequest, map[string]string{"error": "nombre inválido"})
		return
	}
	if req.CustomerEmail == "" || len(req.CustomerEmail) > 180 || hasHeaderInjection(req.CustomerEmail) {
		writeJSON(w, http.StatusBadRequest, map[string]string{"error": "email inválido"})
		return
	}
	addr, err := mail.ParseAddress(req.CustomerEmail)
	if err != nil || addr.Address != req.CustomerEmail {
		writeJSON(w, http.StatusBadRequest, map[string]string{"error": "formato de email inválido"})
		return
	}
	if len(req.Company) > 160 || hasHeaderInjection(req.Company) {
		writeJSON(w, http.StatusBadRequest, map[string]string{"error": "empresa inválida"})
		return
	}

	baseURL := strings.TrimRight(s.cfg.PublicBaseURL, "/")
	payload := paypalCreateOrderPayload{
		Intent: "CAPTURE",
		PurchaseUnits: []paypalPU{
			{
				ReferenceID: sku.SKU,
				CustomID:    sku.CustomID,
				Description: sku.Name,
				Amount: paypalMoney{
					CurrencyCode: sku.Currency,
					Value:        sku.Amount,
				},
			},
		},
		ApplicationContext: paypalAppContextReq{
			BrandName:          "Sentinel-IA",
			Locale:             "es-ES",
			LandingPage:        "LOGIN",
			ShippingPreference: "NO_SHIPPING",
			UserAction:         "PAY_NOW",
			ReturnURL:          baseURL + "/gracias.html?sku=" + sku.SKU,
			CancelURL:          baseURL + "/#ediciones",
		},
	}

	ctx, cancel := context.WithTimeout(r.Context(), 20*time.Second)
	defer cancel()

	var order paypalOrderResponse
	code, _, err := s.paypalDoJSON(ctx, http.MethodPost, "/v2/checkout/orders", payload, &order)
	if err != nil || code < 200 || code >= 300 || order.ID == "" {
		log.Printf("[paypal] create-order failed (http=%d): %v", code, err)
		writeJSON(w, http.StatusBadGateway, map[string]string{"error": "no se pudo crear la orden en PayPal"})
		return
	}

	approveURL := ""
	for _, lnk := range order.Links {
		if lnk.Rel == "approve" || lnk.Rel == "payer-action" {
			approveURL = lnk.Href
			break
		}
	}
	if approveURL == "" {
		writeJSON(w, http.StatusBadGateway, map[string]string{"error": "PayPal no devolvió URL de aprobación"})
		return
	}

	now := time.Now().UTC()
	s.orderMu.Lock()
	s.pendingByOrder[order.ID] = PendingOrderMeta{
		OrderID:       order.ID,
		SKU:           sku.SKU,
		CustomerName:  req.CustomerName,
		CustomerEmail: req.CustomerEmail,
		Company:       req.Company,
		CreatedAt:     now,
	}
	s.orderMu.Unlock()

	if err := s.appendOrderRecord(OrderRecord{
		Event:      "ORDER_CREATED",
		Timestamp:  now,
		Project:    sentinelProjectID,
		OrderID:    order.ID,
		SKU:        sku.SKU,
		CustomID:   sku.CustomID,
		Amount:     sku.Amount,
		Currency:   sku.Currency,
		BuyerEmail: req.CustomerEmail,
		BuyerName:  req.CustomerName,
		Company:    req.Company,
	}); err != nil {
		log.Printf("[paypal] failed to persist ORDER_CREATED for %s: %v", order.ID, err)
	}

	writeJSON(w, http.StatusOK, map[string]any{
		"ok":          true,
		"order_id":    order.ID,
		"approve_url": approveURL,
	})
}

type captureOrderRequest struct {
	OrderID string `json:"order_id"`
}

func (s *Server) handlePayPalCapture(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodPost {
		writeJSON(w, http.StatusMethodNotAllowed, map[string]string{"error": "method not allowed"})
		return
	}
	if !s.paypalAPIEnabled() {
		writeJSON(w, http.StatusServiceUnavailable, map[string]string{"error": "PayPal Orders API no configurada"})
		return
	}
	if !s.limiter.allow("capture:"+extractClientIP(r), time.Now().UTC()) {
		writeJSON(w, http.StatusTooManyRequests, map[string]string{"error": "demasiadas solicitudes; inténtalo más tarde"})
		return
	}

	r.Body = http.MaxBytesReader(w, r.Body, maxBodyBytes)
	var req captureOrderRequest
	if err := json.NewDecoder(r.Body).Decode(&req); err != nil {
		writeJSON(w, http.StatusBadRequest, map[string]string{"error": "JSON inválido"})
		return
	}
	orderID := strings.TrimSpace(req.OrderID)
	if !isValidPayPalID(orderID) {
		writeJSON(w, http.StatusBadRequest, map[string]string{"error": "order_id inválido"})
		return
	}

	s.orderMu.Lock()
	if existing, ok := s.fulfilledByOrder[orderID]; ok {
		s.orderMu.Unlock()
		skuName := existing.SKU
		if sku, found := catalogBySKU[existing.SKU]; found {
			skuName = sku.Name
		}
		writeJSON(w, http.StatusOK, map[string]any{
			"ok":          true,
			"status":      "FULFILLED",
			"order_id":    existing.OrderID,
			"capture_id":  existing.CaptureID,
			"license_id":  existing.LicenseID,
			"plan":        skuName,
			"buyer_email": existing.BuyerEmail,
			"idempotent":  true,
		})
		return
	}
	meta := s.pendingByOrder[orderID]
	s.orderMu.Unlock()

	ctx, cancel := context.WithTimeout(r.Context(), 25*time.Second)
	defer cancel()

	var order paypalOrderResponse
	code, _, err := s.paypalDoJSON(ctx, http.MethodPost, "/v2/checkout/orders/"+orderID+"/capture", map[string]any{}, &order)
	if err != nil || code < 200 || code >= 300 {
		log.Printf("[paypal] capture order %s failed (http=%d): %v", orderID, code, err)
		writeJSON(w, http.StatusBadGateway, map[string]string{"error": "no se pudo confirmar el cobro en PayPal"})
		return
	}

	if len(order.PurchaseUnits) == 0 || len(order.PurchaseUnits[0].Payments.Captures) == 0 {
		writeJSON(w, http.StatusAccepted, map[string]any{
			"ok":      false,
			"status":  "PENDING",
			"message": "PayPal aún no ha emitido una captura liquidada. No se enviará la licencia hasta confirmar el ingreso real.",
		})
		return
	}

	capSummary := order.PurchaseUnits[0].Payments.Captures[0]
	var expectedSKU *ProductSKU
	if meta.SKU != "" {
		if sku, ok := catalogBySKU[meta.SKU]; ok {
			expectedSKU = &sku
		}
	}

	verified, err := s.verifyAuthoritativeCapture(ctx, capSummary.ID, expectedSKU)
	if errors.Is(err, errCaptureNotSettled) {
		_ = s.appendOrderRecord(OrderRecord{
			Event:         "PAYMENT_NOT_SETTLED",
			Timestamp:     time.Now().UTC(),
			Project:       sentinelProjectID,
			OrderID:       orderID,
			CaptureID:     capSummary.ID,
			SKU:           meta.SKU,
			CaptureStatus: verified.Capture.Status,
			StatusReason:  verified.Reason,
			BuyerEmail:    meta.CustomerEmail,
			BuyerName:     meta.CustomerName,
			Company:       meta.Company,
		})
		s.sendOwnerAlert(
			ctx,
			"not-settled-"+capSummary.ID,
			fmt.Sprintf("[Sentinel-IA Pago NO liquidado] %s (%s)", capSummary.ID, verified.Reason),
			fmt.Sprintf("Order ID: %s\nCapture ID: %s\nEstado: %s\nComprador: %s <%s>\nAcción: Licencia NO emitida (fail-closed) hasta que PayPal marque COMPLETED sin retenciones.\n", orderID, capSummary.ID, verified.Reason, meta.CustomerName, meta.CustomerEmail),
		)
		writeJSON(w, http.StatusAccepted, map[string]any{
			"ok":         false,
			"status":     "PENDING",
			"order_id":   orderID,
			"capture_id": capSummary.ID,
			"message":    "Tu pago está pendiente de liquidación en PayPal. Por seguridad, la licencia Ed25519 se enviará automáticamente en cuanto los fondos figuren como COMPLETED.",
		})
		return
	}
	if err != nil {
		log.Printf("[paypal] authoritative verification failed for order=%s capture=%s: %v", orderID, capSummary.ID, err)
		_ = s.appendOrderRecord(OrderRecord{
			Event:         "VERIFICATION_REJECTED",
			Timestamp:     time.Now().UTC(),
			Project:       sentinelProjectID,
			OrderID:       orderID,
			CaptureID:     capSummary.ID,
			SKU:           meta.SKU,
			CaptureStatus: verified.Capture.Status,
			Detail:        err.Error(),
		})
		s.sendOwnerAlert(
			ctx,
			"verify-reject-"+capSummary.ID,
			fmt.Sprintf("[Sentinel-IA ALERTA Verificación rechazada] %s", capSummary.ID),
			fmt.Sprintf("Order ID: %s\nCapture ID: %s\nError: %s\nAcción: Licencia NO emitida (fail-closed).\n", orderID, capSummary.ID, err.Error()),
		)
		writeJSON(w, http.StatusConflict, map[string]string{"error": "la verificación de fondos no coincidió con el pedido; licencia retenida para revisión manual"})
		return
	}

	buyerName := strings.TrimSpace(order.Payer.Name.GivenName + " " + order.Payer.Name.Surname)
	buyerEmail := strings.TrimSpace(order.Payer.EmailAddress)
	rec, idempotent, err := s.fulfillVerifiedCapture(ctx, orderID, verified, buyerName, buyerEmail, meta.Company)
	if err != nil {
		writeJSON(w, http.StatusAccepted, map[string]any{
			"ok":         false,
			"status":     "PAID_PENDING_MANUAL_KEY",
			"order_id":   orderID,
			"capture_id": verified.Capture.ID,
			"message":    "Pago liquidado verificado en PayPal. Nuestro equipo te enviará la licencia Ed25519 manualmente en breve.",
		})
		return
	}

	writeJSON(w, http.StatusOK, map[string]any{
		"ok":          true,
		"status":      "FULFILLED",
		"order_id":    rec.OrderID,
		"capture_id":  rec.CaptureID,
		"license_id":  rec.LicenseID,
		"plan":        verified.SKU.Name,
		"buyer_email": rec.BuyerEmail,
		"idempotent":  idempotent,
	})
}

type paypalVerifyWebhookReq struct {
	TransmissionID   string          `json:"transmission_id"`
	TransmissionTime string          `json:"transmission_time"`
	CertURL          string          `json:"cert_url"`
	AuthAlgo         string          `json:"auth_algo"`
	TransmissionSig  string          `json:"transmission_sig"`
	WebhookID        string          `json:"webhook_id"`
	WebhookEvent     json.RawMessage `json:"webhook_event"`
}

type paypalVerifyWebhookResp struct {
	VerificationStatus string `json:"verification_status"`
}

type paypalWebhookEvent struct {
	ID        string `json:"id"`
	EventType string `json:"event_type"`
	Resource  struct {
		ID                string      `json:"id"`
		DisputeID         string      `json:"dispute_id"`
		Status            string      `json:"status"`
		CustomID          string      `json:"custom_id"`
		Amount            paypalMoney `json:"amount"`
		SupplementaryData struct {
			RelatedIDs struct {
				OrderID string `json:"order_id"`
			} `json:"related_ids"`
		} `json:"supplementary_data"`
	} `json:"resource"`
}

func (s *Server) handlePayPalWebhook(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodPost {
		writeJSON(w, http.StatusMethodNotAllowed, map[string]string{"error": "method not allowed"})
		return
	}
	if !s.paypalAPIEnabled() || strings.TrimSpace(s.cfg.PayPalWebhookID) == "" {
		writeJSON(w, http.StatusServiceUnavailable, map[string]string{"error": "PayPal webhook no configurado"})
		return
	}

	txID := strings.TrimSpace(r.Header.Get("PAYPAL-TRANSMISSION-ID"))
	txTime := strings.TrimSpace(r.Header.Get("PAYPAL-TRANSMISSION-TIME"))
	certURL := strings.TrimSpace(r.Header.Get("PAYPAL-CERT-URL"))
	authAlgo := strings.TrimSpace(r.Header.Get("PAYPAL-AUTH-ALGO"))
	txSig := strings.TrimSpace(r.Header.Get("PAYPAL-TRANSMISSION-SIG"))
	if txID == "" || txTime == "" || certURL == "" || authAlgo == "" || txSig == "" {
		writeJSON(w, http.StatusUnauthorized, map[string]string{"error": "missing PayPal signature headers"})
		return
	}

	r.Body = http.MaxBytesReader(w, r.Body, maxWebhookBodyBytes)
	rawBody, err := io.ReadAll(r.Body)
	if err != nil || len(rawBody) == 0 || !json.Valid(rawBody) {
		writeJSON(w, http.StatusBadRequest, map[string]string{"error": "invalid webhook JSON"})
		return
	}

	ctx, cancel := context.WithTimeout(r.Context(), 25*time.Second)
	defer cancel()

	var verifyResp paypalVerifyWebhookResp
	code, _, err := s.paypalDoJSON(ctx, http.MethodPost, "/v1/notifications/verify-webhook-signature", paypalVerifyWebhookReq{
		TransmissionID:   txID,
		TransmissionTime: txTime,
		CertURL:          certURL,
		AuthAlgo:         authAlgo,
		TransmissionSig:  txSig,
		WebhookID:        s.cfg.PayPalWebhookID,
		WebhookEvent:     json.RawMessage(rawBody),
	}, &verifyResp)
	if err != nil || code < 200 || code >= 300 || verifyResp.VerificationStatus != "SUCCESS" {
		log.Printf("[paypal] webhook signature verification rejected (http=%d status=%q err=%v)", code, verifyResp.VerificationStatus, err)
		writeJSON(w, http.StatusUnauthorized, map[string]string{"error": "invalid PayPal webhook signature"})
		return
	}

	var evt paypalWebhookEvent
	if err := json.Unmarshal(rawBody, &evt); err != nil {
		writeJSON(w, http.StatusBadRequest, map[string]string{"error": "failed to parse webhook event"})
		return
	}

	now := time.Now().UTC()
	switch evt.EventType {
	case "PAYMENT.CAPTURE.COMPLETED":
		capID := strings.TrimSpace(evt.Resource.ID)
		orderID := strings.TrimSpace(evt.Resource.SupplementaryData.RelatedIDs.OrderID)
		project, _, hasPrefix := parseCustomID(evt.Resource.CustomID)
		if !hasPrefix || project != sentinelProjectID {
			if project == "" {
				project = "untagged"
			}
			_ = s.appendOrderRecord(OrderRecord{
				Event:         "ROUTED_OTHER_PROJECT",
				Timestamp:     now,
				Project:       project,
				OrderID:       orderID,
				CaptureID:     capID,
				CustomID:      evt.Resource.CustomID,
				Amount:        evt.Resource.Amount.Value,
				Currency:      evt.Resource.Amount.CurrencyCode,
				CaptureStatus: evt.Resource.Status,
			})
			s.sendOwnerAlert(
				ctx,
				"route-other-"+capID,
				fmt.Sprintf("[PayPal Multi-Proyecto] Pago para '%s' (%s %s)", project, evt.Resource.Amount.Value, evt.Resource.Amount.CurrencyCode),
				fmt.Sprintf("Proyecto detectado: %s\ncustom_id: %s\nCapture ID: %s\nOrder ID: %s\nImporte: %s %s\nAcción: No se emitió licencia de Sentinel-IA (enrutado a revisión/otro proyecto).\n",
					project, evt.Resource.CustomID, capID, orderID, evt.Resource.Amount.Value, evt.Resource.Amount.CurrencyCode),
			)
			writeJSON(w, http.StatusOK, map[string]any{"ok": true, "routed": project})
			return
		}

		verified, err := s.verifyAuthoritativeCapture(ctx, capID, nil)
		if errors.Is(err, errCaptureNotSettled) {
			_ = s.appendOrderRecord(OrderRecord{
				Event:         "PAYMENT_NOT_SETTLED",
				Timestamp:     now,
				Project:       sentinelProjectID,
				OrderID:       orderID,
				CaptureID:     capID,
				CustomID:      evt.Resource.CustomID,
				CaptureStatus: verified.Capture.Status,
				StatusReason:  verified.Reason,
			})
			s.sendOwnerAlert(ctx, "wh-not-settled-"+capID, "[Sentinel-IA Webhook] Captura NO liquidada: "+capID, "Estado: "+verified.Reason+"\nLicencia retenida (fail-closed).")
			writeJSON(w, http.StatusOK, map[string]any{"ok": true, "status": "PENDING"})
			return
		}
		if err != nil {
			_ = s.appendOrderRecord(OrderRecord{
				Event:     "VERIFICATION_REJECTED",
				Timestamp: now,
				Project:   sentinelProjectID,
				OrderID:   orderID,
				CaptureID: capID,
				CustomID:  evt.Resource.CustomID,
				Detail:    err.Error(),
			})
			s.sendOwnerAlert(ctx, "wh-verify-reject-"+capID, "[Sentinel-IA Webhook ALERTA] Verificación rechazada: "+capID, "Error: "+err.Error()+"\nLicencia retenida (fail-closed).")
			writeJSON(w, http.StatusOK, map[string]any{"ok": true, "status": "REJECTED"})
			return
		}

		rec, idempotent, err := s.fulfillVerifiedCapture(ctx, orderID, verified, "", "", "")
		if err != nil {
			writeJSON(w, http.StatusOK, map[string]any{"ok": true, "status": "PAID_PENDING_MANUAL_KEY"})
			return
		}
		writeJSON(w, http.StatusOK, map[string]any{
			"ok":         true,
			"status":     "FULFILLED",
			"license_id": rec.LicenseID,
			"idempotent": idempotent,
		})

	case "PAYMENT.CAPTURE.PENDING", "PAYMENT.CAPTURE.DENIED":
		capID := strings.TrimSpace(evt.Resource.ID)
		_ = s.appendOrderRecord(OrderRecord{
			Event:         "PAYMENT_NOT_SETTLED",
			Timestamp:     now,
			Project:       sentinelProjectID,
			CaptureID:     capID,
			CustomID:      evt.Resource.CustomID,
			Amount:        evt.Resource.Amount.Value,
			Currency:      evt.Resource.Amount.CurrencyCode,
			CaptureStatus: evt.EventType,
		})
		s.sendOwnerAlert(ctx, "wh-evt-"+evt.ID, fmt.Sprintf("[PayPal %s] %s", evt.EventType, capID), fmt.Sprintf("Event ID: %s\ncustom_id: %s\nCapture ID: %s\nImporte: %s %s\nAcción: Ninguna licencia emitida.\n", evt.ID, evt.Resource.CustomID, capID, evt.Resource.Amount.Value, evt.Resource.Amount.CurrencyCode))
		writeJSON(w, http.StatusOK, map[string]any{"ok": true, "event": evt.EventType})

	case "PAYMENT.CAPTURE.REFUNDED", "PAYMENT.CAPTURE.REVERSED", "CUSTOMER.DISPUTE.CREATED":
		refID := strings.TrimSpace(evt.Resource.ID)
		if refID == "" {
			refID = strings.TrimSpace(evt.Resource.DisputeID)
		}
		_ = s.appendOrderRecord(OrderRecord{
			Event:         "PAYMENT_ALERT",
			Timestamp:     now,
			Project:       sentinelProjectID,
			CaptureID:     refID,
			CustomID:      evt.Resource.CustomID,
			Amount:        evt.Resource.Amount.Value,
			Currency:      evt.Resource.Amount.CurrencyCode,
			CaptureStatus: evt.EventType,
		})
		s.sendOwnerAlert(ctx, "wh-alert-"+evt.ID, fmt.Sprintf("[PayPal ALERTA PRIORITARIA %s] %s", evt.EventType, refID), fmt.Sprintf("Event ID: %s\nReferencia: %s\ncustom_id: %s\nImporte: %s %s\nRevisa inmediatamente en el panel de PayPal.\n", evt.ID, refID, evt.Resource.CustomID, evt.Resource.Amount.Value, evt.Resource.Amount.CurrencyCode))
		writeJSON(w, http.StatusOK, map[string]any{"ok": true, "event": evt.EventType})

	default:
		writeJSON(w, http.StatusOK, map[string]any{"ok": true, "ignored": evt.EventType})
	}
}
