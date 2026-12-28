package main

import (
	"bytes"
	"context"
	"crypto/rand"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"html"
	"io"
	"log"
	"net"
	"net/http"
	"net/mail"
	"net/url"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"time"
)

const (
	defaultListenAddr = "127.0.0.1:8787"
	defaultLeadsFile  = "/var/lib/sentinel-leads/leads.jsonl"
	defaultFrom       = "Sentinel-IA <sentinel@nexusaiholding.com>"
	defaultResendURL  = "https://api.resend.com/emails"
	maxBodyBytes      = 16 * 1024
	rateLimitMax      = 5
	rateLimitWindow   = time.Hour
)

type Config struct {
	ListenAddr            string
	ResendAPIKey          string
	ResendURL             string
	From                  string
	NotifyTo              []string
	ReplyTo               string
	LeadsFile             string
	OrdersFile            string
	PublicBaseURL         string
	PayPalMode            string
	PayPalAPIBase         string
	PayPalClientID        string
	PayPalClientSecret    string
	PayPalWebhookID       string
	PayPalMerchantID      string
	PayPalPaymentLinkSolo     string
	PayPalPaymentLinkTeam     string
	PayPalPaymentLinkAudit199 string
	LicensePrivKeyFile        string
	MailTriageFile         string
	HostingerMailAPIBase   string
	HostingerMailToken     string
	HostingerMailboxID     string
	HostingerWebhookSecret string
	HermesBin              string
	ExtraProjects          []string
	OpenRouterAPIKey       string
	OpenRouterBaseURL      string
	OpenRouterModel        string
}

type LeadRequest struct {
	Name        string `json:"name"`
	Email       string `json:"email"`
	Company     string `json:"company"`
	Plan        string `json:"plan"`
	RepoURL     string `json:"repo_url,omitempty"`
	Message     string `json:"message"`
	Website     string `json:"website"` // Honeypot (must be empty)
	SubmittedAt string `json:"submitted_at"`
}

type LeadRecord struct {
	ID         string    `json:"id"`
	ReceivedAt time.Time `json:"received_at"`
	ClientIP   string    `json:"client_ip"`
	Name       string    `json:"name"`
	Email      string    `json:"email"`
	Company    string    `json:"company"`
	Plan       string    `json:"plan"`
	RepoURL    string    `json:"repo_url,omitempty"`
	Message    string    `json:"message"`
}

type rateBucket struct {
	mu      sync.Mutex
	entries map[string][]time.Time
}

func newRateBucket() *rateBucket {
	return &rateBucket{entries: make(map[string][]time.Time)}
}

func (rb *rateBucket) allow(ip string, now time.Time) bool {
	rb.mu.Lock()
	defer rb.mu.Unlock()
	cutoff := now.Add(-rateLimitWindow)
	prev := rb.entries[ip]
	kept := prev[:0]
	for _, ts := range prev {
		if ts.After(cutoff) {
			kept = append(kept, ts)
		}
	}
	if len(kept) >= rateLimitMax {
		rb.entries[ip] = kept
		return false
	}
	rb.entries[ip] = append(kept, now)
	return true
}

type Server struct {
	cfg                Config
	httpClient         *http.Client
	limiter            *rateBucket
	fileMu             sync.Mutex
	orderMu            sync.Mutex
	tokenMu            sync.Mutex
	cachedToken        string
	tokenExpiresAt     time.Time
	fulfilledByCapture map[string]OrderRecord
	fulfilledByOrder   map[string]OrderRecord
	pendingByOrder     map[string]PendingOrderMeta
	bgWG               sync.WaitGroup
	hermesEscalator    func(ctx context.Context, brief MailEscalationBrief) (string, error)
}

func (s *Server) WaitBackground() {
	s.bgWG.Wait()
}

func NewServer(cfg Config, httpClient *http.Client) *Server {
	if cfg.ResendURL == "" {
		cfg.ResendURL = defaultResendURL
	}
	if cfg.From == "" {
		cfg.From = defaultFrom
	}
	if cfg.LeadsFile == "" {
		cfg.LeadsFile = defaultLeadsFile
	}
	if cfg.OrdersFile == "" {
		cfg.OrdersFile = defaultOrdersFile
	}
	if cfg.PublicBaseURL == "" {
		cfg.PublicBaseURL = defaultPublicBaseURL
	}
	if cfg.MailTriageFile == "" {
		cfg.MailTriageFile = defaultMailTriageFile
	}
	if cfg.HostingerMailAPIBase == "" {
		cfg.HostingerMailAPIBase = defaultHostingerMailAPIBase
	}
	if cfg.HermesBin == "" {
		cfg.HermesBin = defaultHermesBin
	}
	if cfg.OpenRouterBaseURL == "" {
		cfg.OpenRouterBaseURL = defaultOpenRouterBaseURL
	}
	if cfg.OpenRouterModel == "" {
		cfg.OpenRouterModel = defaultOpenRouterModel
	}
	cfg.PayPalMode = strings.ToLower(strings.TrimSpace(cfg.PayPalMode))
	if cfg.PayPalMode != "live" {
		cfg.PayPalMode = defaultPayPalMode
	}
	if cfg.PayPalAPIBase == "" {
		if cfg.PayPalMode == "live" {
			cfg.PayPalAPIBase = livePayPalAPIBase
		} else {
			cfg.PayPalAPIBase = sandboxPayPalAPIBase
		}
	}
	if httpClient == nil {
		httpClient = &http.Client{Timeout: 15 * time.Second}
	}
	s := &Server{
		cfg:                cfg,
		httpClient:         httpClient,
		limiter:            newRateBucket(),
		fulfilledByCapture: make(map[string]OrderRecord),
		fulfilledByOrder:   make(map[string]OrderRecord),
		pendingByOrder:     make(map[string]PendingOrderMeta),
	}
	s.hydrateOrders()
	return s
}

func (s *Server) Handler() http.Handler {
	mux := http.NewServeMux()
	mux.HandleFunc("/api/health", s.handleHealth)
	mux.HandleFunc("/api/lead", s.handleLead)
	mux.HandleFunc("/api/paypal/config", s.handlePayPalConfig)
	mux.HandleFunc("/api/paypal/create-order", s.handlePayPalCreateOrder)
	mux.HandleFunc("/api/paypal/capture", s.handlePayPalCapture)
	mux.HandleFunc("/api/paypal/webhook", s.handlePayPalWebhook)
	mux.HandleFunc("/api/mail/webhook", s.handleMailWebhook)
	return mux
}

func writeJSON(w http.ResponseWriter, status int, payload any) {
	w.Header().Set("Content-Type", "application/json; charset=utf-8")
	w.WriteHeader(status)
	_ = json.NewEncoder(w).Encode(payload)
}

func (s *Server) handleHealth(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodGet && r.Method != http.MethodHead {
		writeJSON(w, http.StatusMethodNotAllowed, map[string]string{"error": "method not allowed"})
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{
		"status":             "ok",
		"service":            "sentinel-lead-server",
		"paypal_api_enabled": s.paypalAPIEnabled(),
		"paypal_mode":        s.cfg.PayPalMode,
	})
}

func extractClientIP(r *http.Request) string {
	if xff := strings.TrimSpace(r.Header.Get("X-Forwarded-For")); xff != "" {
		parts := strings.Split(xff, ",")
		if ip := strings.TrimSpace(parts[0]); ip != "" {
			return ip
		}
	}
	if host, _, err := net.SplitHostPort(r.RemoteAddr); err == nil && host != "" {
		return host
	}
	return r.RemoteAddr
}

func newLeadID() string {
	var b [6]byte
	if _, err := rand.Read(b[:]); err != nil {
		return fmt.Sprintf("lead-%d", time.Now().UTC().UnixNano())
	}
	return "lead-" + hex.EncodeToString(b[:])
}

func hasHeaderInjection(s string) bool {
	return strings.ContainsAny(s, "\r\n")
}

func validateLead(req LeadRequest) (LeadRequest, error) {
	req.Name = strings.TrimSpace(req.Name)
	req.Email = strings.TrimSpace(req.Email)
	req.Company = strings.TrimSpace(req.Company)
	req.Plan = strings.TrimSpace(req.Plan)
	req.RepoURL = strings.TrimSpace(req.RepoURL)
	req.Message = strings.TrimSpace(req.Message)

	if req.Email == "" || len(req.Email) > 180 || hasHeaderInjection(req.Email) {
		return req, errors.New("email inválido")
	}
	addr, err := mail.ParseAddress(req.Email)
	if err != nil || addr.Address != req.Email {
		return req, errors.New("formato de email inválido")
	}
	if req.RepoURL != "" {
		if len(req.RepoURL) > 300 || hasHeaderInjection(req.RepoURL) {
			return req, errors.New("URL de repositorio inválida")
		}
		parsedURL, perr := url.Parse(req.RepoURL)
		if perr != nil || (parsedURL.Scheme != "http" && parsedURL.Scheme != "https") || parsedURL.Hostname() == "" {
			return req, errors.New("la URL del repositorio debe empezar por https:// o http://")
		}
	}
	if req.Name == "" && req.RepoURL != "" {
		local, _, _ := strings.Cut(req.Email, "@")
		if local == "" {
			local = "Solicitante"
		}
		if len(local) > 60 {
			local = local[:60]
		}
		req.Name = local
	}
	if req.Name == "" || len(req.Name) > 120 || hasHeaderInjection(req.Name) {
		return req, errors.New("nombre inválido")
	}
	if len(req.Company) > 160 || hasHeaderInjection(req.Company) {
		return req, errors.New("empresa inválida")
	}
	if req.Plan == "" {
		if req.RepoURL != "" {
			req.Plan = "Escaneo Express Gratuito"
		} else {
			req.Plan = "Enterprise License"
		}
	}
	if len(req.Plan) > 80 || hasHeaderInjection(req.Plan) {
		return req, errors.New("plan inválido")
	}
	if len(req.Message) > 2000 {
		return req, errors.New("mensaje demasiado largo (máximo 2000 caracteres)")
	}
	return req, nil
}

func (s *Server) persistLead(rec LeadRecord) error {
	b, err := json.Marshal(rec)
	if err != nil {
		return err
	}
	s.fileMu.Lock()
	defer s.fileMu.Unlock()
	if err := os.MkdirAll(filepath.Dir(s.cfg.LeadsFile), 0o700); err != nil {
		return err
	}
	f, err := os.OpenFile(s.cfg.LeadsFile, os.O_CREATE|os.O_APPEND|os.O_WRONLY, 0o600)
	if err != nil {
		return err
	}
	defer f.Close()
	_, err = fmt.Fprintf(f, "%s\n", b)
	return err
}

type resendEmailRequest struct {
	From    string   `json:"from"`
	To      []string `json:"to"`
	ReplyTo string   `json:"reply_to,omitempty"`
	Subject string   `json:"subject"`
	Text    string   `json:"text"`
	HTML    string   `json:"html"`
}

func (s *Server) sendResendEmail(ctx context.Context, idempotencyKey string, msg resendEmailRequest) error {
	if strings.TrimSpace(s.cfg.ResendAPIKey) == "" {
		return errors.New("RESEND_API_KEY is not configured")
	}
	body, err := json.Marshal(msg)
	if err != nil {
		return err
	}
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, s.cfg.ResendURL, bytes.NewReader(body))
	if err != nil {
		return err
	}
	req.Header.Set("Authorization", "Bearer "+s.cfg.ResendAPIKey)
	req.Header.Set("Content-Type", "application/json")
	if idempotencyKey != "" {
		req.Header.Set("Idempotency-Key", idempotencyKey)
	}

	resp, err := s.httpClient.Do(req)
	if err != nil {
		return err
	}
	defer resp.Body.Close()

	respBody, _ := io.ReadAll(io.LimitReader(resp.Body, 4096))
	if resp.StatusCode < 200 || resp.StatusCode >= 300 {
		return fmt.Errorf("resend API failed (%d): %s", resp.StatusCode, strings.TrimSpace(string(respBody)))
	}
	return nil
}

func (s *Server) handleLead(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodPost {
		writeJSON(w, http.StatusMethodNotAllowed, map[string]string{"error": "method not allowed"})
		return
	}

	clientIP := extractClientIP(r)
	if !s.limiter.allow(clientIP, time.Now().UTC()) {
		writeJSON(w, http.StatusTooManyRequests, map[string]string{"error": "demasiadas solicitudes; inténtalo más tarde"})
		return
	}

	r.Body = http.MaxBytesReader(w, r.Body, maxBodyBytes)
	var raw LeadRequest
	if err := json.NewDecoder(r.Body).Decode(&raw); err != nil {
		writeJSON(w, http.StatusBadRequest, map[string]string{"error": "JSON inválido"})
		return
	}

	// Honeypot triggered: silently accept without persisting or emailing.
	if strings.TrimSpace(raw.Website) != "" {
		writeJSON(w, http.StatusOK, map[string]any{"ok": true})
		return
	}

	clean, err := validateLead(raw)
	if err != nil {
		writeJSON(w, http.StatusBadRequest, map[string]string{"error": err.Error()})
		return
	}

	rec := LeadRecord{
		ID:         newLeadID(),
		ReceivedAt: time.Now().UTC(),
		ClientIP:   clientIP,
		Name:       clean.Name,
		Email:      clean.Email,
		Company:    clean.Company,
		Plan:       clean.Plan,
		RepoURL:    clean.RepoURL,
		Message:    clean.Message,
	}

	// Persist first so a lead is never lost even if email delivery fails.
	if err := s.persistLead(rec); err != nil {
		log.Printf("[lead-server] persist failed for %s: %v", rec.ID, err)
		writeJSON(w, http.StatusInternalServerError, map[string]string{"error": "error interno al guardar la solicitud"})
		return
	}

	ctx, cancel := context.WithTimeout(r.Context(), 15*time.Second)
	defer cancel()

	// 1. Send notification email to project owner(s)
	if len(s.cfg.NotifyTo) > 0 {
		repoLine := ""
		repoHTML := ""
		if rec.RepoURL != "" {
			repoLine = fmt.Sprintf("Repositorio: %s\n", rec.RepoURL)
			repoHTML = fmt.Sprintf(`<p style="margin:4px 0;"><strong>Repositorio:</strong> <code>%s</code></p>`, html.EscapeString(rec.RepoURL))
		}
		notifyText := fmt.Sprintf(
			"Nueva solicitud en Sentinel-IA\n\nID: %s\nFecha: %s\nNombre: %s\nEmail: %s\nEmpresa / Rol: %s\nPlan: %s\n%s\nMensaje:\n%s\n",
			rec.ID, rec.ReceivedAt.Format(time.RFC3339), rec.Name, rec.Email, rec.Company, rec.Plan, repoLine, rec.Message,
		)
		notifyHTML := fmt.Sprintf(
			`<div style="font-family:-apple-system,BlinkMacSystemFont,sans-serif;background:#090d14;color:#e2e8f0;padding:24px;border-radius:10px;border:1px solid #1e293b;">`+
				`<h2 style="color:#22d3ee;margin:0 0 12px;">Nueva solicitud — Sentinel-IA</h2>`+
				`<p style="margin:4px 0;"><strong>ID:</strong> %s</p>`+
				`<p style="margin:4px 0;"><strong>Nombre:</strong> %s</p>`+
				`<p style="margin:4px 0;"><strong>Email:</strong> %s</p>`+
				`<p style="margin:4px 0;"><strong>Empresa / Rol:</strong> %s</p>`+
				`<p style="margin:4px 0;"><strong>Plan:</strong> %s</p>`+
				`%s`+
				`<pre style="background:#111827;border:1px solid #334155;padding:12px;border-radius:6px;white-space:pre-wrap;color:#e2e8f0;">%s</pre>`+
				`</div>`,
			html.EscapeString(rec.ID),
			html.EscapeString(rec.Name),
			html.EscapeString(rec.Email),
			html.EscapeString(rec.Company),
			html.EscapeString(rec.Plan),
			repoHTML,
			html.EscapeString(rec.Message),
		)
		if err := s.sendResendEmail(ctx, rec.ID+"-notify", resendEmailRequest{
			From:    s.cfg.From,
			To:      s.cfg.NotifyTo,
			ReplyTo: rec.Email,
			Subject: fmt.Sprintf("[Sentinel-IA Lead] %s — %s", rec.Plan, rec.Name),
			Text:    notifyText,
			HTML:    notifyHTML,
		}); err != nil {
			log.Printf("[lead-server] notify email failed for %s: %v", rec.ID, err)
		}
	}

	// 2. Send confirmation email to applicant
	confirmSubject := "Hemos recibido tu solicitud — Sentinel-IA"
	confirmText := fmt.Sprintf(
		"Hola %s,\n\nHemos recibido tu solicitud sobre %s en Sentinel-IA (referencia: %s).\nNuestro equipo te responderá en menos de 24 horas hábiles para coordinar una demo técnica privada.\n\nDocumentación y arquitectura: https://sentinel.nexusaiholding.com/docs/README.md\nLicenciamiento comercial: https://sentinel.nexusaiholding.com/docs/COMMERCIAL_LICENSE.md\n\n— Equipo Sentinel-IA\n",
		rec.Name, rec.Plan, rec.ID,
	)
	confirmHTML := fmt.Sprintf(
		`<div style="font-family:-apple-system,BlinkMacSystemFont,sans-serif;background:#090d14;color:#e2e8f0;padding:24px;border-radius:10px;border:1px solid #1e293b;max-width:600px;">`+
			`<h2 style="color:#22d3ee;margin:0 0 12px;">Solicitud recibida — Sentinel-IA</h2>`+
			`<p style="line-height:1.6;">Hola <strong>%s</strong>,</p>`+
			`<p style="line-height:1.6;">Hemos recibido tu solicitud sobre <strong>%s</strong> (referencia: <code>%s</code>). Te contactaremos en menos de 24 horas hábiles para coordinar una demo técnica privada.</p>`+
			`<p style="line-height:1.6;color:#94a3b8;font-size:13px;">Recursos: <a href="https://sentinel.nexusaiholding.com/docs/README.md" style="color:#22d3ee;">Documentación</a> · <a href="https://sentinel.nexusaiholding.com/docs/COMMERCIAL_LICENSE.md" style="color:#22d3ee;">Licencia Comercial</a> · <a href="https://sentinel.nexusaiholding.com/docs/SECURITY.md" style="color:#22d3ee;">Seguridad</a></p>`+
			`<p style="margin-top:20px;color:#10b981;font-size:13px;">Sentinel-IA · Secure by Default</p>`+
			`</div>`,
		html.EscapeString(rec.Name),
		html.EscapeString(rec.Plan),
		html.EscapeString(rec.ID),
	)
	if rec.RepoURL != "" {
		confirmSubject = "Tu Escaneo de Seguridad Express está en marcha — Sentinel-IA"
		confirmText = fmt.Sprintf(
			"Hola %s,\n\nHemos recibido tu solicitud de Escaneo de Seguridad Express Gratuito para:\n%s\nReferencia: %s\n\nAnalizaremos tu repositorio público en busca de vulnerabilidades críticas y secretos expuestos, y te enviaremos el informe claro a este mismo correo.\n\n¿Vas a lanzar pronto y quieres Auditoría Profunda de repos privados + plan de remediación paso a paso (199 EUR pago único)?\nhttps://sentinel.nexusaiholding.com/#oferta\n\n— Equipo Sentinel-IA\n",
			rec.Name, rec.RepoURL, rec.ID,
		)
		confirmHTML = fmt.Sprintf(
			`<div style="font-family:-apple-system,BlinkMacSystemFont,sans-serif;background:#090d14;color:#e2e8f0;padding:24px;border-radius:10px;border:1px solid #1e293b;max-width:600px;">`+
				`<h2 style="color:#22d3ee;margin:0 0 12px;">Escaneo Express recibido — Sentinel-IA</h2>`+
				`<p style="line-height:1.6;">Hola <strong>%s</strong>,</p>`+
				`<p style="line-height:1.6;">Hemos puesto en cola tu <strong>Escaneo de Seguridad Express Gratuito</strong> para:</p>`+
				`<pre style="background:#111827;border:1px solid #334155;padding:10px;border-radius:6px;color:#10b981;">%s</pre>`+
				`<p style="line-height:1.6;">Referencia: <code>%s</code>. Te enviaremos el informe de vulnerabilidades críticas a este mismo correo.</p>`+
				`<p style="line-height:1.6;color:#94a3b8;font-size:13px;">¿Necesitas auditar repositorios privados con plan de remediación paso a paso? <a href="https://sentinel.nexusaiholding.com/#oferta" style="color:#22d3ee;">Auditoría Profunda — 199 EUR (pago único)</a>.</p>`+
				`<p style="margin-top:20px;color:#10b981;font-size:13px;">Sentinel-IA · Secure by Default</p>`+
				`</div>`,
			html.EscapeString(rec.Name),
			html.EscapeString(rec.RepoURL),
			html.EscapeString(rec.ID),
		)
	}
	if err := s.sendResendEmail(ctx, rec.ID+"-confirm", resendEmailRequest{
		From:    s.cfg.From,
		To:      []string{rec.Email},
		ReplyTo: s.cfg.ReplyTo,
		Subject: confirmSubject,
		Text:    confirmText,
		HTML:    confirmHTML,
	}); err != nil {
		log.Printf("[lead-server] confirmation email failed for %s: %v", rec.ID, err)
	}

	writeJSON(w, http.StatusOK, map[string]any{
		"ok":      true,
		"lead_id": rec.ID,
	})
}

func splitCSV(raw string) []string {
	var out []string
	for _, part := range strings.Split(raw, ",") {
		part = strings.TrimSpace(part)
		if part != "" {
			out = append(out, part)
		}
	}
	return out
}

func main() {
	addr := os.Getenv("LISTEN_ADDR")
	if addr == "" {
		addr = defaultListenAddr
	}
	cfg := Config{
		ListenAddr:            addr,
		ResendAPIKey:          os.Getenv("RESEND_API_KEY"),
		From:                  os.Getenv("LEAD_FROM"),
		NotifyTo:              splitCSV(os.Getenv("LEAD_NOTIFY_TO")),
		ReplyTo:               os.Getenv("LEAD_REPLY_TO"),
		LeadsFile:             os.Getenv("LEADS_FILE"),
		OrdersFile:            os.Getenv("ORDERS_FILE"),
		PublicBaseURL:         os.Getenv("PUBLIC_BASE_URL"),
		PayPalMode:            os.Getenv("PAYPAL_MODE"),
		PayPalAPIBase:         os.Getenv("PAYPAL_API_BASE"),
		PayPalClientID:        os.Getenv("PAYPAL_CLIENT_ID"),
		PayPalClientSecret:    os.Getenv("PAYPAL_CLIENT_SECRET"),
		PayPalWebhookID:       os.Getenv("PAYPAL_WEBHOOK_ID"),
		PayPalMerchantID:      os.Getenv("PAYPAL_MERCHANT_ID"),
		PayPalPaymentLinkSolo:     os.Getenv("PAYPAL_PAYMENT_LINK_SOLO"),
		PayPalPaymentLinkTeam:     os.Getenv("PAYPAL_PAYMENT_LINK_TEAM"),
		PayPalPaymentLinkAudit199: os.Getenv("PAYPAL_PAYMENT_LINK_AUDIT_199"),
		LicensePrivKeyFile:        os.Getenv("SENTINEL_LICENSE_PRIVKEY_FILE"),
		MailTriageFile:         os.Getenv("MAIL_TRIAGE_FILE"),
		HostingerMailAPIBase:   os.Getenv("HOSTINGER_MAIL_API_BASE"),
		HostingerMailToken:     os.Getenv("HOSTINGER_MAIL_API_TOKEN"),
		HostingerMailboxID:     os.Getenv("HOSTINGER_MAIL_MAILBOX_ID"),
		HostingerWebhookSecret: os.Getenv("HOSTINGER_MAIL_WEBHOOK_SECRET"),
		HermesBin:              os.Getenv("HERMES_BIN"),
		ExtraProjects:          splitCSV(os.Getenv("MAIL_EXTRA_PROJECTS")),
		OpenRouterAPIKey:       os.Getenv("OPENROUTER_API_KEY"),
		OpenRouterBaseURL:      os.Getenv("OPENROUTER_BASE_URL"),
		OpenRouterModel:        os.Getenv("OPENROUTER_MODEL"),
	}
	srv := NewServer(cfg, nil)

	httpSrv := &http.Server{
		Addr:              cfg.ListenAddr,
		Handler:           srv.Handler(),
		ReadHeaderTimeout: 5 * time.Second,
		ReadTimeout:       10 * time.Second,
		WriteTimeout:      25 * time.Second,
		IdleTimeout:       60 * time.Second,
	}

	log.Printf("[lead-server] listening on %s (from=%s notify=%v leads=%s orders=%s paypal_mode=%s paypal_api=%v)",
		cfg.ListenAddr, srv.cfg.From, cfg.NotifyTo, srv.cfg.LeadsFile, srv.cfg.OrdersFile, srv.cfg.PayPalMode, srv.paypalAPIEnabled())
	log.Fatal(httpSrv.ListenAndServe())
}
