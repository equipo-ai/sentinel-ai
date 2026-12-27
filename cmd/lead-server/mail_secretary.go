package main

import (
	"bytes"
	"context"
	"crypto/subtle"
	"encoding/json"
	"errors"
	"fmt"
	"html"
	"io"
	"log"
	"net/http"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"time"
)

const (
	defaultMailTriageFile       = "/var/lib/sentinel-leads/mail_triage.jsonl"
	defaultHostingerMailAPIBase = "https://api.mail.hostinger.com"
	defaultHermesBin            = "/root/.local/bin/hermes"
	defaultOpenRouterBaseURL    = "https://openrouter.ai/api/v1/chat/completions"
	defaultOpenRouterModel      = "nvidia/nemotron-3.5-lightning:free"
	maxMailWebhookBodyBytes     = 512 * 1024
)

type IncomingMail struct {
	UID       string `json:"uid,omitempty"`
	MessageID string `json:"message_id,omitempty"`
	From      string `json:"from"`
	To        string `json:"to"`
	Subject   string `json:"subject"`
	Text      string `json:"text"`
	Snippet   string `json:"snippet,omitempty"`
}

type MailClassification struct {
	Project      string   `json:"project"`
	Category     string   `json:"category"` // paypal_payment_notice | standard_package_receipt | custom_or_escalate
	Priority     string   `json:"priority"` // high | normal
	Summary      string   `json:"summary"`
	Requirements []string `json:"requirements,omitempty"`
	EnrichedByAI bool     `json:"enriched_by_ai"`
}

type MailEscalationBrief struct {
	ReceivedAt     time.Time          `json:"received_at"`
	Mail           IncomingMail       `json:"mail"`
	Classification MailClassification `json:"classification"`
	Instructions   string             `json:"instructions"`
}

type MailTriageRecord struct {
	Timestamp      time.Time          `json:"timestamp"`
	Action         string             `json:"action"` // PAYPAL_EMAIL_RECEIVED | STANDARD_RECEIPT_SENT | ESCALATED_TO_HERMES | ESCALATION_FALLBACK_OWNER
	Mail           IncomingMail       `json:"mail"`
	Classification MailClassification `json:"classification"`
	HermesReply    string             `json:"hermes_reply,omitempty"`
	Error          string             `json:"error,omitempty"`
}

func (s *Server) appendMailTriageRecord(rec MailTriageRecord) error {
	b, err := json.Marshal(rec)
	if err != nil {
		return err
	}
	s.fileMu.Lock()
	defer s.fileMu.Unlock()
	if err := os.MkdirAll(filepath.Dir(s.cfg.MailTriageFile), 0o700); err != nil {
		return err
	}
	f, err := os.OpenFile(s.cfg.MailTriageFile, os.O_CREATE|os.O_APPEND|os.O_WRONLY, 0o600)
	if err != nil {
		return err
	}
	defer f.Close()
	_, err = fmt.Fprintf(f, "%s\n", b)
	return err
}

func (s *Server) allowedProjects() []string {
	seen := map[string]bool{
		"sentinel-ia": true,
		"debt-radar":  true,
		"general":     true,
	}
	projects := []string{"sentinel-ia", "debt-radar"}
	for _, p := range s.cfg.ExtraProjects {
		p = strings.ToLower(strings.TrimSpace(p))
		if p != "" && !seen[p] {
			seen[p] = true
			projects = append(projects, p)
		}
	}
	projects = append(projects, "general")
	return projects
}

func (s *Server) detectProjectDeterministic(mail IncomingMail) string {
	combined := strings.ToLower(mail.To + " " + mail.Subject + " " + mail.Text + " " + mail.Snippet)
	switch {
	case strings.Contains(combined, "debt-radar") || strings.Contains(combined, "debtradar") || strings.Contains(combined, "deuda tecnica") || strings.Contains(combined, "deuda técnica"):
		return "debt-radar"
	case strings.Contains(combined, "sentinel") || strings.Contains(combined, "ed25519") || strings.Contains(combined, "seatbelt") || strings.Contains(combined, "agpl") || strings.Contains(combined, "conclave"):
		return "sentinel-ia"
	}
	for _, p := range s.cfg.ExtraProjects {
		pLower := strings.ToLower(strings.TrimSpace(p))
		if pLower != "" && strings.Contains(combined, pLower) {
			return pLower
		}
	}
	return "general"
}

func detectCategoryDeterministic(mail IncomingMail) (category, priority string) {
	fromLower := strings.ToLower(mail.From)
	textLower := strings.ToLower(mail.Subject + " " + mail.Text + " " + mail.Snippet)

	// Any message originating from PayPal or explicitly referencing a PayPal payment notification
	// is logged for reconciliation and NEVER triggers license issuance on its own.
	if strings.Contains(fromLower, "@paypal.com") || strings.Contains(fromLower, ".paypal.com") ||
		(strings.Contains(textLower, "paypal") && (strings.Contains(textLower, "payment received") ||
			strings.Contains(textLower, "pago recibido") ||
			strings.Contains(textLower, "receipt") ||
			strings.Contains(textLower, "transaction id") ||
			strings.Contains(textLower, "echeck") ||
			strings.Contains(textLower, "dispute") ||
			strings.Contains(textLower, "refund"))) {
		return "paypal_payment_notice", "high"
	}

	// Custom / White Label / enterprise tailoring / other projects always escalate to Hermes.
	if strings.Contains(textLower, "white label") || strings.Contains(textLower, "whitelist") ||
		strings.Contains(textLower, "presupuesto") || strings.Contains(textLower, "medida") ||
		strings.Contains(textLower, "custom") || strings.Contains(textLower, "nda") ||
		strings.Contains(textLower, "siem") || strings.Contains(textLower, "on-premise") ||
		strings.Contains(textLower, "air-gapped") || strings.Contains(textLower, "quote") {
		return "custom_or_escalate", "high"
	}

	// Standard 149 EUR / 490 EUR package inquiries receive an automated receipt + safe payment info.
	if (strings.Contains(textLower, "enterprise solo") || strings.Contains(textLower, "enterprise team") ||
		strings.Contains(textLower, "149") || strings.Contains(textLower, "490")) &&
		!strings.Contains(textLower, "descuento") && !strings.Contains(textLower, "discount") {
		return "standard_package_receipt", "normal"
	}

	return "custom_or_escalate", "normal"
}

func (s *Server) classifyDeterministic(mail IncomingMail) MailClassification {
	project := s.detectProjectDeterministic(mail)
	category, priority := detectCategoryDeterministic(mail)
	cls := MailClassification{
		Project:  project,
		Category: category,
		Priority: priority,
		Summary:  strings.TrimSpace(mail.Subject),
	}
	if cls.Summary == "" {
		cls.Summary = "Incoming email from " + mail.From
	}
	return cls
}

func (s *Server) classifyIncomingEmail(ctx context.Context, mail IncomingMail) MailClassification {
	cls := s.classifyDeterministic(mail)

	// Optional LLM enrichment for custom/escalate items only (never overrides PayPal fail-closed rule).
	if strings.TrimSpace(s.cfg.OpenRouterAPIKey) == "" || cls.Category == "paypal_payment_notice" {
		return cls
	}

	enrichCtx, cancel := context.WithTimeout(ctx, 15*time.Second)
	defer cancel()

	enriched, err := s.enrichWithOpenRouter(enrichCtx, mail, cls)
	if err != nil {
		log.Printf("[mail-secretary] OpenRouter enrichment skipped: %v", err)
		return cls
	}
	return enriched
}

func (s *Server) enrichWithOpenRouter(ctx context.Context, mail IncomingMail, base MailClassification) (MailClassification, error) {
	bodyText := mail.Text
	if bodyText == "" {
		bodyText = mail.Snippet
	}
	if len(bodyText) > 2500 {
		bodyText = bodyText[:2500]
	}
	allowedList := s.allowedProjects()
	sysPrompt := fmt.Sprintf("Eres una secretaria técnica multi-proyecto (%s). Responde SOLO JSON con {\"project\",\"summary\",\"requirements\":[...]}.", strings.Join(allowedList, ", "))
	userPrompt := fmt.Sprintf("De: %s\nPara: %s\nAsunto: %s\nCuerpo:\n%s", mail.From, mail.To, mail.Subject, bodyText)

	reqPayload := map[string]any{
		"model":       s.cfg.OpenRouterModel,
		"temperature": 0.1,
		"max_tokens":  300,
		"response_format": map[string]string{
			"type": "json_object",
		},
		"messages": []map[string]string{
			{"role": "system", "content": sysPrompt},
			{"role": "user", "content": userPrompt},
		},
	}
	raw, err := json.Marshal(reqPayload)
	if err != nil {
		return base, err
	}
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, s.cfg.OpenRouterBaseURL, bytes.NewReader(raw))
	if err != nil {
		return base, err
	}
	req.Header.Set("Authorization", "Bearer "+s.cfg.OpenRouterAPIKey)
	req.Header.Set("Content-Type", "application/json")

	resp, err := s.httpClient.Do(req)
	if err != nil {
		return base, err
	}
	defer resp.Body.Close()

	respBytes, err := io.ReadAll(io.LimitReader(resp.Body, 64*1024))
	if err != nil {
		return base, err
	}
	if resp.StatusCode < 200 || resp.StatusCode >= 300 {
		return base, fmt.Errorf("openrouter HTTP %d", resp.StatusCode)
	}

	var parsed struct {
		Choices []struct {
			Message struct {
				Content string `json:"content"`
			} `json:"message"`
		} `json:"choices"`
	}
	if err := json.Unmarshal(respBytes, &parsed); err != nil || len(parsed.Choices) == 0 {
		return base, errors.New("invalid openrouter response")
	}

	var ai struct {
		Project      string   `json:"project"`
		Summary      string   `json:"summary"`
		Requirements []string `json:"requirements"`
	}
	if err := json.Unmarshal([]byte(strings.TrimSpace(parsed.Choices[0].Message.Content)), &ai); err != nil {
		return base, err
	}

	candProject := strings.ToLower(strings.TrimSpace(ai.Project))
	for _, allowed := range allowedList {
		if candProject == allowed {
			base.Project = candProject
			break
		}
	}
	if strings.TrimSpace(ai.Summary) != "" {
		base.Summary = strings.TrimSpace(ai.Summary)
	}
	if len(ai.Requirements) > 0 {
		base.Requirements = ai.Requirements
	}
	base.EnrichedByAI = true
	return base, nil
}

func (s *Server) sendHostingerMail(ctx context.Context, to, subject, text string) error {
	if strings.TrimSpace(s.cfg.HostingerMailToken) == "" || strings.TrimSpace(s.cfg.HostingerMailboxID) == "" {
		return errors.New("Hostinger Mail API token/mailbox not configured")
	}
	payload := map[string]any{
		"to":      []string{to},
		"subject": subject,
		"text":    text,
	}
	raw, err := json.Marshal(payload)
	if err != nil {
		return err
	}
	endpoint := strings.TrimRight(s.cfg.HostingerMailAPIBase, "/") + "/api/v1/mailboxes/" + s.cfg.HostingerMailboxID + "/send"
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, endpoint, bytes.NewReader(raw))
	if err != nil {
		return err
	}
	req.Header.Set("Authorization", "Bearer "+s.cfg.HostingerMailToken)
	req.Header.Set("Content-Type", "application/json")

	resp, err := s.httpClient.Do(req)
	if err != nil {
		return err
	}
	defer resp.Body.Close()

	if resp.StatusCode < 200 || resp.StatusCode >= 300 {
		return fmt.Errorf("hostinger mail send HTTP %d", resp.StatusCode)
	}
	return nil
}

func (s *Server) defaultEscalateToHermes(ctx context.Context, brief MailEscalationBrief) (string, error) {
	bin := strings.TrimSpace(s.cfg.HermesBin)
	if bin == "" {
		bin = defaultHermesBin
	}
	if _, err := os.Stat(bin); err != nil {
		return "", fmt.Errorf("hermes binary not found at %s", bin)
	}
	briefJSON, err := json.MarshalIndent(brief, "", "  ")
	if err != nil {
		return "", err
	}
	prompt := "Eres Hermes, el agente local de soporte y preventa de Nexus AI Holding.\n" +
		"Analiza el siguiente correo escalado por la secretaria Hostinger Mail.\n" +
		"Devuelve una lista estructurada con: proyecto, prioridades, requisitos técnicos, riesgos/anticipación de errores, borrador de respuesta personalizada y si requiere supervisión humana.\n" +
		"REGLA DE SEGURIDAD: Nunca liberes licencias ni confirmes pagos solo por este correo.\n\n" +
		string(briefJSON) + "\n"

	// Pass prompt via stdin (--query-file -) to avoid shell interpolation.
	cmd := exec.CommandContext(ctx, bin, "chat", "--query-file", "-", "--oneshot", "-Q")
	cmd.Stdin = strings.NewReader(prompt)
	out, err := cmd.Output()
	if err != nil {
		return "", fmt.Errorf("hermes escalation failed: %w", err)
	}
	return strings.TrimSpace(string(out)), nil
}

func extractIncomingMail(raw []byte) (eventName string, mail IncomingMail, err error) {
	var envelope struct {
		Event string          `json:"event"`
		Data  json.RawMessage `json:"data"`
	}
	if err := json.Unmarshal(raw, &envelope); err != nil {
		return "", IncomingMail{}, err
	}
	eventName = strings.TrimSpace(envelope.Event)
	if len(envelope.Data) > 0 && string(envelope.Data) != "null" {
		if err := json.Unmarshal(envelope.Data, &mail); err != nil {
			return eventName, IncomingMail{}, err
		}
	} else {
		if err := json.Unmarshal(raw, &mail); err != nil {
			return eventName, IncomingMail{}, err
		}
	}
	mail.From = strings.TrimSpace(mail.From)
	mail.To = strings.TrimSpace(mail.To)
	mail.Subject = strings.TrimSpace(mail.Subject)
	mail.Text = strings.TrimSpace(mail.Text)
	mail.Snippet = strings.TrimSpace(mail.Snippet)
	return eventName, mail, nil
}

func verifyBearerConstantTime(headerVal, expectedSecret string) bool {
	const prefix = "Bearer "
	if !strings.HasPrefix(headerVal, prefix) {
		return false
	}
	got := strings.TrimSpace(strings.TrimPrefix(headerVal, prefix))
	if got == "" || expectedSecret == "" {
		return false
	}
	return subtle.ConstantTimeCompare([]byte(got), []byte(expectedSecret)) == 1
}

func (s *Server) handleMailWebhook(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodPost {
		writeJSON(w, http.StatusMethodNotAllowed, map[string]string{"error": "method not allowed"})
		return
	}
	if strings.TrimSpace(s.cfg.HostingerWebhookSecret) == "" {
		writeJSON(w, http.StatusServiceUnavailable, map[string]string{"error": "Hostinger Mail webhook secret not configured"})
		return
	}
	if !verifyBearerConstantTime(r.Header.Get("Authorization"), s.cfg.HostingerWebhookSecret) {
		writeJSON(w, http.StatusUnauthorized, map[string]string{"error": "unauthorized"})
		return
	}

	r.Body = http.MaxBytesReader(w, r.Body, maxMailWebhookBodyBytes)
	rawBody, err := io.ReadAll(r.Body)
	if err != nil || len(rawBody) == 0 || !json.Valid(rawBody) {
		writeJSON(w, http.StatusBadRequest, map[string]string{"error": "invalid webhook JSON"})
		return
	}

	eventName, mail, err := extractIncomingMail(rawBody)
	if err != nil {
		writeJSON(w, http.StatusBadRequest, map[string]string{"error": "could not parse incoming mail payload"})
		return
	}
	if eventName != "" && eventName != "message.received" {
		writeJSON(w, http.StatusOK, map[string]any{"ok": true, "ignored": eventName})
		return
	}

	cls := s.classifyDeterministic(mail)
	now := time.Now().UTC()

	switch cls.Category {
	case "paypal_payment_notice":
		ctx, cancel := context.WithTimeout(r.Context(), 15*time.Second)
		defer cancel()
		// FAIL-CLOSED: Emails can be spoofed or report PENDING payments.
		// Never issue a license here; authoritative fulfillment happens strictly in /api/paypal/webhook & /api/paypal/capture.
		rec := MailTriageRecord{
			Timestamp:      now,
			Action:         "PAYPAL_EMAIL_RECEIVED",
			Mail:           mail,
			Classification: cls,
		}
		_ = s.appendMailTriageRecord(rec)
		s.sendOwnerAlert(
			ctx,
			"mail-paypal-"+mail.MessageID+"-"+mail.UID,
			fmt.Sprintf("[Secretaria Mail · %s] Aviso PayPal recibido (conciliación)", cls.Project),
			fmt.Sprintf("De: %s\nAsunto: %s\nProyecto: %s\nAcción: Registrado sin emitir licencia. Las licencias automáticas solo se emiten tras verificación API COMPLETED en /api/paypal/webhook.\n", mail.From, mail.Subject, cls.Project),
		)
		writeJSON(w, http.StatusOK, map[string]any{
			"ok":      true,
			"action":  rec.Action,
			"project": cls.Project,
		})

	case "standard_package_receipt":
		ctx, cancel := context.WithTimeout(r.Context(), 15*time.Second)
		defer cancel()
		receiptText := fmt.Sprintf(
			"Hola,\n\nHemos recibido tu mensaje sobre los paquetes estándar de Sentinel-IA (Enterprise Solo 149 EUR/año y Enterprise Team 490 EUR/año).\n\n"+
				"Para tu seguridad, la licencia offline Ed25519 se envía automáticamente en cuanto PayPal confirma la liquidación real de fondos (estado COMPLETED).\n"+
				"Puedes iniciar o revisar tu pedido en: %s/#ediciones\n\n— Secretaria Sentinel-IA\n",
			strings.TrimRight(s.cfg.PublicBaseURL, "/"),
		)
		if mail.From != "" {
			if err := s.sendHostingerMail(ctx, mail.From, "Solicitud recibida — Sentinel-IA", receiptText); err != nil {
				log.Printf("[mail-secretary] hostinger reply failed, falling back to resend: %v", err)
				_ = s.sendResendEmail(ctx, "mail-receipt-"+mail.MessageID+"-"+mail.UID, resendEmailRequest{
					From:    s.cfg.From,
					To:      []string{mail.From},
					ReplyTo: s.cfg.ReplyTo,
					Subject: "Solicitud recibida — Sentinel-IA",
					Text:    receiptText,
					HTML:    "<pre>" + html.EscapeString(receiptText) + "</pre>",
				})
			}
		}
		rec := MailTriageRecord{
			Timestamp:      now,
			Action:         "STANDARD_RECEIPT_SENT",
			Mail:           mail,
			Classification: cls,
		}
		_ = s.appendMailTriageRecord(rec)
		writeJSON(w, http.StatusOK, map[string]any{
			"ok":      true,
			"action":  rec.Action,
			"project": cls.Project,
		})

	default:
		queuedRec := MailTriageRecord{
			Timestamp:      now,
			Action:         "ESCALATION_QUEUED",
			Mail:           mail,
			Classification: cls,
		}
		_ = s.appendMailTriageRecord(queuedRec)

		// Process enrichment, Hermes handoff, and owner alert asynchronously so Hostinger webhook
		// always receives an immediate 202 Accepted without hitting HTTP WriteTimeout.
		s.bgWG.Add(1)
		go func(m IncomingMail, baseCls MailClassification, receivedAt time.Time) {
			defer s.bgWG.Done()

			finalCls := s.classifyIncomingEmail(context.Background(), m)
			if finalCls.Category == "" {
				finalCls = baseCls
			}

			brief := MailEscalationBrief{
				ReceivedAt:     receivedAt,
				Mail:           m,
				Classification: finalCls,
				Instructions:   "Escalado automático desde Hostinger Mail Secretary a Hermes. Preparar propuesta a medida, detectar riesgos y solicitar supervisión humana si procede.",
			}
			escalateFn := s.hermesEscalator
			if escalateFn == nil {
				escalateFn = s.defaultEscalateToHermes
			}

			hermesCtx, hermesCancel := context.WithTimeout(context.Background(), 120*time.Second)
			hermesReply, herr := escalateFn(hermesCtx, brief)
			hermesCancel()

			action := "ESCALATED_TO_HERMES"
			errMsg := ""
			if herr != nil {
				action = "ESCALATION_FALLBACK_OWNER"
				errMsg = herr.Error()
				log.Printf("[mail-secretary] Hermes escalation failed: %v", herr)
			}
			rec := MailTriageRecord{
				Timestamp:      time.Now().UTC(),
				Action:         action,
				Mail:           m,
				Classification: finalCls,
				HermesReply:    hermesReply,
				Error:          errMsg,
			}
			_ = s.appendMailTriageRecord(rec)

			ownerBody := fmt.Sprintf("Proyecto: %s\nCategoría: %s\nDe: %s\nAsunto: %s\nResumen: %s\nEnriquecido IA: %v\nAcción: %s\n",
				finalCls.Project, finalCls.Category, m.From, m.Subject, finalCls.Summary, finalCls.EnrichedByAI, action)
			if hermesReply != "" {
				ownerBody += "\n--- Análisis Hermes ---\n" + hermesReply + "\n"
			}
			if errMsg != "" {
				ownerBody += "\nError escalado Hermes: " + errMsg + "\n"
			}
			alertCtx, alertCancel := context.WithTimeout(context.Background(), 15*time.Second)
			defer alertCancel()
			s.sendOwnerAlert(alertCtx, "mail-esc-"+m.MessageID+"-"+m.UID, fmt.Sprintf("[Secretaria → Hermes · %s] %s", finalCls.Project, m.Subject), ownerBody)
		}(mail, cls, now)

		writeJSON(w, http.StatusAccepted, map[string]any{
			"ok":      true,
			"action":  "ESCALATION_QUEUED",
			"project": cls.Project,
		})
	}
}
