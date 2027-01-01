package main

import (
	"bufio"
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"html"
	"io"
	"log"
	"net/http"
	"os"
	"strings"
	"time"

	"github.com/sentinel-ai/sentinel/internal/integrations"
)

type leadJSONL struct {
	ID      string `json:"id"`
	Name    string `json:"name"`
	Email   string `json:"email"`
	Company string `json:"company"`
	Plan    string `json:"plan"`
	RepoURL string `json:"repo_url"`
	Message string `json:"message"`
}

type orderJSONL struct {
	Event         string `json:"event"`
	OrderID       string `json:"order_id"`
	CaptureID     string `json:"capture_id"`
	SKU           string `json:"sku"`
	Amount        string `json:"amount"`
	Currency      string `json:"currency"`
	CaptureStatus string `json:"capture_status"`
	LicenseID     string `json:"license_id"`
	BuyerEmail    string `json:"buyer_email"`
	Detail        string `json:"detail"`
}

type mailTriageJSONL struct {
	Timestamp time.Time `json:"timestamp"`
	Action    string    `json:"action"`
	Mail      struct {
		UID       string `json:"uid"`
		MessageID string `json:"message_id"`
		From      string `json:"from"`
		Subject   string `json:"subject"`
		Text      string `json:"text"`
		Snippet   string `json:"snippet"`
	} `json:"mail"`
	Classification struct {
		Project  string `json:"project"`
		Category string `json:"category"`
		Priority string `json:"priority"`
		Summary  string `json:"summary"`
	} `json:"classification"`
}

func detectLang(text string) string {
	low := " " + strings.ToLower(text) + " "
	esHints := []string{" hola ", " gracias ", " quiero ", " necesito ", " auditoría ", " auditoria ", " presupuesto ", " empresa ", " escaneo ", " factura ", " español "}
	enHints := []string{" hey ", " hello ", " thanks ", " audit ", " pricing ", " quote ", " scan ", " repo ", " please ", " looking for "}
	esScore, enScore := 0, 0
	for _, h := range esHints {
		if strings.Contains(low, h) {
			esScore++
		}
	}
	for _, h := range enHints {
		if strings.Contains(low, h) {
			enScore++
		}
	}
	if enScore > esScore {
		return "en"
	}
	return "es"
}

func readNewJSONLLines(path string, offset int64) ([]string, int64, error) {
	info, err := os.Stat(path)
	if err != nil {
		if os.IsNotExist(err) {
			return nil, offset, nil
		}
		return nil, offset, err
	}
	if info.Size() < offset {
		offset = 0 // rotated/truncated
	}
	if info.Size() == offset {
		return nil, offset, nil
	}
	f, err := os.Open(path)
	if err != nil {
		return nil, offset, err
	}
	defer f.Close()
	if _, err := f.Seek(offset, io.SeekStart); err != nil {
		return nil, offset, err
	}
	var lines []string
	reader := bufio.NewReader(f)
	newOffset := offset
	for {
		line, err := reader.ReadString('\n')
		if len(line) > 0 {
			if strings.HasSuffix(line, "\n") {
				newOffset += int64(len(line))
				trimmed := strings.TrimSpace(line)
				if trimmed != "" {
					lines = append(lines, trimmed)
				}
			} else if err == io.EOF {
				// Partial line still being written; retry on next poll.
				break
			}
		}
		if err != nil {
			break
		}
	}
	return lines, newOffset, nil
}

func (a *Agent) PollOnce(ctx context.Context) error {
	dirty := false

	// 1. Leads
	if lines, off, err := readNewJSONLLines(a.cfg.LeadsFile, a.state.LeadsOffset); err == nil && len(lines) > 0 {
		for _, ln := range lines {
			var lead leadJSONL
			if err := json.Unmarshal([]byte(ln), &lead); err != nil || lead.ID == "" {
				continue
			}
			a.state.mu.Lock()
			seen := a.state.ProcessedLeads[lead.ID]
			if !seen {
				a.state.ProcessedLeads[lead.ID] = true
			}
			a.state.mu.Unlock()
			if seen {
				continue
			}
			a.handleNewLead(ctx, lead)
		}
		a.state.LeadsOffset = off
		dirty = true
	}

	// 2. Orders
	if lines, off, err := readNewJSONLLines(a.cfg.OrdersFile, a.state.OrdersOffset); err == nil && len(lines) > 0 {
		for _, ln := range lines {
			var ord orderJSONL
			if err := json.Unmarshal([]byte(ln), &ord); err != nil {
				continue
			}
			key := ord.Event + ":" + ord.OrderID + ":" + ord.CaptureID + ":" + ord.LicenseID
			a.state.mu.Lock()
			seen := a.state.ProcessedOrders[key]
			if !seen {
				a.state.ProcessedOrders[key] = true
			}
			a.state.mu.Unlock()
			if seen {
				continue
			}
			msg := fmt.Sprintf("PayPal [%s]\nSKU: %s | Importe: %s %s\nEstado: %s\nCliente: %s\nLicencia: %s",
				ord.Event, ord.SKU, ord.Amount, ord.Currency, ord.CaptureStatus, ord.BuyerEmail, ord.LicenseID)
			if err := a.tg.Send(ctx, msg); err != nil {
				log.Printf("[pr-agent] telegram order notify failed: %v", err)
			}
		}
		a.state.OrdersOffset = off
		dirty = true
	}

	// 3. Inbound email triage
	if lines, off, err := readNewJSONLLines(a.cfg.MailTriageFile, a.state.MailsOffset); err == nil && len(lines) > 0 {
		for _, ln := range lines {
			var rec mailTriageJSONL
			if err := json.Unmarshal([]byte(ln), &rec); err != nil {
				continue
			}
			key := rec.Mail.MessageID
			if key == "" {
				key = rec.Mail.UID + ":" + rec.Timestamp.UTC().Format(time.RFC3339Nano)
			}
			a.state.mu.Lock()
			seen := a.state.ProcessedMails[key]
			if !seen {
				a.state.ProcessedMails[key] = true
			}
			a.state.mu.Unlock()
			if seen {
				continue
			}
			body := rec.Mail.Text
			if body == "" {
				body = rec.Mail.Snippet
			}
			lang := detectLang(rec.Mail.Subject + " " + body)
			draft := a.voice.DraftReply(ctx, lang, rec.Classification.Project+" / "+rec.Classification.Category, body)
			msg := fmt.Sprintf("Correo entrante [%s · %s]\nDe: %s\nAsunto: %s\nResumen: %s\n\nBorrador humano:\n%s\n\nPara enviarlo:\n/reply %s | Re: %s | <texto>",
				rec.Classification.Project, rec.Classification.Category,
				rec.Mail.From, rec.Mail.Subject, rec.Classification.Summary,
				draft, rec.Mail.From, rec.Mail.Subject)
			if err := a.tg.Send(ctx, msg); err != nil {
				log.Printf("[pr-agent] telegram mail notify failed: %v", err)
			}
		}
		a.state.MailsOffset = off
		dirty = true
	}

	if dirty {
		return a.state.save()
	}
	return nil
}

func (a *Agent) handleNewLead(ctx context.Context, lead leadJSONL) {
	lang := detectLang(lead.Message + " " + lead.Plan)
	var rep *integrations.DebtRadarReport
	scanNote := "Sin repo público escaneable"
	if lead.RepoURL != "" {
		if r, err := ScanPublicRepo(ctx, lead.RepoURL); err == nil {
			rep = r
			scanNote = fmt.Sprintf("Score %d/100 (%d crit, %d high, %d med, %d files)",
				r.Score, r.Summary.Critical, r.Summary.High, r.Summary.Medium, r.ScannedFiles)
		} else {
			scanNote = "No se pudo clonar (posible repo privado o no GitHub)"
		}
	}

	subject, body := a.voice.DraftExpressEmail(lang, lead.RepoURL, rep)
	emailStatus := "pendiente (auto-reply desactivado)"
	if a.cfg.AutoReplyEmail && a.cfg.ResendAPIKey != "" && lead.Email != "" {
		if err := a.sendResendEmail(ctx, "pr-express-"+lead.ID, lead.Email, subject, body); err != nil {
			emailStatus = "ERROR enviando: " + err.Error()
			log.Printf("[pr-agent] resend failed for lead %s: %v", lead.ID, err)
		} else {
			emailStatus = "ENVIADO automático vía Resend"
		}
	}

	tgMsg := fmt.Sprintf("Nuevo lead [%s]\nEmail: %s\nPlan: %s\nRepo: %s\nScan: %s\nEmail respuesta: %s",
		lead.ID, lead.Email, lead.Plan, lead.RepoURL, scanNote, emailStatus)
	if !a.cfg.AutoReplyEmail {
		tgMsg += "\n\nBorrador:\n" + body
	}
	if err := a.tg.Send(ctx, tgMsg); err != nil {
		log.Printf("[pr-agent] telegram lead notify failed: %v", err)
	}
}

func (a *Agent) sendResendEmail(ctx context.Context, idempotencyKey, to, subject, textBody string) error {
	if a.cfg.ResendAPIKey == "" {
		return fmt.Errorf("RESEND_API_KEY not configured")
	}
	htmlBody := "<pre style=\"font-family: ui-sans-serif, system-ui, sans-serif; white-space: pre-wrap; line-height: 1.5;\">" +
		html.EscapeString(textBody) + "</pre>"
	payload := map[string]any{
		"from":    a.cfg.LeadFrom,
		"to":      []string{to},
		"subject": subject,
		"text":    textBody,
		"html":    htmlBody,
	}
	if a.cfg.LeadReplyTo != "" {
		payload["reply_to"] = a.cfg.LeadReplyTo
	}
	b, _ := json.Marshal(payload)
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, a.cfg.ResendURL, bytes.NewReader(b))
	if err != nil {
		return err
	}
	req.Header.Set("Authorization", "Bearer "+a.cfg.ResendAPIKey)
	req.Header.Set("Content-Type", "application/json")
	if idempotencyKey != "" {
		req.Header.Set("Idempotency-Key", idempotencyKey)
	}
	resp, err := a.httpClient.Do(req)
	if err != nil {
		return err
	}
	defer resp.Body.Close()
	if resp.StatusCode < 200 || resp.StatusCode >= 300 {
		errBytes, _ := io.ReadAll(io.LimitReader(resp.Body, 400))
		return fmt.Errorf("resend HTTP %d: %s", resp.StatusCode, strings.TrimSpace(string(errBytes)))
	}
	return nil
}

func (a *Agent) RunWatch(ctx context.Context) error {
	_ = a.tg.Send(ctx, "Sentinel PR & Sales Agent iniciado (solo Telegram, modo híbrido anti-ban). Usa /help para ver comandos.")
	pollTicker := time.NewTicker(a.cfg.PollInterval)
	defer pollTicker.Stop()

	go func() {
		for {
			select {
			case <-ctx.Done():
				return
			case <-pollTicker.C:
				if err := a.PollOnce(ctx); err != nil {
					log.Printf("[pr-agent] poll error: %v", err)
				}
			}
		}
	}()

	for {
		select {
		case <-ctx.Done():
			return nil
		default:
			if err := a.pollTelegramOnce(ctx); err != nil && ctx.Err() == nil {
				log.Printf("[pr-agent] telegram poll error: %v", err)
				select {
				case <-ctx.Done():
					return nil
				case <-time.After(3 * time.Second):
				}
			}
		}
	}
}
