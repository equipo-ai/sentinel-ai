package main

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"regexp"
	"strings"
	"time"

	"github.com/sentinel-ai/sentinel/internal/integrations"
)

const founderVoiceSystemPrompt = `You write outreach, replies, and social drafts as the founder of Sentinel-IA (a real Go 1.24 + Rust offensive-security & local-first AI workbench with 0 external core dependencies, macOS Seatbelt / Docker Kali + eBPF CO-RE fail-closed policy gating, built-in zero-telemetry debt-radar scanner, and local stdio MCP server).

Voice rules (STRICT):
- Direct, practical, peer-to-peer between builders/CTOs. Short sentences. Zero corporate fluff.
- Language matches the user request (Spanish uses natural "tú"; English uses casual technical builder tone).
- NEVER use AI clichés: "I hope this email finds you well", "Espero que este mensaje te encuentre bien", "revolucionario", "game-changer", "delve", "unlock", "sinergias", "cutting-edge", "next-level", "solución integral", "quedo a su disposición".
- NEVER invent customers, metrics, urgency ("only today"), or testimonials.
- NEVER put links or prices in a first cold DM.
- Output ONLY the final draft text ready to send. No commentary, no quotes around the whole message, at most 0-1 emojis (0 in email/HN/GitHub/Reddit).`

var aiClicheReplacements = []struct {
	re   *regexp.Regexp
	repl string
}{
	{regexp.MustCompile(`(?i)espero que este mensaje te encuentre bien[.,!]?\s*`), ""},
	{regexp.MustCompile(`(?i)i hope this (?:email|message) finds you well[.,!]?\s*`), ""},
	{regexp.MustCompile(`(?i)revolucionari[oa]s?`), "práctica"},
	{regexp.MustCompile(`(?i)\bgame[- ]changer\b`), "useful"},
	{regexp.MustCompile(`(?i)\bcutting[- ]edge\b`), "focused"},
	{regexp.MustCompile(`(?i)\bsynerg(?:y|ies)\b`), "fit"},
	{regexp.MustCompile(`(?i)\bsinergias?\b`), "encaje"},
	{regexp.MustCompile(`(?i)\bnext[- ]level\b`), "solid"},
	{regexp.MustCompile(`(?i)\bdelve into\b`), "look at"},
}

func ScrubAICliches(s string) string {
	out := strings.TrimSpace(s)
	for _, r := range aiClicheReplacements {
		out = r.re.ReplaceAllString(out, r.repl)
	}
	// Replace chained em-dashes with plain commas/periods for natural cadence
	if strings.Count(out, "—") > 1 {
		out = strings.ReplaceAll(out, " — ", ", ")
	}
	out = strings.Trim(out, "\"`")
	return strings.TrimSpace(out)
}

type VoiceEngine struct {
	cfg        Config
	httpClient *http.Client
}

func NewVoiceEngine(cfg Config, httpClient *http.Client) *VoiceEngine {
	if httpClient == nil {
		httpClient = &http.Client{Timeout: 30 * time.Second}
	}
	return &VoiceEngine{cfg: cfg, httpClient: httpClient}
}

func (v *VoiceEngine) generate(ctx context.Context, userPrompt string) (string, error) {
	if v.cfg.OpenRouterAPIKey != "" {
		if txt, err := v.callOpenRouter(ctx, userPrompt); err == nil && strings.TrimSpace(txt) != "" {
			return ScrubAICliches(txt), nil
		}
	}
	if v.cfg.OllamaModel != "" {
		if txt, err := v.callOllama(ctx, userPrompt); err == nil && strings.TrimSpace(txt) != "" {
			return ScrubAICliches(txt), nil
		}
	}
	return "", errors.New("no LLM backend returned a draft")
}

func (v *VoiceEngine) callOpenRouter(ctx context.Context, userPrompt string) (string, error) {
	payload := map[string]any{
		"model": v.cfg.OpenRouterModel,
		"messages": []map[string]string{
			{"role": "system", "content": founderVoiceSystemPrompt},
			{"role": "user", "content": userPrompt},
		},
		"temperature": 0.4,
		"max_tokens":  450,
	}
	b, _ := json.Marshal(payload)
	reqCtx, cancel := context.WithTimeout(ctx, 25*time.Second)
	defer cancel()

	req, err := http.NewRequestWithContext(reqCtx, http.MethodPost, v.cfg.OpenRouterBaseURL, bytes.NewReader(b))
	if err != nil {
		return "", err
	}
	req.Header.Set("Authorization", "Bearer "+v.cfg.OpenRouterAPIKey)
	req.Header.Set("Content-Type", "application/json")
	resp, err := v.httpClient.Do(req)
	if err != nil {
		return "", err
	}
	defer resp.Body.Close()
	if resp.StatusCode < 200 || resp.StatusCode >= 300 {
		return "", fmt.Errorf("openrouter status %d", resp.StatusCode)
	}
	var out struct {
		Choices []struct {
			Message struct {
				Content string `json:"content"`
			} `json:"message"`
		} `json:"choices"`
	}
	if err := json.NewDecoder(io.LimitReader(resp.Body, 512*1024)).Decode(&out); err != nil {
		return "", err
	}
	if len(out.Choices) == 0 {
		return "", errors.New("empty choices")
	}
	return out.Choices[0].Message.Content, nil
}

func (v *VoiceEngine) callOllama(ctx context.Context, userPrompt string) (string, error) {
	payload := map[string]any{
		"model":  v.cfg.OllamaModel,
		"stream": false,
		"messages": []map[string]string{
			{"role": "system", "content": founderVoiceSystemPrompt},
			{"role": "user", "content": userPrompt},
		},
	}
	b, _ := json.Marshal(payload)
	reqCtx, cancel := context.WithTimeout(ctx, 35*time.Second)
	defer cancel()

	req, err := http.NewRequestWithContext(reqCtx, http.MethodPost, v.cfg.OllamaBaseURL+"/api/chat", bytes.NewReader(b))
	if err != nil {
		return "", err
	}
	req.Header.Set("Content-Type", "application/json")
	resp, err := v.httpClient.Do(req)
	if err != nil {
		return "", err
	}
	defer resp.Body.Close()
	if resp.StatusCode < 200 || resp.StatusCode >= 300 {
		return "", fmt.Errorf("ollama status %d", resp.StatusCode)
	}
	var out struct {
		Message struct {
			Content string `json:"content"`
		} `json:"message"`
	}
	if err := json.NewDecoder(io.LimitReader(resp.Body, 512*1024)).Decode(&out); err != nil {
		return "", err
	}
	return out.Message.Content, nil
}

func (v *VoiceEngine) DraftColdDM(ctx context.Context, p Prospect, rep *integrations.DebtRadarReport) string {
	extra := "No pre-scan yet."
	if rep != nil {
		extra = fmt.Sprintf("Pre-scan summary (read-only): %d files, %d critical, %d high, %d medium findings.",
			rep.ScannedFiles, rep.Summary.Critical, rep.Summary.High, rep.Summary.Medium)
	}
	prompt := fmt.Sprintf("Write a 2-3 sentence cold DM in English to the maker of %q (%s) on %s. Context: %s. %s Offer a short free read-only Markdown scan of their public repo for honest feedback. NO links, NO prices, NO emojis.",
		p.Title, p.URL, p.Source, p.Summary, extra)
	if txt, err := v.generate(ctx, prompt); err == nil {
		return txt
	}
	// Deterministic fallback adhering strictly to anti-ban & anti-AI rules (zero link, zero price).
	if rep != nil && (rep.Summary.Critical > 0 || rep.Summary.High > 0) {
		return fmt.Sprintf("Hey, saw %s on %s. Ran a quick local read-only pass with Sentinel-IA (zero telemetry) and noticed %d critical / %d high items worth flagging. Want me to send over the short Markdown notes?",
			p.Title, p.Source, rep.Summary.Critical, rep.Summary.High)
	}
	return fmt.Sprintf("Hey, saw %s on %s. I built a small local Rust/Go security scanner (zero telemetry) and I'm doing a handful of free read-only checks on active public repos this week for honest feedback. Want me to send the short Markdown notes?",
		p.Title, p.Source)
}

func (v *VoiceEngine) DraftReply(ctx context.Context, lang, senderContext, incoming string) string {
	langName := "Spanish (natural tú)"
	if lang == "en" {
		langName = "English (casual builder tone)"
	}
	prompt := fmt.Sprintf("Draft a concise, human reply in %s to this message.\nSender context: %s\nMessage: %s\nOffer pricing ONLY if they asked about audits or commercial licenses: Deep Audit 199 EUR one-time, Enterprise Solo 149 EUR/yr (1 seat), Enterprise Team 490 EUR/yr (5 seats). Landing: %s",
		langName, senderContext, incoming, v.cfg.PublicBaseURL)
	if txt, err := v.generate(ctx, prompt); err == nil {
		return txt
	}
	if lang == "en" {
		return fmt.Sprintf("Hey, thanks for reaching out. Happy to help — if you want a quick read-only check on a public repo it's free (%s/?lang=en). For private repos + fix plan we do a €199 one-off audit, and commercial licenses without AGPL start at €149/yr. Let me know which fits best.", v.cfg.PublicBaseURL)
	}
	return fmt.Sprintf("Hola, gracias por escribir. Si quieres revisar un repo público, el escaneo express es gratis (%s/). Para repos privados con plan de arreglo tenemos la auditoría puntual de 199 € y licencias comerciales sin AGPL desde 149 €/año. Dime qué necesitas exactamente y lo vemos.", v.cfg.PublicBaseURL)
}

func (v *VoiceEngine) DraftSocialPost(ctx context.Context, channel, topic string) string {
	prompt := fmt.Sprintf("Write a concise, anti-AI, high-trust founder post for %s about: %s. Keep it practical and honest. Include https://github.com/equipo-ai/sentinel-ai and https://sentinel.nexusaiholding.com/ only if appropriate for the channel. Max 0-1 emoji.",
		channel, topic)
	if txt, err := v.generate(ctx, prompt); err == nil {
		return txt
	}
	if strings.Contains(strings.ToLower(channel), "linkedin") {
		return "Antes de sacar un proyecto con usuarios reales es fácil dejarse una clave olvidada o un fallo tonto en el repo.\n\nCerramos Sentinel-IA v1.0.0 (AGPL-3.0, Go + Rust sin dependencias externas, motor fail-closed y escáner offline debt-radar). Estoy haciendo 5 escaneos express gratuitos de repos públicos esta semana a cambio de feedback honesto: https://sentinel.nexusaiholding.com/"
	}
	return "Built Sentinel-IA v1.0.0 (AGPL-3.0): 0 external deps in the Go/Rust core, fail-closed Seatbelt/eBPF policy engine, offline secret/debt scanner, and local MCP server.\nRepo: https://github.com/equipo-ai/sentinel-ai\nFree express scan for public repos: https://sentinel.nexusaiholding.com/?lang=en"
}

func (v *VoiceEngine) DraftExpressEmail(lang, repoURL string, rep *integrations.DebtRadarReport) (subject, textBody string) {
	if lang == "en" {
		if rep == nil {
			subject = "quick note on your express scan request"
			textBody = fmt.Sprintf(
				"Hey,\n\nThanks for requesting a Sentinel-IA Express Scan.\n\nI could not clone %q as a public GitHub repo (it may be private or not a GitHub URL). You have two quick options:\n- Run it yourself 100%% offline with zero telemetry: https://github.com/equipo-ai/sentinel-ai (sentinel debt-radar)\n- Or grab our private-repo Deep Audit + step-by-step fix plan (€199 one-time): %s/?lang=en#oferta\n\nJust reply to this email if you'd like help setting it up.\n\nSentinel-IA\n",
				repoURL, v.cfg.PublicBaseURL,
			)
			return subject, textBody
		}
		subject = "express scan notes for your repo"
		summary := formatFindingsBullets(rep, "en")
		textBody = fmt.Sprintf(
			"Hey,\n\nI ran a read-only local pass on %s using Sentinel-IA debt-radar (zero telemetry, %d files scanned, score %d/100).\n\nSummary:\n- Critical: %d\n- High: %d\n- Medium: %d\n- Low: %d\n\n%s\n\nIf you want a deeper pass covering private repos plus a step-by-step remediation plan before launch, we offer a one-off Deep Audit for €199 (%s/?lang=en#oferta). If you'd rather run it in-house without AGPL obligations, Enterprise Solo is €149/yr (€490/yr for 5 seats).\n\nLet me know if any finding looks noisy or needs clarification.\n\nSentinel-IA\n",
			repoURL, rep.ScannedFiles, rep.Score,
			rep.Summary.Critical, rep.Summary.High, rep.Summary.Medium, rep.Summary.Low,
			summary, v.cfg.PublicBaseURL,
		)
		return subject, textBody
	}

	if rep == nil {
		subject = "sobre tu solicitud de escaneo express"
		textBody = fmt.Sprintf(
			"Hola,\n\nGracias por pedir un Escaneo Express con Sentinel-IA.\n\nNo he podido clonar %q como repo público de GitHub (puede ser privado o una URL distinta). Tienes dos opciones rápidas:\n- Ejecutarlo tú 100%% en local sin telemetría: https://github.com/equipo-ai/sentinel-ai (sentinel debt-radar)\n- O pedir la Auditoría Profunda de repos privados + plan de remediación (199 € pago único): %s/#oferta\n\nRespóndeme a este correo si necesitas que te eche un cable.\n\nSentinel-IA\n",
			repoURL, v.cfg.PublicBaseURL,
		)
		return subject, textBody
	}
	subject = "resumen de tu escaneo express"
	summary := formatFindingsBullets(rep, "es")
	textBody = fmt.Sprintf(
		"Hola,\n\nHe ejecutado un análisis local de solo lectura sobre %s con Sentinel-IA debt-radar (sin telemetría, %d ficheros revisados, score %d/100).\n\nResumen:\n- Críticos: %d\n- Altos: %d\n- Medios: %d\n- Bajos: %d\n\n%s\n\nSi quieres revisar también repos privados o un plan de remediación paso a paso antes de salir a producción, tenemos la Auditoría Profunda puntual por 199 € (%s/#oferta). Y si prefieres correrlo en casa con licencia comercial sin AGPL, Enterprise Solo está en 149 €/año (490 €/año para 5 puestos).\n\nDime qué te parece o si algún aviso no aplica.\n\nSentinel-IA\n",
		repoURL, rep.ScannedFiles, rep.Score,
		rep.Summary.Critical, rep.Summary.High, rep.Summary.Medium, rep.Summary.Low,
		summary, v.cfg.PublicBaseURL,
	)
	return subject, textBody
}

func formatFindingsBullets(rep *integrations.DebtRadarReport, lang string) string {
	if len(rep.Findings) == 0 {
		if lang == "en" {
			return "Key notes: clean pass — no hardcoded secrets, unsafe shell calls, or oversized production modules detected."
		}
		return "Notas clave: limpio — no se detectaron secretos hardcodeados, llamadas shell inseguras ni módulos de producción sobredimensionados."
	}
	max := len(rep.Findings)
	if max > 8 {
		max = 8
	}
	var b strings.Builder
	if lang == "en" {
		b.WriteString("Top findings:\n")
	} else {
		b.WriteString("Hallazgos principales:\n")
	}
	for i := 0; i < max; i++ {
		f := rep.Findings[i]
		fmt.Fprintf(&b, "- [%s] %s (%s:%d) — %s\n", strings.ToUpper(f.Severity), f.RuleID, f.File, f.Line, f.Message)
	}
	return strings.TrimSpace(b.String())
}
