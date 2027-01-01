package main

import (
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"net/mail"
	"strings"
	"time"
)

const maxTelegramChunk = 3800

type TelegramClient struct {
	baseURL    string
	token      string
	chatID     int64
	httpClient *http.Client
}

func NewTelegramClient(baseURL, token string, chatID int64, httpClient *http.Client) *TelegramClient {
	if httpClient == nil {
		httpClient = &http.Client{Timeout: 35 * time.Second}
	}
	return &TelegramClient{
		baseURL:    strings.TrimRight(baseURL, "/"),
		token:      strings.TrimSpace(token),
		chatID:     chatID,
		httpClient: httpClient,
	}
}

func (t *TelegramClient) Enabled() bool {
	return t.token != "" && t.chatID != 0
}

func (t *TelegramClient) IsAuthorizedChat(chatID int64) bool {
	return t.chatID != 0 && chatID == t.chatID
}

func (t *TelegramClient) Send(ctx context.Context, text string) error {
	if !t.Enabled() {
		return nil
	}
	for _, chunk := range chunkText(text, maxTelegramChunk) {
		payload := map[string]any{
			"chat_id":                  t.chatID,
			"text":                     chunk,
			"disable_web_page_preview": true,
		}
		b, _ := json.Marshal(payload)
		endpoint := fmt.Sprintf("%s/bot%s/sendMessage", t.baseURL, t.token)
		req, err := http.NewRequestWithContext(ctx, http.MethodPost, endpoint, bytes.NewReader(b))
		if err != nil {
			return err
		}
		req.Header.Set("Content-Type", "application/json")
		resp, err := t.httpClient.Do(req)
		if err != nil {
			return err
		}
		resp.Body.Close()
		if resp.StatusCode < 200 || resp.StatusCode >= 300 {
			return fmt.Errorf("telegram sendMessage HTTP %d", resp.StatusCode)
		}
	}
	return nil
}

func chunkText(s string, max int) []string {
	s = strings.TrimSpace(s)
	if len(s) <= max {
		return []string{s}
	}
	var out []string
	for len(s) > max {
		cut := strings.LastIndex(s[:max], "\n")
		if cut < max/2 {
			cut = max
		}
		out = append(out, strings.TrimSpace(s[:cut]))
		s = strings.TrimSpace(s[cut:])
	}
	if s != "" {
		out = append(out, s)
	}
	return out
}

type tgUpdate struct {
	UpdateID int64 `json:"update_id"`
	Message  *struct {
		Text string `json:"text"`
		Chat struct {
			ID int64 `json:"id"`
		} `json:"chat"`
	} `json:"message"`
}

func (a *Agent) pollTelegramOnce(ctx context.Context) error {
	a.state.mu.Lock()
	offset := a.state.TelegramOffset
	a.state.mu.Unlock()

	endpoint := fmt.Sprintf("%s/bot%s/getUpdates?timeout=20&offset=%d", a.tg.baseURL, a.tg.token, offset)
	reqCtx, cancel := context.WithTimeout(ctx, 30*time.Second)
	defer cancel()

	req, err := http.NewRequestWithContext(reqCtx, http.MethodGet, endpoint, nil)
	if err != nil {
		return err
	}
	resp, err := a.httpClient.Do(req)
	if err != nil {
		return err
	}
	defer resp.Body.Close()
	if resp.StatusCode < 200 || resp.StatusCode >= 300 {
		return fmt.Errorf("telegram getUpdates HTTP %d", resp.StatusCode)
	}
	var data struct {
		OK     bool       `json:"ok"`
		Result []tgUpdate `json:"result"`
	}
	if err := json.NewDecoder(io.LimitReader(resp.Body, 1024*1024)).Decode(&data); err != nil {
		return err
	}
	for _, u := range data.Result {
		a.state.mu.Lock()
		if u.UpdateID+1 > a.state.TelegramOffset {
			a.state.TelegramOffset = u.UpdateID + 1
		}
		a.state.mu.Unlock()
		_ = a.state.save()

		if u.Message == nil {
			continue
		}
		// Fail-closed: silently drop any message outside the single configured owner chat ID.
		if !a.tg.IsAuthorizedChat(u.Message.Chat.ID) {
			continue
		}
		reply := a.HandleTelegramCommand(ctx, u.Message.Text)
		if reply != "" {
			_ = a.tg.Send(ctx, reply)
		}
	}
	return nil
}

func (a *Agent) HandleTelegramCommand(ctx context.Context, raw string) string {
	text := strings.TrimSpace(raw)
	if text == "" {
		return ""
	}
	parts := strings.SplitN(text, " ", 2)
	cmd := strings.ToLower(strings.TrimSpace(parts[0]))
	arg := ""
	if len(parts) == 2 {
		arg = strings.TrimSpace(parts[1])
	}

	switch cmd {
	case "/start", "/help":
		return strings.Join([]string{
			"Sentinel PR & Sales Agent (híbrido anti-ban):",
			"/status — estado del agente y contadores",
			"/radar — buscar prospectos nuevos (GitHub/HN/Reddit) y preparar borradores",
			"/scan <https://github.com/owner/repo> [es|en] — escaneo offline debt-radar",
			"/draft <texto o mensaje recibido> — redactar respuesta humana (anti-IA)",
			"/post <x|linkedin|reddit|hn> <tema> — borrador de post listo para copiar",
			"/reply <email> | <asunto> | <texto> — enviar correo desde Sentinel-IA vía Resend",
		}, "\n")

	case "/status":
		a.state.mu.Lock()
		leads := len(a.state.ProcessedLeads)
		orders := len(a.state.ProcessedOrders)
		mails := len(a.state.ProcessedMails)
		seen := len(a.state.SeenProspects)
		lastRadar := "nunca"
		if !a.state.LastRadarAt.IsZero() {
			lastRadar = a.state.LastRadarAt.Format(time.RFC3339)
		}
		a.state.mu.Unlock()
		return fmt.Sprintf("Estado: OK\nAuto-reply leads: %v\nLímite radar/día: %d\nLeads procesados: %d\nPedidos notificados: %d\nCorreos atendidos: %d\nProspectos vistos: %d\nÚltimo radar: %s",
			a.cfg.AutoReplyEmail, a.cfg.DailyLimit, leads, orders, mails, seen, lastRadar)

	case "/radar":
		digest, _, err := a.RunRadar(ctx)
		if err != nil {
			return "Error en /radar: " + err.Error()
		}
		return digest

	case "/scan":
		if arg == "" {
			return "Uso: /scan https://github.com/owner/repo [es|en]"
		}
		fields := strings.Fields(arg)
		repoURL := fields[0]
		lang := "es"
		if len(fields) >= 2 && strings.EqualFold(fields[1], "en") {
			lang = "en"
		}
		rep, err := ScanPublicRepo(ctx, repoURL)
		if err != nil {
			return "Error escaneando repo: " + err.Error()
		}
		return FormatScanSummary(repoURL, rep, lang)

	case "/draft":
		if arg == "" {
			return "Uso: /draft <pega el mensaje recibido o el contexto>"
		}
		lang := detectLang(arg)
		return a.voice.DraftReply(ctx, lang, "Telegram draft request", arg)

	case "/post":
		if arg == "" {
			return "Uso: /post <x|linkedin|reddit|hn> <tema>"
		}
		pf := strings.SplitN(arg, " ", 2)
		channel := pf[0]
		topic := "Sentinel-IA v1.0.0 local-first security scanner"
		if len(pf) == 2 && strings.TrimSpace(pf[1]) != "" {
			topic = strings.TrimSpace(pf[1])
		}
		return a.voice.DraftSocialPost(ctx, channel, topic)

	case "/reply":
		segs := strings.SplitN(arg, "|", 3)
		if len(segs) != 3 {
			return "Uso: /reply email@dominio.com | Asunto | Mensaje"
		}
		to := strings.TrimSpace(segs[0])
		subject := strings.TrimSpace(segs[1])
		body := strings.TrimSpace(segs[2])
		if _, err := mail.ParseAddress(to); err != nil || subject == "" || body == "" {
			return "Datos inválidos. Verifica email, asunto y mensaje."
		}
		if err := a.sendResendEmail(ctx, "", to, subject, body); err != nil {
			return "Error enviando correo: " + err.Error()
		}
		return fmt.Sprintf("Correo enviado a %s (%s).", to, subject)

	default:
		return "Comando no reconocido. Usa /help."
	}
}
