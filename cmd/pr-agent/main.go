package main

import (
	"context"
	"encoding/json"
	"fmt"
	"log"
	"net/http"
	"os"
	"os/signal"
	"path/filepath"
	"strconv"
	"strings"
	"sync"
	"syscall"
	"time"
)

const (
	defaultPublicBaseURL  = "https://sentinel.nexusaiholding.com"
	defaultResendURL      = "https://api.resend.com/emails"
	defaultTelegramBase   = "https://api.telegram.org"
	defaultOpenRouterBase = "https://openrouter.ai/api/v1/chat/completions"
	defaultOpenRouterMod  = "nvidia/nemotron-3.5-lightning:free"
	defaultOllamaBase     = "http://127.0.0.1:11434"
	defaultLeadsFile      = "/var/lib/sentinel-leads/leads.jsonl"
	defaultOrdersFile     = "/var/lib/sentinel-leads/orders.jsonl"
	defaultMailTriageFile = "/var/lib/sentinel-leads/mail_triage.jsonl"
	defaultStateDir       = "/var/lib/sentinel-pr-agent"
	defaultDailyLimit     = 5
)

type Config struct {
	TelegramBotToken string
	TelegramChatID   int64
	TelegramAPIBase  string

	ResendAPIKey     string
	ResendURL        string
	LeadFrom         string
	LeadReplyTo      string
	PublicBaseURL    string
	AutoReplyEmail   bool

	LeadsFile      string
	OrdersFile     string
	MailTriageFile string
	StateDir       string

	OllamaBaseURL     string
	OllamaModel       string
	OpenRouterAPIKey  string
	OpenRouterBaseURL string
	OpenRouterModel   string

	GitHubToken    string
	GitHubAPIBase  string
	HNAlgoliaBase  string
	RedditBaseURL  string
	DailyLimit     int
	PollInterval   time.Duration
}

func loadConfigFromEnv() Config {
	chatID, _ := strconv.ParseInt(strings.TrimSpace(os.Getenv("TELEGRAM_CHAT_ID")), 10, 64)
	limit, err := strconv.Atoi(strings.TrimSpace(os.Getenv("PR_DAILY_LIMIT")))
	if err != nil || limit <= 0 || limit > 25 {
		limit = defaultDailyLimit
	}
	autoReply := strings.EqualFold(strings.TrimSpace(os.Getenv("PR_AUTO_REPLY_EMAIL")), "true") ||
		strings.TrimSpace(os.Getenv("PR_AUTO_REPLY_EMAIL")) == "1"

	cfg := Config{
		TelegramBotToken:  strings.TrimSpace(os.Getenv("TELEGRAM_BOT_TOKEN")),
		TelegramChatID:    chatID,
		TelegramAPIBase:   envOr("TELEGRAM_API_BASE", defaultTelegramBase),
		ResendAPIKey:      strings.TrimSpace(os.Getenv("RESEND_API_KEY")),
		ResendURL:         envOr("RESEND_URL", defaultResendURL),
		LeadFrom:          envOr("LEAD_FROM", "Sentinel-IA <sentinel@nexusaiholding.com>"),
		LeadReplyTo:       strings.TrimSpace(os.Getenv("LEAD_REPLY_TO")),
		PublicBaseURL:     strings.TrimRight(envOr("PUBLIC_BASE_URL", defaultPublicBaseURL), "/"),
		AutoReplyEmail:    autoReply,
		LeadsFile:         envOr("LEADS_FILE", defaultLeadsFile),
		OrdersFile:        envOr("ORDERS_FILE", defaultOrdersFile),
		MailTriageFile:    envOr("MAIL_TRIAGE_FILE", defaultMailTriageFile),
		StateDir:          envOr("PR_STATE_DIR", defaultStateDir),
		OllamaBaseURL:     strings.TrimRight(envOr("OLLAMA_BASE_URL", defaultOllamaBase), "/"),
		OllamaModel:       strings.TrimSpace(os.Getenv("OLLAMA_MODEL")),
		OpenRouterAPIKey:  strings.TrimSpace(os.Getenv("OPENROUTER_API_KEY")),
		OpenRouterBaseURL: envOr("OPENROUTER_BASE_URL", defaultOpenRouterBase),
		OpenRouterModel:   envOr("OPENROUTER_MODEL", defaultOpenRouterMod),
		GitHubToken:       strings.TrimSpace(os.Getenv("GITHUB_TOKEN")),
		GitHubAPIBase:     strings.TrimRight(envOr("GITHUB_API_BASE", "https://api.github.com"), "/"),
		HNAlgoliaBase:     strings.TrimRight(envOr("HN_ALGOLIA_BASE", "https://hn.algolia.com"), "/"),
		RedditBaseURL:     strings.TrimRight(envOr("REDDIT_BASE_URL", "https://www.reddit.com"), "/"),
		DailyLimit:        limit,
		PollInterval:      5 * time.Second,
	}
	return cfg
}

func envOr(key, fallback string) string {
	v := strings.TrimSpace(os.Getenv(key))
	if v == "" {
		return fallback
	}
	return v
}

type State struct {
	mu               sync.Mutex      `json:"-"`
	path             string          `json:"-"`
	LeadsOffset      int64           `json:"leads_offset"`
	OrdersOffset     int64           `json:"orders_offset"`
	MailsOffset      int64           `json:"mails_offset"`
	TelegramOffset   int64           `json:"telegram_offset"`
	ProcessedLeads   map[string]bool `json:"processed_leads"`
	ProcessedOrders  map[string]bool `json:"processed_orders"`
	ProcessedMails   map[string]bool `json:"processed_mails"`
	SeenProspects    map[string]bool `json:"seen_prospects"`
	LastRadarAt      time.Time       `json:"last_radar_at,omitempty"`
	StartedAt        time.Time       `json:"started_at"`
}

func loadState(dir string) (*State, error) {
	if err := os.MkdirAll(dir, 0o700); err != nil {
		return nil, err
	}
	p := filepath.Join(dir, "state.json")
	st := &State{
		path:            p,
		ProcessedLeads:  map[string]bool{},
		ProcessedOrders: map[string]bool{},
		ProcessedMails:  map[string]bool{},
		SeenProspects:   map[string]bool{},
		StartedAt:       time.Now().UTC(),
	}
	raw, err := os.ReadFile(p)
	if err != nil {
		if os.IsNotExist(err) {
			return st, nil
		}
		return nil, err
	}
	if err := json.Unmarshal(raw, st); err != nil {
		return nil, fmt.Errorf("parse state %s: %w", p, err)
	}
	if st.ProcessedLeads == nil {
		st.ProcessedLeads = map[string]bool{}
	}
	if st.ProcessedOrders == nil {
		st.ProcessedOrders = map[string]bool{}
	}
	if st.ProcessedMails == nil {
		st.ProcessedMails = map[string]bool{}
	}
	if st.SeenProspects == nil {
		st.SeenProspects = map[string]bool{}
	}
	st.path = p
	return st, nil
}

func (s *State) save() error {
	s.mu.Lock()
	defer s.mu.Unlock()
	b, err := json.MarshalIndent(s, "", "  ")
	if err != nil {
		return err
	}
	tmp := s.path + ".tmp"
	if err := os.WriteFile(tmp, b, 0o600); err != nil {
		return err
	}
	return os.Rename(tmp, s.path)
}

type Agent struct {
	cfg        Config
	state      *State
	httpClient *http.Client
	tg         *TelegramClient
	voice      *VoiceEngine
}

func NewAgent(cfg Config, state *State, httpClient *http.Client) *Agent {
	if httpClient == nil {
		httpClient = &http.Client{Timeout: 35 * time.Second}
	}
	a := &Agent{
		cfg:        cfg,
		state:      state,
		httpClient: httpClient,
	}
	a.tg = NewTelegramClient(cfg.TelegramAPIBase, cfg.TelegramBotToken, cfg.TelegramChatID, httpClient)
	a.voice = NewVoiceEngine(cfg, httpClient)
	return a
}

func main() {
	cmd := "watch"
	if len(os.Args) > 1 {
		cmd = strings.ToLower(strings.TrimSpace(os.Args[1]))
	}
	cfg := loadConfigFromEnv()
	state, err := loadState(cfg.StateDir)
	if err != nil {
		log.Fatalf("[pr-agent] failed to load state: %v", err)
	}
	agent := NewAgent(cfg, state, nil)

	ctx, stop := signal.NotifyContext(context.Background(), syscall.SIGINT, syscall.SIGTERM)
	defer stop()

	switch cmd {
	case "watch":
		if cfg.TelegramBotToken == "" || cfg.TelegramChatID == 0 {
			log.Fatal("[pr-agent] TELEGRAM_BOT_TOKEN and TELEGRAM_CHAT_ID are required for watch mode")
		}
		log.Printf("[pr-agent] starting watch (auto_reply_email=%v daily_limit=%d)", cfg.AutoReplyEmail, cfg.DailyLimit)
		if err := agent.RunWatch(ctx); err != nil && ctx.Err() == nil {
			log.Fatalf("[pr-agent] watch stopped with error: %v", err)
		}
	case "radar":
		digest, count, err := agent.RunRadar(ctx)
		if err != nil {
			log.Fatalf("[pr-agent] radar failed: %v", err)
		}
		fmt.Println(digest)
		if agent.tg.Enabled() && count > 0 {
			if err := agent.tg.Send(ctx, digest); err != nil {
				log.Printf("[pr-agent] warning: telegram send failed: %v", err)
			}
		} else if agent.tg.Enabled() && count == 0 {
			_ = agent.tg.Send(ctx, "Radar diario: hoy no encontré prospectos nuevos que cumplan filtros (cero spam).")
		}
	case "scan":
		if len(os.Args) < 3 {
			log.Fatal("usage: sentinel-pr-agent scan <https://github.com/owner/repo> [es|en]")
		}
		lang := "en"
		if len(os.Args) >= 4 && strings.EqualFold(os.Args[3], "es") {
			lang = "es"
		}
		rep, err := ScanPublicRepo(ctx, os.Args[2])
		if err != nil {
			log.Fatalf("[pr-agent] scan failed: %v", err)
		}
		fmt.Println(FormatScanSummary(os.Args[2], rep, lang))
	case "draft":
		if len(os.Args) < 3 {
			log.Fatal("usage: sentinel-pr-agent draft [es|en] <context>")
		}
		lang := "es"
		startIdx := 2
		if os.Args[2] == "es" || os.Args[2] == "en" {
			lang = os.Args[2]
			startIdx = 3
		}
		input := strings.Join(os.Args[startIdx:], " ")
		fmt.Println(agent.voice.DraftReply(ctx, lang, "", input))
	default:
		log.Fatalf("unknown command %q (use: watch | radar | scan | draft)", cmd)
	}
}
