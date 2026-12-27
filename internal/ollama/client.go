package ollama

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"os"
	"strings"
	"time"

	"github.com/sentinel-ai/sentinel/internal/protocol"
	"github.com/sentinel-ai/sentinel/internal/storage"
)

const DefaultBaseURL = "http://127.0.0.1:11434"

type Client struct {
	BaseURL    string
	HTTPClient *http.Client
}

type GenerateRequest struct {
	Model   string         `json:"model"`
	Prompt  string         `json:"prompt"`
	System  string         `json:"system,omitempty"`
	Format  string         `json:"format,omitempty"`
	Options map[string]any `json:"options,omitempty"`
	Stream  bool           `json:"stream"`
}

type GenerateResponse struct {
	Model    string `json:"model"`
	Response string `json:"response"`
	Done     bool   `json:"done"`
	Error    string `json:"error,omitempty"`
}

type TagsResponse struct {
	Models []struct {
		Name string `json:"name"`
	} `json:"models"`
}

func NewClient(baseURL string) *Client {
	if baseURL == "" {
		if env := os.Getenv("OLLAMA_HOST"); env != "" {
			if strings.HasPrefix(env, "http://") || strings.HasPrefix(env, "https://") {
				baseURL = env
			} else {
				baseURL = "http://" + env
			}
		} else {
			baseURL = DefaultBaseURL
		}
	}
	return &Client{
		BaseURL:    strings.TrimRight(baseURL, "/"),
		HTTPClient: &http.Client{Timeout: 60 * time.Second},
	}
}

func (c *Client) httpClient() *http.Client {
	if c.HTTPClient != nil {
		return c.HTTPClient
	}
	return &http.Client{Timeout: 60 * time.Second}
}

func (c *Client) HealthCheck(ctx context.Context) ([]string, error) {
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, c.BaseURL+"/api/tags", nil)
	if err != nil {
		return nil, err
	}
	resp, err := c.httpClient().Do(req)
	if err != nil {
		return nil, err
	}
	defer resp.Body.Close()

	body, err := io.ReadAll(resp.Body)
	if err != nil {
		return nil, err
	}
	if resp.StatusCode < 200 || resp.StatusCode >= 300 {
		return nil, fmt.Errorf("ollama /api/tags failed (%d): %s", resp.StatusCode, strings.TrimSpace(string(body)))
	}
	var tags TagsResponse
	if err := json.Unmarshal(body, &tags); err != nil {
		return nil, fmt.Errorf("decode ollama tags: %w", err)
	}
	models := make([]string, 0, len(tags.Models))
	for _, m := range tags.Models {
		models = append(models, m.Name)
	}
	return models, nil
}

func (c *Client) Generate(ctx context.Context, model, system, prompt string) (string, error) {
	return c.GenerateWithOptions(ctx, model, system, prompt, "", nil)
}

func (c *Client) GenerateWithOptions(ctx context.Context, model, system, prompt, format string, opts map[string]any) (string, error) {
	if strings.TrimSpace(model) == "" {
		return "", errors.New("ollama model is required")
	}
	reqBody, err := json.Marshal(GenerateRequest{
		Model:   model,
		Prompt:  prompt,
		System:  system,
		Format:  format,
		Options: opts,
		Stream:  false,
	})
	if err != nil {
		return "", err
	}

	req, err := http.NewRequestWithContext(ctx, http.MethodPost, c.BaseURL+"/api/generate", bytes.NewReader(reqBody))
	if err != nil {
		return "", err
	}
	req.Header.Set("Content-Type", "application/json")

	resp, err := c.httpClient().Do(req)
	if err != nil {
		return "", err
	}
	defer resp.Body.Close()

	body, err := io.ReadAll(resp.Body)
	if err != nil {
		return "", err
	}
	if resp.StatusCode < 200 || resp.StatusCode >= 300 {
		return "", fmt.Errorf("ollama /api/generate failed (%d): %s", resp.StatusCode, strings.TrimSpace(string(body)))
	}

	var result GenerateResponse
	if err := json.Unmarshal(body, &result); err != nil {
		return "", fmt.Errorf("decode ollama response: %w", err)
	}
	if result.Error != "" {
		return "", fmt.Errorf("ollama error: %s", result.Error)
	}
	return result.Response, nil
}

const proposeActionSystemPrompt = `You are a Sentinel-IA planning agent. Return ONLY a single valid JSON object matching:
{"command":"<binary>","args":["..."],"cwd":"","targets":["..."],"read_paths":[],"write_paths":[]}
Do not include explanations or markdown outside the JSON object. Every proposed action will be audited by the Sentinel-IA Policy Engine before execution.`

func (c *Client) ProposeAction(ctx context.Context, model, userPrompt string) (protocol.ActionIntent, error) {
	raw, err := c.GenerateWithOptions(
		ctx,
		model,
		proposeActionSystemPrompt,
		userPrompt,
		"json",
		map[string]any{
			"num_predict": 256,
			"temperature": 0.1,
		},
	)
	if err != nil {
		return protocol.ActionIntent{}, err
	}
	cleaned := extractJSONObject(raw)
	var intent protocol.ActionIntent
	if err := json.Unmarshal([]byte(cleaned), &intent); err != nil {
		return protocol.ActionIntent{}, fmt.Errorf("ollama returned invalid ActionIntent JSON: %w (raw: %s)", err, strings.TrimSpace(raw))
	}
	if strings.TrimSpace(intent.Command) == "" {
		return protocol.ActionIntent{}, errors.New("ollama proposed empty command")
	}
	return intent, nil
}

func extractJSONObject(raw string) string {
	s := strings.TrimSpace(raw)
	if strings.HasPrefix(s, "```") {
		if idx := strings.Index(s, "\n"); idx != -1 {
			s = s[idx+1:]
		}
		if end := strings.LastIndex(s, "```"); end != -1 {
			s = s[:end]
		}
		s = strings.TrimSpace(s)
	}
	start := strings.Index(s, "{")
	end := strings.LastIndex(s, "}")
	if start != -1 && end > start {
		return s[start : end+1]
	}
	return s
}

type EmbeddingsRequest struct {
	Model  string `json:"model"`
	Prompt string `json:"prompt"`
}

type EmbeddingsResponse struct {
	Embedding []float32 `json:"embedding"`
	Error     string    `json:"error,omitempty"`
}

// Embed calls Ollama's POST /api/embeddings endpoint.
func (c *Client) Embed(ctx context.Context, model, text string) ([]float32, error) {
	if strings.TrimSpace(model) == "" {
		return nil, errors.New("ollama embedding model is required")
	}
	reqBody, err := json.Marshal(EmbeddingsRequest{
		Model:  model,
		Prompt: text,
	})
	if err != nil {
		return nil, err
	}
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, c.BaseURL+"/api/embeddings", bytes.NewReader(reqBody))
	if err != nil {
		return nil, err
	}
	req.Header.Set("Content-Type", "application/json")

	resp, err := c.httpClient().Do(req)
	if err != nil {
		return nil, err
	}
	defer resp.Body.Close()

	body, err := io.ReadAll(resp.Body)
	if err != nil {
		return nil, err
	}
	if resp.StatusCode < 200 || resp.StatusCode >= 300 {
		return nil, fmt.Errorf("ollama /api/embeddings failed (%d): %s", resp.StatusCode, strings.TrimSpace(string(body)))
	}
	var out EmbeddingsResponse
	if err := json.Unmarshal(body, &out); err != nil {
		return nil, fmt.Errorf("decode ollama embeddings: %w", err)
	}
	if out.Error != "" {
		return nil, fmt.Errorf("ollama embeddings error: %s", out.Error)
	}
	if len(out.Embedding) == 0 {
		return nil, errors.New("ollama returned empty embedding vector")
	}
	return out.Embedding, nil
}

// FallbackEmbedder uses Ollama embeddings when reachable and falls back to
// deterministic local feature-hashing embeddings offline.
type FallbackEmbedder struct {
	Client *Client
	Model  string
	Local  *storage.LocalHashEmbedder
}

func (f *FallbackEmbedder) Embed(ctx context.Context, text string) ([]float32, error) {
	if f.Client != nil && strings.TrimSpace(f.Model) != "" {
		if vec, err := f.Client.Embed(ctx, f.Model, text); err == nil {
			return vec, nil
		}
	}
	local := f.Local
	if local == nil {
		local = storage.NewLocalHashEmbedder(storage.DefaultEmbeddingDim)
	}
	return local.Embed(ctx, text)
}
