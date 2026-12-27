package ollama

import (
	"bytes"
	"context"
	"encoding/json"
	"io"
	"net/http"
	"testing"
)

type roundTripFunc func(*http.Request) (*http.Response, error)

func (f roundTripFunc) RoundTrip(r *http.Request) (*http.Response, error) {
	return f(r)
}

func jsonResponse(status int, v any) *http.Response {
	b, _ := json.Marshal(v)
	return &http.Response{
		StatusCode: status,
		Header:     http.Header{"Content-Type": []string{"application/json"}},
		Body:       io.NopCloser(bytes.NewReader(b)),
	}
}

func TestHealthCheckAndGenerate(t *testing.T) {
	cli := NewClient("http://ollama.local:11434")
	cli.HTTPClient = &http.Client{
		Transport: roundTripFunc(func(r *http.Request) (*http.Response, error) {
			switch r.URL.Path {
			case "/api/tags":
				if r.Method != http.MethodGet {
					return jsonResponse(http.StatusMethodNotAllowed, map[string]string{"error": "bad method"}), nil
				}
				return jsonResponse(http.StatusOK, map[string]any{
					"models": []map[string]string{{"name": "llama3.2:latest"}},
				}), nil
			case "/api/generate":
				var req GenerateRequest
				if err := json.NewDecoder(r.Body).Decode(&req); err != nil {
					return jsonResponse(http.StatusBadRequest, map[string]string{"error": err.Error()}), nil
				}
				if req.Stream {
					return jsonResponse(http.StatusBadRequest, map[string]string{"error": "expected stream=false"}), nil
				}
				return jsonResponse(http.StatusOK, GenerateResponse{
					Model:    req.Model,
					Response: "sentinel-ok",
					Done:     true,
				}), nil
			default:
				return jsonResponse(http.StatusNotFound, map[string]string{"error": "not found"}), nil
			}
		}),
	}

	models, err := cli.HealthCheck(context.Background())
	if err != nil {
		t.Fatalf("HealthCheck failed: %v", err)
	}
	if len(models) != 1 || models[0] != "llama3.2:latest" {
		t.Fatalf("unexpected models: %v", models)
	}

	out, err := cli.Generate(context.Background(), "llama3.2", "sys", "ping")
	if err != nil {
		t.Fatalf("Generate failed: %v", err)
	}
	if out != "sentinel-ok" {
		t.Fatalf("expected sentinel-ok, got %q", out)
	}
}

func TestProposeActionFencedAndPlainJSON(t *testing.T) {
	reply := "```json\n{\"command\":\"nmap\",\"args\":[\"-sV\",\"203.0.113.10\"],\"targets\":[\"203.0.113.10\"]}\n```"
	status := http.StatusOK

	var captured GenerateRequest
	cli := NewClient("http://ollama.local:11434")
	cli.HTTPClient = &http.Client{
		Transport: roundTripFunc(func(r *http.Request) (*http.Response, error) {
			if status != http.StatusOK {
				return &http.Response{
					StatusCode: status,
					Header:     http.Header{},
					Body:       io.NopCloser(bytes.NewBufferString("model not found")),
				}, nil
			}
			_ = json.NewDecoder(r.Body).Decode(&captured)
			return jsonResponse(http.StatusOK, GenerateResponse{
				Model:    "llama3.2",
				Response: reply,
				Done:     true,
			}), nil
		}),
	}

	intent, err := cli.ProposeAction(context.Background(), "llama3.2", "scan 203.0.113.10")
	if err != nil {
		t.Fatalf("ProposeAction failed: %v", err)
	}
	if captured.Format != "json" {
		t.Fatalf("expected format=json, got %q", captured.Format)
	}
	if np, ok := captured.Options["num_predict"].(float64); !ok || np != 256 {
		t.Fatalf("expected options.num_predict=256, got %+v", captured.Options)
	}
	if intent.Command != "nmap" || len(intent.Args) != 2 || intent.Targets[0] != "203.0.113.10" {
		t.Fatalf("unexpected intent: %+v", intent)
	}

	// Malformed JSON should fail
	reply = "I cannot help with that."
	if _, err := cli.ProposeAction(context.Background(), "llama3.2", "bad"); err == nil {
		t.Fatal("expected error for non-JSON model output")
	}

	// Non-2xx status should fail
	status = http.StatusNotFound
	if _, err := cli.Generate(context.Background(), "missing", "", "hi"); err == nil {
		t.Fatal("expected error for HTTP 404")
	}
}

func TestEmbedEndpoint(t *testing.T) {
	cli := NewClient("http://ollama.local:11434")
	cli.HTTPClient = &http.Client{
		Transport: roundTripFunc(func(r *http.Request) (*http.Response, error) {
			if r.URL.Path != "/api/embeddings" || r.Method != http.MethodPost {
				return jsonResponse(http.StatusNotFound, map[string]string{"error": "unexpected path"}), nil
			}
			var req EmbeddingsRequest
			if err := json.NewDecoder(r.Body).Decode(&req); err != nil {
				return jsonResponse(http.StatusBadRequest, map[string]string{"error": err.Error()}), nil
			}
			return jsonResponse(http.StatusOK, EmbeddingsResponse{
				Embedding: []float32{0.25, 0.5, 0.75},
			}), nil
		}),
	}

	vec, err := cli.Embed(context.Background(), "nomic-embed-text", "port 80 nginx")
	if err != nil {
		t.Fatalf("Embed failed: %v", err)
	}
	if len(vec) != 3 || vec[0] != 0.25 || vec[2] != 0.75 {
		t.Fatalf("unexpected embedding: %v", vec)
	}
}
