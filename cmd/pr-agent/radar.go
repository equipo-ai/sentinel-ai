package main

import (
	"context"
	"encoding/json"
	"encoding/xml"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"os"
	"os/exec"
	"regexp"
	"strings"
	"time"

	"github.com/sentinel-ai/sentinel/internal/integrations"
)

var githubRepoRegex = regexp.MustCompile(`^https://github\.com/([A-Za-z0-9._-]+)/([A-Za-z0-9._-]+?)(?:\.git)?/?$`)

type Prospect struct {
	Source  string `json:"source"`
	Title   string `json:"title"`
	URL     string `json:"url"`
	RepoURL string `json:"repo_url,omitempty"`
	Summary string `json:"summary"`
}

func ValidateGitHubRepoURL(raw string) (string, error) {
	u := strings.TrimSpace(raw)
	m := githubRepoRegex.FindStringSubmatch(u)
	if m == nil {
		return "", fmt.Errorf("only public https://github.com/owner/repo URLs are allowed (got %q)", raw)
	}
	owner, repo := m[1], m[2]
	if owner == "." || owner == ".." || repo == "." || repo == ".." {
		return "", fmt.Errorf("invalid GitHub owner/repo in %q", raw)
	}
	return fmt.Sprintf("https://github.com/%s/%s", owner, repo), nil
}

func ScanPublicRepo(ctx context.Context, rawURL string) (*integrations.DebtRadarReport, error) {
	cleanURL, err := ValidateGitHubRepoURL(rawURL)
	if err != nil {
		return nil, err
	}
	tmpDir, err := os.MkdirTemp("", "sentinel-pr-scan-*")
	if err != nil {
		return nil, err
	}
	defer os.RemoveAll(tmpDir)

	scanCtx, cancel := context.WithTimeout(ctx, 60*time.Second)
	defer cancel()

	cmd := exec.CommandContext(scanCtx, "git", "clone", "--depth", "1", "--single-branch", "--", cleanURL, tmpDir)
	cmd.Env = append(os.Environ(), "GIT_TERMINAL_PROMPT=0")
	if out, err := cmd.CombinedOutput(); err != nil {
		return nil, fmt.Errorf("git clone failed: %w (%s)", err, strings.TrimSpace(string(out)))
	}

	cli := integrations.NewDebtRadarClient(integrations.DebtRadarConfig{
		BinaryPath: "/nonexistent/debt-radar",
	}, nil)
	rep, err := cli.Scan(scanCtx, tmpDir)
	if err != nil {
		return nil, err
	}
	return &rep, nil
}

func FormatScanSummary(repoURL string, rep *integrations.DebtRadarReport, lang string) string {
	if lang == "es" {
		return fmt.Sprintf("Escaneo offline completado: %s\nScore: %d/100 | Ficheros: %d\nCríticos: %d | Altos: %d | Medios: %d | Bajos: %d\n%s",
			repoURL, rep.Score, rep.ScannedFiles,
			rep.Summary.Critical, rep.Summary.High, rep.Summary.Medium, rep.Summary.Low,
			formatFindingsBullets(rep, "es"))
	}
	return fmt.Sprintf("Offline scan completed: %s\nScore: %d/100 | Files: %d\nCritical: %d | High: %d | Medium: %d | Low: %d\n%s",
		repoURL, rep.Score, rep.ScannedFiles,
		rep.Summary.Critical, rep.Summary.High, rep.Summary.Medium, rep.Summary.Low,
		formatFindingsBullets(rep, "en"))
}

func (a *Agent) RunRadar(ctx context.Context) (string, int, error) {
	var candidates []Prospect
	candidates = append(candidates, a.fetchGitHubProspects(ctx)...)
	candidates = append(candidates, a.fetchHNProspects(ctx)...)
	candidates = append(candidates, a.fetchRedditProspects(ctx)...)

	var picked []Prospect
	a.state.mu.Lock()
	for _, c := range candidates {
		key := strings.ToLower(strings.TrimSpace(c.URL))
		if key == "" || a.state.SeenProspects[key] {
			continue
		}
		a.state.SeenProspects[key] = true
		picked = append(picked, c)
		if len(picked) >= a.cfg.DailyLimit {
			break
		}
	}
	a.state.LastRadarAt = time.Now().UTC()
	a.state.mu.Unlock()
	_ = a.state.save()

	if len(picked) == 0 {
		return "Radar diario Sentinel-IA: sin prospectos nuevos hoy.", 0, nil
	}

	var b strings.Builder
	fmt.Fprintf(&b, "Radar diario Sentinel-IA (%d prospectos, límite anti-ban %d/día)\n", len(picked), a.cfg.DailyLimit)
	preScanned := 0
	for i, p := range picked {
		var rep *integrations.DebtRadarReport
		if p.RepoURL != "" && preScanned < 2 {
			if r, err := ScanPublicRepo(ctx, p.RepoURL); err == nil {
				rep = r
				preScanned++
			}
		}
		draft := a.voice.DraftColdDM(ctx, p, rep)
		fmt.Fprintf(&b, "\n%d. [%s] %s\nURL: %s\n", i+1, p.Source, p.Title, p.URL)
		if rep != nil {
			fmt.Fprintf(&b, "Pre-scan: %d/100 (%d crit, %d high, %d med, %d files)\n",
				rep.Score, rep.Summary.Critical, rep.Summary.High, rep.Summary.Medium, rep.ScannedFiles)
		}
		fmt.Fprintf(&b, "Borrador (sin link/precio):\n%s\n", draft)
	}
	b.WriteString("\nEnvía manualmente (máx. 5/día) y si responden 'sí', usa /scan <repo> en este bot.")
	return b.String(), len(picked), nil
}

func (a *Agent) fetchGitHubProspects(ctx context.Context) []Prospect {
	since := time.Now().UTC().AddDate(0, 0, -7).Format("2006-01-02")
	q := fmt.Sprintf("saas OR mcp OR ai-agent pushed:>%s stars:5..500 archived:false fork:false", since)
	endpoint := fmt.Sprintf("%s/search/repositories?q=%s&sort=updated&order=desc&per_page=8",
		a.cfg.GitHubAPIBase, url.QueryEscape(q))
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, endpoint, nil)
	if err != nil {
		return nil
	}
	req.Header.Set("Accept", "application/vnd.github+json")
	req.Header.Set("User-Agent", "sentinel-pr-agent/1.1 (+https://github.com/equipo-ai/sentinel-ai)")
	if a.cfg.GitHubToken != "" {
		req.Header.Set("Authorization", "Bearer "+a.cfg.GitHubToken)
	}
	resp, err := a.httpClient.Do(req)
	if err != nil {
		return nil
	}
	defer resp.Body.Close()
	if resp.StatusCode < 200 || resp.StatusCode >= 300 {
		return nil
	}
	var payload struct {
		Items []struct {
			FullName        string `json:"full_name"`
			HTMLURL         string `json:"html_url"`
			Description     string `json:"description"`
			StargazersCount int    `json:"stargazers_count"`
			Language        string `json:"language"`
		} `json:"items"`
	}
	if err := json.NewDecoder(io.LimitReader(resp.Body, 512*1024)).Decode(&payload); err != nil {
		return nil
	}
	out := make([]Prospect, 0, len(payload.Items))
	for _, it := range payload.Items {
		clean, err := ValidateGitHubRepoURL(it.HTMLURL)
		if err != nil {
			continue
		}
		summary := strings.TrimSpace(it.Description)
		if summary == "" {
			summary = fmt.Sprintf("%s repo (%d stars)", it.Language, it.StargazersCount)
		} else {
			summary = fmt.Sprintf("%s (%s, %d stars)", summary, it.Language, it.StargazersCount)
		}
		out = append(out, Prospect{
			Source:  "GitHub",
			Title:   it.FullName,
			URL:     clean,
			RepoURL: clean,
			Summary: summary,
		})
	}
	return out
}

func (a *Agent) fetchHNProspects(ctx context.Context) []Prospect {
	endpoint := a.cfg.HNAlgoliaBase + "/api/v1/search_by_date?tags=show_hn&hitsPerPage=15"
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, endpoint, nil)
	if err != nil {
		return nil
	}
	req.Header.Set("User-Agent", "sentinel-pr-agent/1.1 (+https://github.com/equipo-ai/sentinel-ai)")
	resp, err := a.httpClient.Do(req)
	if err != nil {
		return nil
	}
	defer resp.Body.Close()
	if resp.StatusCode < 200 || resp.StatusCode >= 300 {
		return nil
	}
	var payload struct {
		Hits []struct {
			ObjectID string `json:"objectID"`
			Title    string `json:"title"`
			URL      string `json:"url"`
		} `json:"hits"`
	}
	if err := json.NewDecoder(io.LimitReader(resp.Body, 512*1024)).Decode(&payload); err != nil {
		return nil
	}
	var out []Prospect
	for _, h := range payload.Hits {
		low := strings.ToLower(h.Title + " " + h.URL)
		if !strings.Contains(low, "github.com") &&
			!strings.Contains(low, "saas") &&
			!strings.Contains(low, "security") &&
			!strings.Contains(low, "mcp") &&
			!strings.Contains(low, "agent") {
			continue
		}
		repo := ""
		if clean, err := ValidateGitHubRepoURL(h.URL); err == nil {
			repo = clean
		}
		hnURL := fmt.Sprintf("https://news.ycombinator.com/item?id=%s", h.ObjectID)
		out = append(out, Prospect{
			Source:  "Show HN",
			Title:   h.Title,
			URL:     hnURL,
			RepoURL: repo,
			Summary: "Recent Show HN launch",
		})
	}
	return out
}

type redditAtomFeed struct {
	Entries []struct {
		Title string `xml:"title"`
		Link  struct {
			Href string `xml:"href,attr"`
		} `xml:"link"`
	} `xml:"entry"`
}

func (a *Agent) fetchRedditProspects(ctx context.Context) []Prospect {
	subs := []string{"SideProject", "SaaS", "golang", "rust"}
	var out []Prospect
	for _, sub := range subs {
		endpoint := fmt.Sprintf("%s/r/%s/new/.rss?limit=6", a.cfg.RedditBaseURL, sub)
		req, err := http.NewRequestWithContext(ctx, http.MethodGet, endpoint, nil)
		if err != nil {
			continue
		}
		req.Header.Set("User-Agent", "sentinel-pr-agent/1.1 (passive RSS reader; +https://github.com/equipo-ai/sentinel-ai)")
		resp, err := a.httpClient.Do(req)
		if err != nil {
			continue
		}
		raw, _ := io.ReadAll(io.LimitReader(resp.Body, 512*1024))
		resp.Body.Close()
		if resp.StatusCode < 200 || resp.StatusCode >= 300 {
			continue
		}
		var feed redditAtomFeed
		if err := xml.Unmarshal(raw, &feed); err != nil {
			continue
		}
		for _, e := range feed.Entries {
			low := strings.ToLower(e.Title)
			if strings.Contains(low, "launch") || strings.Contains(low, "feedback") ||
				strings.Contains(low, "security") || strings.Contains(low, "audit") ||
				strings.Contains(low, "mcp") || strings.Contains(low, "saas") {
				out = append(out, Prospect{
					Source:  "r/" + sub,
					Title:   strings.TrimSpace(e.Title),
					URL:     strings.TrimSpace(e.Link.Href),
					Summary: "Recent thread on r/" + sub,
				})
				break
			}
		}
	}
	return out
}
