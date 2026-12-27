package main

import (
	"encoding/json"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/sentinel-ai/sentinel/internal/licensing"
)

func TestLicenseToolKeygenIssueVerifyAndTamper(t *testing.T) {
	dir := t.TempDir()
	privPath := filepath.Join(dir, "keys", "license_ed25519.key")
	pubPath := filepath.Join(dir, "keys", "license_ed25519.pub")

	// 1. Keygen
	if _, err := run([]string{"keygen", "--priv", privPath, "--pub", pubPath}); err != nil {
		t.Fatalf("keygen failed: %v", err)
	}

	privInfo, err := os.Stat(privPath)
	if err != nil {
		t.Fatalf("stat priv: %v", err)
	}
	if perm := privInfo.Mode().Perm(); perm != 0o600 {
		t.Fatalf("expected private key perm 0600, got %o", perm)
	}

	pubInfo, err := os.Stat(pubPath)
	if err != nil {
		t.Fatalf("stat pub: %v", err)
	}
	if perm := pubInfo.Mode().Perm(); perm != 0o644 {
		t.Fatalf("expected public key perm 0644, got %o", perm)
	}

	// 2. Keygen without --force must NOT overwrite
	if _, err := run([]string{"keygen", "--priv", privPath, "--pub", pubPath}); err == nil {
		t.Fatal("expected keygen without --force to fail when keys exist")
	}

	// 3. Issue enterprise license
	issueJSON, err := run([]string{
		"issue",
		"--priv", privPath,
		"--customer", "Acme Sec",
		"--edition", "enterprise",
		"--seats", "5",
		"--days", "365",
		"--features", "commercial_use,enterprise_plans,offline_ed25519",
	})
	if err != nil {
		t.Fatalf("issue failed: %v", err)
	}
	var issued issueOutput
	if err := json.Unmarshal([]byte(issueJSON), &issued); err != nil {
		t.Fatalf("unmarshal issue output: %v", err)
	}
	if issued.Token == "" || issued.MaxSeats != 5 || issued.Edition != "enterprise" {
		t.Fatalf("unexpected issued output: %+v", issued)
	}

	// 4. Verify valid token
	verifyJSON, err := run([]string{"verify", "--pub", pubPath, "--token", issued.Token})
	if err != nil {
		t.Fatalf("verify failed: %v", err)
	}
	var status licensing.LicenseStatus
	if err := json.Unmarshal([]byte(verifyJSON), &status); err != nil {
		t.Fatalf("unmarshal verify output: %v", err)
	}
	if status.Edition != licensing.EditionEnterprise || status.Customer != "Acme Sec" || !status.HasFeature("enterprise_plans") {
		t.Fatalf("unexpected verified status: %+v", status)
	}

	// 5. Tamper 1 byte -> must fall back to Community Edition
	parts := strings.Split(issued.Token, ".")
	if len(parts) != 2 {
		t.Fatalf("expected 2-part token, got %d", len(parts))
	}
	payloadBytes := []byte(parts[0])
	if payloadBytes[0] == 'A' {
		payloadBytes[0] = 'B'
	} else {
		payloadBytes[0] = 'A'
	}
	tampered := string(payloadBytes) + "." + parts[1]

	tamperJSON, err := run([]string{"verify", "--pub", pubPath, "--token", tampered})
	if err != nil {
		t.Fatalf("verify tampered returned error: %v", err)
	}
	var tamperStatus licensing.LicenseStatus
	if err := json.Unmarshal([]byte(tamperJSON), &tamperStatus); err != nil {
		t.Fatalf("unmarshal tampered verify output: %v", err)
	}
	if tamperStatus.Edition != licensing.EditionCommunity {
		t.Fatalf("expected tampered token to fall back to community, got %s", tamperStatus.Edition)
	}
}
