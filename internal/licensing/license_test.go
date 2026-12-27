package licensing

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

func TestLicenseSignVerifyAndFailClosed(t *testing.T) {
	pub, priv, err := GenerateKeypair()
	if err != nil {
		t.Fatalf("GenerateKeypair failed: %v", err)
	}
	otherPub, _, err := GenerateKeypair()
	if err != nil {
		t.Fatalf("GenerateKeypair 2 failed: %v", err)
	}

	now := time.Now().UTC()
	payload := LicensePayload{
		LicenseID: "ENT-2026-001",
		Customer:  "Acme Security Lab",
		Edition:   EditionEnterprise,
		Features:  []string{"conclave_plans", "sentinel_hub"},
		MaxSeats:  25,
		IssuedAt:  now.Add(-time.Hour),
		ExpiresAt: now.Add(24 * time.Hour),
	}

	token, err := SignLicense(priv, payload)
	if err != nil {
		t.Fatalf("SignLicense failed: %v", err)
	}

	// Valid Enterprise license
	st := VerifyLicense(pub, token, now)
	if st.Edition != EditionEnterprise || !st.Active || !st.HasFeature("conclave_plans") || st.HasFeature("white_label") {
		t.Fatalf("unexpected valid license status: %+v", st)
	}

	// Expired license fails closed to Community
	expSt := VerifyLicense(pub, token, now.Add(48*time.Hour))
	if expSt.Edition != EditionCommunity {
		t.Fatalf("expected expired license to fall back to community, got %+v", expSt)
	}

	// Wrong public key fails closed to Community
	wrongSt := VerifyLicense(otherPub, token, now)
	if wrongSt.Edition != EditionCommunity {
		t.Fatalf("expected wrong-key license to fall back to community, got %+v", wrongSt)
	}

	// Tampered payload fails closed to Community
	parts := strings.Split(token, ".")
	tampered := "e30." + parts[1]
	tampSt := VerifyLicense(pub, tampered, now)
	if tampSt.Edition != EditionCommunity {
		t.Fatalf("expected tampered license to fall back to community, got %+v", tampSt)
	}

	// White Label edition via file
	wlToken, err := SignLicense(priv, LicensePayload{
		LicenseID: "WL-2026-009",
		Customer:  "RedTeam Partners",
		Edition:   EditionWhiteLabel,
		Features:  []string{"*"},
		IssuedAt:  now,
		ExpiresAt: now.Add(24 * time.Hour),
	})
	if err != nil {
		t.Fatalf("SignLicense WL failed: %v", err)
	}
	licPath := filepath.Join(t.TempDir(), "license.key")
	if err := os.WriteFile(licPath, []byte(wlToken), 0o600); err != nil {
		t.Fatalf("write license file: %v", err)
	}
	fileSt := LoadFromFile(licPath, pub, now)
	if fileSt.Edition != EditionWhiteLabel || !fileSt.HasFeature("conclave_plans") {
		t.Fatalf("unexpected white_label status from file: %+v", fileSt)
	}

	// Missing file returns Community
	missSt := LoadFromFile(filepath.Join(t.TempDir(), "missing.key"), pub, now)
	if missSt.Edition != EditionCommunity {
		t.Fatalf("expected missing file to return community, got %+v", missSt)
	}
}
