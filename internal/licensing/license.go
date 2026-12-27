package licensing

import (
	"crypto/ed25519"
	"crypto/rand"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"strings"
	"time"
)

type Edition string

const (
	EditionCommunity  Edition = "community"
	EditionEnterprise Edition = "enterprise"
	EditionWhiteLabel Edition = "white_label"
)

type LicensePayload struct {
	LicenseID string    `json:"license_id"`
	Customer  string    `json:"customer"`
	Edition   Edition   `json:"edition"`
	Features  []string  `json:"features,omitempty"`
	MaxSeats  int       `json:"max_seats,omitempty"`
	IssuedAt  time.Time `json:"issued_at"`
	ExpiresAt time.Time `json:"expires_at"`
}

type LicenseStatus struct {
	Active    bool      `json:"active"`
	Edition   Edition   `json:"edition"`
	LicenseID string    `json:"license_id,omitempty"`
	Customer  string    `json:"customer,omitempty"`
	Features  []string  `json:"features,omitempty"`
	ExpiresAt time.Time `json:"expires_at,omitempty"`
	Reason    string    `json:"reason"`
}

func (s LicenseStatus) HasFeature(feature string) bool {
	if !s.Active {
		return false
	}
	for _, f := range s.Features {
		if f == "*" || strings.EqualFold(f, feature) {
			return true
		}
	}
	return false
}

func CommunityStatus(reason string) LicenseStatus {
	if reason == "" {
		reason = "Community Edition (AGPL-3.0-only)"
	}
	return LicenseStatus{
		Active:  true,
		Edition: EditionCommunity,
		Reason:  reason,
	}
}

func GenerateKeypair() (ed25519.PublicKey, ed25519.PrivateKey, error) {
	return ed25519.GenerateKey(rand.Reader)
}

func SignLicense(priv ed25519.PrivateKey, payload LicensePayload) (string, error) {
	if len(priv) != ed25519.PrivateKeySize {
		return "", errors.New("invalid Ed25519 private key size")
	}
	if payload.LicenseID == "" || payload.Customer == "" {
		return "", errors.New("license_id and customer are required")
	}
	if payload.Edition == "" {
		payload.Edition = EditionEnterprise
	}
	if payload.IssuedAt.IsZero() {
		payload.IssuedAt = time.Now().UTC()
	}
	raw, err := json.Marshal(payload)
	if err != nil {
		return "", fmt.Errorf("marshal license payload: %w", err)
	}
	sig := ed25519.Sign(priv, raw)
	return base64.RawURLEncoding.EncodeToString(raw) + "." + base64.RawURLEncoding.EncodeToString(sig), nil
}

// VerifyLicense validates an offline Ed25519-signed token and fails closed to Community Edition on any error.
func VerifyLicense(pub ed25519.PublicKey, token string, now time.Time) LicenseStatus {
	token = strings.TrimSpace(token)
	if token == "" {
		return CommunityStatus("no license token provided; running Community Edition (AGPL-3.0-only)")
	}
	if len(pub) != ed25519.PublicKeySize {
		return CommunityStatus("invalid public key; falling back to Community Edition (AGPL-3.0-only)")
	}
	parts := strings.Split(token, ".")
	if len(parts) != 2 {
		return CommunityStatus("malformed license token; falling back to Community Edition (AGPL-3.0-only)")
	}
	rawPayload, err := base64.RawURLEncoding.DecodeString(parts[0])
	if err != nil {
		return CommunityStatus("invalid license payload encoding; falling back to Community Edition (AGPL-3.0-only)")
	}
	sig, err := base64.RawURLEncoding.DecodeString(parts[1])
	if err != nil || len(sig) != ed25519.SignatureSize {
		return CommunityStatus("invalid license signature encoding; falling back to Community Edition (AGPL-3.0-only)")
	}
	if !ed25519.Verify(pub, rawPayload, sig) {
		return CommunityStatus("license signature verification failed; falling back to Community Edition (AGPL-3.0-only)")
	}

	var payload LicensePayload
	if err := json.Unmarshal(rawPayload, &payload); err != nil {
		return CommunityStatus("invalid license payload JSON; falling back to Community Edition (AGPL-3.0-only)")
	}
	if now.IsZero() {
		now = time.Now().UTC()
	}
	if !payload.ExpiresAt.IsZero() && now.After(payload.ExpiresAt) {
		return CommunityStatus("license expired; falling back to Community Edition (AGPL-3.0-only)")
	}
	if payload.Edition != EditionEnterprise && payload.Edition != EditionWhiteLabel && payload.Edition != EditionCommunity {
		return CommunityStatus("unknown license edition; falling back to Community Edition (AGPL-3.0-only)")
	}

	return LicenseStatus{
		Active:    true,
		Edition:   payload.Edition,
		LicenseID: payload.LicenseID,
		Customer:  payload.Customer,
		Features:  payload.Features,
		ExpiresAt: payload.ExpiresAt,
		Reason:    fmt.Sprintf("Valid %s license for %s", payload.Edition, payload.Customer),
	}
}

func ParsePublicKeyBase64(encoded string) (ed25519.PublicKey, error) {
	encoded = strings.TrimSpace(encoded)
	if encoded == "" {
		return nil, errors.New("empty public key")
	}
	raw, err := base64.StdEncoding.DecodeString(encoded)
	if err != nil {
		raw, err = base64.RawURLEncoding.DecodeString(encoded)
		if err != nil {
			return nil, fmt.Errorf("decode public key: %w", err)
		}
	}
	if len(raw) != ed25519.PublicKeySize {
		return nil, fmt.Errorf("invalid Ed25519 public key length: %d", len(raw))
	}
	return ed25519.PublicKey(raw), nil
}

func LoadFromFile(path string, pub ed25519.PublicKey, now time.Time) LicenseStatus {
	data, err := os.ReadFile(path)
	if err != nil {
		if os.IsNotExist(err) {
			return CommunityStatus("no Enterprise license file found; running Community Edition (AGPL-3.0-only)")
		}
		return CommunityStatus("could not read license file; running Community Edition (AGPL-3.0-only)")
	}
	if len(pub) == 0 {
		return CommunityStatus("license file present but no public key configured; running Community Edition (AGPL-3.0-only)")
	}
	return VerifyLicense(pub, string(data), now)
}
