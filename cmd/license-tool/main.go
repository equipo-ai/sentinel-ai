package main

import (
	"crypto/ed25519"
	"crypto/rand"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"time"

	"github.com/sentinel-ai/sentinel/internal/licensing"
)

type issueOutput struct {
	LicenseID string    `json:"license_id"`
	Customer  string    `json:"customer"`
	Edition   string    `json:"edition"`
	MaxSeats  int       `json:"max_seats"`
	ExpiresAt time.Time `json:"expires_at"`
	Token     string    `json:"token"`
}

func run(args []string) (string, error) {
	if len(args) == 0 {
		return "", errors.New("usage: sentinel-license-tool <keygen|issue|verify> [flags]")
	}
	switch args[0] {
	case "keygen":
		return runKeygen(args[1:])
	case "issue":
		return runIssue(args[1:])
	case "verify":
		return runVerify(args[1:])
	default:
		return "", fmt.Errorf("unknown subcommand %q (expected keygen, issue, or verify)", args[0])
	}
}

func runKeygen(args []string) (string, error) {
	fs := flag.NewFlagSet("keygen", flag.ContinueOnError)
	privPath := fs.String("priv", "", "Output path for Ed25519 private key (base64, mode 0600)")
	pubPath := fs.String("pub", "", "Output path for Ed25519 public key (base64, mode 0644)")
	force := fs.Bool("force", false, "Overwrite existing key files")
	if err := fs.Parse(args); err != nil {
		return "", err
	}
	if strings.TrimSpace(*privPath) == "" || strings.TrimSpace(*pubPath) == "" {
		return "", errors.New("keygen requires --priv and --pub")
	}

	if !*force {
		if _, err := os.Stat(*privPath); err == nil {
			return "", fmt.Errorf("private key already exists at %s (use --force to overwrite)", *privPath)
		}
		if _, err := os.Stat(*pubPath); err == nil {
			return "", fmt.Errorf("public key already exists at %s (use --force to overwrite)", *pubPath)
		}
	}

	pub, priv, err := licensing.GenerateKeypair()
	if err != nil {
		return "", fmt.Errorf("generate keypair: %w", err)
	}

	if err := os.MkdirAll(filepath.Dir(*privPath), 0o700); err != nil {
		return "", fmt.Errorf("create private key dir: %w", err)
	}
	if err := os.MkdirAll(filepath.Dir(*pubPath), 0o700); err != nil {
		return "", fmt.Errorf("create public key dir: %w", err)
	}

	privB64 := base64.StdEncoding.EncodeToString(priv) + "\n"
	pubB64 := base64.StdEncoding.EncodeToString(pub) + "\n"

	if err := os.WriteFile(*privPath, []byte(privB64), 0o600); err != nil {
		return "", fmt.Errorf("write private key: %w", err)
	}
	if err := os.Chmod(*privPath, 0o600); err != nil {
		return "", fmt.Errorf("chmod private key: %w", err)
	}
	if err := os.WriteFile(*pubPath, []byte(pubB64), 0o644); err != nil {
		return "", fmt.Errorf("write public key: %w", err)
	}
	if err := os.Chmod(*pubPath, 0o644); err != nil {
		return "", fmt.Errorf("chmod public key: %w", err)
	}

	out, err := json.MarshalIndent(map[string]string{
		"status":   "ok",
		"privPath": *privPath,
		"pubPath":  *pubPath,
		"pubKey":   strings.TrimSpace(pubB64),
	}, "", "  ")
	if err != nil {
		return "", err
	}
	return string(out), nil
}

func loadPrivateKey(path string) (ed25519.PrivateKey, error) {
	raw, err := os.ReadFile(path)
	if err != nil {
		return nil, fmt.Errorf("read private key: %w", err)
	}
	encoded := strings.TrimSpace(string(raw))
	decoded, err := base64.StdEncoding.DecodeString(encoded)
	if err != nil {
		decoded, err = base64.RawURLEncoding.DecodeString(encoded)
		if err != nil {
			return nil, fmt.Errorf("decode private key: %w", err)
		}
	}
	if len(decoded) != ed25519.PrivateKeySize {
		return nil, fmt.Errorf("invalid Ed25519 private key length: %d", len(decoded))
	}
	return ed25519.PrivateKey(decoded), nil
}

func randomLicenseID() string {
	var b [6]byte
	if _, err := rand.Read(b[:]); err != nil {
		return fmt.Sprintf("LIC-%d", time.Now().UTC().UnixNano())
	}
	return "LIC-" + strings.ToUpper(hex.EncodeToString(b[:]))
}

func splitFeatures(raw string) []string {
	var out []string
	for _, f := range strings.Split(raw, ",") {
		f = strings.TrimSpace(f)
		if f != "" {
			out = append(out, f)
		}
	}
	return out
}

func runIssue(args []string) (string, error) {
	fs := flag.NewFlagSet("issue", flag.ContinueOnError)
	privPath := fs.String("priv", "", "Path to Ed25519 private key (base64)")
	customer := fs.String("customer", "", "Customer name or organization")
	editionStr := fs.String("edition", string(licensing.EditionEnterprise), "License edition (enterprise or white_label)")
	seats := fs.Int("seats", 1, "Maximum seats")
	days := fs.Int("days", 365, "Validity duration in days")
	featuresRaw := fs.String("features", "commercial_use,enterprise_plans,offline_ed25519", "Comma-separated feature list")
	licID := fs.String("id", "", "Optional explicit license ID")
	if err := fs.Parse(args); err != nil {
		return "", err
	}
	if strings.TrimSpace(*privPath) == "" || strings.TrimSpace(*customer) == "" {
		return "", errors.New("issue requires --priv and --customer")
	}
	if *seats < 1 {
		return "", errors.New("seats must be >= 1")
	}
	if *days < 1 {
		return "", errors.New("days must be >= 1")
	}

	edition := licensing.Edition(strings.TrimSpace(*editionStr))
	if edition != licensing.EditionEnterprise && edition != licensing.EditionWhiteLabel {
		return "", fmt.Errorf("invalid edition %q (expected enterprise or white_label)", *editionStr)
	}

	priv, err := loadPrivateKey(*privPath)
	if err != nil {
		return "", err
	}

	id := strings.TrimSpace(*licID)
	if id == "" {
		id = randomLicenseID()
	}
	now := time.Now().UTC()
	expires := now.AddDate(0, 0, *days)
	payload := licensing.LicensePayload{
		LicenseID: id,
		Customer:  strings.TrimSpace(*customer),
		Edition:   edition,
		Features:  splitFeatures(*featuresRaw),
		MaxSeats:  *seats,
		IssuedAt:  now,
		ExpiresAt: expires,
	}

	token, err := licensing.SignLicense(priv, payload)
	if err != nil {
		return "", fmt.Errorf("sign license: %w", err)
	}

	out, err := json.MarshalIndent(issueOutput{
		LicenseID: id,
		Customer:  payload.Customer,
		Edition:   string(payload.Edition),
		MaxSeats:  payload.MaxSeats,
		ExpiresAt: expires,
		Token:     token,
	}, "", "  ")
	if err != nil {
		return "", err
	}
	return string(out), nil
}

func runVerify(args []string) (string, error) {
	fs := flag.NewFlagSet("verify", flag.ContinueOnError)
	pubPath := fs.String("pub", "", "Path to Ed25519 public key (base64)")
	token := fs.String("token", "", "Signed license token")
	if err := fs.Parse(args); err != nil {
		return "", err
	}
	if strings.TrimSpace(*pubPath) == "" || strings.TrimSpace(*token) == "" {
		return "", errors.New("verify requires --pub and --token")
	}

	rawPub, err := os.ReadFile(*pubPath)
	if err != nil {
		return "", fmt.Errorf("read public key: %w", err)
	}
	pub, err := licensing.ParsePublicKeyBase64(string(rawPub))
	if err != nil {
		return "", fmt.Errorf("parse public key: %w", err)
	}

	status := licensing.VerifyLicense(pub, *token, time.Now().UTC())
	out, err := json.MarshalIndent(status, "", "  ")
	if err != nil {
		return "", err
	}
	return string(out), nil
}

func main() {
	out, err := run(os.Args[1:])
	if err != nil {
		fmt.Fprintf(os.Stderr, "error: %v\n", err)
		os.Exit(1)
	}
	fmt.Println(out)
}
