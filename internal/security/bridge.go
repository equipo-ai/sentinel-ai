package security

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"net"
	"os"
	"os/exec"
	"path/filepath"
	"strings"

	"github.com/sentinel-ai/sentinel/internal/protocol"
)

type PolicyBridge struct {
	binaryPath string
}

func NewPolicyBridge(binaryPath string) (*PolicyBridge, error) {
	if binaryPath == "" {
		found, err := LocatePolicyBinary()
		if err != nil {
			return nil, err
		}
		binaryPath = found
	}
	if _, err := os.Stat(binaryPath); err != nil {
		return nil, fmt.Errorf("sentinel-policy binary not found at %s: %w", binaryPath, err)
	}
	return &PolicyBridge{binaryPath: binaryPath}, nil
}

func (b *PolicyBridge) BinaryPath() string { return b.binaryPath }

func LocatePolicyBinary() (string, error) {
	if envPath := os.Getenv("SENTINEL_POLICY_BIN"); envPath != "" {
		if _, err := os.Stat(envPath); err == nil {
			return envPath, nil
		}
	}

	candidates := []string{
		"security/rust-sandbox/target/release/sentinel-policy",
		"security/rust-sandbox/target/debug/sentinel-policy",
	}

	if exe, err := os.Executable(); err == nil {
		dir := filepath.Dir(exe)
		candidates = append(candidates,
			filepath.Join(dir, "sentinel-policy"),
			filepath.Join(dir, "..", "security", "rust-sandbox", "target", "release", "sentinel-policy"),
			filepath.Join(dir, "..", "security", "rust-sandbox", "target", "debug", "sentinel-policy"),
		)
	}

	// Walk upward from cwd to locate repo root during `go test` inside subpackages
	if cwd, err := os.Getwd(); err == nil {
		cur := cwd
		for range 6 {
			candidates = append(candidates,
				filepath.Join(cur, "security", "rust-sandbox", "target", "release", "sentinel-policy"),
				filepath.Join(cur, "security", "rust-sandbox", "target", "debug", "sentinel-policy"),
			)
			parent := filepath.Dir(cur)
			if parent == cur {
				break
			}
			cur = parent
		}
	}

	for _, c := range candidates {
		if info, err := os.Stat(c); err == nil && !info.IsDir() {
			return c, nil
		}
	}
	return "", errors.New("could not locate sentinel-policy binary (run `cargo build --release --manifest-path security/rust-sandbox/Cargo.toml`)")
}

func DiscoverLocalHostIPs() []string {
	seen := make(map[string]struct{})
	var ips []string
	ifaces, err := net.Interfaces()
	if err != nil {
		return nil
	}
	for _, iface := range ifaces {
		addrs, err := iface.Addrs()
		if err != nil {
			continue
		}
		for _, addr := range addrs {
			var ip net.IP
			switch v := addr.(type) {
			case *net.IPNet:
				ip = v.IP
			case *net.IPAddr:
				ip = v.IP
			}
			if ip == nil {
				continue
			}
			s := ip.String()
			if _, ok := seen[s]; !ok {
				seen[s] = struct{}{}
				ips = append(ips, s)
			}
		}
	}
	return ips
}

func (b *PolicyBridge) withLocalIPs(req protocol.PolicyRequest) protocol.PolicyRequest {
	seen := make(map[string]struct{}, len(req.Scope.LocalHostIPs))
	merged := append([]string(nil), req.Scope.LocalHostIPs...)
	for _, ip := range merged {
		seen[ip] = struct{}{}
	}
	for _, ip := range DiscoverLocalHostIPs() {
		if _, ok := seen[ip]; !ok {
			seen[ip] = struct{}{}
			merged = append(merged, ip)
		}
	}
	req.Scope.LocalHostIPs = merged
	return req
}

func (b *PolicyBridge) Evaluate(ctx context.Context, req protocol.PolicyRequest) (protocol.PolicyDecision, error) {
	req = b.withLocalIPs(req)
	payload, err := json.Marshal(req)
	if err != nil {
		return protocol.PolicyDecision{}, fmt.Errorf("marshal PolicyRequest: %w", err)
	}

	cmd := exec.CommandContext(ctx, b.binaryPath, "eval")
	cmd.Stdin = bytes.NewReader(payload)
	var stdout, stderr bytes.Buffer
	cmd.Stdout = &stdout
	cmd.Stderr = &stderr

	if err := cmd.Run(); err != nil {
		return protocol.PolicyDecision{}, fmt.Errorf("sentinel-policy eval failed: %w (stderr: %s)", err, strings.TrimSpace(stderr.String()))
	}

	var decision protocol.PolicyDecision
	if err := json.Unmarshal(stdout.Bytes(), &decision); err != nil {
		return protocol.PolicyDecision{}, fmt.Errorf("decode PolicyDecision: %w (raw: %s)", err, strings.TrimSpace(stdout.String()))
	}
	return decision, nil
}

func (b *PolicyBridge) Execute(ctx context.Context, req protocol.PolicyRequest) (protocol.ExecResult, error) {
	req = b.withLocalIPs(req)
	payload, err := json.Marshal(req)
	if err != nil {
		return protocol.ExecResult{}, fmt.Errorf("marshal PolicyRequest: %w", err)
	}

	cmd := exec.CommandContext(ctx, b.binaryPath, "exec")
	cmd.Stdin = bytes.NewReader(payload)
	var stdout, stderr bytes.Buffer
	cmd.Stdout = &stdout
	cmd.Stderr = &stderr

	runErr := cmd.Run()
	if runErr != nil {
		var exitErr *exec.ExitError
		if errors.As(runErr, &exitErr) {
			if exitErr.ExitCode() == 10 {
				// Policy denied: Rust wrote PolicyDecision JSON to stdout
				var dec protocol.PolicyDecision
				if err := json.Unmarshal(stdout.Bytes(), &dec); err == nil {
					return protocol.ExecResult{
						Decision: dec,
						ExitCode: exitErr.ExitCode(),
						Stderr:   strings.TrimSpace(stderr.String()),
					}, fmt.Errorf("policy denied (%s): %s", dec.RuleID, dec.Reason)
				}
			}
			// Child executed inside sandbox and exited non-zero: decode structured ExecResult if present
			var res protocol.ExecResult
			if stdout.Len() > 0 && json.Unmarshal(stdout.Bytes(), &res) == nil {
				return res, fmt.Errorf("sandboxed command exited with code %d: %s", res.ExitCode, strings.TrimSpace(res.Stderr))
			}
		}
		return protocol.ExecResult{}, fmt.Errorf("sentinel-policy exec failed: %w (stderr: %s)", runErr, strings.TrimSpace(stderr.String()))
	}

	var res protocol.ExecResult
	if err := json.Unmarshal(stdout.Bytes(), &res); err != nil {
		return protocol.ExecResult{}, fmt.Errorf("decode ExecResult: %w (raw: %s)", err, strings.TrimSpace(stdout.String()))
	}
	return res, nil
}
