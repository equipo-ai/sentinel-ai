package integrations

import (
	"context"
	"fmt"
	"os/exec"

	"github.com/sentinel-ai/sentinel/internal/protocol"
	"github.com/sentinel-ai/sentinel/internal/runtime"
)

type RuntimeStatus struct {
	Name        string
	Available   bool
	Description string
}

type ExecutionRuntime interface {
	Name() string
	Status(ctx context.Context) RuntimeStatus
	DefaultTargetOS() string
	ExecutionMode() string
}

type NativeMacOSRuntime struct{}

func NewNativeMacOSRuntime() *NativeMacOSRuntime { return &NativeMacOSRuntime{} }

func (r *NativeMacOSRuntime) Name() string            { return "macos-seatbelt" }
func (r *NativeMacOSRuntime) DefaultTargetOS() string { return "macos" }
func (r *NativeMacOSRuntime) ExecutionMode() string   { return "native_sandbox" }

func (r *NativeMacOSRuntime) Status(_ context.Context) RuntimeStatus {
	_, err := exec.LookPath("sandbox-exec")
	return RuntimeStatus{
		Name:        r.Name(),
		Available:   err == nil,
		Description: "Apple Seatbelt (sandbox-exec) + User Garden + Anti-Self-Scan",
	}
}

type DockerKaliRuntime struct {
	Image       string
	NetworkMode string
}

func NewDockerKaliRuntime() *DockerKaliRuntime {
	return &DockerKaliRuntime{
		Image:       runtime.DefaultKaliImage,
		NetworkMode: runtime.DefaultNetworkName,
	}
}

func (r *DockerKaliRuntime) Name() string            { return "docker-kali-ebpf" }
func (r *DockerKaliRuntime) DefaultTargetOS() string { return "linux" }
func (r *DockerKaliRuntime) ExecutionMode() string   { return "kali_container" }

func (r *DockerKaliRuntime) Status(ctx context.Context) RuntimeStatus {
	_, cliErr := exec.LookPath("docker")
	dockerCli, err := runtime.NewDockerClient("")
	if err != nil {
		return RuntimeStatus{
			Name:        r.Name(),
			Available:   false,
			Description: fmt.Sprintf("docker client init error: %v", err),
		}
	}
	if pingErr := dockerCli.Ping(ctx); pingErr != nil {
		cliState := "CLI missing"
		if cliErr == nil {
			cliState = "CLI installed, daemon unreachable"
		}
		return RuntimeStatus{
			Name:        r.Name(),
			Available:   false,
			Description: fmt.Sprintf("Docker Kali (%s): %s — %v", r.NetworkMode, cliState, pingErr),
		}
	}
	return RuntimeStatus{
		Name:        r.Name(),
		Available:   true,
		Description: fmt.Sprintf("Docker daemon reachable — isolated network %s (%s)", r.NetworkMode, r.Image),
	}
}

// OllamaClient defines the Phase 3 contract for local LLM inference.
type OllamaClient interface {
	HealthCheck(ctx context.Context) ([]string, error)
	Generate(ctx context.Context, model, system, prompt string) (string, error)
	ProposeAction(ctx context.Context, model, prompt string) (protocol.ActionIntent, error)
}
