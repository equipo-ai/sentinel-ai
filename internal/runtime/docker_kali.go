package runtime

import (
	"context"
	"fmt"
	"log"
	"os"
	"path/filepath"
	"strings"
	"sync"
)

const (
	DefaultKaliImage      = "kalilinux/kali-rolling:latest"
	DefaultNetworkName    = "sentinel-net"
	DefaultNetworkSubnet  = "172.28.0.0/16"
	DefaultContainerName  = "sentinel-kali-ephemeral"
	DefaultWorkspaceMount = "/workspace"
	DefaultMemoryBytes    = int64(1024 * 1024 * 1024) // 1 GiB
	DefaultPidsLimit      = int64(256)
)

type KaliConfig struct {
	Image         string
	ContainerName string
	NetworkName   string
	Subnet        string
	Internal      bool
	ProjectPath   string
	AllowNetRaw   bool
	MemoryBytes   int64
	PidsLimit     int64
}

func DefaultKaliConfig(projectPath string) KaliConfig {
	return KaliConfig{
		Image:         DefaultKaliImage,
		ContainerName: DefaultContainerName,
		NetworkName:   DefaultNetworkName,
		Subnet:        DefaultNetworkSubnet,
		Internal:      false,
		ProjectPath:   projectPath,
		AllowNetRaw:   false,
		MemoryBytes:   DefaultMemoryBytes,
		PidsLimit:     DefaultPidsLimit,
	}
}

func (c KaliConfig) withDefaults() KaliConfig {
	if c.Image == "" {
		c.Image = DefaultKaliImage
	}
	if c.ContainerName == "" {
		c.ContainerName = DefaultContainerName
	}
	if c.NetworkName == "" {
		c.NetworkName = DefaultNetworkName
	}
	if c.Subnet == "" {
		c.Subnet = DefaultNetworkSubnet
	}
	if c.MemoryBytes <= 0 {
		c.MemoryBytes = DefaultMemoryBytes
	}
	if c.PidsLimit <= 0 {
		c.PidsLimit = DefaultPidsLimit
	}
	return c
}

type KaliContainer struct {
	ID          string
	Name        string
	NetworkName string
	IPAddr      string
	ProjectPath string
	Internal    bool
	Client      *DockerClient
}

type RuntimeManager struct {
	docker *DockerClient
	mu     sync.Mutex
	active *KaliContainer
}

func NewRuntimeManager(docker *DockerClient) *RuntimeManager {
	return &RuntimeManager{docker: docker}
}

func ValidateProjectPath(path string) (string, error) {
	if strings.TrimSpace(path) == "" {
		return "", fmt.Errorf("project path is required")
	}
	abs, err := filepath.Abs(filepath.Clean(path))
	if err != nil {
		return "", fmt.Errorf("resolve project path: %w", err)
	}
	if resolved, err := filepath.EvalSymlinks(abs); err == nil {
		abs = resolved
	}

	home, _ := os.UserHomeDir()
	if home != "" {
		if resolvedHome, err := filepath.EvalSymlinks(home); err == nil {
			home = resolvedHome
		}
		if abs == home {
			return "", fmt.Errorf("refusing to mount full home directory %q into Kali container", abs)
		}
	}

	forbiddenExact := []string{"/", "/System", "/etc", "/private/etc", "/usr", "/bin", "/sbin", "/var", "/private/var"}
	for _, f := range forbiddenExact {
		if abs == f {
			return "", fmt.Errorf("refusing to mount sensitive system path %q", abs)
		}
	}
	forbiddenPrefixes := []string{"/System/", "/etc/", "/private/etc/", "/usr/", "/bin/", "/sbin/"}
	for _, p := range forbiddenPrefixes {
		if strings.HasPrefix(abs, p) {
			return "", fmt.Errorf("refusing to mount sensitive system path %q", abs)
		}
	}
	for _, sub := range []string{".ssh", ".gnupg", ".aws", ".kube", "Library/Keychains"} {
		if strings.Contains(abs, string(filepath.Separator)+sub) {
			return "", fmt.Errorf("refusing to mount sensitive directory containing %q", sub)
		}
	}
	return abs, nil
}

func (r *RuntimeManager) ensureDocker() (*DockerClient, error) {
	if r.docker != nil {
		return r.docker, nil
	}
	cli, err := NewDockerClient("")
	if err != nil {
		return nil, err
	}
	r.docker = cli
	return cli, nil
}

func (r *RuntimeManager) CreateKaliContainer(ctx context.Context, cfg KaliConfig) (*KaliContainer, error) {
	cfg = cfg.withDefaults()
	projectPath, err := ValidateProjectPath(cfg.ProjectPath)
	if err != nil {
		return nil, err
	}

	cli, err := r.ensureDocker()
	if err != nil {
		return nil, fmt.Errorf("connect docker: %w", err)
	}

	netSpec := NetworkSpec{
		Name:     cfg.NetworkName,
		Driver:   "bridge",
		Internal: cfg.Internal,
		IPAM: &NetworkIPAM{
			Driver: "default",
			Config: []NetworkIPAMConfig{{Subnet: cfg.Subnet}},
		},
		Options: map[string]string{
			"com.docker.network.bridge.enable_icc": "false",
		},
		Labels: map[string]string{
			"sentinel.managed": "true",
		},
	}
	if _, err := cli.EnsureNetwork(ctx, netSpec); err != nil {
		return nil, fmt.Errorf("ensure isolated network %s: %w", cfg.NetworkName, err)
	}

	if err := cli.EnsureImage(ctx, cfg.Image); err != nil {
		return nil, fmt.Errorf("ensure docker image %s: %w", cfg.Image, err)
	}

	var capAdd []string
	if cfg.AllowNetRaw {
		capAdd = []string{"NET_RAW"}
	}

	createSpec := ContainerCreateSpec{
		Image:      cfg.Image,
		Cmd:        []string{"tail", "-f", "/dev/null"},
		WorkingDir: DefaultWorkspaceMount,
		Tty:        false,
		Labels: map[string]string{
			"sentinel.managed": "true",
			"sentinel.runtime": "docker-kali-ebpf",
		},
		HostConfig: HostConfigSpec{
			NetworkMode: cfg.NetworkName,
			Mounts: []MountSpec{
				{
					Type:     "bind",
					Source:   projectPath,
					Target:   DefaultWorkspaceMount,
					ReadOnly: false,
				},
			},
			Privileged:  false,
			SecurityOpt: []string{"no-new-privileges:true"},
			CapDrop:     []string{"ALL"},
			CapAdd:      capAdd,
			Memory:      cfg.MemoryBytes,
			PidsLimit:   cfg.PidsLimit,
		},
	}

	id, err := cli.CreateContainer(ctx, cfg.ContainerName, createSpec)
	if err != nil {
		return nil, fmt.Errorf("create kali container: %w", err)
	}

	if err := cli.StartContainer(ctx, id); err != nil {
		_ = cli.RemoveContainer(ctx, id, true, true)
		return nil, fmt.Errorf("start kali container: %w", err)
	}

	inspect, err := cli.InspectContainer(ctx, id)
	if err != nil {
		return nil, fmt.Errorf("inspect kali container: %w", err)
	}
	ipAddr := ""
	if netInfo, ok := inspect.NetworkSettings.Networks[cfg.NetworkName]; ok {
		ipAddr = netInfo.IPAddress
	}

	shortID := id
	if len(shortID) > 12 {
		shortID = shortID[:12]
	}
	log.Printf("[Docker] Kali container started: %s (network=%s internal=%v ip=%s)", shortID, cfg.NetworkName, cfg.Internal, ipAddr)

	kc := &KaliContainer{
		ID:          id,
		Name:        cfg.ContainerName,
		NetworkName: cfg.NetworkName,
		IPAddr:      ipAddr,
		ProjectPath: projectPath,
		Internal:    cfg.Internal,
		Client:      cli,
	}

	r.mu.Lock()
	r.active = kc
	r.mu.Unlock()
	return kc, nil
}

func (r *RuntimeManager) GetOrCreateKaliContainer(ctx context.Context, cfg KaliConfig) (*KaliContainer, error) {
	r.mu.Lock()
	existing := r.active
	r.mu.Unlock()

	if existing != nil {
		if info, err := existing.Client.InspectContainer(ctx, existing.ID); err == nil && info.State.Running {
			return existing, nil
		}
	}
	return r.CreateKaliContainer(ctx, cfg)
}

func (r *RuntimeManager) ExecInKali(ctx context.Context, kc *KaliContainer, cmd []string) (*ExecOutput, error) {
	if kc == nil || kc.Client == nil {
		return nil, fmt.Errorf("kali container is not initialized")
	}
	return kc.Client.ExecCommand(ctx, kc.ID, cmd, DefaultWorkspaceMount)
}

func (r *RuntimeManager) DestroyKaliContainer(ctx context.Context, kc *KaliContainer) error {
	if kc == nil || kc.Client == nil {
		return nil
	}
	if err := kc.Client.RemoveContainer(ctx, kc.ID, true, true); err != nil {
		return fmt.Errorf("remove kali container %s: %w", kc.ID, err)
	}
	r.mu.Lock()
	if r.active != nil && r.active.ID == kc.ID {
		r.active = nil
	}
	r.mu.Unlock()

	shortID := kc.ID
	if len(shortID) > 12 {
		shortID = shortID[:12]
	}
	log.Printf("[Docker] Kali container destroyed: %s", shortID)
	return nil
}

func (r *RuntimeManager) DestroyByNameOrID(ctx context.Context, target string) error {
	cli, err := r.ensureDocker()
	if err != nil {
		return err
	}
	if err := cli.RemoveContainer(ctx, target, true, true); err != nil {
		return err
	}
	r.mu.Lock()
	if r.active != nil && (r.active.ID == target || r.active.Name == target) {
		r.active = nil
	}
	r.mu.Unlock()
	return nil
}
