package runtime

import (
	"bytes"
	"context"
	"encoding/binary"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/url"
	"os"
	"path/filepath"
	"strings"
	"time"
)

const defaultDockerAPIVersion = "v1.45"

type DockerClient struct {
	baseURL    string
	httpClient *http.Client
}

type NetworkIPAMConfig struct {
	Subnet  string `json:"Subnet,omitempty"`
	Gateway string `json:"Gateway,omitempty"`
}

type NetworkIPAM struct {
	Driver string              `json:"Driver,omitempty"`
	Config []NetworkIPAMConfig `json:"Config,omitempty"`
}

type NetworkSpec struct {
	Name     string            `json:"Name"`
	Driver   string            `json:"Driver"`
	Internal bool              `json:"Internal"`
	IPAM     *NetworkIPAM      `json:"IPAM,omitempty"`
	Options  map[string]string `json:"Options,omitempty"`
	Labels   map[string]string `json:"Labels,omitempty"`
}

type MountSpec struct {
	Type     string `json:"Type"`
	Source   string `json:"Source"`
	Target   string `json:"Target"`
	ReadOnly bool   `json:"ReadOnly"`
}

type HostConfigSpec struct {
	NetworkMode string      `json:"NetworkMode"`
	Mounts      []MountSpec `json:"Mounts,omitempty"`
	Privileged  bool        `json:"Privileged"`
	SecurityOpt []string    `json:"SecurityOpt,omitempty"`
	CapDrop     []string    `json:"CapDrop,omitempty"`
	CapAdd      []string    `json:"CapAdd,omitempty"`
	Memory      int64       `json:"Memory,omitempty"`
	PidsLimit   int64       `json:"PidsLimit,omitempty"`
}

type ContainerCreateSpec struct {
	Image      string            `json:"Image"`
	Cmd        []string          `json:"Cmd"`
	WorkingDir string            `json:"WorkingDir,omitempty"`
	Tty        bool              `json:"Tty"`
	Labels     map[string]string `json:"Labels,omitempty"`
	HostConfig HostConfigSpec    `json:"HostConfig"`
}

type ContainerNetworkInfo struct {
	IPAddress string `json:"IPAddress"`
	Gateway   string `json:"Gateway"`
	NetworkID string `json:"NetworkID"`
}

type ContainerInspect struct {
	ID    string `json:"Id"`
	Name  string `json:"Name"`
	State struct {
		Status  string `json:"Status"`
		Running bool   `json:"Running"`
	} `json:"State"`
	NetworkSettings struct {
		Networks map[string]ContainerNetworkInfo `json:"Networks"`
	} `json:"NetworkSettings"`
}

type ExecOutput struct {
	ExitCode int    `json:"exit_code"`
	Stdout   string `json:"stdout"`
	Stderr   string `json:"stderr"`
}

type dockerErrorResponse struct {
	Message string `json:"message"`
}

func ResolveDockerHost(explicit string) string {
	if explicit != "" {
		return explicit
	}
	if env := os.Getenv("DOCKER_HOST"); env != "" {
		return env
	}
	home, _ := os.UserHomeDir()
	candidates := []string{
		"/var/run/docker.sock",
	}
	if home != "" {
		candidates = append(candidates,
			filepath.Join(home, ".docker", "run", "docker.sock"),
			filepath.Join(home, ".orbstack", "run", "docker.sock"),
			filepath.Join(home, ".colima", "default", "docker.sock"),
		)
	}
	for _, sock := range candidates {
		if info, err := os.Stat(sock); err == nil && info.Mode()&os.ModeSocket != 0 {
			return "unix://" + sock
		}
	}
	return "unix:///var/run/docker.sock"
}

func NewDockerClient(host string) (*DockerClient, error) {
	resolved := ResolveDockerHost(host)
	if strings.HasPrefix(resolved, "unix://") {
		sockPath := strings.TrimPrefix(resolved, "unix://")
		dialer := &net.Dialer{Timeout: 5 * time.Second}
		tr := &http.Transport{
			DialContext: func(ctx context.Context, _, _ string) (net.Conn, error) {
				return dialer.DialContext(ctx, "unix", sockPath)
			},
		}
		return &DockerClient{
			baseURL:    "http://docker/" + defaultDockerAPIVersion,
			httpClient: &http.Client{Transport: tr, Timeout: 60 * time.Second},
		}, nil
	}
	if strings.HasPrefix(resolved, "tcp://") || strings.HasPrefix(resolved, "http://") || strings.HasPrefix(resolved, "https://") {
		base := resolved
		if strings.HasPrefix(base, "tcp://") {
			base = "http://" + strings.TrimPrefix(base, "tcp://")
		}
		base = strings.TrimRight(base, "/") + "/" + defaultDockerAPIVersion
		return &DockerClient{
			baseURL:    base,
			httpClient: &http.Client{Timeout: 60 * time.Second},
		}, nil
	}
	return nil, fmt.Errorf("unsupported docker host scheme: %s", resolved)
}

func NewDockerClientWithHTTP(baseURL string, httpClient *http.Client) *DockerClient {
	if httpClient == nil {
		httpClient = &http.Client{Timeout: 30 * time.Second}
	}
	return &DockerClient{
		baseURL:    strings.TrimRight(baseURL, "/"),
		httpClient: httpClient,
	}
}

func (d *DockerClient) doJSON(ctx context.Context, method, path string, body any, out any) (int, error) {
	var reader io.Reader
	if body != nil {
		b, err := json.Marshal(body)
		if err != nil {
			return 0, fmt.Errorf("marshal docker request: %w", err)
		}
		reader = bytes.NewReader(b)
	}
	req, err := http.NewRequestWithContext(ctx, method, d.baseURL+path, reader)
	if err != nil {
		return 0, err
	}
	if body != nil {
		req.Header.Set("Content-Type", "application/json")
	}
	resp, err := d.httpClient.Do(req)
	if err != nil {
		return 0, err
	}
	defer resp.Body.Close()

	respBody, err := io.ReadAll(resp.Body)
	if err != nil {
		return resp.StatusCode, err
	}
	if resp.StatusCode < 200 || resp.StatusCode >= 300 {
		var derr dockerErrorResponse
		if json.Unmarshal(respBody, &derr) == nil && derr.Message != "" {
			return resp.StatusCode, fmt.Errorf("docker API %s %s failed (%d): %s", method, path, resp.StatusCode, derr.Message)
		}
		return resp.StatusCode, fmt.Errorf("docker API %s %s failed (%d): %s", method, path, resp.StatusCode, strings.TrimSpace(string(respBody)))
	}
	if out != nil && len(respBody) > 0 {
		if err := json.Unmarshal(respBody, out); err != nil {
			return resp.StatusCode, fmt.Errorf("decode docker response for %s %s: %w", method, path, err)
		}
	}
	return resp.StatusCode, nil
}

func (d *DockerClient) Ping(ctx context.Context) error {
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, d.baseURL+"/_ping", nil)
	if err != nil {
		return err
	}
	resp, err := d.httpClient.Do(req)
	if err != nil {
		return err
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		body, _ := io.ReadAll(resp.Body)
		return fmt.Errorf("docker ping failed (%d): %s", resp.StatusCode, strings.TrimSpace(string(body)))
	}
	return nil
}

func (d *DockerClient) EnsureImage(ctx context.Context, image string) error {
	image = strings.TrimSpace(image)
	if image == "" {
		return errors.New("docker image name is required")
	}

	status, err := d.doJSON(ctx, http.MethodGet, "/images/"+url.PathEscape(image)+"/json", nil, nil)
	if err == nil {
		return nil
	}
	if status != http.StatusNotFound {
		return err
	}

	// Pull missing image via Docker Engine API using a dedicated client without the 60s default timeout.
	pullURL := d.baseURL + "/images/create?fromImage=" + url.QueryEscape(image)
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, pullURL, nil)
	if err != nil {
		return err
	}
	pullClient := &http.Client{
		Transport: d.httpClient.Transport,
	}
	resp, err := pullClient.Do(req)
	if err != nil {
		return fmt.Errorf("pull docker image %s: %w", image, err)
	}
	defer resp.Body.Close()

	body, err := io.ReadAll(resp.Body)
	if err != nil {
		return fmt.Errorf("read docker pull stream for %s: %w", image, err)
	}
	if resp.StatusCode < 200 || resp.StatusCode >= 300 {
		return fmt.Errorf("docker pull %s failed (%d): %s", image, resp.StatusCode, strings.TrimSpace(string(body)))
	}
	return nil
}

func (d *DockerClient) EnsureNetwork(ctx context.Context, spec NetworkSpec) (string, error) {
	if spec.Name == "" {
		return "", errors.New("network name is required")
	}
	var existing struct {
		ID string `json:"Id"`
	}
	status, err := d.doJSON(ctx, http.MethodGet, "/networks/"+url.PathEscape(spec.Name), nil, &existing)
	if err == nil && existing.ID != "" {
		return existing.ID, nil
	}
	if err != nil && status != http.StatusNotFound {
		return "", err
	}

	var created struct {
		ID string `json:"Id"`
	}
	if _, err := d.doJSON(ctx, http.MethodPost, "/networks/create", spec, &created); err != nil {
		return "", err
	}
	return created.ID, nil
}

func (d *DockerClient) CreateContainer(ctx context.Context, name string, spec ContainerCreateSpec) (string, error) {
	path := "/containers/create"
	if name != "" {
		path += "?name=" + url.QueryEscape(name)
	}
	var created struct {
		ID string `json:"Id"`
	}
	if _, err := d.doJSON(ctx, http.MethodPost, path, spec, &created); err != nil {
		return "", err
	}
	return created.ID, nil
}

func (d *DockerClient) StartContainer(ctx context.Context, id string) error {
	_, err := d.doJSON(ctx, http.MethodPost, "/containers/"+url.PathEscape(id)+"/start", nil, nil)
	return err
}

func (d *DockerClient) InspectContainer(ctx context.Context, id string) (*ContainerInspect, error) {
	var info ContainerInspect
	if _, err := d.doJSON(ctx, http.MethodGet, "/containers/"+url.PathEscape(id)+"/json", nil, &info); err != nil {
		return nil, err
	}
	return &info, nil
}

func (d *DockerClient) RemoveContainer(ctx context.Context, id string, force, removeVolumes bool) error {
	q := url.Values{}
	if force {
		q.Set("force", "true")
	}
	if removeVolumes {
		q.Set("v", "true")
	}
	path := "/containers/" + url.PathEscape(id)
	if len(q) > 0 {
		path += "?" + q.Encode()
	}
	_, err := d.doJSON(ctx, http.MethodDelete, path, nil, nil)
	return err
}

func (d *DockerClient) ExecCommand(ctx context.Context, containerID string, cmd []string, workdir string) (*ExecOutput, error) {
	if len(cmd) == 0 {
		return nil, errors.New("exec command cannot be empty")
	}
	createReq := map[string]any{
		"AttachStdout": true,
		"AttachStderr": true,
		"Tty":          false,
		"Cmd":          cmd,
	}
	if workdir != "" {
		createReq["WorkingDir"] = workdir
	}
	var execCreated struct {
		ID string `json:"Id"`
	}
	if _, err := d.doJSON(ctx, http.MethodPost, "/containers/"+url.PathEscape(containerID)+"/exec", createReq, &execCreated); err != nil {
		return nil, err
	}

	startBody, _ := json.Marshal(map[string]any{
		"Detach": false,
		"Tty":    false,
	})
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, d.baseURL+"/exec/"+url.PathEscape(execCreated.ID)+"/start", bytes.NewReader(startBody))
	if err != nil {
		return nil, err
	}
	req.Header.Set("Content-Type", "application/json")
	resp, err := d.httpClient.Do(req)
	if err != nil {
		return nil, err
	}
	defer resp.Body.Close()

	raw, err := io.ReadAll(resp.Body)
	if err != nil {
		return nil, err
	}
	if resp.StatusCode < 200 || resp.StatusCode >= 300 {
		return nil, fmt.Errorf("docker exec start failed (%d): %s", resp.StatusCode, strings.TrimSpace(string(raw)))
	}

	stdout, stderr := demuxDockerStream(raw)

	var execInspect struct {
		ExitCode int `json:"ExitCode"`
	}
	if _, err := d.doJSON(ctx, http.MethodGet, "/exec/"+url.PathEscape(execCreated.ID)+"/json", nil, &execInspect); err != nil {
		return nil, err
	}

	return &ExecOutput{
		ExitCode: execInspect.ExitCode,
		Stdout:   stdout,
		Stderr:   stderr,
	}, nil
}

// demuxDockerStream parses Docker's 8-byte multiplexed header format:
// [stream_type(1)][0,0,0][uint32_be size][payload].
// If the stream does not match valid framed headers, returns raw bytes as stdout.
func demuxDockerStream(data []byte) (string, string) {
	if len(data) == 0 {
		return "", ""
	}
	var stdout, stderr bytes.Buffer
	offset := 0
	framed := false

	for offset < len(data) {
		if len(data)-offset < 8 {
			if !framed {
				return string(data), ""
			}
			stdout.Write(data[offset:])
			break
		}
		streamType := data[offset]
		if (streamType == 0 || streamType == 1 || streamType == 2) &&
			data[offset+1] == 0 && data[offset+2] == 0 && data[offset+3] == 0 {
			size := int(binary.BigEndian.Uint32(data[offset+4 : offset+8]))
			if size >= 0 && offset+8+size <= len(data) {
				framed = true
				payload := data[offset+8 : offset+8+size]
				if streamType == 2 {
					stderr.Write(payload)
				} else {
					stdout.Write(payload)
				}
				offset += 8 + size
				continue
			}
		}
		if !framed {
			return string(data), ""
		}
		stdout.Write(data[offset:])
		break
	}

	return stdout.String(), stderr.String()
}
