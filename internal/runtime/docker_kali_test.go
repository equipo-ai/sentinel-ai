package runtime

import (
	"bytes"
	"context"
	"encoding/binary"
	"encoding/json"
	"io"
	"net/http"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"testing"
)

type roundTripFunc func(*http.Request) (*http.Response, error)

func (f roundTripFunc) RoundTrip(r *http.Request) (*http.Response, error) {
	return f(r)
}

func jsonResp(status int, v any) *http.Response {
	b, _ := json.Marshal(v)
	return &http.Response{
		StatusCode: status,
		Header:     http.Header{"Content-Type": []string{"application/json"}},
		Body:       io.NopCloser(bytes.NewReader(b)),
	}
}

func rawResp(status int, b []byte) *http.Response {
	return &http.Response{
		StatusCode: status,
		Header:     http.Header{},
		Body:       io.NopCloser(bytes.NewReader(b)),
	}
}

func dockerFrame(streamType byte, payload string) []byte {
	var buf bytes.Buffer
	buf.WriteByte(streamType)
	buf.Write([]byte{0, 0, 0})
	_ = binary.Write(&buf, binary.BigEndian, uint32(len(payload)))
	buf.WriteString(payload)
	return buf.Bytes()
}

type mockDockerState struct {
	mu               sync.Mutex
	networks         map[string]NetworkSpec
	images           map[string]bool
	pullCount        int
	createdContainer ContainerCreateSpec
	containerID      string
	createCount      int
	removedID        string
	lastExecCmd      []string
}

func newMockDockerClient() (*DockerClient, *mockDockerState) {
	state := &mockDockerState{
		networks:    make(map[string]NetworkSpec),
		images:      make(map[string]bool),
		containerID: "abcdef1234567890abcdef1234567890",
	}

	httpCli := &http.Client{
		Transport: roundTripFunc(func(r *http.Request) (*http.Response, error) {
			path := r.URL.Path
			if strings.HasSuffix(path, "/_ping") {
				return rawResp(http.StatusOK, []byte("OK")), nil
			}
			if strings.Contains(path, "/images/create") && r.Method == http.MethodPost {
				fromImage := r.URL.Query().Get("fromImage")
				state.mu.Lock()
				state.images[fromImage] = true
				state.pullCount++
				state.mu.Unlock()
				return rawResp(http.StatusOK, []byte(`{"status":"Pull complete"}`+"\n")), nil
			}
			if strings.Contains(path, "/images/") && strings.HasSuffix(path, "/json") && r.Method == http.MethodGet {
				img := strings.TrimSuffix(strings.TrimPrefix(path, "/"+defaultDockerAPIVersion+"/images/"), "/json")
				state.mu.Lock()
				ok := state.images[img]
				state.mu.Unlock()
				if !ok {
					return jsonResp(http.StatusNotFound, map[string]string{"message": "No such image"}), nil
				}
				return jsonResp(http.StatusOK, map[string]string{"Id": "img-123"}), nil
			}
			if strings.Contains(path, "/networks/create") && r.Method == http.MethodPost {
				var spec NetworkSpec
				if err := json.NewDecoder(r.Body).Decode(&spec); err != nil {
					return jsonResp(http.StatusBadRequest, map[string]string{"message": err.Error()}), nil
				}
				state.mu.Lock()
				state.networks[spec.Name] = spec
				state.mu.Unlock()
				return jsonResp(http.StatusCreated, map[string]string{"Id": "net-123"}), nil
			}
			if strings.Contains(path, "/networks/") && r.Method == http.MethodGet {
				name := path[strings.LastIndex(path, "/")+1:]
				state.mu.Lock()
				_, ok := state.networks[name]
				state.mu.Unlock()
				if !ok {
					return jsonResp(http.StatusNotFound, map[string]string{"message": "network not found"}), nil
				}
				return jsonResp(http.StatusOK, map[string]string{"Id": "net-123"}), nil
			}
			if strings.HasSuffix(path, "/containers/create") && r.Method == http.MethodPost {
				var spec ContainerCreateSpec
				if err := json.NewDecoder(r.Body).Decode(&spec); err != nil {
					return jsonResp(http.StatusBadRequest, map[string]string{"message": err.Error()}), nil
				}
				state.mu.Lock()
				state.createdContainer = spec
				state.createCount++
				id := state.containerID
				state.mu.Unlock()
				return jsonResp(http.StatusCreated, map[string]string{"Id": id}), nil
			}
			if strings.HasSuffix(path, "/start") && strings.Contains(path, "/containers/") && r.Method == http.MethodPost {
				return rawResp(http.StatusNoContent, nil), nil
			}
			if strings.HasSuffix(path, "/json") && strings.Contains(path, "/containers/") && r.Method == http.MethodGet {
				state.mu.Lock()
				id := state.containerID
				state.mu.Unlock()
				var info ContainerInspect
				info.ID = id
				info.Name = "/sentinel-kali-ephemeral"
				info.State.Status = "running"
				info.State.Running = true
				info.NetworkSettings.Networks = map[string]ContainerNetworkInfo{
					DefaultNetworkName: {IPAddress: "172.28.0.2", Gateway: "172.28.0.1", NetworkID: "net-123"},
				}
				return jsonResp(http.StatusOK, info), nil
			}
			if strings.HasSuffix(path, "/exec") && strings.Contains(path, "/containers/") && r.Method == http.MethodPost {
				var req struct {
					Cmd []string `json:"Cmd"`
				}
				_ = json.NewDecoder(r.Body).Decode(&req)
				state.mu.Lock()
				state.lastExecCmd = req.Cmd
				state.mu.Unlock()
				return jsonResp(http.StatusCreated, map[string]string{"Id": "exec-001"}), nil
			}
			if strings.HasSuffix(path, "/start") && strings.Contains(path, "/exec/") && r.Method == http.MethodPost {
				var payload []byte
				payload = append(payload, dockerFrame(1, "hello-from-kali\n")...)
				payload = append(payload, dockerFrame(2, "warn-stderr\n")...)
				return rawResp(http.StatusOK, payload), nil
			}
			if strings.HasSuffix(path, "/json") && strings.Contains(path, "/exec/") && r.Method == http.MethodGet {
				return jsonResp(http.StatusOK, map[string]int{"ExitCode": 0}), nil
			}
			if strings.Contains(path, "/containers/") && r.Method == http.MethodDelete {
				parts := strings.Split(path, "/")
				state.mu.Lock()
				state.removedID = parts[len(parts)-1]
				state.mu.Unlock()
				return rawResp(http.StatusNoContent, nil), nil
			}
			return jsonResp(http.StatusNotFound, map[string]string{"message": "unhandled mock docker endpoint: " + r.Method + " " + path}), nil
		}),
	}

	return NewDockerClientWithHTTP("http://docker/"+defaultDockerAPIVersion, httpCli), state
}

func TestValidateProjectPathRejectsUnsafeDirs(t *testing.T) {
	home, _ := os.UserHomeDir()
	cases := []string{"/", "/etc", "/private/etc", "/System", "/usr/bin", home, filepath.Join(home, ".ssh")}
	for _, c := range cases {
		if _, err := ValidateProjectPath(c); err == nil {
			t.Errorf("expected ValidateProjectPath(%q) to fail", c)
		}
	}
	valid := t.TempDir()
	if got, err := ValidateProjectPath(valid); err != nil || got == "" {
		t.Fatalf("expected temp dir %q to be valid, got %q err=%v", valid, got, err)
	}
}

func TestKaliLifecycleAndHardening(t *testing.T) {
	cli, state := newMockDockerClient()
	mgr := NewRuntimeManager(cli)
	ctx := context.Background()

	if err := cli.Ping(ctx); err != nil {
		t.Fatalf("Ping failed: %v", err)
	}

	projectDir := t.TempDir()
	cfg := DefaultKaliConfig(projectDir)
	cfg.Internal = true

	kc, err := mgr.CreateKaliContainer(ctx, cfg)
	if err != nil {
		t.Fatalf("CreateKaliContainer failed: %v", err)
	}
	if kc.IPAddr != "172.28.0.2" {
		t.Fatalf("expected inspected IP 172.28.0.2, got %q", kc.IPAddr)
	}

	state.mu.Lock()
	netSpec := state.networks[DefaultNetworkName]
	spec := state.createdContainer
	pulls := state.pullCount
	state.mu.Unlock()

	if pulls != 1 {
		t.Fatalf("expected EnsureImage to pull missing image once, got pullCount=%d", pulls)
	}

	if !netSpec.Internal || netSpec.Options["com.docker.network.bridge.enable_icc"] != "false" {
		t.Fatalf("unexpected network spec: %+v", netSpec)
	}
	if spec.HostConfig.Privileged {
		t.Fatal("Kali container must not be privileged")
	}
	if spec.HostConfig.NetworkMode != DefaultNetworkName {
		t.Fatalf("expected NetworkMode=%s got=%s", DefaultNetworkName, spec.HostConfig.NetworkMode)
	}
	if len(spec.HostConfig.CapDrop) != 1 || spec.HostConfig.CapDrop[0] != "ALL" {
		t.Fatalf("expected CapDrop=[ALL], got %v", spec.HostConfig.CapDrop)
	}
	if len(spec.HostConfig.SecurityOpt) != 1 || spec.HostConfig.SecurityOpt[0] != "no-new-privileges:true" {
		t.Fatalf("expected no-new-privileges, got %v", spec.HostConfig.SecurityOpt)
	}
	if len(spec.HostConfig.Mounts) != 1 || spec.HostConfig.Mounts[0].Target != "/workspace" {
		t.Fatalf("expected single /workspace mount, got %+v", spec.HostConfig.Mounts)
	}

	// Reuse active container
	kc2, err := mgr.GetOrCreateKaliContainer(ctx, cfg)
	if err != nil || kc2.ID != kc.ID {
		t.Fatalf("expected reused container %s, got %+v err=%v", kc.ID, kc2, err)
	}

	// Execute command with multiplexed stdout/stderr
	out, err := mgr.ExecInKali(ctx, kc, []string{"echo", "hello"})
	if err != nil {
		t.Fatalf("ExecInKali failed: %v", err)
	}
	if out.ExitCode != 0 || out.Stdout != "hello-from-kali\n" || out.Stderr != "warn-stderr\n" {
		t.Fatalf("unexpected exec output: %+v", out)
	}

	if err := mgr.DestroyKaliContainer(ctx, kc); err != nil {
		t.Fatalf("DestroyKaliContainer failed: %v", err)
	}
	state.mu.Lock()
	removed := state.removedID
	state.mu.Unlock()
	if removed != kc.ID {
		t.Fatalf("expected removedID=%s got=%s", kc.ID, removed)
	}
}
