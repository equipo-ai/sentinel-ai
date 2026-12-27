package agent

import (
	"bufio"
	"context"
	"encoding/json"
	"fmt"
	"io"
	"os/exec"
	"sync"

	"github.com/sentinel-ai/sentinel/internal/protocol"
)

type Agent interface {
	Role() protocol.Role
	Name() string
	Start(ctx context.Context, bus *MessageBus) error
	Stop() error
}

type ManagedProcess struct {
	cmd    *exec.Cmd
	stdin  io.WriteCloser
	stdout *bufio.Reader
	mu     sync.Mutex
}

func (p *ManagedProcess) SendMessage(env protocol.TaskEnvelope) error {
	if err := env.Validate(); err != nil {
		return err
	}
	b, err := json.Marshal(env)
	if err != nil {
		return fmt.Errorf("marshal envelope: %w", err)
	}
	p.mu.Lock()
	defer p.mu.Unlock()
	_, err = fmt.Fprintf(p.stdin, "%s\n", b)
	return err
}

func (p *ManagedProcess) ReadLine() (string, error) {
	line, err := p.stdout.ReadString('\n')
	if err != nil && len(line) == 0 {
		return "", err
	}
	return line, nil
}

func (p *ManagedProcess) ReadEnvelope() (protocol.TaskEnvelope, error) {
	line, err := p.ReadLine()
	if err != nil {
		return protocol.TaskEnvelope{}, err
	}
	var env protocol.TaskEnvelope
	if err := json.Unmarshal([]byte(line), &env); err != nil {
		return protocol.TaskEnvelope{}, fmt.Errorf("decode worker envelope: %w", err)
	}
	return env, nil
}

func (p *ManagedProcess) Close() error {
	p.mu.Lock()
	_ = p.stdin.Close()
	p.mu.Unlock()
	return p.cmd.Wait()
}

type AgentManager struct {
	bus    *MessageBus
	mu     sync.RWMutex
	agents map[protocol.Role]Agent
}

func NewAgentManager(bus *MessageBus) *AgentManager {
	return &AgentManager{
		bus:    bus,
		agents: make(map[protocol.Role]Agent),
	}
}

func (m *AgentManager) Register(a Agent) {
	m.mu.Lock()
	defer m.mu.Unlock()
	m.agents[a.Role()] = a
}

func (m *AgentManager) StartAll(ctx context.Context) error {
	m.mu.RLock()
	list := make([]Agent, 0, len(m.agents))
	for _, a := range m.agents {
		list = append(list, a)
	}
	m.mu.RUnlock()

	for _, a := range list {
		if err := a.Start(ctx, m.bus); err != nil {
			return fmt.Errorf("start agent %s: %w", a.Role(), err)
		}
	}
	return nil
}

func (m *AgentManager) StopAll() error {
	m.mu.RLock()
	list := make([]Agent, 0, len(m.agents))
	for _, a := range m.agents {
		list = append(list, a)
	}
	m.mu.RUnlock()

	var firstErr error
	for _, a := range list {
		if err := a.Stop(); err != nil && firstErr == nil {
			firstErr = err
		}
	}
	return firstErr
}

func (m *AgentManager) SpawnProcess(ctx context.Context, binary string, args ...string) (*ManagedProcess, error) {
	cmd := exec.CommandContext(ctx, binary, args...)
	stdin, err := cmd.StdinPipe()
	if err != nil {
		return nil, fmt.Errorf("stdin pipe: %w", err)
	}
	stdout, err := cmd.StdoutPipe()
	if err != nil {
		_ = stdin.Close()
		return nil, fmt.Errorf("stdout pipe: %w", err)
	}
	if err := cmd.Start(); err != nil {
		_ = stdin.Close()
		_ = stdout.Close()
		return nil, fmt.Errorf("start process %s: %w", binary, err)
	}
	return &ManagedProcess{
		cmd:    cmd,
		stdin:  stdin,
		stdout: bufio.NewReader(stdout),
	}, nil
}
