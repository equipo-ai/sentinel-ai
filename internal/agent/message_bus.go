package agent

import (
	"sync"

	"github.com/sentinel-ai/sentinel/internal/protocol"
)

type MessageHandler func(protocol.TaskEnvelope)

type MessageBus struct {
	mu      sync.RWMutex
	subs    map[protocol.Role][]MessageHandler
	allSubs []MessageHandler
	history []protocol.TaskEnvelope
}

func NewMessageBus() *MessageBus {
	return &MessageBus{
		subs: make(map[protocol.Role][]MessageHandler),
	}
}

func (b *MessageBus) Subscribe(role protocol.Role, handler MessageHandler) {
	b.mu.Lock()
	defer b.mu.Unlock()
	b.subs[role] = append(b.subs[role], handler)
}

func (b *MessageBus) SubscribeAll(handler MessageHandler) {
	b.mu.Lock()
	defer b.mu.Unlock()
	b.allSubs = append(b.allSubs, handler)
}

func (b *MessageBus) Publish(env protocol.TaskEnvelope) error {
	if err := env.Validate(); err != nil {
		return err
	}

	b.mu.Lock()
	b.history = append(b.history, env)
	roleHandlers := append([]MessageHandler(nil), b.subs[env.To]...)
	allHandlers := append([]MessageHandler(nil), b.allSubs...)
	b.mu.Unlock()

	for _, h := range roleHandlers {
		h(env)
	}
	for _, h := range allHandlers {
		h(env)
	}
	return nil
}

func (b *MessageBus) History() []protocol.TaskEnvelope {
	b.mu.RLock()
	defer b.mu.RUnlock()
	out := make([]protocol.TaskEnvelope, len(b.history))
	copy(out, b.history)
	return out
}
