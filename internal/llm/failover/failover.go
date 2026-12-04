// Package failover implements basic health checking and ordered failover across
// LLM providers (ADR-0007 D5).
//
// # Scope
//
// Ordered failover only: try the primary, and on an availability failure try the
// next provider in order. There is no routing, scoring, load balancing or
// capability negotiation. A provider that returns an invalid response is NOT
// failed over: that is a caller/protocol problem, not an availability problem.
//
// # Determinism
//
// Tests use the fake provider, so failover behaviour is reproducible without a
// second real model service.
package failover

import (
	"context"
	"errors"
	"fmt"
	"sync"
	"time"

	"github.com/Yvf3s/agentx/internal/llm"
)

// Errors returned by the chain.
var (
	// ErrNoProviders reports an empty chain.
	ErrNoProviders = errors.New("failover: no providers configured")
	// ErrAllUnavailable reports that every provider failed with an availability
	// error.
	ErrAllUnavailable = errors.New("failover: all providers unavailable")
)

// Health is the observed health of one provider.
type Health struct {
	Name      string
	Healthy   bool
	LastError string
	CheckedAt time.Time
}

// Chain tries providers in order.
//
// Thread safety: safe for concurrent use; health is mutex-protected.
// Ownership: holds the providers; owns no goroutines.
type Chain struct {
	providers []llm.Provider

	mu sync.RWMutex
	// health is keyed by provider index, not name: two providers may share a name
	// (e.g. two fake providers in tests), and name-keying would overwrite one with
	// the other.
	health map[int]Health
}

// New builds a chain from providers in priority order.
func New(providers ...llm.Provider) (*Chain, error) {
	if len(providers) == 0 {
		return nil, ErrNoProviders
	}
	for i, p := range providers {
		if p == nil {
			return nil, fmt.Errorf("failover: provider %d is nil", i)
		}
	}
	return &Chain{providers: providers, health: make(map[int]Health)}, nil
}

// Name implements llm.Provider; the chain reports a composite name.
func (c *Chain) Name() string { return "failover-chain" }

// Chat implements llm.Provider: it tries each provider in order until one returns
// a usable reply. Only availability errors trigger failover.
func (c *Chain) Chat(ctx context.Context, req llm.Request) (llm.Reply, error) {
	var lastErr error

	for i, p := range c.providers {
		if err := ctx.Err(); err != nil {
			return llm.Reply{}, err
		}

		reply, err := p.Chat(ctx, req)
		if err == nil {
			c.record(i, p.Name(), true, "")
			return reply, nil
		}

		// A cancelled context is the caller's decision, not a provider failure.
		if errors.Is(err, context.Canceled) || errors.Is(err, context.DeadlineExceeded) {
			return llm.Reply{}, err
		}

		// Only availability failures fail over. An invalid response is a protocol
		// problem: retrying it on another provider would hide a real defect.
		if !errors.Is(err, llm.ErrUnavailable) {
			c.record(i, p.Name(), false, err.Error())
			return llm.Reply{}, err
		}

		c.record(i, p.Name(), false, err.Error())
		lastErr = err
	}

	return llm.Reply{}, fmt.Errorf("%w: %v", ErrAllUnavailable, lastErr)
}

// Health returns the current health snapshot, in provider order.
func (c *Chain) Health() []Health {
	c.mu.RLock()
	defer c.mu.RUnlock()
	out := make([]Health, 0, len(c.providers))
	for i, p := range c.providers {
		if h, ok := c.health[i]; ok {
			out = append(out, h)
			continue
		}
		out = append(out, Health{Name: p.Name(), Healthy: true})
	}
	return out
}

// Check performs a lightweight health probe: a single minimal Chat against each
// provider. It is deliberately cheap and does not affect the failover order.
func (c *Chain) Check(ctx context.Context) []Health {
	for i, p := range c.providers {
		probeCtx, cancel := context.WithTimeout(ctx, 5*time.Second)
		_, err := p.Chat(probeCtx, llm.Request{
			Messages:  []llm.Message{{Role: llm.RoleUser, Content: "ping"}},
			MaxTokens: 1,
		})
		cancel()
		if err != nil && errors.Is(err, llm.ErrUnavailable) {
			c.record(i, p.Name(), false, err.Error())
			continue
		}
		// A protocol error still means the provider answered: it is reachable.
		c.record(i, p.Name(), true, "")
	}
	return c.Health()
}

func (c *Chain) record(index int, name string, healthy bool, errMsg string) {
	c.mu.Lock()
	defer c.mu.Unlock()
	c.health[index] = Health{Name: name, Healthy: healthy, LastError: errMsg, CheckedAt: time.Now()}
}

var _ llm.Provider = (*Chain)(nil)
