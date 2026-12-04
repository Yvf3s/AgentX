package mcp

// Session: one running MCP server for one run, with its discovered tools.
//
// LIFECYCLE
// ---------
// A session is opened when a run needs it, holds one child process, and is closed when
// the run ends. It is NOT a process-wide singleton: a server that crashed mid-run must be
// replaceable without restarting the platform, and two runs must not share one child's
// stdin.
//
// TOOLS ARE DISCOVERED, NOT STORED
// -------------------------------
// tools/list is asked once per session. The result is the server's current contract, which
// changes when the server is upgraded; caching it in the database would mean enforcing a
// whitelist against a stale copy of someone else's schema.
//
// AUTHORIZATION HAPPENS ELSEWHERE
// -------------------------------
// This file knows how to talk to a server. It does NOT decide who may call what: the agent
// allow-list lives in mcp_servers.agents and is enforced when tools are registered, and the
// Guard still evaluates every call. A session that is opened cannot grant anything.

import (
	"context"
	"encoding/json"
	"fmt"
	"strings"
	"sync"
	"time"
)

// ServerConfig is one mcp_servers row, resolved for use.
type ServerConfig struct {
	ID      string
	Name    string
	Command string
	Args    []string
	Env     map[string]string
	// Agents lists the parties allowed to call this server's tools.
	Agents []string
	// ConnectTimeout bounds spawn + initialize.
	ConnectTimeout time.Duration
}

// Session is one connected server.
type Session struct {
	cfg    ServerConfig
	client *StdioClient
	tools  []ToolInfo

	// mu guards tools against a reconnect.
	mu sync.RWMutex
}

// Open spawns the server, performs the handshake, and lists its tools.
//
// Every step is bounded by cfg.ConnectTimeout: a server that hangs on startup must fail
// the connect, not hang the run. The child is killed if any step fails, so a failed Open
// leaves no process behind.
func Open(ctx context.Context, cfg ServerConfig) (*Session, error) {
	if cfg.ConnectTimeout <= 0 {
		cfg.ConnectTimeout = 30 * time.Second
	}

	env := make([]string, 0, len(cfg.Env))
	for k, v := range cfg.Env {
		env = append(env, k+"="+v)
	}

	client, err := StartStdio(ctx, StdioConfig{
		Command: cfg.Command,
		Args:    cfg.Args,
		Env:     env,
	})
	if err != nil {
		return nil, fmt.Errorf("mcp %s: %w", cfg.Name, err)
	}

	// The handshake gets its own deadline: a server that starts but never answers
	// initialize is the common failure, and it must not consume the run's whole clock.
	hctx, cancel := context.WithTimeout(ctx, cfg.ConnectTimeout)
	defer cancel()

	if _, err := client.Initialize(hctx); err != nil {
		stderr := client.Stderr()
		_ = client.Close()
		return nil, fmt.Errorf("mcp %s: initialize: %w%s", cfg.Name, err, stderrSuffix(stderr))
	}

	tools, err := client.ListTools(hctx)
	if err != nil {
		stderr := client.Stderr()
		_ = client.Close()
		return nil, fmt.Errorf("mcp %s: tools/list: %w%s", cfg.Name, err, stderrSuffix(stderr))
	}

	return &Session{cfg: cfg, client: client, tools: tools}, nil
}

// stderrSuffix appends the child's stderr tail to an error, when there is one.
//
// A server that dies during startup writes its reason there ("cannot find module",
// "missing dependency"); without it the operator only sees "transport closed".
func stderrSuffix(s string) string {
	s = strings.TrimSpace(s)
	if s == "" {
		return ""
	}
	if len(s) > 600 {
		s = s[len(s)-600:]
	}
	return " (stderr: " + s + ")"
}

// Tools returns the discovered tools.
func (s *Session) Tools() []ToolInfo {
	s.mu.RLock()
	defer s.mu.RUnlock()
	return append([]ToolInfo(nil), s.tools...)
}

// Name is the server name as the operator wrote it.
func (s *Session) Name() string { return s.cfg.Name }

// Call invokes one tool and returns its text form.
//
// The MCP result is a content array; text parts are concatenated because that is what a
// model reads. Non-text parts (images) are reported by type and size rather than silently
// dropped: an operator debugging a browser tool needs to know a screenshot came back.
func (s *Session) Call(ctx context.Context, tool string, args json.RawMessage) (string, error) {
	raw, err := s.client.CallTool(ctx, tool, args)
	if err != nil {
		return "", err
	}
	return renderResult(raw), nil
}

// renderResult turns an MCP tool result into the text a model reads.
func renderResult(raw json.RawMessage) string {
	var payload struct {
		Content []struct {
			Type     string          `json:"type"`
			Text     string          `json:"text"`
			MimeType string          `json:"mimeType"`
			Data     json.RawMessage `json:"data"`
		} `json:"content"`
		IsError bool `json:"isError"`
	}
	if err := json.Unmarshal(raw, &payload); err != nil || len(payload.Content) == 0 {
		// Not the standard content envelope: hand back the raw JSON rather than
		// inventing a shape.
		return string(raw)
	}

	var b strings.Builder
	if payload.IsError {
		b.WriteString("MCP tool reported an error:\n")
	}
	for _, part := range payload.Content {
		switch part.Type {
		case "text":
			b.WriteString(part.Text)
			if !strings.HasSuffix(part.Text, "\n") {
				b.WriteString("\n")
			}
		case "image":
			b.WriteString(fmt.Sprintf("[image %s, %d bytes]\n", part.MimeType, len(part.Data)))
		case "resource":
			b.WriteString("[resource]\n")
		default:
			b.WriteString(fmt.Sprintf("[%s part]\n", part.Type))
		}
	}
	return b.String()
}

// Close terminates the child. Idempotent.
func (s *Session) Close() error {
	if s == nil || s.client == nil {
		return nil
	}
	return s.client.Close()
}

// ToolIDFor is the catalogue id of one tool on this server.
//
// The shape is mcp__<server>__<tool>, matching what internal/tools/custom already expects
// and what an operator sees in the approval list. Both halves are sanitised because a
// server name is operator input and may contain characters that would make the id
// ambiguous when split back apart.
func ToolIDFor(server, tool string) string {
	return "mcp__" + sanitizeID(server) + "__" + sanitizeID(tool)
}

// sanitizeID keeps [A-Za-z0-9_-] and replaces anything else with '_'.
func sanitizeID(s string) string {
	var b strings.Builder
	for _, r := range s {
		switch {
		case r >= 'a' && r <= 'z', r >= 'A' && r <= 'Z', r >= '0' && r <= '9', r == '_', r == '-':
			b.WriteRune(r)
		default:
			b.WriteByte('_')
		}
	}
	return b.String()
}
