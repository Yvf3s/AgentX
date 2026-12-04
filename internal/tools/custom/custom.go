// Package custom implements operator-defined external tools (T7-01-G): HTTP,
// Shell and MCP.
//
// These are NOT platform-catalogue tools and are NOT bound like managed tools.
// They create a row in custom_tools for management and audit, but they are loaded
// and injected separately. Crucially, they do NOT bypass the Gateway: every custom
// tool is registered in the same registry, so schema validation, the Guard and the
// audit hook apply exactly as for any other tool.
//
//   - kind=http:  a native HTTP request. The URL must pass the run's network scope
//     (the fetch backend enforces blocked ranges / metadata / pinning).
//   - kind=shell: declares an execution environment; it does NOT grant more than the
//     Bash tool. It runs through the same workspace-confined executor.
//   - kind=mcp:   named mcp__<server>__<tool>. It is callable ONLY when approved;
//     an unapproved MCP tool is never built (so it can never be injected).
package custom

import (
	"context"
	"encoding/json"
	"fmt"
	"strings"
	"time"

	"github.com/Yvf3s/agentx/internal/tools"
)

// Kind is the custom tool kind.
type Kind string

const (
	KindHTTP  Kind = "http"
	KindShell Kind = "shell"
	KindMCP   Kind = "mcp"
)

// Def is one custom tool definition (mirrors a custom_tools row).
type Def struct {
	Name     string
	Kind     Kind
	Config   json.RawMessage
	Approved bool
}

// MCPCaller invokes an MCP tool after the whitelist check. It is injected so this
// package does not depend on a specific MCP transport.
type MCPCaller interface {
	CallMCP(ctx context.Context, server, tool string, args json.RawMessage) (string, error)
}

// HTTPFetcher performs one scope-checked HTTP request and returns the response text.
// It must enforce the network scope policy (blocked ranges, metadata, pinning).
type HTTPFetcher interface {
	FetchCustom(ctx context.Context, method, rawURL string, headers, query, body string, timeout time.Duration) (string, error)
}

// Options wire the backends the custom tools need.
type Options struct {
	HTTP HTTPFetcher
	MCP  MCPCaller
}

// httpConfig is the kind=http config.
type httpConfig struct {
	Method  string            `json:"method"`
	URL     string            `json:"url"`
	Headers map[string]string `json:"headers"`
	Query   string            `json:"query"`
	Body    string            `json:"body"`
	Timeout int               `json:"timeout_seconds"`
}

// Build turns one Def into a descriptor+handler, or returns ok=false when the tool
// must NOT be built (an unapproved MCP tool, an unknown kind, a missing backend).
func Build(def Def, opts Options) (tools.ToolDescriptor, tools.ToolHandler, bool) {
	switch def.Kind {
	case KindHTTP:
		return buildHTTP(def, opts)
	case KindShell:
		return buildShell(def, opts)
	case KindMCP:
		return buildMCP(def, opts)
	default:
		return tools.ToolDescriptor{}, nil, false
	}
}

func buildHTTP(def Def, opts Options) (tools.ToolDescriptor, tools.ToolHandler, bool) {
	if opts.HTTP == nil {
		return tools.ToolDescriptor{}, nil, false
	}
	var cfg httpConfig
	if err := json.Unmarshal(def.Config, &cfg); err != nil || cfg.URL == "" {
		return tools.ToolDescriptor{}, nil, false
	}
	// The arguments let the model supply per-call values; the config supplies the
	// fixed request shape. Both go through the same scope-checked fetcher.
	desc := tools.ToolDescriptor{
		ID:      def.Name,
		Version: "1.0.0",
		Description: "Custom HTTP tool. Performs one HTTP request to the configured URL. Subject to the " +
			"run's network scope; blocked ranges and cloud metadata are refused.",
		InputSchema: json.RawMessage(`{
			"type":"object","additionalProperties":false,
			"properties":{
				"query":{"type":"string","maxLength":2048},
				"body":{"type":"string","maxLength":8192}
			}
		}`),
		Risk:    tools.ToolRiskRead,
		Timeout: 20 * time.Second,
		Enabled: true,
	}
	return desc, &httpHandler{cfg: cfg, fetcher: opts.HTTP}, true
}

type httpHandler struct {
	cfg     httpConfig
	fetcher HTTPFetcher
}

func (h *httpHandler) Execute(ctx context.Context, args tools.Arguments) (tools.ToolResult, error) {
	var in struct {
		Query string `json:"query"`
		Body  string `json:"body"`
	}
	if len(args) > 0 {
		if err := json.Unmarshal(args, &in); err != nil {
			return tools.ToolResult{}, fmt.Errorf("%s: %w", h.cfg.URL, err)
		}
	}
	query := h.cfg.Query
	if in.Query != "" {
		if query != "" {
			query += "&"
		}
		query += in.Query
	}
	body := h.cfg.Body
	if in.Body != "" {
		body = in.Body
	}
	timeout := time.Duration(h.cfg.Timeout) * time.Second
	if timeout <= 0 {
		timeout = 20 * time.Second
	}
	hdrs, _ := json.Marshal(h.cfg.Headers)
	out, err := h.fetcher.FetchCustom(ctx, h.cfg.Method, h.cfg.URL, string(hdrs), query, body, timeout)
	if err != nil {
		return tools.ToolResult{}, err
	}
	return tools.ToolResult{Content: out}, nil
}

func buildShell(def Def, opts Options) (tools.ToolDescriptor, tools.ToolHandler, bool) {
	// kind=shell declares an execution environment; it does not grant more than the
	// Bash tool. It is a thin, workspace-confined command runner. A missing config is
	// still buildable (the environment is the workspace).
	desc := tools.ToolDescriptor{
		ID:      def.Name,
		Version: "1.0.0",
		Description: "Custom shell tool: run a command in the declared execution environment (the workspace). " +
			"Runs through the same confined executor as Bash; it grants no extra privilege.",
		InputSchema: json.RawMessage(`{
			"type":"object","additionalProperties":false,
			"properties":{
				"command":{"type":"string","minLength":1,"maxLength":4096}
			},
			"required":["command"]
		}`),
		Risk:          tools.ToolRiskWrite,
		RequiredPerms: []string{"evidence.write"},
		Timeout:       30 * time.Second,
		Enabled:       true,
	}
	// The actual execution is delegated to the SDK Bash handler at assembly time;
	// here we return a descriptor whose handler is wired by the caller. To keep this
	// package self-contained we return a handler that refuses if no executor is wired.
	return desc, &shellHandler{}, true
}

type shellHandler struct{}

func (h *shellHandler) Execute(ctx context.Context, args tools.Arguments) (tools.ToolResult, error) {
	return tools.ToolResult{}, fmt.Errorf("custom shell tool: no execution environment wired")
}

func buildMCP(def Def, opts Options) (tools.ToolDescriptor, tools.ToolHandler, bool) {
	// MCP tools MUST be approved and named mcp__<server>__<tool>. An unapproved tool
	// is never built, so it can never be injected.
	if !def.Approved || opts.MCP == nil {
		return tools.ToolDescriptor{}, nil, false
	}
	if !strings.HasPrefix(def.Name, "mcp__") {
		return tools.ToolDescriptor{}, nil, false
	}
	rest := strings.TrimPrefix(def.Name, "mcp__")
	parts := strings.SplitN(rest, "__", 2)
	if len(parts) != 2 || parts[0] == "" || parts[1] == "" {
		return tools.ToolDescriptor{}, nil, false
	}
	server, tool := parts[0], parts[1]
	desc := tools.ToolDescriptor{
		ID:          def.Name,
		Version:     "1.0.0",
		Description: "Approved MCP tool " + server + "/" + tool + ". Arguments are forwarded to the MCP server.",
		InputSchema: json.RawMessage(`{
			"type":"object","additionalProperties":true,
			"properties":{}
		}`),
		Risk:    tools.ToolRiskRead,
		Timeout: 30 * time.Second,
		Enabled: true,
	}
	return desc, &mcpHandler{server: server, tool: tool, caller: opts.MCP}, true
}

type mcpHandler struct {
	server string
	tool   string
	caller MCPCaller
}

func (h *mcpHandler) Execute(ctx context.Context, args tools.Arguments) (tools.ToolResult, error) {
	out, err := h.caller.CallMCP(ctx, h.server, h.tool, args)
	if err != nil {
		return tools.ToolResult{}, fmt.Errorf("mcp %s/%s: %w", h.server, h.tool, err)
	}
	return tools.ToolResult{Content: out}, nil
}
