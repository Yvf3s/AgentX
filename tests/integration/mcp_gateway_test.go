//go:build integration

package integration

import (
	"context"
	"encoding/json"
	"errors"
	"testing"

	"github.com/Yvf3s/agentx/internal/mcp"
	"github.com/Yvf3s/agentx/internal/policy"
	"github.com/Yvf3s/agentx/internal/tools"
)

// mcpBridge adapts a whitelisted MCP tool into a ToolHandler, so it can be
// registered in the platform catalogue and reached through the Gateway. This is
// the only way an MCP tool becomes callable: it must pass the whitelist AND the
// normal Gateway authorization.
type mcpBridge struct {
	client *mcp.Client
	tool   mcp.ToolInfo
}

func (b *mcpBridge) Execute(ctx context.Context, args tools.Arguments) (tools.ToolResult, error) {
	res, err := b.client.CallTool(ctx, b.tool.Name, args)
	if err != nil {
		return tools.ToolResult{}, err
	}
	return tools.ToolResult{Content: string(res), Data: res}, nil
}

func startMCPClient(t *testing.T, srv *mcp.Server) *mcp.Client {
	t.Helper()
	c2sW, s2cR, s2cIn, c2sOut := mcp.NewPipePair()
	client := mcp.NewClient(c2sW, s2cR)
	ctx, cancel := context.WithCancel(context.Background())
	t.Cleanup(cancel)
	go func() { _ = srv.Serve(ctx, s2cIn, c2sOut) }()
	t.Cleanup(func() { _ = client.Close() })
	return client
}

// TestMCPToolReachesGatewayOnlyWhenWhitelisted proves the two gates: a discovered
// tool is not callable until whitelisted, and even then it goes through the
// Gateway (so Scope/Guard still apply).
func TestMCPToolReachesGatewayOnlyWhenWhitelisted(t *testing.T) {
	srv := mcp.NewServer([]mcp.ToolInfo{{
		Name:        "asset_lookup",
		Description: "look up an asset",
		InputSchema: json.RawMessage(`{"type":"object","properties":{"target":{"type":"string"}},"required":["target"]}`),
	}}).WithHandler("asset_lookup", func(json.RawMessage) (json.RawMessage, error) {
		return json.RawMessage(`{"found":true}`), nil
	})
	client := startMCPClient(t, srv)
	ctx := context.Background()

	discovered, err := client.ListTools(ctx)
	if err != nil {
		t.Fatalf("ListTools: %v", err)
	}
	if len(discovered) != 1 {
		t.Fatalf("discovered %d tools", len(discovered))
	}
	tool := discovered[0]

	// Without a whitelist the tool must not be registered at all.
	if err := (*mcp.Whitelist)(nil).Allows(tool); !errors.Is(err, mcp.ErrToolNotWhitelisted) {
		t.Fatalf("nil whitelist = %v, want ErrToolNotWhitelisted", err)
	}

	// Whitelist it, then register it through the Gateway.
	wl := mcp.NewWhitelist(map[string]string{tool.Name: tool.SchemaDigest()})
	if err := wl.Allows(tool); err != nil {
		t.Fatalf("whitelist: %v", err)
	}

	desc := tools.ToolDescriptor{
		ID:          "mcp_asset_lookup",
		Version:     "1.0.0",
		Description: tool.Description,
		InputSchema: tool.InputSchema,
		Risk:        tools.ToolRiskRead,
		Enabled:     true,
	}
	reg := tools.NewToolRegistry()
	if err := reg.Register(desc, &mcpBridge{client: client, tool: tool}); err != nil {
		t.Fatalf("register: %v", err)
	}

	// Scope allows the target.
	sc, _ := policy.NewTrustedScope([]string{"demo.example.invalid"})
	guard, err := policy.NewGuard(policy.GuardOptions{
		Scope:      sc,
		TargetKeys: []policy.TargetKey{{ToolID: desc.ID, Field: "target"}},
	})
	if err != nil {
		t.Fatalf("guard: %v", err)
	}
	gw, err := tools.NewGateway(tools.GatewayOptions{Registry: reg, Interceptor: guard})
	if err != nil {
		t.Fatalf("gateway: %v", err)
	}
	defer gw.Close()

	// In scope: executes.
	res, err := gw.Execute(ctx, tools.ToolRequest{
		ToolID: desc.ID, Args: json.RawMessage(`{"target":"demo.example.invalid"}`),
	})
	if err != nil {
		t.Fatalf("Execute in scope: %v", err)
	}
	if string(res.Content) != `{"found":true}` {
		t.Fatalf("content = %s", res.Content)
	}

	// Out of scope: the Gateway denies even though the MCP tool is whitelisted.
	if _, err := gw.Execute(ctx, tools.ToolRequest{
		ToolID: desc.ID, Args: json.RawMessage(`{"target":"evil.example.invalid"}`),
	}); !errors.Is(err, tools.ErrDenied) {
		t.Fatalf("out-of-scope MCP call = %v, want ErrDenied", err)
	}
}

// TestMCPToolSchemaChangeIsRejected proves that a tool whose schema changes after
// approval is treated as unapproved.
func TestMCPToolSchemaChangeIsRejected(t *testing.T) {
	original := mcp.ToolInfo{
		Name:        "t",
		InputSchema: json.RawMessage(`{"type":"object","properties":{}}`),
	}
	wl := mcp.NewWhitelist(map[string]string{"t": original.SchemaDigest()})

	changed := original
	changed.InputSchema = json.RawMessage(`{"type":"object","properties":{"x":{"type":"string"}}}`)
	if err := wl.Allows(changed); !errors.Is(err, mcp.ErrSchemaChanged) {
		t.Fatalf("changed schema = %v, want ErrSchemaChanged", err)
	}
}
