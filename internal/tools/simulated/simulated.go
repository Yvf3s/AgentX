// Package simulated provides the Phase 1 tool set: deterministic, sandboxed
// tools with no network access, no shell and no filesystem writes.
//
// They exist to exercise the real Gateway path (schema -> policy -> handler ->
// audit) end to end without touching anything outside this process. Each one
// is deliberately narrow: the schema is the strongest control the platform
// offers for a tool that accepts model-supplied data.
package simulated

import (
	"context"
	"encoding/json"
	"fmt"
	"net/netip"
	"os"
	"path/filepath"
	"strings"
	"time"

	"github.com/Yvf3s/agentx/internal/tools"
)

// EchoToolID is the canonical "does the loop work" tool.
const EchoToolID = "echo"

// AssetLookupToolID is a read-only, in-memory asset query.
const AssetLookupToolID = "asset_lookup"

// ReadFixtureToolID reads a file from an explicitly confined fixture directory.
const ReadFixtureToolID = "read_fixture"

// NewEcho returns the echo tool descriptor and handler.
//
// Echo performs no external I/O: it reflects validated input back as a
// structured result. It is the reference implementation of a safe tool.
func NewEcho() (tools.ToolDescriptor, tools.ToolHandler) {
	desc := tools.ToolDescriptor{
		ID:      EchoToolID,
		Version: "1.0.0",
		Description: "Reflect a short message back. Use to confirm the tool " +
			"pipeline works. Performs no external action.",
		InputSchema: json.RawMessage(`{
			"type": "object",
			"additionalProperties": false,
			"properties": {
				"message": {
					"type": "string",
					"minLength": 1,
					"maxLength": 512,
					"description": "Text to echo back."
				}
			},
			"required": ["message"]
		}`),
		Risk:    tools.ToolRiskRead,
		Timeout: 2 * time.Second,
		Enabled: true,
	}
	return desc, echoHandler{}
}

type echoHandler struct{}

func (echoHandler) Execute(ctx context.Context, in tools.Arguments) (tools.ToolResult, error) {
	if err := ctx.Err(); err != nil {
		return tools.ToolResult{}, err
	}
	var args struct {
		Message string `json:"message"`
	}
	if err := json.Unmarshal(in, &args); err != nil {
		return tools.ToolResult{}, fmt.Errorf("decode echo args: %w", err)
	}
	out, err := json.Marshal(map[string]string{"echo": args.Message})
	if err != nil {
		return tools.ToolResult{}, err
	}
	return tools.ToolResult{Content: string(out), Data: out}, nil
}

// Asset is a fixed, in-memory asset record used by the mock store.
type Asset struct {
	ID       string
	Host     string
	Kind     string
	Observed string
}

// MockAssets returns the fixed fixture set. Tests rely on this being stable.
func MockAssets() []Asset {
	return []Asset{
		{ID: "asset-demo-host", Host: "demo.example.invalid", Kind: "domain", Observed: "fixture"},
		{ID: "asset-demo-web", Host: "web.demo.example.invalid", Kind: "service", Observed: "fixture"},
		{ID: "asset-demo-loopback", Host: "127.0.0.1", Kind: "ip", Observed: "fixture"},
	}
}

// NewAssetLookup returns a read-only in-memory asset lookup tool.
//
// The data is a fixed fixture: Phase 1 has no asset store yet, and inventing
// one here would pre-empt the Phase 2 graph design.
func NewAssetLookup() (tools.ToolDescriptor, tools.ToolHandler) {
	desc := tools.ToolDescriptor{
		ID:      AssetLookupToolID,
		Version: "1.0.0",
		Description: "Look up a known asset by host or asset id in the fixed " +
			"fixture set. Read-only; performs no network access.",
		InputSchema: json.RawMessage(`{
			"type": "object",
			"additionalProperties": false,
			"properties": {
				"query": {
					"type": "string",
					"minLength": 1,
					"maxLength": 253,
					"pattern": "^[A-Za-z0-9.:_-]+$",
					"description": "Host name, IP literal or asset id."
				}
			},
			"required": ["query"]
		}`),
		Risk:    tools.ToolRiskRead,
		Timeout: 2 * time.Second,
		Enabled: true,
	}
	return desc, assetLookupHandler{assets: MockAssets()}
}

type assetLookupHandler struct{ assets []Asset }

func (h assetLookupHandler) Execute(ctx context.Context, in tools.Arguments) (tools.ToolResult, error) {
	if err := ctx.Err(); err != nil {
		return tools.ToolResult{}, err
	}
	var args struct {
		Query string `json:"query"`
	}
	if err := json.Unmarshal(in, &args); err != nil {
		return tools.ToolResult{}, fmt.Errorf("decode asset_lookup args: %w", err)
	}
	if _, err := netip.ParseAddr(args.Query); err != nil && strings.ContainsAny(args.Query, " /\\") {
		// Defence in depth: the schema already rejects these.
		return tools.ToolResult{}, fmt.Errorf("invalid query shape")
	}

	var matches []Asset
	for _, a := range h.assets {
		if strings.EqualFold(a.Host, args.Query) || strings.EqualFold(a.ID, args.Query) {
			matches = append(matches, a)
		}
	}

	payload := struct {
		Count  int     `json:"count"`
		Assets []Asset `json:"assets"`
	}{Count: len(matches), Assets: matches}

	out, err := json.Marshal(payload)
	if err != nil {
		return tools.ToolResult{}, err
	}
	return tools.ToolResult{Content: string(out), Data: out}, nil
}

// NewReadFixture returns a strictly confined file reader.
//
// The tool can only read regular files directly inside root. Paths are
// resolved and then re-checked, so "..", absolute paths and symlinks cannot
// escape the fixture directory. This is a fixture reader, not a general file
// access tool: Phase 3 owns any broader capability, and only after isolation
// is proven.
func NewReadFixture(root string) (tools.ToolDescriptor, tools.ToolHandler, error) {
	absRoot, err := filepath.Abs(root)
	if err != nil {
		return tools.ToolDescriptor{}, nil, fmt.Errorf("read_fixture root: %w", err)
	}
	if info, statErr := os.Stat(absRoot); statErr != nil || !info.IsDir() {
		return tools.ToolDescriptor{}, nil, fmt.Errorf("read_fixture root %q is not a directory", absRoot)
	}

	desc := tools.ToolDescriptor{
		ID:      ReadFixtureToolID,
		Version: "1.0.0",
		Description: "Read a text file from the local fixture directory. " +
			"Confined to that directory; cannot read anything else.",
		InputSchema: json.RawMessage(`{
			"type": "object",
			"additionalProperties": false,
			"properties": {
				"name": {
					"type": "string",
					"minLength": 1,
					"maxLength": 128,
					"pattern": "^[A-Za-z0-9][A-Za-z0-9._-]*$",
					"description": "File name inside the fixture directory."
				}
			},
			"required": ["name"]
		}`),
		Risk:    tools.ToolRiskRead,
		Timeout: 2 * time.Second,
		Enabled: true,
	}
	return desc, &readFixtureHandler{root: absRoot}, nil
}

type readFixtureHandler struct{ root string }

const maxFixtureBytes = 64 << 10

func (h *readFixtureHandler) Execute(ctx context.Context, in tools.Arguments) (tools.ToolResult, error) {
	if err := ctx.Err(); err != nil {
		return tools.ToolResult{}, err
	}
	var args struct {
		Name string `json:"name"`
	}
	if err := json.Unmarshal(in, &args); err != nil {
		return tools.ToolResult{}, fmt.Errorf("decode read_fixture args: %w", err)
	}

	if strings.Contains(args.Name, "..") || strings.ContainsAny(args.Name, `/\`) {
		return tools.ToolResult{}, fmt.Errorf("path traversal rejected")
	}

	target := filepath.Join(h.root, args.Name)
	rel, err := filepath.Rel(h.root, target)
	if err != nil || strings.HasPrefix(rel, "..") || filepath.IsAbs(rel) {
		return tools.ToolResult{}, fmt.Errorf("path escapes fixture directory")
	}

	info, err := os.Lstat(target)
	if err != nil {
		return tools.ToolResult{}, fmt.Errorf("fixture %q: %w", args.Name, err)
	}
	if info.Mode()&os.ModeSymlink != 0 {
		return tools.ToolResult{}, fmt.Errorf("symbolic links are not readable")
	}
	if !info.Mode().IsRegular() {
		return tools.ToolResult{}, fmt.Errorf("not a regular file")
	}
	if info.Size() > maxFixtureBytes {
		return tools.ToolResult{}, fmt.Errorf("fixture too large (%d bytes)", info.Size())
	}

	data, err := os.ReadFile(target) //nolint:gosec // path confined above
	if err != nil {
		return tools.ToolResult{}, fmt.Errorf("read fixture: %w", err)
	}
	return tools.ToolResult{Content: string(data)}, nil
}
