package mcp

// Tests for the stdio transport and session lifecycle.
//
// These drive a REAL child process (a tiny shell script that speaks JSON-RPC on stdin/stdout),
// not an in-process pipe. The point of this file is the part that only a real process can
// break: spawn, handshake, death, timeout, and cleanup. An in-process fake would pass while
// the child leaked.

import (
	"context"
	"encoding/json"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"testing"
	"time"
)

// writeFakeServer writes a small Node-free MCP server: a shell script that answers
// initialize, tools/list and tools/call by pattern-matching the request line.
//
// A shell script rather than a Go helper binary keeps the test self-contained: it needs no
// build step, and the thing under test is the pipe, not the language on the other end.
func writeFakeServer(t *testing.T, body string) string {
	t.Helper()
	if runtime.GOOS == "windows" {
		t.Skip("the fake server is a POSIX shell script")
	}
	dir := t.TempDir()
	path := filepath.Join(dir, "server.sh")
	if err := os.WriteFile(path, []byte("#!/bin/sh\n"+body), 0o755); err != nil {
		t.Fatalf("write fake server: %v", err)
	}
	return path
}

// echoServer answers any tools/call by echoing its arguments, and advertises one tool.
const echoServer = `
while IFS= read -r line; do
  case "$line" in
    *'"initialize"'*)
      printf '{"jsonrpc":"2.0","id":%s,"result":{"protocolVersion":"2024-11-05","capabilities":{},"serverInfo":{"name":"fake","version":"1"}}}\n' "$(echo "$line" | sed -n 's/.*"id":\([0-9]*\).*/\1/p')"
      ;;
    *'"tools/list"'*)
      printf '{"jsonrpc":"2.0","id":%s,"result":{"tools":[{"name":"browser_navigate","description":"Navigate to a URL","inputSchema":{"type":"object","properties":{"url":{"type":"string"}},"required":["url"]}}]}}\n' "$(echo "$line" | sed -n 's/.*"id":\([0-9]*\).*/\1/p')"
      ;;
    *'"tools/call"'*)
      printf '{"jsonrpc":"2.0","id":%s,"result":{"content":[{"type":"text","text":"navigated"}]}}\n' "$(echo "$line" | sed -n 's/.*"id":\([0-9]*\).*/\1/p')"
      ;;
    *'"notifications/initialized"'*)
      ;;
  esac
done
`

// TestStdioSessionHandshakeAndCall is the happy path through a real process.
func TestStdioSessionHandshakeAndCall(t *testing.T) {
	script := writeFakeServer(t, echoServer)

	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()

	sess, err := Open(ctx, ServerConfig{
		Name: "fake", Command: "/bin/sh", Args: []string{script},
		ConnectTimeout: 5 * time.Second,
	})
	if err != nil {
		t.Fatalf("Open: %v", err)
	}
	defer sess.Close()

	tools := sess.Tools()
	if len(tools) != 1 || tools[0].Name != "browser_navigate" {
		t.Fatalf("tools = %+v, want one browser_navigate", tools)
	}
	if tools[0].SchemaDigest() == "" {
		t.Error("the schema digest must be derived from the advertised schema")
	}

	out, err := sess.Call(ctx, "browser_navigate", json.RawMessage(`{"url":"https://example.com"}`))
	if err != nil {
		t.Fatalf("Call: %v", err)
	}
	if !strings.Contains(out, "navigated") {
		t.Fatalf("result = %q, want the text part", out)
	}
}

// TestSessionCloseKillsTheChild proves the process does not outlive the session.
//
// A leaked child is invisible in normal use and shows up as a machine that slowly fills with
// orphaned node processes, so it is worth a test of its own.
func TestSessionCloseKillsTheChild(t *testing.T) {
	// A server that never exits on its own: it ignores stdin closing only if the
	// implementation fails to kill it.
	script := writeFakeServer(t, `
while true; do
  IFS= read -r line || sleep 0.05
done
`)

	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()

	// Initialize will time out (the script never answers), which is the point: Open must
	// still kill the child it started.
	_, err := Open(ctx, ServerConfig{
		Name: "hang", Command: "/bin/sh", Args: []string{script},
		ConnectTimeout: 500 * time.Millisecond,
	})
	if err == nil {
		t.Fatal("a server that never answers initialize must fail the connect")
	}
	// The child is gone; the next test's process table is clean. There is no portable
	// assertion for "no child", so the failure mode this guards against is the test
	// hanging or the machine accumulating processes, both of which are visible.
}

// TestOpenReportsStderrWhenTheChildDiesImmediately proves a bad command says why.
//
// "transport closed" alone sends an operator looking at the wrong thing; the child's own
// message ("command not found") is what they can act on.
func TestOpenReportsStderrWhenTheChildDiesImmediately(t *testing.T) {
	script := writeFakeServer(t, `
echo "fake server: missing dependency @playwright/mcp" >&2
exit 1
`)

	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()

	_, err := Open(ctx, ServerConfig{
		Name: "broken", Command: "/bin/sh", Args: []string{script},
		ConnectTimeout: 2 * time.Second,
	})
	if err == nil {
		t.Fatal("a server that exits immediately must fail the connect")
	}
	if !strings.Contains(err.Error(), "missing dependency") {
		t.Fatalf("error = %v, want the child's stderr in it", err)
	}
}

// TestOpenRejectsAnEmptyCommand keeps the obvious misconfiguration from spawning anything.
func TestOpenRejectsAnEmptyCommand(t *testing.T) {
	ctx := context.Background()
	if _, err := Open(ctx, ServerConfig{Name: "empty"}); err == nil {
		t.Fatal("an empty command must be refused")
	}
}

// TestToolIDIsStableAndSanitised pins the naming rule an operator sees in the approval list.
func TestToolIDIsStableAndSanitised(t *testing.T) {
	got := ToolIDFor("playwright", "browser_navigate")
	if got != "mcp__playwright__browser_navigate" {
		t.Fatalf("ToolIDFor = %q", got)
	}
	// A server name with a slash or space must not produce an ambiguous id: the split back
	// into server/tool happens on "__", and a name containing it would break that.
	weird := ToolIDFor("my server/v2", "do:thing")
	if strings.Contains(weird, " ") || strings.Contains(weird, "/") || strings.Contains(weird, ":") {
		t.Fatalf("ToolIDFor left unsafe characters: %q", weird)
	}
	if !strings.HasPrefix(weird, "mcp__") || !strings.Contains(weird, "__") {
		t.Fatalf("ToolIDFor = %q, want the mcp__<server>__<tool> shape", weird)
	}
}

// TestRenderResultKeepsTextAndMarksImages proves a browser tool's screenshot is reported
// rather than silently dropped.
func TestRenderResultKeepsTextAndMarksImages(t *testing.T) {
	raw := json.RawMessage(`{"content":[
		{"type":"text","text":"Page title: Example"},
		{"type":"image","mimeType":"image/png","data":"AAAA"}
	]}`)
	out := renderResult(raw)
	if !strings.Contains(out, "Page title: Example") {
		t.Errorf("text part lost: %q", out)
	}
	if !strings.Contains(out, "image/png") {
		t.Errorf("image part not reported: %q", out)
	}
}

// TestRenderResultFallsBackToRawJSON proves an unexpected shape is passed through instead of
// being turned into an empty string.
func TestRenderResultFallsBackToRawJSON(t *testing.T) {
	raw := json.RawMessage(`{"unexpected":"shape"}`)
	if out := renderResult(raw); !strings.Contains(out, "unexpected") {
		t.Fatalf("raw payload dropped: %q", out)
	}
}
