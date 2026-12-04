package mcp

// stdio transport: an MCP server is a child process speaking newline-delimited
// JSON-RPC over its own stdin/stdout.
//
// WHY THIS IS A SEPARATE FILE
// ---------------------------
// This is the only place in the program that starts an external process on purpose.
// `make deps-audit` confines os/exec to a short list of packages so that arbitrary
// execution cannot creep in unnoticed; this file is on that list, and keeping it
// separate is what makes the allowance reviewable — everything else about MCP
// (protocol, whitelisting, schema digests) works without spawning anything.
//
// WHAT IS NOT HERE
// ----------------
// No shell. The command and its arguments are passed to exec.Command directly, so a
// value containing a space is one argument rather than two, and a value containing
// `;` is not a command separator. A server configured through the API cannot turn
// into a shell pipeline.

import (
	"bufio"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"os"
	"os/exec"
	"sync"
	"time"
)

// StdioConfig describes one child process to run as an MCP server.
type StdioConfig struct {
	// Command is the executable. Resolved through PATH.
	Command string
	// Args are passed verbatim; no shell interpretation.
	Args []string
	// Env is appended to the parent environment as KEY=VALUE.
	Env []string
	// Dir is the working directory. Empty means inherit.
	Dir string
}

// StdioClient runs a child process and speaks JSON-RPC to it.
//
// Concurrency: safe for concurrent calls; requests are serialised so ids and
// responses cannot interleave.
// Ownership: owns the process. Close terminates it.
type StdioClient struct {
	cmd    *exec.Cmd
	stdin  io.WriteCloser
	stdout *bufio.Reader
	stderr *ringBuffer

	mu     sync.Mutex
	nextID int64
	closed bool
	// waitOnce guards the reaping goroutine: a child that exits must be waited on
	// exactly once, or it stays a zombie for the life of the parent.
	waitOnce sync.Once
	waitErr  error
	exited   chan struct{}
}

// ringBuffer keeps the tail of a child's stderr so a failed handshake can say why.
//
// A server that dies during initialize writes its reason to stderr and exits; without
// this the operator only sees "transport closed" and has nothing to act on.
type ringBuffer struct {
	mu    sync.Mutex
	buf   []byte
	limit int
}

func newRingBuffer(limit int) *ringBuffer { return &ringBuffer{limit: limit} }

func (r *ringBuffer) Write(p []byte) (int, error) {
	r.mu.Lock()
	defer r.mu.Unlock()
	r.buf = append(r.buf, p...)
	if len(r.buf) > r.limit {
		r.buf = r.buf[len(r.buf)-r.limit:]
	}
	return len(p), nil
}

// String returns the retained tail.
func (r *ringBuffer) String() string {
	r.mu.Lock()
	defer r.mu.Unlock()
	return string(r.buf)
}

// StartStdio spawns the process and returns a client speaking to it.
//
// The process is NOT yet initialised: the caller must run the MCP handshake
// (see Session.Open) before calling tools.
func StartStdio(ctx context.Context, cfg StdioConfig) (*StdioClient, error) {
	if cfg.Command == "" {
		return nil, fmt.Errorf("mcp: stdio: empty command")
	}

	cmd := exec.Command(cfg.Command, cfg.Args...)
	cmd.Dir = cfg.Dir
	if len(cfg.Env) > 0 {
		// Append rather than replace: the child needs PATH to find its own runtime.
		cmd.Env = append(cmd.Environ(), cfg.Env...)
	}

	// os.Pipe rather than cmd.StdoutPipe: Wait() CLOSES the pipes it created, and this
	// client reaps the child in a goroutine from the moment it starts. With StdoutPipe the
	// reader and Wait race, and the symptom is a handshake that times out with an empty
	// stderr — the child answered, but its answer was read from a closed descriptor.
	stdinR, stdinW, err := os.Pipe()
	if err != nil {
		return nil, fmt.Errorf("mcp: stdio: stdin pipe: %w", err)
	}
	stdoutR, stdoutW, err := os.Pipe()
	if err != nil {
		_ = stdinR.Close()
		_ = stdinW.Close()
		return nil, fmt.Errorf("mcp: stdio: stdout pipe: %w", err)
	}

	cmd.Stdin = stdinR
	cmd.Stdout = stdoutW
	errBuf := newRingBuffer(8 << 10)
	cmd.Stderr = errBuf

	if err := cmd.Start(); err != nil {
		_ = stdinR.Close()
		_ = stdinW.Close()
		_ = stdoutR.Close()
		_ = stdoutW.Close()
		return nil, fmt.Errorf("mcp: stdio: start %q: %w", cfg.Command, err)
	}
	// The child holds its own copies; the parent's ends of the child-facing pipes must be
	// closed or EOF never arrives on the read side.
	_ = stdinR.Close()
	_ = stdoutW.Close()
	stdin := stdinW
	stdout := stdoutR

	c := &StdioClient{
		cmd:    cmd,
		stdin:  stdin,
		stdout: bufio.NewReaderSize(stdout, 64<<10),
		stderr: errBuf,
		exited: make(chan struct{}),
	}
	_ = stdout

	// Reap in the background so the process table stays clean even if the caller
	// forgets to Close. Closing `exited` lets a blocked read notice the death.
	go func() {
		c.waitOnce.Do(func() { c.waitErr = cmd.Wait() })
		close(c.exited)
	}()

	// If the caller's context is cancelled, take the child down with it. A spawned
	// server that outlives its run is a leak nobody would notice.
	go func() {
		select {
		case <-ctx.Done():
			_ = c.Close()
		case <-c.exited:
		}
	}()

	return c, nil
}

// Stderr returns the retained stderr tail, for diagnostics on failure.
func (c *StdioClient) Stderr() string { return c.stderr.String() }

// call performs one JSON-RPC round trip.
func (c *StdioClient) call(ctx context.Context, method string, params any) (json.RawMessage, error) {
	c.mu.Lock()
	defer c.mu.Unlock()

	if c.closed {
		return nil, fmt.Errorf("%w: client closed", ErrTransport)
	}

	c.nextID++
	id := c.nextID

	var raw json.RawMessage
	if params != nil {
		b, err := json.Marshal(params)
		if err != nil {
			return nil, fmt.Errorf("mcp: encode params: %w", err)
		}
		raw = b
	}

	// MCP over stdio is newline-delimited JSON: one message per line, no headers.
	req := rpcRequest{JSONRPC: "2.0", ID: id, Method: method, Params: raw}
	body, err := json.Marshal(req)
	if err != nil {
		return nil, fmt.Errorf("mcp: encode request: %w", err)
	}
	body = append(body, '\n')
	if _, err := c.stdin.Write(body); err != nil {
		return nil, fmt.Errorf("%w: write: %v (stderr: %s)", ErrTransport, err, c.Stderr())
	}

	type readResult struct {
		line []byte
		err  error
	}
	done := make(chan readResult, 1)
	go func() {
		line, err := c.stdout.ReadBytes('\n')
		done <- readResult{line, err}
	}()

	select {
	case <-ctx.Done():
		return nil, ctx.Err()
	case <-c.exited:
		// The child died. Read whatever it left, then report why.
		select {
		case rr := <-done:
			if rr.err == nil {
				if msg, perr := c.parse(rr.line, id); perr == nil {
					return msg, nil
				}
			}
		default:
		}
		return nil, fmt.Errorf("%w: server exited (stderr: %s)", ErrTransport, c.Stderr())
	case rr := <-done:
		if rr.err != nil {
			return nil, fmt.Errorf("%w: read: %v (stderr: %s)", ErrTransport, rr.err, c.Stderr())
		}
		// A server may interleave NOTIFICATIONS with responses — tools/list_changed is the
		// common one, and Playwright MCP sends it around a tool call. A notification has no
		// id and expects no reply, so it is skipped and the next line read; treating it as
		// "a response that is not mine" failed a call the server had answered correctly.
		//
		// A loop rather than a recursive call: this method holds c.mu for the whole round
		// trip, so re-entering it would deadlock.
		for isNotification(rr.line) {
			rr = <-func() chan readResult {
				ch := make(chan readResult, 1)
				go func() {
					line, err := c.stdout.ReadBytes('\n')
					ch <- readResult{line, err}
				}()
				return ch
			}()
			if rr.err != nil {
				return nil, fmt.Errorf("%w: read: %v (stderr: %s)", ErrTransport, rr.err, c.Stderr())
			}
		}
		return c.parse(rr.line, id)
	}
}

// isNotification reports whether a line is a JSON-RPC notification (no id, has method).
func isNotification(line []byte) bool {
	var probe struct {
		ID     *int64 `json:"id"`
		Method string `json:"method"`
	}
	if err := json.Unmarshal(line, &probe); err != nil {
		return false
	}
	return probe.ID == nil && probe.Method != ""
}

// notify sends a JSON-RPC NOTIFICATION: no id, no response expected.
//
// The MCP handshake ends with `notifications/initialized`, which by spec has no response.
// Sending it through call() made the client wait for an answer that never comes, and the
// handshake timed out with the server having done nothing wrong — measured while wiring
// this up: initialize succeeded, then every Open failed on the notification.
func (c *StdioClient) notify(method string, params any) error {
	c.mu.Lock()
	defer c.mu.Unlock()

	if c.closed {
		return fmt.Errorf("%w: client closed", ErrTransport)
	}

	var raw json.RawMessage
	if params != nil {
		b, err := json.Marshal(params)
		if err != nil {
			return fmt.Errorf("mcp: encode params: %w", err)
		}
		raw = b
	}
	// No id field at all: that is what makes it a notification.
	msg := struct {
		JSONRPC string          `json:"jsonrpc"`
		Method  string          `json:"method"`
		Params  json.RawMessage `json:"params,omitempty"`
	}{JSONRPC: "2.0", Method: method, Params: raw}

	body, err := json.Marshal(msg)
	if err != nil {
		return fmt.Errorf("mcp: encode notification: %w", err)
	}
	body = append(body, '\n')
	if _, err := c.stdin.Write(body); err != nil {
		return fmt.Errorf("%w: write: %v (stderr: %s)", ErrTransport, err, c.Stderr())
	}
	return nil
}

// parse decodes one response line and checks it belongs to request `id`.
func (c *StdioClient) parse(line []byte, id int64) (json.RawMessage, error) {
	var resp rpcResponse
	if err := json.Unmarshal(line, &resp); err != nil {
		return nil, fmt.Errorf("%w: decode: %v", ErrTransport, err)
	}
	// A server may emit notifications (no id) before the response. They are not
	// errors; skip them rather than failing the call.
	if resp.ID == 0 && resp.Result == nil && resp.Error == nil {
		return nil, fmt.Errorf("%w: notification where a response was expected", ErrTransport)
	}
	if resp.ID != id {
		return nil, fmt.Errorf("%w: response id %d != request %d", ErrTransport, resp.ID, id)
	}
	if resp.Error != nil {
		return nil, fmt.Errorf("%w: %d %s", ErrRPC, resp.Error.Code, resp.Error.Message)
	}
	return resp.Result, nil
}

// ListTools performs tools/list.
func (c *StdioClient) ListTools(ctx context.Context) ([]ToolInfo, error) {
	result, err := c.call(ctx, "tools/list", nil)
	if err != nil {
		return nil, err
	}
	var payload struct {
		Tools []ToolInfo `json:"tools"`
	}
	if err := json.Unmarshal(result, &payload); err != nil {
		return nil, fmt.Errorf("mcp: decode tools/list: %w", err)
	}
	return payload.Tools, nil
}

// CallTool invokes one tool and returns its raw result payload.
func (c *StdioClient) CallTool(ctx context.Context, name string, args json.RawMessage) (json.RawMessage, error) {
	if len(args) == 0 {
		args = json.RawMessage(`{}`)
	}
	return c.call(ctx, "tools/call", map[string]any{"name": name, "arguments": args})
}

// Initialize performs the MCP handshake. Required before any other request.
//
// The protocol version is negotiated here; a server that only speaks an older
// revision answers with its own version, which is accepted as long as it is a
// string. Rejecting a mismatch would be wrong: the tools/list and tools/call
// shapes used below have been stable across revisions.
func (c *StdioClient) Initialize(ctx context.Context) (string, error) {
	result, err := c.call(ctx, "initialize", map[string]any{
		"protocolVersion": "2024-11-05",
		"capabilities":    map[string]any{},
		"clientInfo":      map[string]any{"name": "agentx", "version": "1.0"},
	})
	if err != nil {
		return "", err
	}
	var payload struct {
		ProtocolVersion string `json:"protocolVersion"`
	}
	if err := json.Unmarshal(result, &payload); err != nil {
		return "", fmt.Errorf("mcp: decode initialize: %w", err)
	}
	// The client must confirm it is ready or some servers refuse to serve tools. This is a
	// notification: it has no response, so it must not go through call().
	if err := c.notify("notifications/initialized", nil); err != nil {
		return "", err
	}
	return payload.ProtocolVersion, nil
}

// isTransportError reports whether err came from the pipe rather than the protocol.
func isTransportError(err error) bool {
	return err != nil && (errors.Is(err, ErrTransport) ||
		errors.Is(err, context.DeadlineExceeded) || errors.Is(err, context.Canceled))
}

// Close terminates the child. Idempotent.
func (c *StdioClient) Close() error {
	c.mu.Lock()
	if c.closed {
		c.mu.Unlock()
		return nil
	}
	c.closed = true
	c.mu.Unlock()

	_ = c.stdin.Close()

	// Give the child a moment to exit on its own (closing stdin is the polite
	// shutdown signal for most MCP servers), then kill it.
	select {
	case <-c.exited:
	case <-time.After(2 * time.Second):
		if c.cmd.Process != nil {
			_ = c.cmd.Process.Kill()
		}
		select {
		case <-c.exited:
		case <-time.After(2 * time.Second):
		}
	}
	return nil
}
