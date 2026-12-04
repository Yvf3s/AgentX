// Package mcp implements a controlled MCP client against a simulated server
// (ADR-0007 D4).
//
// # Scope
//
// The transport is an in-process io.Pipe pair speaking newline-delimited JSON-RPC
// 2.0. No external process is started and no remote server is contacted. This is
// the only transport Phase 3 supports, and it exists so the discovery and
// whitelisting logic can be tested deterministically.
//
// # Trust rules
//
//   - A dynamically discovered tool is DISABLED by default. It becomes callable
//     only when its name is on the operator whitelist.
//   - A discovered tool is mapped into the platform catalogue as a normal
//     descriptor, so it is still reached through the Tool Gateway and still
//     subject to Scope/Guard. MCP discovery never grants a capability on its own.
//   - A tool whose schema changes after discovery is treated as a new, unapproved
//     tool: the whitelist is keyed by name AND schema digest.
package mcp

import (
	"bufio"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"sync"
	"time"
)

// Errors returned by this package.
var (
	// ErrToolNotWhitelisted reports a discovered tool that is not approved.
	ErrToolNotWhitelisted = errors.New("mcp: tool not whitelisted")
	// ErrSchemaChanged reports a tool whose schema differs from the approved one.
	ErrSchemaChanged = errors.New("mcp: tool schema changed since approval")
	// ErrTransport reports a transport failure.
	ErrTransport = errors.New("mcp: transport failure")
	// ErrRPC reports a JSON-RPC error response.
	ErrRPC = errors.New("mcp: rpc error")
)

// ToolInfo is one tool discovered from the server.
type ToolInfo struct {
	Name        string          `json:"name"`
	Description string          `json:"description"`
	InputSchema json.RawMessage `json:"inputSchema"`
}

// SchemaDigest is the stable identity of a tool's contract.
func (t ToolInfo) SchemaDigest() string {
	sum := sha256.Sum256(t.InputSchema)
	return "sha256:" + hex.EncodeToString(sum[:])
}

// Whitelist approves specific tools by name and schema digest.
type Whitelist struct {
	approved map[string]string // name -> schema digest
}

// NewWhitelist builds a whitelist from name->digest pairs. Empty names or digests
// are dropped: an empty key would otherwise approve an anonymous tool.
func NewWhitelist(entries map[string]string) *Whitelist {
	cp := make(map[string]string, len(entries))
	for k, v := range entries {
		if k == "" || v == "" {
			continue
		}
		cp[k] = v
	}
	return &Whitelist{approved: cp}
}

// Allows reports whether a tool is approved with exactly this schema.
func (w *Whitelist) Allows(t ToolInfo) error {
	if w == nil {
		return fmt.Errorf("%w: no whitelist", ErrToolNotWhitelisted)
	}
	digest, ok := w.approved[t.Name]
	if !ok {
		return fmt.Errorf("%w: %s", ErrToolNotWhitelisted, t.Name)
	}
	if digest != t.SchemaDigest() {
		return fmt.Errorf("%w: %s", ErrSchemaChanged, t.Name)
	}
	return nil
}

// rpcRequest / rpcResponse are the JSON-RPC 2.0 envelopes.
type rpcRequest struct {
	JSONRPC string          `json:"jsonrpc"`
	ID      int64           `json:"id"`
	Method  string          `json:"method"`
	Params  json.RawMessage `json:"params,omitempty"`
}

type rpcResponse struct {
	JSONRPC string          `json:"jsonrpc"`
	ID      int64           `json:"id"`
	Result  json.RawMessage `json:"result,omitempty"`
	Error   *rpcError       `json:"error,omitempty"`
}

type rpcError struct {
	Code    int    `json:"code"`
	Message string `json:"message"`
}

// Client is a JSON-RPC client over a pair of pipes.
//
// Thread safety: a single Client is safe for concurrent calls; requests are
// serialised by a mutex so ids and responses cannot interleave.
// Ownership: owns the pipes it was given; Close closes them.
type Client struct {
	enc     *json.Encoder
	dec     *bufio.Reader
	writeCl io.WriteCloser
	readCl  io.ReadCloser

	mu     sync.Mutex
	nextID int64
	closed bool
}

// NewClient wires a client to a server over an in-process pipe pair.
//
// The caller provides the server side (see NewServer); the client writes to
// clientToServer and reads from serverToClient.
func NewClient(clientToServer io.WriteCloser, serverToClient io.ReadCloser) *Client {
	return &Client{
		enc:     json.NewEncoder(clientToServer),
		dec:     bufio.NewReader(serverToClient),
		writeCl: clientToServer,
		readCl:  serverToClient,
	}
}

// call performs one request/response round trip.
func (c *Client) call(ctx context.Context, method string, params any) (json.RawMessage, error) {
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

	req := rpcRequest{JSONRPC: "2.0", ID: id, Method: method, Params: raw}
	if err := c.enc.Encode(req); err != nil {
		return nil, fmt.Errorf("%w: write: %v", ErrTransport, err)
	}

	// Honour ctx by reading in a goroutine and selecting.
	type readResult struct {
		line []byte
		err  error
	}
	done := make(chan readResult, 1)
	go func() {
		line, err := c.dec.ReadBytes('\n')
		done <- readResult{line: line, err: err}
	}()

	select {
	case <-ctx.Done():
		return nil, ctx.Err()
	case rr := <-done:
		if rr.err != nil {
			return nil, fmt.Errorf("%w: read: %v", ErrTransport, rr.err)
		}
		var resp rpcResponse
		if err := json.Unmarshal(rr.line, &resp); err != nil {
			return nil, fmt.Errorf("%w: decode: %v", ErrTransport, err)
		}
		if resp.ID != id {
			return nil, fmt.Errorf("%w: response id %d != request %d", ErrTransport, resp.ID, id)
		}
		if resp.Error != nil {
			return nil, fmt.Errorf("%w: %d %s", ErrRPC, resp.Error.Code, resp.Error.Message)
		}
		return resp.Result, nil
	}
}

// ListTools performs tools/list and returns the discovered tools. Discovery does
// not approve anything: the caller must check each tool against a Whitelist.
func (c *Client) ListTools(ctx context.Context) ([]ToolInfo, error) {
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

// CallTool invokes a tool. The caller must have checked the whitelist first; this
// method only performs the RPC.
func (c *Client) CallTool(ctx context.Context, name string, args json.RawMessage) (json.RawMessage, error) {
	if len(args) == 0 {
		args = json.RawMessage(`{}`)
	}
	return c.call(ctx, "tools/call", map[string]any{"name": name, "arguments": args})
}

// Close closes the transport. Idempotent.
func (c *Client) Close() error {
	c.mu.Lock()
	defer c.mu.Unlock()
	if c.closed {
		return nil
	}
	c.closed = true
	_ = c.writeCl.Close()
	return c.readCl.Close()
}

// --- simulated server ------------------------------------------------------

// Server is an in-process MCP server used for deterministic tests. It speaks the
// same newline-delimited JSON-RPC as the client and never touches the network.
type Server struct {
	tools map[string]ToolInfo
	// handlers map tool name -> function returning a result payload.
	handlers map[string]func(json.RawMessage) (json.RawMessage, error)
	// delay simulates a slow tool for cancellation tests.
	delay time.Duration
}

// NewServer builds a simulated server with the given tools.
func NewServer(tools []ToolInfo) *Server {
	s := &Server{tools: make(map[string]ToolInfo), handlers: make(map[string]func(json.RawMessage) (json.RawMessage, error))}
	for _, t := range tools {
		s.tools[t.Name] = t
	}
	return s
}

// WithHandler registers a handler for a tool.
func (s *Server) WithHandler(name string, fn func(json.RawMessage) (json.RawMessage, error)) *Server {
	s.handlers[name] = fn
	return s
}

// WithDelay makes every tool call sleep before responding.
func (s *Server) WithDelay(d time.Duration) *Server {
	s.delay = d
	return s
}

// Serve runs the server loop over the given reader/writer until the reader closes.
func (s *Server) Serve(ctx context.Context, in io.Reader, out io.WriteCloser) error {
	defer out.Close()
	dec := json.NewDecoder(in)
	enc := json.NewEncoder(out)

	for {
		var req rpcRequest
		if err := dec.Decode(&req); err != nil {
			if errors.Is(err, io.EOF) {
				return nil
			}
			return err
		}

		resp := rpcResponse{JSONRPC: "2.0", ID: req.ID}
		switch req.Method {
		case "tools/list":
			list := make([]ToolInfo, 0, len(s.tools))
			for _, t := range s.tools {
				list = append(list, t)
			}
			body, _ := json.Marshal(map[string]any{"tools": list})
			resp.Result = body
		case "tools/call":
			var params struct {
				Name      string          `json:"name"`
				Arguments json.RawMessage `json:"arguments"`
			}
			if err := json.Unmarshal(req.Params, &params); err != nil {
				resp.Error = &rpcError{Code: -32602, Message: "invalid params"}
				break
			}
			if s.delay > 0 {
				select {
				case <-ctx.Done():
					return ctx.Err()
				case <-time.After(s.delay):
				}
			}
			fn, ok := s.handlers[params.Name]
			if !ok {
				resp.Error = &rpcError{Code: -32601, Message: "unknown tool " + params.Name}
				break
			}
			res, err := fn(params.Arguments)
			if err != nil {
				resp.Error = &rpcError{Code: -32000, Message: err.Error()}
				break
			}
			resp.Result = res
		default:
			resp.Error = &rpcError{Code: -32601, Message: "unknown method " + req.Method}
		}

		if err := enc.Encode(resp); err != nil {
			return err
		}
	}
}

// NewPipePair returns a connected (client, server) transport pair using in-process
// pipes. No process is started.
func NewPipePair() (clientToServer io.WriteCloser, serverToClient io.ReadCloser, serverIn io.ReadCloser, serverOut io.WriteCloser) {
	c2sR, c2sW := io.Pipe()
	s2cR, s2cW := io.Pipe()
	return c2sW, s2cR, c2sR, s2cW
}
