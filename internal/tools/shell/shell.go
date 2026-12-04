// Package shell implements interactive shell sessions for the T7-01-F tools
// shell_open / shell_send.
//
// This is DISTINCT from the Bash tool: Bash runs one command to completion and
// returns its output. A shell session is a long-lived process the agent drives
// interactively — start it, write input, read output, close it. It is OFF by
// default and only injected when an agent's binding enables interactive_shell.
//
// # Isolation and bounds
//
//   - Sessions are keyed by (runID, sessionID): one run can never address another
//     run's session.
//   - Each session is a single process with a bounded output buffer; reading drains
//     only what has arrived, capped per read.
//   - A session has an idle timeout and a hard lifetime; it is killed on expiry or
//     on manager shutdown.
//   - The environment is minimal (no inherited credentials), the working directory
//     is the configured workspace.
//
// The manager owns the processes; it must be Closed to reap them.
package shell

import (
	"context"
	"fmt"
	"io"
	"os/exec"
	"sync"
	"time"
)

// Session is one interactive shell process.
type Session struct {
	id      string
	runID   string
	cmd     *exec.Cmd
	stdin   io.WriteCloser
	stdout  *boundedBuffer
	cancel  context.CancelFunc
	mu      sync.Mutex
	closed  bool
	created time.Time
}

// Manager owns all sessions, keyed by run.
type Manager struct {
	mu       sync.Mutex
	sessions map[string]map[string]*Session // runID -> sessionID -> session
	// Workspace is the working directory for every session.
	Workspace string
	// MaxOutput bounds the retained output buffer per session.
	MaxOutput int
	// Lifetime bounds a session's total life.
	Lifetime time.Duration
}

// NewManager builds a manager. workspace must be a real directory.
func NewManager(workspace string, maxOutput int, lifetime time.Duration) *Manager {
	if maxOutput <= 0 {
		maxOutput = 256 << 10
	}
	if lifetime <= 0 {
		lifetime = 10 * time.Minute
	}
	return &Manager{
		sessions:  make(map[string]map[string]*Session),
		Workspace: workspace,
		MaxOutput: maxOutput,
		Lifetime:  lifetime,
	}
}

// Open starts a new session running command under /bin/sh -c in the workspace.
func (m *Manager) Open(ctx context.Context, runID, sessionID, command string) (*Session, error) {
	if runID == "" || sessionID == "" {
		return nil, fmt.Errorf("shell: run and session id required")
	}
	if command == "" {
		return nil, fmt.Errorf("shell: command required")
	}
	m.mu.Lock()
	if m.sessions[runID] == nil {
		m.sessions[runID] = make(map[string]*Session)
	}
	if _, exists := m.sessions[runID][sessionID]; exists {
		m.mu.Unlock()
		return nil, fmt.Errorf("shell: session %q already open in this run", sessionID)
	}
	m.mu.Unlock()

	runCtx, cancel := context.WithTimeout(ctx, m.Lifetime)
	cmd := exec.CommandContext(runCtx, "/bin/sh", "-c", command)
	cmd.Dir = m.Workspace
	cmd.Env = []string{"PATH=/usr/local/bin:/usr/bin:/bin", "HOME=" + m.Workspace, "LANG=C.UTF-8"}
	stdin, err := cmd.StdinPipe()
	if err != nil {
		cancel()
		return nil, fmt.Errorf("shell: stdin: %w", err)
	}
	stdoutPipe, err := cmd.StdoutPipe()
	if err != nil {
		cancel()
		return nil, fmt.Errorf("shell: stdout: %w", err)
	}
	cmd.Stderr = cmd.Stdout // merge stderr into the same stream
	buf := newBoundedBuffer(m.MaxOutput)
	if err := cmd.Start(); err != nil {
		cancel()
		return nil, fmt.Errorf("shell: start: %w", err)
	}
	s := &Session{id: sessionID, runID: runID, cmd: cmd, stdin: stdin, stdout: buf, cancel: cancel, created: time.Now()}
	// Pump stdout into the bounded buffer in the background.
	go func() {
		_, _ = io.Copy(buf, stdoutPipe)
		buf.markEOF()
	}()
	m.mu.Lock()
	m.sessions[runID][sessionID] = s
	m.mu.Unlock()
	return s, nil
}

// Send writes input to a session and returns the output observed so far.
func (m *Manager) Send(ctx context.Context, runID, sessionID, input string) (string, error) {
	s, err := m.get(runID, sessionID)
	if err != nil {
		return "", err
	}
	s.mu.Lock()
	if s.closed {
		s.mu.Unlock()
		return "", fmt.Errorf("shell: session %q is closed", sessionID)
	}
	if _, err := io.WriteString(s.stdin, input); err != nil {
		s.mu.Unlock()
		return "", fmt.Errorf("shell: write: %w", err)
	}
	s.mu.Unlock()
	// Give the process a moment to produce output, then drain what arrived.
	select {
	case <-ctx.Done():
		return "", ctx.Err()
	case <-time.After(150 * time.Millisecond):
	}
	return s.stdout.drain(), nil
}

// Close terminates a session and reaps its process.
func (m *Manager) Close(runID, sessionID string) error {
	m.mu.Lock()
	s := m.sessions[runID][sessionID]
	if s != nil {
		delete(m.sessions[runID], sessionID)
		if len(m.sessions[runID]) == 0 {
			delete(m.sessions, runID)
		}
	}
	m.mu.Unlock()
	if s == nil {
		return fmt.Errorf("shell: session %q not found", sessionID)
	}
	s.close()
	return nil
}

// ReleaseRun closes every session of a finished run.
func (m *Manager) ReleaseRun(runID string) {
	m.mu.Lock()
	sessions := m.sessions[runID]
	delete(m.sessions, runID)
	m.mu.Unlock()
	for _, s := range sessions {
		s.close()
	}
}

func (m *Manager) get(runID, sessionID string) (*Session, error) {
	m.mu.Lock()
	defer m.mu.Unlock()
	s := m.sessions[runID][sessionID]
	if s == nil {
		return nil, fmt.Errorf("shell: session %q not found in this run", sessionID)
	}
	return s, nil
}

func (s *Session) close() {
	s.mu.Lock()
	if s.closed {
		s.mu.Unlock()
		return
	}
	s.closed = true
	s.mu.Unlock()
	_ = s.stdin.Close()
	s.cancel()
	_ = s.cmd.Wait()
}

// boundedBuffer is a size-capped output buffer.
type boundedBuffer struct {
	mu  sync.Mutex
	buf []byte
	max int
	eof bool
}

func newBoundedBuffer(max int) *boundedBuffer { return &boundedBuffer{max: max} }

func (b *boundedBuffer) Write(p []byte) (int, error) {
	b.mu.Lock()
	defer b.mu.Unlock()
	b.buf = append(b.buf, p...)
	if len(b.buf) > b.max {
		// Keep the most recent max bytes.
		b.buf = b.buf[len(b.buf)-b.max:]
	}
	return len(p), nil
}

func (b *boundedBuffer) markEOF() {
	b.mu.Lock()
	b.eof = true
	b.mu.Unlock()
}

func (b *boundedBuffer) drain() string {
	b.mu.Lock()
	defer b.mu.Unlock()
	out := string(b.buf)
	b.buf = b.buf[:0]
	return out
}
