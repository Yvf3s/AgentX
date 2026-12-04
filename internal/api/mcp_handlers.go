package api

// MCP server management (T10).
//
// WHAT THIS MANAGES
// -----------------
// The operator's decision about an external MCP server: it exists, it is enabled, and these
// agents may reach it. That decision is a security surface, so it lives in a table the API
// can show, not in an environment variable nobody can audit afterwards.
//
// WHAT IT DOES NOT DO
// -------------------
// It never spawns the server. Connecting happens inside a run (cmd/agent/mcp_wiring.go), so
// the API cannot be used to start an arbitrary process by anyone who reaches it. The only
// thing an API call changes is a row.
//
// TOOLS ARE NOT STORED
// --------------------
// A server's tool list is its current contract and changes when it is upgraded. Caching it
// would mean approving tools that no longer exist and missing ones that do. The list is
// fetched on demand by `POST /mcp_servers/{id}/probe`, which connects, reads, and disconnects.

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"net/http"
	"strings"
	"time"

	"github.com/jackc/pgx/v5/pgconn"

	"github.com/Yvf3s/agentx/internal/mcp"
)

// MCPServerDTO is one configured server.
type MCPServerDTO struct {
	ID      string   `json:"id"`
	Name    string   `json:"name"`
	Command string   `json:"command"`
	Args    []string `json:"args"`
	// Env is returned with values masked: this endpoint is reachable by anything holding
	// the session cookie, and a server's environment may carry a token.
	EnvKeys        []string `json:"env_keys"`
	Enabled        bool     `json:"enabled"`
	Agents         []string `json:"agents"`
	ConnectTimeout int      `json:"connect_timeout_seconds"`
	CreatedAt      string   `json:"created_at"`
	UpdatedAt      string   `json:"updated_at"`
}

// MCPProbeDTO is the result of one connect-and-list.
type MCPProbeDTO struct {
	OK    bool         `json:"ok"`
	Tools []MCPToolDTO `json:"tools"`
	Error string       `json:"error,omitempty"`
}

// MCPToolDTO is one tool the server advertises.
type MCPToolDTO struct {
	Name        string          `json:"name"`
	Description string          `json:"description"`
	InputSchema json.RawMessage `json:"input_schema,omitempty"`
	// ToolID is the catalogue id this tool would get, so an operator can match it against
	// the approval list without guessing at the naming rule.
	ToolID string `json:"tool_id"`
}

// mcpServerRow reads one row into the DTO.
func (s *Server) mcpServerRow(scan func(dest ...any) error) (MCPServerDTO, error) {
	var d MCPServerDTO
	var argsRaw, envRaw []byte
	var createdAt, updatedAt time.Time
	if err := scan(&d.ID, &d.Name, &d.Command, &argsRaw, &envRaw, &d.Enabled,
		&d.Agents, &d.ConnectTimeout, &createdAt, &updatedAt); err != nil {
		return MCPServerDTO{}, err
	}
	_ = json.Unmarshal(argsRaw, &d.Args)
	if d.Args == nil {
		d.Args = []string{}
	}
	// Only the KEYS of env are exposed. The values may be credentials.
	envMap := map[string]string{}
	_ = json.Unmarshal(envRaw, &envMap)
	d.EnvKeys = make([]string, 0, len(envMap))
	for k := range envMap {
		d.EnvKeys = append(d.EnvKeys, k)
	}
	if d.Agents == nil {
		d.Agents = []string{}
	}
	d.CreatedAt = createdAt.UTC().Format(time.RFC3339)
	d.UpdatedAt = updatedAt.UTC().Format(time.RFC3339)
	return d, nil
}

// handleListMCPServers returns every configured server.
func (s *Server) handleListMCPServers(w http.ResponseWriter, r *http.Request) {
	rows, err := s.deps.Store.Pool().Query(r.Context(), `
		select id, name, command, args, env, enabled, agents,
		       connect_timeout_seconds, created_at, updated_at
		  from mcp_servers order by name`)
	if err != nil {
		writeError(w, r, CodeInternal, "cannot read mcp servers")
		return
	}
	defer rows.Close()

	items := make([]MCPServerDTO, 0, 8)
	for rows.Next() {
		d, err := s.mcpServerRow(rows.Scan)
		if err != nil {
			writeError(w, r, CodeInternal, "cannot read mcp servers")
			return
		}
		items = append(items, d)
	}
	writeJSON(w, r, http.StatusOK, ListResponse[MCPServerDTO]{
		Items: items,
		Page:  Page{Limit: len(items), Offset: 0, Total: len(items)},
	})
}

// mcpServerRequest is the create/update body.
type mcpServerRequest struct {
	Name    string `json:"name"`
	Command string `json:"command"`
	// Every optional field is a pointer so a PATCH can tell "absent" from "set to empty".
	// A plain []string cannot: an omitted field and an empty list both decode to nil.
	Args           *[]string          `json:"args"`
	Env            *map[string]string `json:"env"`
	Enabled        *bool              `json:"enabled"`
	Agents         *[]string          `json:"agents"`
	ConnectTimeout *int               `json:"connect_timeout_seconds"`
}

// validMCPAgents is the closed set a server may be assigned to.
//
// A typo here would silently grant nothing (the tools would be registered for an agent that
// does not exist), so an unknown party is rejected rather than stored.
var validMCPAgents = map[string]bool{"main": true, "planner": true, "worker": true}

// normalizeAgents validates and dedupes the agent list.
func normalizeAgents(in []string) ([]string, bool) {
	out := make([]string, 0, len(in))
	seen := map[string]bool{}
	for _, a := range in {
		a = strings.ToLower(strings.TrimSpace(a))
		if a == "" || seen[a] {
			continue
		}
		if !validMCPAgents[a] {
			return nil, false
		}
		seen[a] = true
		out = append(out, a)
	}
	return out, true
}

// handleCreateMCPServer registers a server.
func (s *Server) handleCreateMCPServer(w http.ResponseWriter, r *http.Request) {
	var req mcpServerRequest
	if err := json.NewDecoder(r.Body).Decode(&req); err != nil {
		writeError(w, r, CodeUnprocessable, "invalid JSON body")
		return
	}
	name := strings.TrimSpace(req.Name)
	command := strings.TrimSpace(req.Command)
	if name == "" {
		writeError(w, r, CodeUnprocessable, "name is required")
		return
	}
	if command == "" {
		writeError(w, r, CodeUnprocessable, "command is required")
		return
	}
	var agentList []string
	if req.Agents != nil {
		agentList = *req.Agents
	}
	agents, ok := normalizeAgents(agentList)
	if !ok {
		writeError(w, r, CodeUnprocessable, "agents may only contain main, planner, worker")
		return
	}
	enabled := true
	if req.Enabled != nil {
		enabled = *req.Enabled
	}
	timeout := 30
	if req.ConnectTimeout != nil {
		timeout = *req.ConnectTimeout
	}
	if timeout < 1 || timeout > 300 {
		writeError(w, r, CodeUnprocessable, "connect_timeout_seconds must be in [1, 300]")
		return
	}
	var argsIn []string
	if req.Args != nil {
		argsIn = *req.Args
	}
	var envIn map[string]string
	if req.Env != nil {
		envIn = *req.Env
	}
	argsJSON, _ := json.Marshal(argsIn)
	envJSON, _ := json.Marshal(envIn)

	id := "mcp-" + shortHash(name)
	if _, err := s.deps.Store.Pool().Exec(r.Context(), `
		insert into mcp_servers (id, name, command, args, env, enabled, agents, connect_timeout_seconds)
		values ($1, $2, $3, $4::jsonb, $5::jsonb, $6, $7, $8)`,
		id, name, command, string(argsJSON), string(envJSON), enabled, agents, timeout); err != nil {
		if isUniqueViolation(err) {
			writeError(w, r, CodeConflict, "a server with that name already exists")
			return
		}
		writeError(w, r, CodeInternal, "cannot create mcp server")
		return
	}
	s.writeMCPServer(w, r, id, http.StatusCreated)
}

// handleUpdateMCPServer changes name/args/env/enabled/agents.
func (s *Server) handleUpdateMCPServer(w http.ResponseWriter, r *http.Request) {
	id := r.PathValue("id")
	var req mcpServerRequest
	if err := json.NewDecoder(r.Body).Decode(&req); err != nil {
		writeError(w, r, CodeUnprocessable, "invalid JSON body")
		return
	}
	var agents []string
	if req.Agents != nil {
		normalized, ok := normalizeAgents(*req.Agents)
		if !ok {
			writeError(w, r, CodeUnprocessable, "agents may only contain main, planner, worker")
			return
		}
		agents = normalized
	}

	// A PATCH changes only what it names. Every optional field is a pointer so "absent"
	// and "set to empty" are different statements — measured while wiring this up, where
	// sending only connect_timeout_seconds silently wiped args and agents because the
	// handler marshalled nil into `null` and assigned it unconditionally.
	var argsJSON, envJSON []byte
	if req.Args != nil {
		argsJSON, _ = json.Marshal(*req.Args)
	}
	if req.Env != nil {
		envJSON, _ = json.Marshal(*req.Env)
	}
	var timeout *int
	if req.ConnectTimeout != nil {
		t := *req.ConnectTimeout
		if t < 1 || t > 300 {
			writeError(w, r, CodeUnprocessable, "connect_timeout_seconds must be in [1, 300]")
			return
		}
		timeout = &t
	}

	tag, err := s.deps.Store.Pool().Exec(r.Context(), `
		update mcp_servers set
		  name = coalesce(nullif($2, ''), name),
		  command = coalesce(nullif($3, ''), command),
		  args = coalesce($4::jsonb, args),
		  env = coalesce($5::jsonb, env),
		  enabled = coalesce($6, enabled),
		  agents = coalesce($7, agents),
		  connect_timeout_seconds = coalesce($8, connect_timeout_seconds),
		  updated_at = now()
		where id = $1`,
		id, strings.TrimSpace(req.Name), strings.TrimSpace(req.Command),
		nullableJSON(argsJSON), nullableJSON(envJSON), req.Enabled,
		nullableTextArray(agents), timeout)
	if err != nil {
		if isUniqueViolation(err) {
			writeError(w, r, CodeConflict, "a server with that name already exists")
			return
		}
		writeError(w, r, CodeInternal, "cannot update mcp server")
		return
	}
	if tag.RowsAffected() == 0 {
		writeError(w, r, CodeNotFound, "mcp server not found")
		return
	}
	s.writeMCPServer(w, r, id, http.StatusOK)
}

// handleDeleteMCPServer removes a server.
func (s *Server) handleDeleteMCPServer(w http.ResponseWriter, r *http.Request) {
	id := r.PathValue("id")
	tag, err := s.deps.Store.Pool().Exec(r.Context(), `delete from mcp_servers where id = $1`, id)
	if err != nil {
		writeError(w, r, CodeInternal, "cannot delete mcp server")
		return
	}
	if tag.RowsAffected() == 0 {
		writeError(w, r, CodeNotFound, "mcp server not found")
		return
	}
	w.WriteHeader(http.StatusNoContent)
}

// writeMCPServer reads one row back and writes it.
func (s *Server) writeMCPServer(w http.ResponseWriter, r *http.Request, id string, status int) {
	row := s.deps.Store.Pool().QueryRow(r.Context(), `
		select id, name, command, args, env, enabled, agents,
		       connect_timeout_seconds, created_at, updated_at
		  from mcp_servers where id = $1`, id)
	d, err := s.mcpServerRow(row.Scan)
	if err != nil {
		writeError(w, r, CodeNotFound, "mcp server not found")
		return
	}
	writeJSON(w, r, status, d)
}

// handleProbeMCPServer connects, lists tools, and disconnects.
//
// This is the only endpoint that spawns a process, and it does so with a short deadline and
// a kill on exit. It exists so an operator can verify a command works BEFORE assigning it to
// an agent, instead of discovering a typo when a run fails.
func (s *Server) handleProbeMCPServer(w http.ResponseWriter, r *http.Request) {
	id := r.PathValue("id")
	cfg, err := s.loadMCPConfig(r, id)
	if err != nil {
		writeError(w, r, CodeNotFound, "mcp server not found")
		return
	}

	// cfg.ConnectTimeout is ALREADY a time.Duration (loadMCPConfig converts the row's
	// seconds). Multiplying by time.Second again overflowed it into a deadline in 1956,
	// so every probe was cancelled immediately and reported "context deadline exceeded"
	// for a server that starts in 200 ms.
	ctx, cancel := context.WithTimeout(r.Context(), cfg.ConnectTimeout)
	defer cancel()

	sess, err := mcp.Open(ctx, cfg)
	if err != nil {
		writeJSON(w, r, http.StatusOK, MCPProbeDTO{OK: false, Error: err.Error(), Tools: []MCPToolDTO{}})
		return
	}
	defer sess.Close()

	tools := make([]MCPToolDTO, 0, len(sess.Tools()))
	for _, t := range sess.Tools() {
		tools = append(tools, MCPToolDTO{
			Name: t.Name, Description: t.Description, InputSchema: t.InputSchema,
			ToolID: mcp.ToolIDFor(cfg.Name, t.Name),
		})
	}
	writeJSON(w, r, http.StatusOK, MCPProbeDTO{OK: true, Tools: tools})
}

// loadMCPConfig reads one row into a resolved config.
func (s *Server) loadMCPConfig(r *http.Request, id string) (mcp.ServerConfig, error) {
	var cfg mcp.ServerConfig
	var argsRaw, envRaw []byte
	var timeout int
	if err := s.deps.Store.Pool().QueryRow(r.Context(), `
		select id, name, command, args, env, agents, connect_timeout_seconds
		  from mcp_servers where id = $1`, id).
		Scan(&cfg.ID, &cfg.Name, &cfg.Command, &argsRaw, &envRaw, &cfg.Agents, &timeout); err != nil {
		return mcp.ServerConfig{}, err
	}
	_ = json.Unmarshal(argsRaw, &cfg.Args)
	envMap := map[string]string{}
	_ = json.Unmarshal(envRaw, &envMap)
	cfg.Env = envMap
	cfg.ConnectTimeout = time.Duration(timeout) * time.Second
	return cfg, nil
}

// nullableJSON turns a nil slice into SQL NULL so coalesce keeps the stored value.
func nullableJSON(b []byte) any {
	if b == nil {
		return nil
	}
	return string(b)
}

// nullableTextArray is the same for a text[] column: nil means "not provided".
func nullableTextArray(v []string) any {
	if v == nil {
		return nil
	}
	return v
}

// isUniqueViolation reports a PostgreSQL unique-constraint failure.
//
// Matched on SQLSTATE 23505 rather than the constraint name: the name is not part of the
// error contract and the driver's message formatting varies, so a name match silently
// degrades a 409 into a 500 — measured while wiring this up, where creating a duplicate
// server name returned "cannot create mcp server" with no hint about the cause.
func isUniqueViolation(err error) bool {
	if err == nil {
		return false
	}
	var pgErr *pgconn.PgError
	if errors.As(err, &pgErr) {
		return pgErr.Code == "23505"
	}
	// Fallback for errors wrapped past the pgx type: the code appears in the message.
	return strings.Contains(err.Error(), "SQLSTATE 23505")
}

// shortHash is a stable 12-char id suffix.
func shortHash(s string) string {
	sum := sha256.Sum256([]byte(s))
	return hex.EncodeToString(sum[:])[:12]
}
