package api

import (
	"context"
	"net/http"
	"time"

	"github.com/Yvf3s/agentx/internal/approval"
	"github.com/Yvf3s/agentx/internal/control"
	"github.com/Yvf3s/agentx/internal/engine"
	"github.com/Yvf3s/agentx/internal/events"
	"github.com/Yvf3s/agentx/internal/graph"
	"github.com/Yvf3s/agentx/internal/skills"
	"github.com/Yvf3s/agentx/internal/store"
	"github.com/Yvf3s/agentx/internal/tools/binding"
	"github.com/Yvf3s/agentx/internal/work"
)

// Deps are the collaborators the API needs. Every one is a real service; the API
// holds no business logic of its own beyond DTO mapping and authorization.
type Deps struct {
	Store     *store.Store
	Engine    *engine.Repository
	Work      *work.Repository
	Graph     *graph.Repository
	Control   *control.Repository
	Approvals *approval.Repository
	Events    *events.Repository
	// E2EFixtures is a TEST-ONLY journal recorder. It is nil in every non-test wiring;
	// serve() sets it only when the E2E fixtures are explicitly enabled outside prod.
	// It exists so browser tests can reproduce states the fake provider cannot produce,
	// using the same payload shape the real producers write.
	E2EFixtures http.HandlerFunc

	// Runner executes a run's agent loop. It is the same runtime the CLI uses.
	Runner Runner
	// Bindings resolves and edits per-agent tool bindings (T7-01). Optional: nil
	// disables the binding endpoints (they return 503).
	Bindings *binding.Resolver
	// Sessions issues operator sessions.
	Sessions *SessionStore
	// Now is injectable for tests.
	Now func() time.Time

	// Skills is the skill loader. Optional: nil makes the skill endpoints report the feature
	// as off rather than failing, because a deployment without SKILLS_ROOT is legitimate.
	Skills *skills.Loader
	// ConfigView reports the enforced configuration. Optional: nil returns a zero view, so a
	// test harness need not wire a runtime.
	ConfigView func() ConfigDTO
	// ApplyLimits changes the limits an operator may edit at runtime. Optional: nil makes the
	// settings endpoint read-only.
	ApplyLimits func(LimitPatch) error
}

// LimitPatch carries the runtime-editable limits. Nil fields are left unchanged.
//
// Only limits are patchable. Provider credentials and the authorization scope are
// restart-only on purpose: a running process that could widen its own scope on request would
// make the authorization boundary a suggestion.
type LimitPatch struct {
	MaxCostUSDPerRun  *float64
	MaxRequestsPerRun *int
	MaxRounds         *int
	RunTimeoutSeconds *int
}

// Runner starts a run's agent loop asynchronously. The API calls it after creating
// a run; the runtime is the authority for what the run does.
type Runner interface {
	// Start begins executing a run. It returns once the run is scheduled, not when
	// it finishes.
	Start(ctx context.Context, runID, goal string) error
}

// BudgetSetter is implemented by a Runner that can enforce a per-run spending ceiling.
//
// It is a separate, optional interface so an existing Runner keeps compiling; the
// handler calls it only when the operator supplied a budget.
type BudgetSetter interface {
	SetBudget(runID string, maxUSD float64)
}

// BudgetReporter is implemented by a Runner that can report a run's spend.
type BudgetReporter interface {
	BudgetFor(runID string) float64
}

// Server is the HTTP API.
//
// Thread safety: safe for concurrent use; holds only immutable deps.
// Ownership: owns no goroutines except those an SSE connection spawns, which it
// cancels on disconnect.
type Server struct {
	deps Deps
	mux  *http.ServeMux
}

// New builds the API server and its routes.
func New(deps Deps) (*Server, error) {
	if deps.Store == nil || deps.Engine == nil {
		return nil, ErrInvalidInput
	}
	if deps.Sessions == nil {
		deps.Sessions = NewSessionStore(12 * time.Hour)
	}
	if deps.Now == nil {
		deps.Now = time.Now
	}
	s := &Server{deps: deps, mux: http.NewServeMux()}
	s.routes()
	return s, nil
}

// Handler returns the composed HTTP handler with all middleware applied.
func (s *Server) Handler() http.Handler {
	var h http.Handler = s.mux
	h = sameOrigin(h)
	h = limitBody(h)
	h = recoverPanic(h)
	h = securityHeaders(h)
	h = withRequestID(h)
	h = timeout(30 * time.Second)(h)
	return h
}

// routes registers every endpoint under /api/v1.
func (s *Server) routes() {
	m := s.mux

	// Test-only journal recorder for the E2E harness (see cmd/agent/e2e_fixtures.go for the
	// payload guards). It is mounted HERE so it inherits the same middleware as every other
	// mutating endpoint — sameOrigin, body limit, request id — and requires a session through
	// requireSession. Registering it on the root mux instead left it unauthenticated.
	if s.deps.E2EFixtures != nil {
		m.HandleFunc("POST /api/v1/_e2e/runs/{id}/events", s.requireSession(s.deps.E2EFixtures))
	}

	// Session (unauthenticated to create, authenticated to inspect).
	m.HandleFunc("POST /api/v1/session", s.handleCreateSession)
	m.HandleFunc("DELETE /api/v1/session", s.requireSession(s.handleDeleteSession))
	m.HandleFunc("GET /api/v1/session", s.requireSession(s.handleGetSession))

	// Overview.
	m.HandleFunc("GET /api/v1/overview", s.requireSession(s.handleOverview))

	// Projects (full CRUD).
	m.HandleFunc("GET /api/v1/projects", s.requireSession(s.handleListProjects))
	m.HandleFunc("POST /api/v1/projects", s.requireSession(s.handleCreateProject))
	m.HandleFunc("PATCH /api/v1/projects/{id}", s.requireSession(s.handleUpdateProject))
	m.HandleFunc("DELETE /api/v1/projects/{id}", s.requireSession(s.handleDeleteProject))

	// Runs.
	m.HandleFunc("GET /api/v1/runs", s.requireSession(s.handleListRuns))
	m.HandleFunc("POST /api/v1/runs", s.requireSession(s.handleCreateRun))
	m.HandleFunc("GET /api/v1/runs/{id}", s.requireSession(s.handleGetRun))
	m.HandleFunc("GET /api/v1/runs/{id}/events", s.requireSession(s.handleListEvents))
	// Execution trace: per-agent lanes assembled server-side from run_events, so the client
	// never infers which worker a step belongs to.
	m.HandleFunc("GET /api/v1/runs/{id}/trace", s.requireSession(s.handleGetTrace))
	// Per-agent reasoning: every step each agent journaled, assembled server-side so the
	// client never infers which agent a step belongs to.
	m.HandleFunc("GET /api/v1/runs/{id}/reasoning", s.requireSession(s.handleGetReasoning))
	// The planner's situational awareness: facts, findings, goals, decisions, coverage gap.
	m.HandleFunc("GET /api/v1/runs/{id}/situation", s.requireSession(s.handleGetSituation))
	// Proof review: each goal traced back to the observation that proved it. The goal rows
	// and the citation were always there; without this join an operator could see
	// "verified" and had no path to the evidence behind it.
	m.HandleFunc("GET /api/v1/runs/{id}/proofs", s.requireSession(s.handleGetProofs))
	m.HandleFunc("GET /api/v1/runs/{id}/messages", s.requireSession(s.handleListMessages))
	m.HandleFunc("POST /api/v1/runs/{id}/messages", s.requireSession(s.handleSendMessage))
	m.HandleFunc("POST /api/v1/runs/{id}/pause", s.requireSession(s.handlePause))
	m.HandleFunc("POST /api/v1/runs/{id}/resume", s.requireSession(s.handleResume))
	m.HandleFunc("POST /api/v1/runs/{id}/cancel", s.requireSession(s.handleCancel))
	m.HandleFunc("PATCH /api/v1/runs/{id}", s.requireSession(s.handleUpdateRun))
	m.HandleFunc("DELETE /api/v1/runs/{id}", s.requireSession(s.handleDeleteRun))
	m.HandleFunc("GET /api/v1/runs/{id}/stream", s.requireSession(s.handleStream))

	// Graphs.
	m.HandleFunc("GET /api/v1/projects/{id}/asset-graph", s.requireSession(s.handleAssetGraph))
	m.HandleFunc("GET /api/v1/runs/{id}/exploration-graph", s.requireSession(s.handleExplorationGraph))
	m.HandleFunc("GET /api/v1/runs/{id}/anchors", s.requireSession(s.handleAnchors))

	// Findings and evidence.
	m.HandleFunc("GET /api/v1/runs/{id}/findings", s.requireSession(s.handleListFindings))
	m.HandleFunc("GET /api/v1/runs/{id}/evidence", s.requireSession(s.handleListEvidence))
	m.HandleFunc("GET /api/v1/evidence/{id}", s.requireSession(s.handleGetEvidence))
	// One finding, with its cited evidence: every finding gets its own report page.
	m.HandleFunc("GET /api/v1/findings/{id}", s.requireSession(s.handleGetFinding))
	m.HandleFunc("PATCH /api/v1/findings/{id}", s.requireSession(s.handleUpdateFinding))
	m.HandleFunc("DELETE /api/v1/findings/{id}", s.requireSession(s.handleDeleteFinding))

	// Skills: full CRUD. The body is a SKILL.md file; the row holds platform state.
	m.HandleFunc("GET /api/v1/skills", s.requireSession(s.handleListSkills))
	m.HandleFunc("POST /api/v1/skills", s.requireSession(s.handleCreateSkill))
	// Import a skill PACKAGE: a zip with SKILL.md plus references/sub-skills. Separate from
	// the one-file endpoint because a real package is dozens of documents.
	m.HandleFunc("POST /api/v1/skills/import", s.requireSession(s.handleImportSkill))
	m.HandleFunc("GET /api/v1/skills/{name}", s.requireSession(s.handleGetSkill))
	m.HandleFunc("PATCH /api/v1/skills/{name}", s.requireSession(s.handleUpdateSkill))
	m.HandleFunc("DELETE /api/v1/skills/{name}", s.requireSession(s.handleDeleteSkill))

	// MCP servers: the operator's decision about which external tool servers exist, whether
	// they are enabled, and which agents may reach them. Managing a row never spawns a
	// process; only probe does, with a deadline.
	m.HandleFunc("GET /api/v1/mcp_servers", s.requireSession(s.handleListMCPServers))
	m.HandleFunc("POST /api/v1/mcp_servers", s.requireSession(s.handleCreateMCPServer))
	m.HandleFunc("PATCH /api/v1/mcp_servers/{id}", s.requireSession(s.handleUpdateMCPServer))
	m.HandleFunc("DELETE /api/v1/mcp_servers/{id}", s.requireSession(s.handleDeleteMCPServer))
	m.HandleFunc("POST /api/v1/mcp_servers/{id}/probe", s.requireSession(s.handleProbeMCPServer))

	// Configuration: what the platform enforces, and the limits an operator may change.
	m.HandleFunc("GET /api/v1/config", s.requireSession(s.handleGetConfig))
	m.HandleFunc("PATCH /api/v1/config", s.requireSession(s.handleSetConfig))

	// Approvals (read-only in the WebUI; creation stays CLI-only).
	m.HandleFunc("GET /api/v1/runs/{id}/approvals", s.requireSession(s.handleListApprovals))

	// Agent tool bindings (T7-01-I): read and customise an agent's tool set.
	m.HandleFunc("GET /api/v1/agents/{agent}/tools", s.requireSession(s.handleGetAgentTools))
	m.HandleFunc("PUT /api/v1/agents/{agent}/tools", s.requireSession(s.handleSetAgentTools))
}

// contextWithSession is a small helper for tests that need a session context.
func contextWithSession(ctx context.Context, sess Session) context.Context {
	return context.WithValue(ctx, ctxSession, sess)
}
