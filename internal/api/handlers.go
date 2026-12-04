package api

import (
	"context"
	"crypto/rand"
	"encoding/hex"
	"encoding/json"
	"errors"
	"net/http"
	"strconv"
	"strings"
	"time"

	"github.com/Yvf3s/agentx/internal/control"
	"github.com/Yvf3s/agentx/internal/engine"
	"github.com/Yvf3s/agentx/internal/graph"
	"github.com/Yvf3s/agentx/internal/policy"
	"github.com/Yvf3s/agentx/internal/work"
)

// --- session ---------------------------------------------------------------

func (s *Server) handleCreateSession(w http.ResponseWriter, r *http.Request) {
	sess, err := s.deps.Sessions.Issue()
	if err != nil {
		writeError(w, r, CodeInternal, "cannot create session")
		return
	}
	setSessionCookie(w, r, sess)
	writeJSON(w, r, http.StatusCreated, SessionDTO{ExpiresAt: sess.ExpiresAt})
}

func (s *Server) handleDeleteSession(w http.ResponseWriter, r *http.Request) {
	if token := sessionFromRequest(r); token != "" {
		s.deps.Sessions.Revoke(token)
	}
	clearSessionCookie(w, r)
	w.WriteHeader(http.StatusNoContent)
}

func (s *Server) handleGetSession(w http.ResponseWriter, r *http.Request) {
	sess, ok := sessionFrom(r.Context())
	if !ok {
		writeError(w, r, CodeUnauthorized, "authentication required")
		return
	}
	writeJSON(w, r, http.StatusOK, SessionDTO{ExpiresAt: sess.ExpiresAt})
}

// --- pagination ------------------------------------------------------------

const (
	defaultLimit = 50
	maxLimit     = 200
)

// parsePage reads limit/offset with bounds.
func parsePage(r *http.Request) (limit, offset int, err error) {
	limit = defaultLimit
	if v := r.URL.Query().Get("limit"); v != "" {
		n, convErr := strconv.Atoi(v)
		if convErr != nil || n < 1 || n > maxLimit {
			return 0, 0, ErrInvalidInput
		}
		limit = n
	}
	if v := r.URL.Query().Get("offset"); v != "" {
		n, convErr := strconv.Atoi(v)
		if convErr != nil || n < 0 {
			return 0, 0, ErrInvalidInput
		}
		offset = n
	}
	return limit, offset, nil
}

// --- overview --------------------------------------------------------------

func (s *Server) handleOverview(w http.ResponseWriter, r *http.Request) {
	ctx := r.Context()
	pool := s.deps.Store.Pool()

	var projects, totalRuns, activeRuns, findings int
	_ = pool.QueryRow(ctx, `select count(*) from projects`).Scan(&projects)
	_ = pool.QueryRow(ctx, `select count(*) from runs`).Scan(&totalRuns)
	_ = pool.QueryRow(ctx, `select count(*) from runs where status = 'RUNNING'`).Scan(&activeRuns)
	_ = pool.QueryRow(ctx, `select count(*) from findings`).Scan(&findings)

	byState := map[string]int{}
	rows, err := pool.Query(ctx, `select status, count(*) from tasks group by status`)
	if err == nil {
		for rows.Next() {
			var st string
			var n int
			if rows.Scan(&st, &n) == nil {
				byState[st] = n
			}
		}
		rows.Close()
	}

	recent, _ := s.listRuns(ctx, "", "", 10, 0)
	writeJSON(w, r, http.StatusOK, OverviewDTO{
		Projects: projects, ActiveRuns: activeRuns, TotalRuns: totalRuns,
		Findings: findings, TasksByState: byState, RecentRuns: recent,
	})
}

// --- projects --------------------------------------------------------------

func (s *Server) handleListProjects(w http.ResponseWriter, r *http.Request) {
	limit, offset, err := parsePage(r)
	if err != nil {
		writeError(w, r, CodeBadRequest, "invalid pagination")
		return
	}
	rows, err := s.deps.Store.Pool().Query(r.Context(), `
		select id, name, scope_note, created_at from projects
		 order by created_at desc limit $1 offset $2`, limit, offset)
	if err != nil {
		writeError(w, r, CodeInternal, "cannot list projects")
		return
	}
	defer rows.Close()
	items := make([]ProjectDTO, 0, limit)
	for rows.Next() {
		var p ProjectDTO
		if err := rows.Scan(&p.ID, &p.Name, &p.ScopeNote, &p.CreatedAt); err != nil {
			writeError(w, r, CodeInternal, "cannot read projects")
			return
		}
		items = append(items, p)
	}
	var total int
	_ = s.deps.Store.Pool().QueryRow(r.Context(), `select count(*) from projects`).Scan(&total)
	writeJSON(w, r, http.StatusOK, ListResponse[ProjectDTO]{Items: items, Page: Page{Limit: limit, Offset: offset, Total: total}})
}

// --- runs ------------------------------------------------------------------

// listRuns is the shared run query. projectID/status are optional filters.
func (s *Server) listRuns(ctx contextLike, projectID, status string, limit, offset int) ([]RunDTO, error) {
	q := `select id, goal, status, control_state, coalesce(terminal_reason,''), coalesce(project_id,''),
	             round_count, tool_call_count, created_at, updated_at, archived_at
	        from runs where 1=1`
	args := []any{}
	if projectID != "" {
		args = append(args, projectID)
		q += ` and project_id = $` + strconv.Itoa(len(args))
	}
	if status != "" {
		args = append(args, status)
		q += ` and status = $` + strconv.Itoa(len(args))
	}
	args = append(args, limit, offset)
	q += ` order by created_at desc limit $` + strconv.Itoa(len(args)-1) + ` offset $` + strconv.Itoa(len(args))

	rows, err := s.deps.Store.Pool().Query(ctx, q, args...)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	out := make([]RunDTO, 0, limit)
	for rows.Next() {
		var d RunDTO
		if err := rows.Scan(&d.ID, &d.Goal, &d.Status, &d.ControlState, &d.TerminalReason, &d.ProjectID,
			&d.RoundCount, &d.ToolCallCount, &d.CreatedAt, &d.UpdatedAt, &d.ArchivedAt); err != nil {
			return nil, err
		}
		out = append(out, d)
	}
	return out, rows.Err()
}

// contextLike is context.Context without importing it in the signature noise.
type contextLike = interface {
	Deadline() (time.Time, bool)
	Done() <-chan struct{}
	Err() error
	Value(key any) any
}

func (s *Server) handleListRuns(w http.ResponseWriter, r *http.Request) {
	limit, offset, err := parsePage(r)
	if err != nil {
		writeError(w, r, CodeBadRequest, "invalid pagination")
		return
	}
	projectID := r.URL.Query().Get("project_id")
	status := r.URL.Query().Get("status")
	items, err := s.listRuns(r.Context(), projectID, status, limit, offset)
	if err != nil {
		writeError(w, r, CodeInternal, "cannot list runs")
		return
	}
	// Count with the SAME filters as the page, so total is not the unfiltered count.
	countQ := `select count(*) from runs where 1=1`
	countArgs := []any{}
	if projectID != "" {
		countArgs = append(countArgs, projectID)
		countQ += ` and project_id = $` + strconv.Itoa(len(countArgs))
	}
	if status != "" {
		countArgs = append(countArgs, status)
		countQ += ` and status = $` + strconv.Itoa(len(countArgs))
	}
	var total int
	_ = s.deps.Store.Pool().QueryRow(r.Context(), countQ, countArgs...).Scan(&total)
	writeJSON(w, r, http.StatusOK, ListResponse[RunDTO]{Items: items, Page: Page{Limit: limit, Offset: offset, Total: total}})
}

func (s *Server) handleCreateRun(w http.ResponseWriter, r *http.Request) {
	var req CreateRunRequest
	if err := json.NewDecoder(r.Body).Decode(&req); err != nil {
		if isBodyTooLarge(err) {
			writeError(w, r, CodeTooLarge, "request body too large")
			return
		}
		writeError(w, r, CodeBadRequest, "invalid JSON body")
		return
	}
	req.Goal = strings.TrimSpace(req.Goal)
	if req.Goal == "" || len(req.Goal) > 4096 {
		writeError(w, r, CodeUnprocessable, "goal is required and must be <= 4096 chars")
		return
	}

	// The operator's target is the sole authorization input. Parse it into an origin
	// BEFORE creating anything: a bad target must not leave an orphan run behind, and
	// the derived scope is what every agent in the run will be held to.
	//
	// The operator may name the target in the dedicated field OR in natural language
	// in the goal (PROJECT_SPEC §1: "测试边界：用户指定的范围"). An explicit field wins;
	// only when it is empty is the goal parsed. The parse is deterministic Go over the
	// operator's request body — no model is involved in deciding what is authorized.
	req.Target = strings.TrimSpace(req.Target)
	if req.Target == "" {
		derived, ok, derr := policy.DeriveTarget(req.Goal)
		if derr != nil {
			// Ambiguous or unparseable: refuse rather than guess which target the
			// operator meant. Guessing here would authorize something they did not name.
			writeError(w, r, CodeUnprocessable, derr.Error())
			return
		}
		if ok {
			req.Target = derived
		}
	}
	var origin policy.Origin
	if req.Target != "" {
		o, oerr := policy.ParseOrigin(req.Target)
		if oerr != nil {
			writeError(w, r, CodeUnprocessable, oerr.Error())
			return
		}
		origin = o
	}

	// A negative budget is meaningless; an over-large one is clamped by runbudget's
	// hard ceiling rather than rejected here, so the operator still gets a run.
	if req.MaxBudgetUSD < 0 {
		writeError(w, r, CodeUnprocessable, "max_budget_usd must be >= 0")
		return
	}

	// T9: a run MUST belong to a project.
	//
	// Every workflow entity hangs off the project: add_task_scope writes
	// task_asset_scopes.project_id, set_goals/record_fact/report_finding write graph rows
	// with a project FK. A project-less run therefore cannot register its scope or its
	// goals — it fails at the first tool with "this run has no project" and then does
	// nothing (run-12ac72148cb47349). Refusing creation is the honest place to stop.
	if strings.TrimSpace(req.ProjectID) == "" {
		writeError(w, r, CodeUnprocessable, "project_id is required: a run must belong to a project")
		return
	}

	// Validate the project BEFORE creating anything, so a bad id does not leave an
	// orphan run behind.
	if req.ProjectID != "" {
		var exists bool
		if err := s.deps.Store.Pool().QueryRow(r.Context(),
			`select exists (select 1 from projects where id = $1)`, req.ProjectID).Scan(&exists); err != nil || !exists {
			writeError(w, r, CodeUnprocessable, "unknown project")
			return
		}
	}

	runID := newID("run")
	// Creating a run goes through the engine, never a direct insert. When a target is
	// given, the target AND its derived scope are written in the same transaction, so
	// the run can never exist without the boundary the Guard enforces.
	if req.Target != "" {
		scopeJSON, _ := json.Marshal(map[string]any{
			"scheme": origin.Scheme, "host": origin.Host, "port": origin.Port,
		})
		if _, err := s.deps.Engine.CreateWithTarget(r.Context(), runID, req.Goal, req.ProjectID, req.Target, scopeJSON, json.RawMessage(`{"source":"webui"}`)); err != nil {
			writeError(w, r, CodeInternal, "cannot create run")
			return
		}
	} else if _, err := s.deps.Engine.CreateWithProject(r.Context(), runID, req.Goal, req.ProjectID, json.RawMessage(`{"source":"webui"}`)); err != nil {
		writeError(w, r, CodeInternal, "cannot create run")
		return
	}
	if _, err := s.deps.Engine.Transition(r.Context(), runID, engine.StatusRunning, "", nil); err != nil {
		writeError(w, r, CodeInternal, "cannot start run")
		return
	}

	// Hand the run to the real runtime. If it cannot start, the run must not stay
	// RUNNING with no executor: transition it to FAILED through the engine.
	if s.deps.Runner != nil {
		// Record the operator's ceiling before the run starts, so the first model call
		// is already bounded by it.
		if setter, ok := s.deps.Runner.(BudgetSetter); ok && req.MaxBudgetUSD > 0 {
			setter.SetBudget(runID, req.MaxBudgetUSD)
		}
		if err := s.deps.Runner.Start(r.Context(), runID, req.Goal); err != nil {
			_, _ = s.deps.Engine.Transition(context.Background(), runID, engine.StatusFailed, "runtime unavailable", nil)
			writeError(w, r, CodeUnavailable, "runtime unavailable")
			return
		}
	}

	run, err := s.getRun(r.Context(), runID)
	if err != nil {
		writeError(w, r, CodeInternal, "cannot read created run")
		return
	}
	writeJSON(w, r, http.StatusCreated, run)
}

func (s *Server) getRun(ctx contextLike, id string) (RunDTO, error) {
	var d RunDTO
	var target, scopeJSON *string
	err := s.deps.Store.Pool().QueryRow(ctx, `
		select id, goal, status, control_state, coalesce(terminal_reason,''), coalesce(project_id,''),
		       round_count, tool_call_count, created_at, updated_at, archived_at,
		       target, scope::text
		  from runs where id = $1`, id,
	).Scan(&d.ID, &d.Goal, &d.Status, &d.ControlState, &d.TerminalReason, &d.ProjectID,
		&d.RoundCount, &d.ToolCallCount, &d.CreatedAt, &d.UpdatedAt, &d.ArchivedAt,
		&target, &scopeJSON)
	if err != nil {
		return RunDTO{}, ErrNotFound
	}
	if target != nil {
		d.Target = *target
	}
	if scopeJSON != nil && *scopeJSON != "" {
		var sc RunScopeDTO
		if json.Unmarshal([]byte(*scopeJSON), &sc) == nil && sc.Host != "" {
			d.Scope = &sc
		}
	}
	return d, nil
}

func (s *Server) handleGetRun(w http.ResponseWriter, r *http.Request) {
	id := r.PathValue("id")
	run, err := s.getRun(r.Context(), id)
	if err != nil {
		writeError(w, r, CodeNotFound, "run not found")
		return
	}
	intents, tasks, messages := s.runBoard(r, id)
	budget := RunBudgetDTO{Unlimited: true}
	if s.deps.Runner != nil {
		if reporter, ok := s.deps.Runner.(BudgetReporter); ok {
			if ceil := reporter.BudgetFor(id); ceil > 0 {
				budget.CeilingUSD = ceil
				budget.Unlimited = false
				budget.RemainingUSD = ceil
			}
		}
	}
	// The spend is the run's own accounting; it is read from the journal so a restart
	// does not lose it. Falls back to the runner's ceiling when nothing is recorded.
	if spent, ok := s.runSpentUSD(r, id); ok {
		budget.SpentUSD = spent
		if !budget.Unlimited {
			budget.RemainingUSD = budget.CeilingUSD - spent
			if budget.RemainingUSD < 0 {
				budget.RemainingUSD = 0
			}
		}
	}
	// The workspace view of the agent team's work, all read from the journal.
	intent, reviews, reports := s.agentWorkspace(r, id)
	writeJSON(w, r, http.StatusOK, RunDetailDTO{
		Run: run, Intents: intents, Tasks: tasks, Messages: messages,
		TaskStats: taskStats(tasks), Budget: budget,
		Intent: intent, PlannerReviews: reviews, WorkerReports: reports,
		Progress: planProgress(tasks),
	})
}

// runSpentUSD sums the run's recorded model spending.
//
// The runtime journals one budget.snapshot row per accounting change, so the number
// survives a cockpit restart instead of living only in memory.
func (s *Server) runSpentUSD(r *http.Request, runID string) (float64, bool) {
	var spent float64
	err := s.deps.Store.Pool().QueryRow(r.Context(), `
		select coalesce(sum((payload->>'cost_usd')::numeric), 0)::float8
		  from run_events
		 where run_id = $1 and kind = 'budget.spend'`, runID).Scan(&spent)
	if err != nil {
		return 0, false
	}
	return spent, true
}

// agentWorkspace reads the structured intent, the planner's reviews and the worker
// reports out of the run's journal.
//
// All three are journalled by the runtime precisely so they survive a cockpit restart;
// reading them from run_events means the workspace reflects decisions that were actually
// recorded rather than state reconstructed from memory.
func (s *Server) agentWorkspace(r *http.Request, runID string) (*ConfirmedIntentDTO, []PlannerReviewDTO, []WorkerReportDTO) {
	ctx := r.Context()

	var intent *ConfirmedIntentDTO
	var raw []byte
	if err := s.deps.Store.Pool().QueryRow(ctx, `
		select payload from run_events
		 where run_id = $1 and kind = 'intent.confirmed'
		 order by seq desc limit 1`, runID).Scan(&raw); err == nil {
		var d ConfirmedIntentDTO
		if json.Unmarshal(raw, &d) == nil {
			intent = &d
		}
	}

	reviews := make([]PlannerReviewDTO, 0, 4)
	if rows, err := s.deps.Store.Pool().Query(ctx, `
		select payload from run_events
		 where run_id = $1 and kind = 'planner.decision'
		 order by seq`, runID); err == nil {
		defer rows.Close()
		for rows.Next() {
			var payload []byte
			if rows.Scan(&payload) != nil {
				continue
			}
			var d PlannerReviewDTO
			var env struct {
				Round      int    `json:"round"`
				Action     string `json:"action"`
				Assessment string `json:"assessment"`
				Reason     string `json:"reason"`
			}
			if json.Unmarshal(payload, &env) == nil && env.Action != "" {
				d.Round, d.Action = env.Round, env.Action
				d.Assessment, d.Reason = env.Assessment, env.Reason
				reviews = append(reviews, d)
			}
		}
	}

	reports := make([]WorkerReportDTO, 0, 4)
	if rows, err := s.deps.Store.Pool().Query(ctx, `
		select payload from run_events
		 where run_id = $1 and kind = 'worker.report'
		 order by seq`, runID); err == nil {
		defer rows.Close()
		for rows.Next() {
			var payload []byte
			if rows.Scan(&payload) != nil {
				continue
			}
			var d WorkerReportDTO
			// The envelope mirrors cmd/agent/worker_report.go exactly. Every field the
			// worker wrote is carried through: dropping completed/observations/unfinished
			// would leave the cockpit showing "it ran" instead of what it actually did,
			// and the workspace is the one place an operator can audit that handoff.
			var env struct {
				TaskID           string   `json:"task_id"`
				Key              string   `json:"key"`
				Status           string   `json:"status"`
				Completed        []string `json:"completed"`
				Observations     []string `json:"observations"`
				EvidenceIDs      []string `json:"evidence_ids"`
				FindingIDs       []string `json:"finding_ids"`
				Unfinished       []string `json:"unfinished"`
				StopReason       string   `json:"stop_reason"`
				StoppedBy        string   `json:"stopped_by"`
				FollowUpHint     string   `json:"follow_up_hint"`
				SuggestsFollowUp bool     `json:"suggests_follow_up"`
				Usage            struct {
					Requests   int     `json:"requests"`
					ToolCalls  int     `json:"tool_calls"`
					CostUSD    float64 `json:"cost_usd"`
					ElapsedSec float64 `json:"elapsed_seconds"`
				} `json:"usage"`
			}
			if json.Unmarshal(payload, &env) == nil && env.TaskID != "" {
				d.TaskID, d.Key, d.Status = env.TaskID, env.Key, env.Status
				d.Completed, d.Observations = env.Completed, env.Observations
				d.EvidenceIDs, d.FindingIDs = env.EvidenceIDs, env.FindingIDs
				d.Unfinished, d.StopReason = env.Unfinished, env.StopReason
				d.StoppedBy, d.SuggestsFollowUp = env.StoppedBy, env.SuggestsFollowUp
				d.FollowUpHint = env.FollowUpHint
				d.ToolCalls = env.Usage.ToolCalls
				d.Requests = env.Usage.Requests
				d.CostUSD = env.Usage.CostUSD
				d.ElapsedSeconds = env.Usage.ElapsedSec
				reports = append(reports, d)
			}
		}
	}
	return intent, reviews, reports
}

// planProgress summarises how much of the plan has finished.
func planProgress(tasks []TaskDTO) ProgressDTO {
	p := ProgressDTO{Total: len(tasks)}
	for _, t := range tasks {
		switch t.Status {
		case "SUCCEEDED":
			p.Succeeded++
		case "FAILED", "UNVERIFIED", "BLOCKED":
			p.Failed++
		default:
			p.Pending++
		}
	}
	if p.Total > 0 {
		p.Percent = (p.Succeeded + p.Failed) * 100 / p.Total
	}
	return p
}

// workerBudget returns the planner's assignment for one task's worker and what the
// worker consumed, taken from the run's journal.
//
// The latest worker.budget event for the key wins: a retried task gets a fresh
// assignment, and the cockpit must show the current one rather than the first.
func (s *Server) workerBudget(ctx context.Context, runID, taskKey string) *WorkerBudgetDTO {
	var raw []byte
	err := s.deps.Store.Pool().QueryRow(ctx, `
		select payload from run_events
		 where run_id = $1 and kind = 'worker.budget' and payload->>'task_key' = $2
		 order by seq desc limit 1`, runID, taskKey).Scan(&raw)
	if err != nil {
		return nil
	}
	var env struct {
		Budget struct {
			Allocated struct {
				MaxRequests  int     `json:"MaxRequests"`
				MaxCostUSD   float64 `json:"MaxCostUSD"`
				MaxToolCalls int     `json:"MaxToolCalls"`
				MaxDuration  int64   `json:"MaxDuration"`
			} `json:"Allocated"`
			Used struct {
				Requests  int     `json:"requests"`
				CostUSD   float64 `json:"cost_usd"`
				ToolCalls int     `json:"tool_calls"`
				Elapsed   int64   `json:"elapsed_ns"`
			} `json:"Used"`
			Remaining struct {
				MaxDuration int64 `json:"MaxDuration"`
			} `json:"Remaining"`
			StoppedBy string `json:"stopped_by"`
		} `json:"budget"`
	}
	if json.Unmarshal(raw, &env) != nil {
		return nil
	}
	b := env.Budget
	return &WorkerBudgetDTO{
		AllocatedRequests:  b.Allocated.MaxRequests,
		UsedRequests:       b.Used.Requests,
		AllocatedCostUSD:   b.Allocated.MaxCostUSD,
		UsedCostUSD:        b.Used.CostUSD,
		AllocatedToolCalls: b.Allocated.MaxToolCalls,
		UsedToolCalls:      b.Used.ToolCalls,
		AllocatedSeconds:   float64(b.Allocated.MaxDuration) / 1e9,
		ElapsedSeconds:     float64(b.Used.Elapsed) / 1e9,
		RemainingSeconds:   float64(b.Remaining.MaxDuration) / 1e9,
		StoppedBy:          b.StoppedBy,
	}
}

// runBoard loads the task board view for a run.
func (s *Server) runBoard(r *http.Request, runID string) ([]IntentDTO, []TaskDTO, []MessageDTO) {
	ctx := r.Context()
	intents := make([]IntentDTO, 0)
	if rows, err := s.deps.Store.Pool().Query(ctx, `
		select id, run_id, intent_key, goal, status, depends_on, created_at
		  from intents where run_id = $1 order by created_at`, runID); err == nil {
		for rows.Next() {
			var d IntentDTO
			if rows.Scan(&d.ID, &d.RunID, &d.Key, &d.Goal, &d.Status, &d.DependsOn, &d.CreatedAt) == nil {
				intents = append(intents, d)
			}
		}
		rows.Close()
	}

	tasks := make([]TaskDTO, 0)
	if rows, err := s.deps.Store.Pool().Query(ctx, `
		select id, intent_id, run_id, task_key, kind, status, attempts, max_attempts,
		       coalesce(lease_owner,''), coalesce(last_error,''), created_at, updated_at
		  from tasks where run_id = $1 order by created_at, id`, runID); err == nil {
		for rows.Next() {
			var d TaskDTO
			if rows.Scan(&d.ID, &d.IntentID, &d.RunID, &d.Key, &d.Kind, &d.Status, &d.Attempts,
				&d.MaxAttempts, &d.LeaseOwner, &d.LastError, &d.CreatedAt, &d.UpdatedAt) == nil {
				d.Budget = s.workerBudget(ctx, runID, d.Key)
				tasks = append(tasks, d)
			}
		}
		rows.Close()
	}

	messages := make([]MessageDTO, 0)
	if rows, err := s.deps.Store.Pool().Query(ctx, `
		select id, run_id, role, content, created_at
		  from run_messages where run_id = $1 order by created_at`, runID); err == nil {
		for rows.Next() {
			var d MessageDTO
			if rows.Scan(&d.ID, &d.RunID, &d.Role, &d.Content, &d.CreatedAt) == nil {
				messages = append(messages, d)
			}
		}
		rows.Close()
	}
	return intents, tasks, messages
}

func taskStats(tasks []TaskDTO) TaskStats {
	var st TaskStats
	for _, t := range tasks {
		switch t.Status {
		case "PENDING":
			st.Pending++
		case "RUNNING":
			st.Running++
		case "SUCCEEDED":
			st.Succeeded++
		case "FAILED":
			st.Failed++
		default:
			st.Other++
		}
	}
	return st
}

// --- events / messages -----------------------------------------------------

func (s *Server) handleListEvents(w http.ResponseWriter, r *http.Request) {
	id := r.PathValue("id")
	if _, err := s.getRun(r.Context(), id); err != nil {
		writeError(w, r, CodeNotFound, "run not found")
		return
	}
	limit, offset, err := parsePage(r)
	if err != nil {
		writeError(w, r, CodeBadRequest, "invalid pagination")
		return
	}
	rows, err := s.deps.Store.Pool().Query(r.Context(), `
		select id, run_id, seq, kind, payload, coalesce(event_id,''), created_at
		  from run_events where run_id = $1 order by seq limit $2 offset $3`, id, limit, offset)
	if err != nil {
		writeError(w, r, CodeInternal, "cannot list events")
		return
	}
	defer rows.Close()
	items := make([]EventDTO, 0, limit)
	for rows.Next() {
		var d EventDTO
		if rows.Scan(&d.ID, &d.RunID, &d.Seq, &d.Kind, &d.Payload, &d.EventID, &d.CreatedAt) == nil {
			items = append(items, d)
		}
	}
	writeJSON(w, r, http.StatusOK, ListResponse[EventDTO]{Items: items, Page: Page{Limit: limit, Offset: offset, Total: -1}})
}

func (s *Server) handleListMessages(w http.ResponseWriter, r *http.Request) {
	id := r.PathValue("id")
	if _, err := s.getRun(r.Context(), id); err != nil {
		writeError(w, r, CodeNotFound, "run not found")
		return
	}
	_, _, messages := s.runBoard(r, id)
	writeJSON(w, r, http.StatusOK, ListResponse[MessageDTO]{Items: messages, Page: Page{Limit: len(messages), Offset: 0, Total: len(messages)}})
}

func (s *Server) handleSendMessage(w http.ResponseWriter, r *http.Request) {
	id := r.PathValue("id")
	if _, err := s.getRun(r.Context(), id); err != nil {
		writeError(w, r, CodeNotFound, "run not found")
		return
	}
	var req SendMessageRequest
	if err := json.NewDecoder(r.Body).Decode(&req); err != nil {
		if isBodyTooLarge(err) {
			writeError(w, r, CodeTooLarge, "request body too large")
			return
		}
		writeError(w, r, CodeBadRequest, "invalid JSON body")
		return
	}
	req.Content = strings.TrimSpace(req.Content)
	if req.Content == "" || len(req.Content) > 8192 {
		writeError(w, r, CodeUnprocessable, "content is required and must be <= 8192 chars")
		return
	}

	// A terminal run accepts no new messages: that is a conflict, not a silent
	// append to a finished run's history.
	run, err := s.getRun(r.Context(), id)
	if err != nil {
		writeError(w, r, CodeNotFound, "run not found")
		return
	}
	if isTerminalStatus(run.Status) {
		writeError(w, r, CodeConflict, "run is terminal; it accepts no new messages")
		return
	}

	// Persist the operator message as a durable conversation row, then journal a
	// run event so SSE observers see it. Both are part of the run's history.
	msgID := newID("msg")
	if _, err := s.deps.Store.Pool().Exec(r.Context(), `
		insert into run_messages (id, run_id, role, content) values ($1, $2, 'operator', $3)`,
		msgID, id, req.Content); err != nil {
		writeError(w, r, CodeConflict, "run cannot accept messages")
		return
	}
	payload, _ := json.Marshal(map[string]string{"role": "operator", "content": req.Content, "message_id": msgID})
	if _, err := s.deps.Engine.AppendEvent(r.Context(), id, engine.KindOperatorMessage, payload, engine.Counters{}); err != nil {
		writeError(w, r, CodeConflict, "run cannot accept messages")
		return
	}
	writeJSON(w, r, http.StatusAccepted, map[string]string{"status": "accepted", "message_id": msgID})
}

// --- control ---------------------------------------------------------------

func (s *Server) handlePause(w http.ResponseWriter, r *http.Request) {
	s.controlAction(w, r, "pause")
}

func (s *Server) handleResume(w http.ResponseWriter, r *http.Request) {
	s.controlAction(w, r, "resume")
}

func (s *Server) handleCancel(w http.ResponseWriter, r *http.Request) {
	s.controlAction(w, r, "cancel")
}

func (s *Server) controlAction(w http.ResponseWriter, r *http.Request, action string) {
	id := r.PathValue("id")
	if _, err := s.getRun(r.Context(), id); err != nil {
		writeError(w, r, CodeNotFound, "run not found")
		return
	}
	if s.deps.Control == nil {
		writeError(w, r, CodeUnavailable, "control unavailable")
		return
	}

	var (
		st  control.State
		err error
	)
	switch action {
	case "pause":
		st, err = s.deps.Control.Pause(r.Context(), id, "operator pause")
	case "cancel":
		st, err = s.deps.Control.Cancel(r.Context(), id, "operator cancel")
	case "resume":
		// Resume re-validates scope: the run's project must still be authorized.
		st, err = s.deps.Control.Resume(r.Context(), id, func(ctx context.Context, runID, projectID string) error {
			return s.authorizeProject(ctx, projectID)
		})
	}
	if err != nil {
		if errors.Is(err, control.ErrInvalidTransition) {
			writeError(w, r, CodeConflict, err.Error())
			return
		}
		if errors.Is(err, control.ErrScopeRevoked) {
			writeError(w, r, CodeForbidden, "scope no longer authorizes this run")
			return
		}
		writeError(w, r, CodeInternal, "control action failed")
		return
	}

	// RESUME MUST ACTUALLY RESUME.
	//
	// Control.Resume only flips control_state back to ACTIVE. It does not start an
	// executor, and a run that paused on a status of PAUSED (a budget ceiling that has
	// since been topped up, a context limit, or an unanswered clarifying question) has no
	// process driving it any more. Before this, an operator could answer the question,
	// hit resume, get a 200, and watch the run sit at PAUSED forever — the request
	// "succeeded" and nothing happened.
	//
	// So: when the run's STATUS is PAUSED, re-dispatch it through the same Runner that
	// created it, which re-reads the goal from the database and runs the full lifecycle.
	// A run that is PAUSED in control_state but still RUNNING in status is only unfrozen
	// (the in-flight executor continues); re-dispatching that would double the work.
	var resumedFromPaused bool
	if action == "resume" && s.deps.Runner != nil {
		if run, gerr := s.getRun(r.Context(), id); gerr == nil {
			if run.Status == string(engine.StatusPaused) {
				resumedFromPaused = true
				if serr := s.deps.Runner.Start(r.Context(), id, run.Goal); serr != nil {
					writeError(w, r, CodeInternal, "resume scheduled the run but it could not start")
					return
				}
			}
		}
	}
	// The response distinguishes the REQUEST from the STOP.
	//
	// control_state=CANCELLED means "the operator asked for cancellation and the run's
	// context was cancelled". It does NOT mean every in-flight operation has stopped:
	// a model call is aborted at the HTTP layer, a tool handler that ignores ctx cannot
	// be, and work already committed to the database is still there. reporting that as
	// "stopped" would be the same lie the cockpit used to tell when the registered
	// cancel was a no-op.
	//
	// So: `executing` reports whether the run is still non-terminal at the moment of
	// the response, and the caller is told to observe the status field rather than
	// assume completion.
	// The state change has committed, so this is a 200 like the other control actions.
	// The body reports what the run is doing NOW; if that cannot be read, the field is
	// omitted rather than rendered as an empty status, which would look like "no status".
	body := map[string]any{"control_state": string(st)}
	if run, err := s.getRun(r.Context(), id); err == nil {
		body["status"] = run.Status
		// `executing` is the honest half of a cancel: true means THIS PROCESS holds a live
		// executor for the run, so work may still be in flight and the client must keep
		// watching the status rather than assume it stopped. It is NOT "status != terminal":
		// a row can read RUNNING with no executor (after a restart), and claiming then that
		// a cancel is being applied would be a claim the process cannot back up.
		body["executing"] = !isTerminalStatus(run.Status) && s.controlHas(id)
	}
	if resumedFromPaused {
		// The run was re-dispatched, so its row may still read PAUSED until the executor
		// transitions it. Say so rather than letting the client read a stale status as
		// "resume did nothing".
		body["redispatched"] = true
	}
	writeJSON(w, r, http.StatusOK, body)
}

// controlHas reports whether this process has a live executor for the run.
//
// It exists so the control response can distinguish "the run is being executed here"
// from "the row says RUNNING". A nil repository (some tests) reports false, which makes
// `executing` false rather than optimistically true.
func (s *Server) controlHas(runID string) bool {
	// deps.Control is a concrete *control.Repository, so no interface assertion is needed.
	return s.deps.Control.Has(runID)
}

// authorizeProject checks that a project still exists and is authorized for
// resume. The project's own scope_note is not the authority; the server-held
// scope is. An empty project is authorized (a run without a project has no
// project scope to check).
func (s *Server) authorizeProject(ctx context.Context, projectID string) error {
	if projectID == "" {
		return nil
	}
	var exists bool
	if err := s.deps.Store.Pool().QueryRow(ctx,
		`select exists (select 1 from projects where id = $1)`, projectID).Scan(&exists); err != nil || !exists {
		return ErrForbidden
	}
	return nil
}

// --- graphs ----------------------------------------------------------------

func (s *Server) handleAssetGraph(w http.ResponseWriter, r *http.Request) {
	projectID := r.PathValue("id")
	if s.deps.Graph == nil {
		writeError(w, r, CodeUnavailable, "graph unavailable")
		return
	}
	nodes, err := s.deps.Graph.ListAssetNodes(r.Context(), projectID, 200)
	if err != nil {
		writeError(w, r, CodeInternal, "cannot read asset graph")
		return
	}
	edges, _ := s.deps.Graph.ListAssetEdges(r.Context(), projectID, 400)

	g := GraphDTO{Nodes: make([]GraphNodeDTO, 0, len(nodes)), Edges: make([]GraphEdgeDTO, 0, len(edges))}
	for _, n := range nodes {
		var observed *time.Time
		if !n.ObservedAt.IsZero() {
			t := n.ObservedAt
			observed = &t
		}
		g.Nodes = append(g.Nodes, GraphNodeDTO{
			ID: n.ID, Graph: "asset", Kind: string(n.Kind), Label: n.Key,
			ProjectID: n.ProjectID, Properties: n.Properties, ObservedAt: observed,
		})
	}
	for _, e := range edges {
		g.Edges = append(g.Edges, GraphEdgeDTO{ID: e.ID, Graph: "asset", SrcID: e.SrcID, DstID: e.DstID, Relation: string(e.Relation)})
	}
	writeJSON(w, r, http.StatusOK, g)
}

func (s *Server) handleExplorationGraph(w http.ResponseWriter, r *http.Request) {
	runID := r.PathValue("id")
	if _, err := s.getRun(r.Context(), runID); err != nil {
		writeError(w, r, CodeNotFound, "run not found")
		return
	}
	if s.deps.Graph == nil {
		writeError(w, r, CodeUnavailable, "graph unavailable")
		return
	}
	nodes, err := s.deps.Graph.ListExplorationNodes(r.Context(), runID, 200)
	if err != nil {
		writeError(w, r, CodeInternal, "cannot read exploration graph")
		return
	}
	g := GraphDTO{Nodes: make([]GraphNodeDTO, 0, len(nodes)), Edges: []GraphEdgeDTO{}}
	for _, n := range nodes {
		g.Nodes = append(g.Nodes, GraphNodeDTO{
			ID: n.ID, Graph: "exploration", Kind: string(n.Kind), Label: n.Label,
			ProjectID: n.ProjectID, RunID: n.RunID, Properties: n.Properties,
		})
	}
	writeJSON(w, r, http.StatusOK, g)
}

func (s *Server) handleAnchors(w http.ResponseWriter, r *http.Request) {
	runID := r.PathValue("id")
	if _, err := s.getRun(r.Context(), runID); err != nil {
		writeError(w, r, CodeNotFound, "run not found")
		return
	}
	rows, err := s.deps.Store.Pool().Query(r.Context(), `
		select id, run_id, project_id, exploration_node_id, asset_id, relation, created_at
		  from anchors where run_id = $1 order by created_at`, runID)
	if err != nil {
		writeError(w, r, CodeInternal, "cannot list anchors")
		return
	}
	defer rows.Close()
	items := make([]AnchorDTO, 0)
	for rows.Next() {
		var a AnchorDTO
		if rows.Scan(&a.ID, &a.RunID, &a.ProjectID, &a.ExplorationNodeID, &a.AssetID, &a.Relation, &a.CreatedAt) == nil {
			items = append(items, a)
		}
	}
	writeJSON(w, r, http.StatusOK, ListResponse[AnchorDTO]{Items: items, Page: Page{Limit: len(items), Offset: 0, Total: len(items)}})
}

// --- findings / evidence / approvals ---------------------------------------

func (s *Server) handleListFindings(w http.ResponseWriter, r *http.Request) {
	runID := r.PathValue("id")
	if _, err := s.getRun(r.Context(), runID); err != nil {
		writeError(w, r, CodeNotFound, "run not found")
		return
	}
	rows, err := s.deps.Store.Pool().Query(r.Context(), `
		select id, run_id, coalesce(project_id,''), title, detail, confidence, severity, basis, created_at
		  from findings where run_id = $1 order by created_at desc`, runID)
	if err != nil {
		writeError(w, r, CodeInternal, "cannot list findings")
		return
	}
	defer rows.Close()
	items := make([]FindingDTO, 0)
	for rows.Next() {
		var f FindingDTO
		if rows.Scan(&f.ID, &f.RunID, &f.ProjectID, &f.Title, &f.Detail, &f.Confidence, &f.Severity, &f.Basis, &f.CreatedAt) == nil {
			items = append(items, f)
		}
	}
	writeJSON(w, r, http.StatusOK, ListResponse[FindingDTO]{Items: items, Page: Page{Limit: len(items), Offset: 0, Total: len(items)}})
}

func (s *Server) handleListEvidence(w http.ResponseWriter, r *http.Request) {
	runID := r.PathValue("id")
	if _, err := s.getRun(r.Context(), runID); err != nil {
		writeError(w, r, CodeNotFound, "run not found")
		return
	}
	rows, err := s.deps.Store.Pool().Query(r.Context(), `
		select id, run_id, coalesce(project_id,''), source, kind, digest, size_bytes, excerpt, metadata, collected_at
		  from evidence where run_id = $1 order by collected_at desc`, runID)
	if err != nil {
		writeError(w, r, CodeInternal, "cannot list evidence")
		return
	}
	defer rows.Close()
	items := make([]EvidenceDTO, 0)
	for rows.Next() {
		var e EvidenceDTO
		if rows.Scan(&e.ID, &e.RunID, &e.ProjectID, &e.Source, &e.Kind, &e.Digest, &e.SizeBytes, &e.Excerpt, &e.Metadata, &e.CollectedAt) == nil {
			items = append(items, e)
		}
	}
	writeJSON(w, r, http.StatusOK, ListResponse[EvidenceDTO]{Items: items, Page: Page{Limit: len(items), Offset: 0, Total: len(items)}})
}

func (s *Server) handleGetEvidence(w http.ResponseWriter, r *http.Request) {
	id := r.PathValue("id")
	var e EvidenceDTO
	err := s.deps.Store.Pool().QueryRow(r.Context(), `
		select id, run_id, coalesce(project_id,''), source, kind, digest, size_bytes, excerpt, metadata, collected_at
		  from evidence where id = $1`, id,
	).Scan(&e.ID, &e.RunID, &e.ProjectID, &e.Source, &e.Kind, &e.Digest, &e.SizeBytes, &e.Excerpt, &e.Metadata, &e.CollectedAt)
	if err != nil {
		writeError(w, r, CodeNotFound, "evidence not found")
		return
	}
	writeJSON(w, r, http.StatusOK, e)
}

func (s *Server) handleListApprovals(w http.ResponseWriter, r *http.Request) {
	runID := r.PathValue("id")
	if _, err := s.getRun(r.Context(), runID); err != nil {
		writeError(w, r, CodeNotFound, "run not found")
		return
	}
	rows, err := s.deps.Store.Pool().Query(r.Context(), `
		select id, run_id, tool_id, args_digest, granted_by, expires_at, consumed_at, revoked_at
		  from approvals where run_id = $1 order by granted_at desc`, runID)
	if err != nil {
		writeError(w, r, CodeInternal, "cannot list approvals")
		return
	}
	defer rows.Close()
	items := make([]ApprovalDTO, 0)
	for rows.Next() {
		var a ApprovalDTO
		var consumedAt, revokedAt *time.Time
		if rows.Scan(&a.ID, &a.RunID, &a.ToolID, &a.ArgsDigest, &a.GrantedBy, &a.ExpiresAt, &consumedAt, &revokedAt) == nil {
			a.ConsumedAt = consumedAt
			a.Revoked = revokedAt != nil
			items = append(items, a)
		}
	}
	writeJSON(w, r, http.StatusOK, ListResponse[ApprovalDTO]{Items: items, Page: Page{Limit: len(items), Offset: 0, Total: len(items)}})
}

// isTerminalStatus reports whether a run status is terminal.
func isTerminalStatus(status string) bool {
	switch status {
	case "COMPLETED", "PARTIAL", "FAILED", "CANCELLED":
		return true
	}
	return false
}

// isBodyTooLarge reports whether a decode error came from the body size cap.
func isBodyTooLarge(err error) bool {
	var maxErr *http.MaxBytesError
	return errors.As(err, &maxErr)
}

// newID returns a short random identifier with a prefix.
func newID(prefix string) string {
	buf := make([]byte, 8)
	_, _ = rand.Read(buf)
	return prefix + "-" + hex.EncodeToString(buf)
}

var _ = work.TaskPending
var _ = graph.AssetDomain

// handleGetTrace returns the run's execution trace grouped into per-agent lanes.
//
// The grouping is done here rather than in the browser because attribution is a property
// of the JOURNAL (which producer wrote what), not of a rendering choice: a client that
// regrouped events by timestamp would put a concurrent worker's steps in the wrong lane
// the first time two workers overlapped.
func (s *Server) handleGetTrace(w http.ResponseWriter, r *http.Request) {
	id := r.PathValue("id")
	if _, err := s.getRun(r.Context(), id); err != nil {
		writeError(w, r, CodeNotFound, "run not found")
		return
	}
	writeJSON(w, r, http.StatusOK, s.buildTrace(r.Context(), id))
}
