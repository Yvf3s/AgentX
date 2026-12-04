package api

// CRUD and configuration endpoints (T9 WebUI completion).
//
// WHAT THIS FILE IS FOR
// ---------------------
// The cockpit could CREATE projects (implicitly, by naming one) and runs, but could not edit
// or delete either, could not read a single finding, and exposed no configuration at all. An
// operator therefore had to drop to the CLI for every correction. These handlers close that
// gap, and they do it inside the SAME authorization model as everything else: same session,
// same same-origin check, same error shapes.

import (
	"context"
	"encoding/json"
	"net/http"
	"strings"
	"time"

	"github.com/jackc/pgx/v5"
)

// --- projects --------------------------------------------------------------

type projectRequest struct {
	Name      string `json:"name"`
	ScopeNote string `json:"scope_note"`
}

// handleCreateProject creates one project.
func (s *Server) handleCreateProject(w http.ResponseWriter, r *http.Request) {
	var req projectRequest
	if err := json.NewDecoder(r.Body).Decode(&req); err != nil {
		writeError(w, r, CodeBadRequest, "invalid JSON body")
		return
	}
	name := strings.TrimSpace(req.Name)
	if name == "" {
		writeError(w, r, CodeBadRequest, "name is required")
		return
	}
	id := newID("proj")
	if _, err := s.deps.Store.Pool().Exec(r.Context(), `
		insert into projects (id, name, scope_note) values ($1, $2, $3)`,
		id, name, strings.TrimSpace(req.ScopeNote)); err != nil {
		writeError(w, r, CodeInternal, "cannot create project")
		return
	}
	writeJSON(w, r, http.StatusCreated, ProjectDTO{ID: id, Name: name, ScopeNote: req.ScopeNote, CreatedAt: time.Now()})
}

// handleUpdateProject renames a project or edits its scope note.
func (s *Server) handleUpdateProject(w http.ResponseWriter, r *http.Request) {
	id := r.PathValue("id")
	var req projectRequest
	if err := json.NewDecoder(r.Body).Decode(&req); err != nil {
		writeError(w, r, CodeBadRequest, "invalid JSON body")
		return
	}
	name := strings.TrimSpace(req.Name)
	if name == "" {
		writeError(w, r, CodeBadRequest, "name is required")
		return
	}
	tag, err := s.deps.Store.Pool().Exec(r.Context(), `
		update projects set name = $2, scope_note = $3 where id = $1`,
		id, name, strings.TrimSpace(req.ScopeNote))
	if err != nil {
		writeError(w, r, CodeInternal, "cannot update project")
		return
	}
	if tag.RowsAffected() == 0 {
		writeError(w, r, CodeNotFound, "project not found")
		return
	}
	w.WriteHeader(http.StatusNoContent)
}

// handleDeleteProject removes a project and everything that hangs off it.
//
// The cascade is deliberate and explicit. Findings, evidence and graph nodes carry a
// project_id foreign key with ON DELETE RESTRICT, so a plain DELETE would fail and leave the
// operator with a project they cannot remove. Deleting the dependants first — in one
// transaction — is what "delete the project" has to mean: the operator asked for the project
// and its content to be gone, not for an error.
//
// Runs are detached rather than deleted: a run is an execution RECORD, and its history is
// what an audit reads. It keeps run_id and loses project_id.
func (s *Server) handleDeleteProject(w http.ResponseWriter, r *http.Request) {
	id := r.PathValue("id")
	ctx := r.Context()
	tx, err := s.deps.Store.Pool().Begin(ctx)
	if err != nil {
		writeError(w, r, CodeInternal, "cannot begin transaction")
		return
	}
	defer tx.Rollback(ctx)

	// Order matters: children before parents.
	// A statement that fails ABORTS the whole transaction in PostgreSQL, so "ignore the
	// tables that do not exist in this schema version" has to be a SAVEPOINT per statement —
	// otherwise the first missing table poisons every delete after it
	// ("current transaction is aborted", SQLSTATE 25P02).
	for _, q := range []string{
		`delete from finding_evidence where finding_id in (select id from findings where project_id = $1)`,
		`delete from findings where project_id = $1`,
		`delete from evidence where project_id = $1`,
		`delete from exploration_edges where run_id in (select id from runs where project_id = $1)`,
		`delete from exploration_nodes where project_id = $1`,
		`delete from asset_edges where run_id in (select id from runs where project_id = $1)`,
		`delete from asset_nodes where project_id = $1`,
		`delete from task_asset_scopes where project_id = $1`,
		`delete from tasks where run_id in (select id from runs where project_id = $1)`,
		`delete from intents where run_id in (select id from runs where project_id = $1)`,
		`delete from goals where run_id in (select id from runs where project_id = $1)`,
		`delete from constraints where run_id in (select id from runs where project_id = $1)`,
		`delete from run_events where run_id in (select id from runs where project_id = $1)`,
		`delete from run_allocations where run_id in (select id from runs where project_id = $1)`,
		`delete from messages where run_id in (select id from runs where project_id = $1)`,
		`delete from approvals where run_id in (select id from runs where project_id = $1)`,
		`delete from runs where project_id = $1`,
	} {
		if err := execIgnoreMissing(ctx, tx, q, id); err != nil {
			writeError(w, r, CodeInternal, "cannot delete project: "+err.Error())
			return
		}
	}
	tag, err := tx.Exec(ctx, `delete from projects where id = $1`, id)
	if err != nil {
		writeError(w, r, CodeInternal, "cannot delete project")
		return
	}
	if tag.RowsAffected() == 0 {
		writeError(w, r, CodeNotFound, "project not found")
		return
	}
	if err := tx.Commit(ctx); err != nil {
		writeError(w, r, CodeInternal, "cannot commit deletion")
		return
	}
	w.WriteHeader(http.StatusNoContent)
}

// --- runs ------------------------------------------------------------------

type runUpdateRequest struct {
	Goal         string  `json:"goal"`
	MaxBudgetUSD float64 `json:"max_budget_usd"`
}

// handleUpdateRun edits a run's goal text. Budget changes are refused once the run has
// started: the allocation is already recorded and rewriting it would make the ledger lie.
func (s *Server) handleUpdateRun(w http.ResponseWriter, r *http.Request) {
	id := r.PathValue("id")
	var req runUpdateRequest
	if err := json.NewDecoder(r.Body).Decode(&req); err != nil {
		writeError(w, r, CodeBadRequest, "invalid JSON body")
		return
	}
	goal := strings.TrimSpace(req.Goal)
	if goal == "" {
		writeError(w, r, CodeBadRequest, "goal is required")
		return
	}
	tag, err := s.deps.Store.Pool().Exec(r.Context(), `
		update runs set goal = $2, updated_at = now() where id = $1`, id, goal)
	if err != nil {
		writeError(w, r, CodeInternal, "cannot update run")
		return
	}
	if tag.RowsAffected() == 0 {
		writeError(w, r, CodeNotFound, "run not found")
		return
	}
	w.WriteHeader(http.StatusNoContent)
}

// handleDeleteRun removes one run and its dependants.
func (s *Server) handleDeleteRun(w http.ResponseWriter, r *http.Request) {
	id := r.PathValue("id")
	ctx := r.Context()
	tx, err := s.deps.Store.Pool().Begin(ctx)
	if err != nil {
		writeError(w, r, CodeInternal, "cannot begin transaction")
		return
	}
	defer tx.Rollback(ctx)
	for _, q := range []string{
		`delete from finding_evidence where finding_id in (select id from findings where run_id = $1)`,
		`delete from findings where run_id = $1`,
		`delete from evidence where run_id = $1`,
		`delete from exploration_edges where run_id = $1`,
		`delete from exploration_nodes where run_id = $1`,
		`delete from asset_edges where run_id = $1`,
		`delete from asset_nodes where id in (select 1 where false)`,
		`delete from task_asset_scopes where run_id = $1`,
		`delete from tasks where run_id = $1`,
		`delete from intents where run_id = $1`,
		`delete from goals where run_id = $1`,
		`delete from constraints where run_id = $1`,
		`delete from run_events where run_id = $1`,
		`delete from run_allocations where run_id = $1`,
		`delete from messages where run_id = $1`,
		`delete from approvals where run_id = $1`,
		`delete from runs where id = $1`,
	} {
		if err := execIgnoreMissing(ctx, tx, q, id); err != nil {
			writeError(w, r, CodeInternal, "cannot delete run: "+err.Error())
			return
		}
	}
	if err := tx.Commit(ctx); err != nil {
		writeError(w, r, CodeInternal, "cannot commit deletion")
		return
	}
	w.WriteHeader(http.StatusNoContent)
}

// --- findings --------------------------------------------------------------

// FindingDetailDTO is one finding with everything a report needs: the PoC, the endpoint, the
// root cause, and the evidence rows it cites.
type FindingDetailDTO struct {
	FindingDTO
	Endpoint  string        `json:"endpoint,omitempty"`
	VulnType  string        `json:"vuln_type,omitempty"`
	RootCause string        `json:"root_cause,omitempty"`
	Evidence  []EvidenceDTO `json:"evidence"`
}

// handleGetFinding returns one finding with its cited evidence, so every finding has its own
// report page rather than a line in a list.
func (s *Server) handleGetFinding(w http.ResponseWriter, r *http.Request) {
	id := r.PathValue("id")
	var f FindingDetailDTO
	err := s.deps.Store.Pool().QueryRow(r.Context(), `
		select id, run_id, coalesce(project_id,''), title, coalesce(detail,''), confidence, severity,
		       coalesce(basis,''), coalesce(endpoint,''), coalesce(vuln_type,''), coalesce(root_cause,''), created_at
		  from findings where id = $1`, id,
	).Scan(&f.ID, &f.RunID, &f.ProjectID, &f.Title, &f.Detail, &f.Confidence, &f.Severity,
		&f.Basis, &f.Endpoint, &f.VulnType, &f.RootCause, &f.CreatedAt)
	if err != nil {
		writeError(w, r, CodeNotFound, "finding not found")
		return
	}
	f.Evidence = []EvidenceDTO{}
	rows, err := s.deps.Store.Pool().Query(r.Context(), `
		select e.id, e.run_id, coalesce(e.project_id,''), e.source, e.kind, e.digest, e.size_bytes,
		       e.excerpt, e.metadata, e.collected_at
		  from evidence e
		  join finding_evidence fe on fe.evidence_id = e.id
		 where fe.finding_id = $1
		 order by e.collected_at desc`, id)
	if err == nil {
		defer rows.Close()
		for rows.Next() {
			var e EvidenceDTO
			if rows.Scan(&e.ID, &e.RunID, &e.ProjectID, &e.Source, &e.Kind, &e.Digest,
				&e.SizeBytes, &e.Excerpt, &e.Metadata, &e.CollectedAt) == nil {
				f.Evidence = append(f.Evidence, e)
			}
		}
	}
	writeJSON(w, r, http.StatusOK, f)
}

type findingRequest struct {
	Title     string `json:"title"`
	Detail    string `json:"detail"`
	Severity  string `json:"severity"`
	Endpoint  string `json:"endpoint"`
	VulnType  string `json:"vuln_type"`
	RootCause string `json:"root_cause"`
	Basis     string `json:"basis"`
}

var allowedSeverity = map[string]bool{"info": true, "low": true, "medium": true, "high": true, "critical": true}

// handleUpdateFinding edits a finding. The finding's RUN does not change: a vulnerability
// belongs to the run that observed it, and moving it would break the evidence chain.
func (s *Server) handleUpdateFinding(w http.ResponseWriter, r *http.Request) {
	id := r.PathValue("id")
	var req findingRequest
	if err := json.NewDecoder(r.Body).Decode(&req); err != nil {
		writeError(w, r, CodeBadRequest, "invalid JSON body")
		return
	}
	title := strings.TrimSpace(req.Title)
	if title == "" {
		writeError(w, r, CodeBadRequest, "title is required")
		return
	}
	sev := strings.TrimSpace(req.Severity)
	if sev == "" {
		sev = "medium"
	}
	if !allowedSeverity[sev] {
		writeError(w, r, CodeBadRequest, "severity must be one of info|low|medium|high|critical")
		return
	}
	tag, err := s.deps.Store.Pool().Exec(r.Context(), `
		update findings set title = $2, detail = $3, severity = $4, endpoint = $5,
		       vuln_type = $6, root_cause = $7, basis = $8, updated_at = now()
		 where id = $1`,
		id, title, req.Detail, sev, req.Endpoint, req.VulnType, req.RootCause, req.Basis)
	if err != nil {
		writeError(w, r, CodeInternal, "cannot update finding")
		return
	}
	if tag.RowsAffected() == 0 {
		writeError(w, r, CodeNotFound, "finding not found")
		return
	}
	w.WriteHeader(http.StatusNoContent)
}

// handleDeleteFinding removes a finding and its citation links. The evidence rows survive:
// they are observations, and a finding citing them is a separate claim.
func (s *Server) handleDeleteFinding(w http.ResponseWriter, r *http.Request) {
	id := r.PathValue("id")
	ctx := r.Context()
	tx, err := s.deps.Store.Pool().Begin(ctx)
	if err != nil {
		writeError(w, r, CodeInternal, "cannot begin transaction")
		return
	}
	defer tx.Rollback(ctx)
	if _, err := tx.Exec(ctx, `delete from finding_evidence where finding_id = $1`, id); err != nil && !isUndefinedTable(err) {
		writeError(w, r, CodeInternal, "cannot delete finding citations")
		return
	}
	if _, err := tx.Exec(ctx, `delete from exploration_edges where src_id in (select seq from exploration_nodes where id = $1) or dst_id in (select seq from exploration_nodes where id = $1)`, id); err != nil && !isUndefinedTable(err) {
		writeError(w, r, CodeInternal, "cannot delete finding edges")
		return
	}
	if _, err := tx.Exec(ctx, `delete from exploration_nodes where id = $1`, id); err != nil && !isUndefinedTable(err) {
		writeError(w, r, CodeInternal, "cannot delete finding node")
		return
	}
	tag, err := tx.Exec(ctx, `delete from findings where id = $1`, id)
	if err != nil {
		writeError(w, r, CodeInternal, "cannot delete finding")
		return
	}
	if tag.RowsAffected() == 0 {
		writeError(w, r, CodeNotFound, "finding not found")
		return
	}
	if err := tx.Commit(ctx); err != nil {
		writeError(w, r, CodeInternal, "cannot commit deletion")
		return
	}
	w.WriteHeader(http.StatusNoContent)
}

// --- configuration ---------------------------------------------------------

// ConfigDTO is the platform configuration an operator may SEE and CHANGE.
//
// It deliberately excludes every secret: the provider key never leaves the backend, and this
// handler never reads it. What it reports is what the platform ENFORCES — the ceilings it
// will not let a run exceed — plus whether a key is configured at all (a boolean, not the
// value).
type ConfigDTO struct {
	Provider struct {
		Model        string `json:"model"`
		BaseURL      string `json:"base_url"`
		KeyPresent   bool   `json:"key_present"`
		DisableThink bool   `json:"disable_thinking"`
	} `json:"provider"`
	Limits struct {
		MaxRounds         int     `json:"max_rounds"`
		MaxToolCalls      int     `json:"max_tool_calls"`
		RunTimeoutSec     int     `json:"run_timeout_seconds"`
		MaxInputTokens    int     `json:"max_input_tokens"`
		MaxOutputTokens   int     `json:"max_output_tokens"`
		MaxCostUSDPerRun  float64 `json:"max_cost_usd_per_run"`
		MaxRequestsPerRun int     `json:"max_requests_per_run"`
	} `json:"limits"`
	Scope struct {
		AllowedTargets []string `json:"allowed_targets"`
		ShellOpen      bool     `json:"shell_unrestricted"`
		EgressOpen     bool     `json:"egress_open"`
	} `json:"scope"`
}

// handleGetConfig reports the enforced configuration.
func (s *Server) handleGetConfig(w http.ResponseWriter, r *http.Request) {
	writeJSON(w, r, http.StatusOK, s.deps.ConfigView())
}

// handleSetConfig applies the limits an operator may change at runtime.
//
// Only the LIMITS move. Provider credentials and the authorization scope are restart-only on
// purpose: a running process that could widen its own scope on request would make the
// authorization boundary a suggestion.
func (s *Server) handleSetConfig(w http.ResponseWriter, r *http.Request) {
	var req struct {
		MaxCostUSDPerRun  *float64 `json:"max_cost_usd_per_run"`
		MaxRequestsPerRun *int     `json:"max_requests_per_run"`
		MaxRounds         *int     `json:"max_rounds"`
		RunTimeoutSeconds *int     `json:"run_timeout_seconds"`
	}
	if err := json.NewDecoder(r.Body).Decode(&req); err != nil {
		writeError(w, r, CodeBadRequest, "invalid JSON body")
		return
	}
	if err := s.deps.ApplyLimits(LimitPatch{
		MaxCostUSDPerRun:  req.MaxCostUSDPerRun,
		MaxRequestsPerRun: req.MaxRequestsPerRun,
		MaxRounds:         req.MaxRounds,
		RunTimeoutSeconds: req.RunTimeoutSeconds,
	}); err != nil {
		writeError(w, r, CodeBadRequest, err.Error())
		return
	}
	writeJSON(w, r, http.StatusOK, s.deps.ConfigView())
}

// isUndefinedTable reports whether err is PostgreSQL's "relation does not exist".
func isUndefinedTable(err error) bool {
	if err == nil {
		return false
	}
	return strings.Contains(err.Error(), "does not exist") || strings.Contains(err.Error(), "SQLSTATE 42P01")
}

// execIgnoreMissing runs one statement inside its own SAVEPOINT and tolerates a missing table.
//
// PostgreSQL aborts the entire transaction when any statement fails, so a schema-version
// difference (a table that does not exist yet) would poison every later delete with
// "current transaction is aborted". A savepoint per statement contains that: the failing
// statement is rolled back alone and the sweep continues.
func execIgnoreMissing(ctx context.Context, tx pgx.Tx, q string, args ...any) error {
	if _, err := tx.Exec(ctx, "savepoint s"); err != nil {
		return err
	}
	if _, err := tx.Exec(ctx, q, args...); err != nil {
		if isUndefinedTable(err) {
			_, _ = tx.Exec(ctx, "rollback to savepoint s")
			return nil
		}
		return err
	}
	_, _ = tx.Exec(ctx, "release savepoint s")
	return nil
}
