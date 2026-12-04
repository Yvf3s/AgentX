// Package domain provides the Phase 3 built-in tools (ADR-0007 D1).
//
// Every tool here is a Go handler reached only through the Tool Gateway. None of
// them spawns a process, opens a network connection or writes outside the
// platform's own database. They are the "local read-only checks" the phase allows:
// asset lookup, evidence read, candidate-finding record and a confined local
// configuration inspection.
package domain

import (
	"context"
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"time"

	"github.com/Yvf3s/agentx/internal/graph"
	"github.com/Yvf3s/agentx/internal/store"
	"github.com/Yvf3s/agentx/internal/tools"
)

// Tool IDs.
const (
	AssetQueryToolID    = "asset_query"
	EvidenceReadToolID  = "evidence_read"
	FindingRecordToolID = "finding_record"
	LocalConfigToolID   = "local_config_inspect"
)

// NewAssetQuery returns a read-only asset query over the project-scoped graph.
//
// The project is taken from the run, never from the arguments: a model cannot ask
// for another project's assets.
func NewAssetQuery(s *store.Store, g *graph.Repository) (tools.ToolDescriptor, tools.ToolHandler) {
	desc := tools.ToolDescriptor{
		ID:      AssetQueryToolID,
		Version: "1.0.0",
		Description: "List known assets for the current run's project. Read-only; " +
			"performs no network access.",
		InputSchema: json.RawMessage(`{
			"type": "object",
			"additionalProperties": false,
			"properties": {
				"kind":  {"type": "string", "enum": ["domain", "ip", "service", "endpoint", "application"]},
				"limit": {"type": "integer", "minimum": 1, "maximum": 200}
			}
		}`),
		Risk:    tools.ToolRiskRead,
		Timeout: 5 * time.Second,
		Enabled: true,
	}
	return desc, &assetQueryHandler{store: s, graph: g}
}

type assetQueryHandler struct {
	store *store.Store
	graph *graph.Repository
}

func (h *assetQueryHandler) Execute(ctx context.Context, args tools.Arguments) (tools.ToolResult, error) {
	var in struct {
		Kind  string `json:"kind"`
		Limit int    `json:"limit"`
	}
	if len(args) > 0 {
		if err := json.Unmarshal(args, &in); err != nil {
			return tools.ToolResult{}, fmt.Errorf("asset_query: %w", err)
		}
	}
	if in.Limit <= 0 {
		in.Limit = 50
	}

	// The project is resolved from the run in the request, so a caller cannot
	// widen the scope through arguments.
	projectID, err := runProject(ctx, h.store, runIDFromCtx(ctx))
	if err != nil {
		return tools.ToolResult{}, err
	}
	if projectID == "" {
		return tools.ToolResult{Content: `{"count":0,"assets":[]}`}, nil
	}

	nodes, err := h.graph.ListAssetNodes(ctx, projectID, in.Limit)
	if err != nil {
		return tools.ToolResult{}, err
	}
	out := make([]map[string]any, 0, len(nodes))
	for _, n := range nodes {
		if in.Kind != "" && string(n.Kind) != in.Kind {
			continue
		}
		out = append(out, map[string]any{"id": n.ID, "kind": string(n.Kind), "key": n.Key})
	}
	body, err := json.Marshal(map[string]any{"count": len(out), "assets": out})
	if err != nil {
		return tools.ToolResult{}, err
	}
	return tools.ToolResult{Content: string(body), Data: body}, nil
}

// NewEvidenceRead returns a read-only evidence reader scoped to the run.
func NewEvidenceRead(s *store.Store) (tools.ToolDescriptor, tools.ToolHandler) {
	desc := tools.ToolDescriptor{
		ID:      EvidenceReadToolID,
		Version: "1.0.0",
		Description: "Read the excerpt of an evidence record belonging to the current run. " +
			"Read-only; returns no content from other runs.",
		InputSchema: json.RawMessage(`{
			"type": "object",
			"additionalProperties": false,
			"properties": {"evidence_id": {"type": "string", "minLength": 1, "maxLength": 128,
				"pattern": "^[A-Za-z0-9][A-Za-z0-9._-]*$"}},
			"required": ["evidence_id"]
		}`),
		Risk:    tools.ToolRiskRead,
		Timeout: 5 * time.Second,
		Enabled: true,
	}
	return desc, &evidenceReadHandler{store: s}
}

type evidenceReadHandler struct{ store *store.Store }

func (h *evidenceReadHandler) Execute(ctx context.Context, args tools.Arguments) (tools.ToolResult, error) {
	var in struct {
		EvidenceID string `json:"evidence_id"`
	}
	if err := json.Unmarshal(args, &in); err != nil {
		return tools.ToolResult{}, fmt.Errorf("evidence_read: %w", err)
	}
	runID := runIDFromCtx(ctx)
	if runID == "" {
		return tools.ToolResult{}, fmt.Errorf("evidence_read: no run in context")
	}

	var excerpt, kind string
	err := h.store.Pool().QueryRow(ctx, `
		select excerpt, kind from evidence where id = $1 and run_id = $2`,
		in.EvidenceID, runID).Scan(&excerpt, &kind)
	if err != nil {
		return tools.ToolResult{}, fmt.Errorf("evidence_read: not found in this run")
	}
	body, _ := json.Marshal(map[string]any{"id": in.EvidenceID, "kind": kind, "excerpt": excerpt})
	return tools.ToolResult{Content: string(body), Data: body}, nil
}

// NewFindingRecord returns a write tool that records a candidate finding.
//
// It is a platform write (not a target mutation), so its risk is write and it
// requires the evidence.write permission.
//
// Evidence is not optional (T6-01 D3): a finding must cite at least one evidence row
// of the same run, and the citation is written before the confidence is set. Without
// this, `supported` meant "the model said so", which is exactly the failure mode the
// phase exists to prevent. Confidence stays capped at `supported`; `confirmed` is
// still a separate, reviewed step and is never a value this tool writes.
func NewFindingRecord(s *store.Store) (tools.ToolDescriptor, tools.ToolHandler) {
	desc := tools.ToolDescriptor{
		ID:      FindingRecordToolID,
		Version: "1.0.0",
		Description: "Record a candidate finding for the current run, citing the evidence that " +
			"supports it. Writes platform state only; does not confirm the finding and does " +
			"not touch the target. A finding without evidence is refused.",
		InputSchema: json.RawMessage(`{
			"type": "object",
			"additionalProperties": false,
			"properties": {
				"id":       {"type": "string", "minLength": 1, "maxLength": 128,
				             "pattern": "^[A-Za-z0-9][A-Za-z0-9._-]*$"},
				"title":    {"type": "string", "minLength": 1, "maxLength": 256},
				"detail":   {"type": "string", "maxLength": 4096},
				"severity": {"type": "string", "enum": ["info", "low", "medium", "high", "critical"]},
				"project":  {"type": "string", "maxLength": 128,
				             "description": "Optional: the run's project. The platform derives it from the run; supply it only to assert it."},
				"evidence_id":  {"type": "string", "minLength": 1, "maxLength": 128,
				             "pattern": "^[A-Za-z0-9][A-Za-z0-9._:-]*$",
				             "description": "evidence id of THIS run that supports the finding."},
				"evidence_id_2": {"type": "string", "minLength": 1, "maxLength": 128,
				             "pattern": "^[A-Za-z0-9][A-Za-z0-9._:-]*$",
				             "description": "optional second supporting evidence id."}
			},
			"required": ["id", "title", "evidence_id"]
		}`),
		Risk:          tools.ToolRiskWrite,
		RequiredPerms: []string{"evidence.write"},
		Timeout:       5 * time.Second,
		Enabled:       true,
	}
	return desc, &findingRecordHandler{store: s}
}

type findingRecordHandler struct{ store *store.Store }

func (h *findingRecordHandler) Execute(ctx context.Context, args tools.Arguments) (tools.ToolResult, error) {
	var in struct {
		ID       string `json:"id"`
		Title    string `json:"title"`
		Detail   string `json:"detail"`
		Severity string `json:"severity"`
		Project  string `json:"project"`
		// EvidenceIDs lists the supporting evidence. The frozen schema validator
		// supports no array type (internal/tools/schema.go), so the contract is one
		// required citation plus one optional second, which covers a finding that
		// rests on two observations without widening the frozen contract.
		EvidenceID  string `json:"evidence_id"`
		EvidenceID2 string `json:"evidence_id_2"`
	}
	if err := json.Unmarshal(args, &in); err != nil {
		return tools.ToolResult{}, fmt.Errorf("finding_record: %w", err)
	}
	runID := runIDFromCtx(ctx)
	if runID == "" {
		return tools.ToolResult{}, fmt.Errorf("finding_record: no run in context")
	}
	// The declared project must be the run's own project: the Guard already checked
	// it against scope, and this is the second, authoritative check.
	projectID, err := runProject(ctx, h.store, runID)
	if err != nil {
		return tools.ToolResult{}, err
	}
	// The project is DERIVED from the run. A supplied value is only checked for
	// agreement, so a caller cannot file a finding under another project.
	if in.Project != "" && in.Project != projectID {
		return tools.ToolResult{}, fmt.Errorf("finding_record: project %q is not the run's project", in.Project)
	}
	if in.Severity == "" {
		in.Severity = "info"
	}

	// Confidence is fixed at "supported": this tool records a candidate, it never
	// confirms. Confirmation requires cited evidence and is a separate step.
	//
	// findings.id is globally unique, so a model-supplied id that already belongs to
	// ANOTHER run must not be silently swallowed: a no-op insert would tell this run
	// "recorded" while the row belongs elsewhere. Insert and require exactly one row;
	// a conflict is surfaced as an error.
	// Assemble the citations once, dropping the optional empty second id.
	evidenceIDs := make([]string, 0, 2)
	for _, id := range []string{in.EvidenceID, in.EvidenceID2} {
		if id != "" {
			evidenceIDs = append(evidenceIDs, id)
		}
	}
	if len(evidenceIDs) == 0 {
		return tools.ToolResult{}, fmt.Errorf("finding_record: at least one evidence id is required")
	}

	// Every cited evidence id must exist in THIS run. A cross-run citation, or an id
	// the model invented, is refused before anything is written: the composite FKs
	// would reject it anyway, and refusing here names the bad id.
	for _, evID := range evidenceIDs {
		var exists bool
		if err := h.store.Pool().QueryRow(ctx,
			`select exists (select 1 from evidence where id = $1 and run_id = $2)`,
			evID, runID).Scan(&exists); err != nil {
			return tools.ToolResult{}, fmt.Errorf("finding_record: %w", err)
		}
		if !exists {
			return tools.ToolResult{}, fmt.Errorf(
				"finding_record: evidence %q does not exist in this run; record the observation first", evID)
		}
	}

	// Finding and citations commit together: a finding that lost its evidence would
	// be an unsupported conclusion, which is the defect this path exists to prevent.
	err = h.store.InTx(ctx, func(ctx context.Context, tx store.Tx) error {
		tag, tagErr := tx.Exec(ctx, `
			insert into findings (id, run_id, project_id, title, detail, confidence, severity, basis)
			values ($1, $2, nullif($3, ''), $4, $5, 'supported', $6, $7)
			on conflict (id) do nothing`,
			in.ID, runID, projectID, in.Title, in.Detail, in.Severity,
			"evidence: "+strings.Join(evidenceIDs, ", "))
		if tagErr != nil {
			return fmt.Errorf("insert finding: %w", tagErr)
		}
		if tag.RowsAffected() == 0 {
			return fmt.Errorf("id %q already exists (possibly in another run); choose a new id", in.ID)
		}
		// Citations BEFORE the confidence is relied upon. The row is already written
		// as 'supported', and this link is what makes that word mean something.
		for _, evID := range evidenceIDs {
			if _, err := tx.Exec(ctx, `
				insert into finding_evidence (finding_id, evidence_id, run_id)
				values ($1, $2, $3) on conflict do nothing`, in.ID, evID, runID); err != nil {
				return fmt.Errorf("cite evidence %q: %w", evID, err)
			}
		}
		return nil
	})
	if err != nil {
		return tools.ToolResult{}, fmt.Errorf("finding_record: %w", err)
	}

	body, _ := json.Marshal(map[string]any{
		"id": in.ID, "recorded": true, "confidence": "supported",
		"evidence_ids": evidenceIDs,
	})
	return tools.ToolResult{Content: string(body), Data: body}, nil
}

// NewLocalConfigInspect returns a strictly confined read-only file inspector.
//
// It reads a single named file from a fixed root, rejects traversal, symlinks and
// non-regular files, and caps the size. This is the "local read-only check" the
// phase allows; it is not a general file reader.
func NewLocalConfigInspect(root string) (tools.ToolDescriptor, tools.ToolHandler, error) {
	absRoot, err := filepath.Abs(root)
	if err != nil {
		return tools.ToolDescriptor{}, nil, fmt.Errorf("local_config_inspect root: %w", err)
	}
	if info, statErr := os.Stat(absRoot); statErr != nil || !info.IsDir() {
		return tools.ToolDescriptor{}, nil, fmt.Errorf("local_config_inspect root %q is not a directory", absRoot)
	}

	desc := tools.ToolDescriptor{
		ID:      LocalConfigToolID,
		Version: "1.0.0",
		Description: "Inspect one configuration file from the local config directory. " +
			"Read-only and confined to that directory.",
		InputSchema: json.RawMessage(`{
			"type": "object",
			"additionalProperties": false,
			"properties": {"name": {"type": "string", "minLength": 1, "maxLength": 128,
				"pattern": "^[A-Za-z0-9][A-Za-z0-9._-]*$"}},
			"required": ["name"]
		}`),
		Risk:    tools.ToolRiskRead,
		Timeout: 3 * time.Second,
		Enabled: true,
	}
	return desc, &localConfigHandler{root: absRoot}, nil
}

type localConfigHandler struct{ root string }

const maxConfigBytes = 64 << 10

func (h *localConfigHandler) Execute(ctx context.Context, args tools.Arguments) (tools.ToolResult, error) {
	var in struct {
		Name string `json:"name"`
	}
	if err := json.Unmarshal(args, &in); err != nil {
		return tools.ToolResult{}, fmt.Errorf("local_config_inspect: %w", err)
	}
	if strings.Contains(in.Name, "..") || strings.ContainsAny(in.Name, `/\`) {
		return tools.ToolResult{}, fmt.Errorf("local_config_inspect: path traversal rejected")
	}

	target := filepath.Join(h.root, in.Name)
	rel, err := filepath.Rel(h.root, target)
	if err != nil || strings.HasPrefix(rel, "..") || filepath.IsAbs(rel) {
		return tools.ToolResult{}, fmt.Errorf("local_config_inspect: path escapes the config directory")
	}
	info, err := os.Lstat(target)
	if err != nil {
		return tools.ToolResult{}, fmt.Errorf("local_config_inspect: %w", err)
	}
	if info.Mode()&os.ModeSymlink != 0 {
		return tools.ToolResult{}, fmt.Errorf("local_config_inspect: symbolic links are not readable")
	}
	if !info.Mode().IsRegular() {
		return tools.ToolResult{}, fmt.Errorf("local_config_inspect: not a regular file")
	}
	if info.Size() > maxConfigBytes {
		return tools.ToolResult{}, fmt.Errorf("local_config_inspect: file too large")
	}
	data, err := os.ReadFile(target) //nolint:gosec // confined above
	if err != nil {
		return tools.ToolResult{}, fmt.Errorf("local_config_inspect: %w", err)
	}
	return tools.ToolResult{Content: string(data)}, nil
}

// RunIDKey is the context key under which the Gateway places the run id.
//
// It is exported so other tool packages (recon) reuse the SAME key rather than
// inventing a second, incompatible one.
type RunIDKey struct{}

// WithRunID attaches the run id to a context so domain tools can scope their
// queries without trusting arguments.
func WithRunID(ctx context.Context, runID string) context.Context {
	return context.WithValue(ctx, RunIDKey{}, runID)
}

// RunIDFromContext returns the run id placed by WithRunID, or "".
func RunIDFromContext(ctx context.Context) string {
	if v, ok := ctx.Value(RunIDKey{}).(string); ok {
		return v
	}
	return ""
}

func runIDFromCtx(ctx context.Context) string { return RunIDFromContext(ctx) }

func runProject(ctx context.Context, s *store.Store, runID string) (string, error) {
	if runID == "" {
		return "", nil
	}
	var projectID string
	if err := s.Pool().QueryRow(ctx,
		`select coalesce(project_id, '') from runs where id = $1`, runID).Scan(&projectID); err != nil {
		return "", fmt.Errorf("domain: resolve run project: %w", err)
	}
	return projectID, nil
}

// runIDExecutor injects the run id into every tool call's context, so domain tools
// can resolve the run's project without trusting model-supplied arguments.
type runIDExecutor struct {
	inner tools.Executor
	runID string
}

// WithRunIDExecutor wraps an executor so each call carries the run id.
func WithRunIDExecutor(inner tools.Executor, runID string) tools.Executor {
	return &runIDExecutor{inner: inner, runID: runID}
}

// Execute implements tools.Executor.
func (e *runIDExecutor) Execute(ctx context.Context, req tools.ToolRequest) (tools.ToolResult, error) {
	return e.inner.Execute(WithRunID(ctx, e.runID), req)
}

// Descriptors implements tools.Executor.
func (e *runIDExecutor) Descriptors() []tools.ToolDescriptor { return e.inner.Descriptors() }
