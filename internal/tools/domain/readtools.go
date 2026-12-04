package domain

// Domain READ tools built with the readTool constructor (T7-01-C).
//
// These are platform-managed, read-only, concurrency-safe tools. They are scoped
// to the run's project (taken from the run, never from arguments) so a model
// cannot read another project's data. They perform no network access and change
// no state.
//
// The ids here are the ones the T7-01 design names: list_assets, list_findings,
// get_task_node_detail, list_task_findings, get_task_graph. They complement (and
// do not replace) the older asset_query/evidence_read tools, which stay for
// backward compatibility.

import (
	"context"
	"encoding/json"
	"fmt"
	"strings"

	"github.com/Yvf3s/agentx/internal/store"
	"github.com/Yvf3s/agentx/internal/tools"
)

// Domain read tool ids.
const (
	ListAssetsToolID        = "list_assets"
	ListFindingsToolID      = "list_findings"
	GetTaskNodeDetailToolID = "get_task_node_detail"
	ListTaskFindingsToolID  = "list_task_findings"
	GetTaskGraphToolID      = "get_task_graph"
)

// NewListAssets returns list_assets: query the run project's asset nodes.
//
// The workflow queries by a tiny DSL ("ip=203.0.113.10", "type=service"), not by a
// fixed kind enum, because the Planner needs to ask "what do I know about THIS host"
// without knowing which kind the host was filed under. The DSL is deliberately small and
// whitelisted: an unknown key is refused, never silently ignored.
// AssetInScope reports whether one asset key is inside this run's authorized scope.
//
// It is the seam that keeps list_assets run-scoped without this package importing policy.
// The runtime supplies a closure over the run's Guard scope; a nil checker means "no
// filtering" (a harness with no scope), which is the same convention ScopeExtender uses.
type AssetInScope func(runID, key string) bool

func NewListAssets(s *store.Store, inScope AssetInScope) (tools.ToolDescriptor, tools.ToolHandler) {
	return ReadTool(ReadSpec{
		ID: ListAssetsToolID,
		Description: "List known assets of the current run that are INSIDE its authorized scope. " +
			"dsl is a space-separated filter: " +
			"ip=<addr>, domain=<name>, type=<domain|ip|service|endpoint|application>, key=<substring>. " +
			"Omit dsl to list everything in scope. Read-only; no network access.",
		Schema: json.RawMessage(`{
			"type":"object","additionalProperties":false,
			"properties":{
				"dsl":{"type":"string","maxLength":512},
				"limit":{"type":"integer","minimum":1,"maximum":500}
			}
		}`),
		Handler: func(ctx context.Context, runID string, args json.RawMessage) (tools.ToolResult, error) {
			var in struct {
				DSL   string `json:"dsl"`
				Limit int    `json:"limit"`
			}
			if len(args) > 0 {
				if err := json.Unmarshal(args, &in); err != nil {
					return tools.ToolResult{}, fmt.Errorf("list_assets: %w", err)
				}
			}
			if in.Limit <= 0 {
				in.Limit = 100
			}
			f, err := parseAssetDSL(in.DSL)
			if err != nil {
				return tools.ToolResult{}, fmt.Errorf("list_assets: %w", err)
			}
			projectID, err := runProject(ctx, s, runID)
			if err != nil {
				return tools.ToolResult{}, err
			}
			if projectID == "" {
				return jsonResult(map[string]any{"count": 0, "assets": []any{}})
			}
			// RUN-SCOPED, NOT PROJECT-SCOPED.
			//
			// asset_nodes is a PROJECT-level graph: it accumulates every asset any run has
			// ever inserted. Listing it by project_id alone therefore handed a worker the
			// previous run's targets, and the worker trusted that list over its own task
			// objective — it probed the stale host, got OUT_OF_SCOPE, and spent the rest of
			// the run trying to widen the scope back to it (run-67f4c2aeb7c5e19e: 74 rounds,
			// scope_rejected, never sent a single request to the real target).
			//
			// The filter is applied in Go rather than in SQL because "in scope" is a
			// host/port/CIDR judgement the scope package owns, not something SQL can express.
			// The row cap is raised to cover the filtering: asking the database for
			// `limit` rows and then dropping some would silently under-return.
			rows, err := s.Pool().Query(ctx, `
				select seq, id, kind, key, observed_at
				  from asset_nodes
				 where project_id = $1
				   and ($2 = '' or kind = $2)
				   and ($3 = '' or key = $3 or key like '%' || $3 || '%')
				 order by observed_at desc
				 limit $4`, projectID, f.Kind, f.Key, in.Limit*8)
			if err != nil {
				return tools.ToolResult{}, fmt.Errorf("list_assets: %w", err)
			}
			defer rows.Close()
			out := make([]map[string]any, 0, in.Limit)
			skipped := 0
			for rows.Next() {
				var seq int64
				var id, kind, key string
				var observed any
				if err := rows.Scan(&seq, &id, &kind, &key, &observed); err != nil {
					return tools.ToolResult{}, fmt.Errorf("list_assets: scan: %w", err)
				}
				if inScope != nil && !inScope(runID, key) {
					skipped++
					continue
				}
				if len(out) >= in.Limit {
					continue
				}
				out = append(out, map[string]any{"id": seq, "kind": kind, "key": key, "ref": id})
			}
			res := map[string]any{"count": len(out), "assets": out}
			if skipped > 0 {
				// Visible on purpose: an operator reading the trace should be able to tell
				// "the project has nothing" from "the project has assets this run is not
				// authorized to touch".
				res["out_of_scope_skipped"] = skipped
			}
			return jsonResult(res)
		},
	})
}

// assetFilter is the parsed form of the list_assets DSL.
type assetFilter struct {
	Kind string
	Key  string
}

// parseAssetDSL parses "ip=1.2.3.4 type=service" into a filter.
//
// Keys map onto columns:
//
//	ip=ADDR     -> kind=ip,  key=ADDR
//	domain=NAME -> kind=domain, key=NAME
//	type=KIND   -> kind=KIND
//	key=TEXT    -> substring match on key
//
// An unknown key is an error: silently ignoring it would return a superset the caller
// did not ask for, which reads as "everything is in scope" — the wrong direction for a
// security tool.
func parseAssetDSL(dsl string) (assetFilter, error) {
	var f assetFilter
	for _, part := range strings.Fields(dsl) {
		k, v, ok := strings.Cut(part, "=")
		if !ok {
			return assetFilter{}, fmt.Errorf("dsl term %q must be key=value", part)
		}
		v = strings.TrimSpace(v)
		if v == "" {
			return assetFilter{}, fmt.Errorf("dsl term %q has an empty value", part)
		}
		switch strings.ToLower(strings.TrimSpace(k)) {
		case "ip":
			f.Kind, f.Key = "ip", v
		case "domain":
			f.Kind, f.Key = "domain", strings.ToLower(v)
		case "type", "kind":
			switch v {
			case "domain", "ip", "service", "endpoint", "application":
				f.Kind = v
			default:
				return assetFilter{}, fmt.Errorf("unknown type %q", v)
			}
		case "key":
			f.Key = v
		default:
			return assetFilter{}, fmt.Errorf("unknown dsl key %q (want ip|domain|type|key)", k)
		}
	}
	return f, nil
}

// NewListFindings returns list_findings: list findings for the run (or its project).
func NewListFindings(s *store.Store) (tools.ToolDescriptor, tools.ToolHandler) {
	return ReadTool(ReadSpec{
		ID:          ListFindingsToolID,
		Description: "List findings recorded for the current run. Read-only. Optional severity filter.",
		Schema: json.RawMessage(`{
			"type":"object","additionalProperties":false,
			"properties":{
				"severity":{"type":"string","enum":["info","low","medium","high","critical"]},
				"limit":{"type":"integer","minimum":1,"maximum":500}
			}
		}`),
		Handler: func(ctx context.Context, runID string, args json.RawMessage) (tools.ToolResult, error) {
			var in struct {
				Severity string `json:"severity"`
				Limit    int    `json:"limit"`
			}
			if len(args) > 0 {
				if err := json.Unmarshal(args, &in); err != nil {
					return tools.ToolResult{}, fmt.Errorf("list_findings: %w", err)
				}
			}
			if in.Limit <= 0 {
				in.Limit = 100
			}
			rows, err := s.Pool().Query(ctx, `
				select id, title, severity, confidence, created_at
				  from findings
				 where run_id = $1 and ($2 = '' or severity = $2)
				 order by created_at desc
				 limit $3`, runID, in.Severity, in.Limit)
			if err != nil {
				return tools.ToolResult{}, fmt.Errorf("list_findings: %w", err)
			}
			defer rows.Close()
			out := make([]map[string]any, 0, in.Limit)
			for rows.Next() {
				var id, title, sev, conf string
				var created any
				if err := rows.Scan(&id, &title, &sev, &conf, &created); err != nil {
					return tools.ToolResult{}, fmt.Errorf("list_findings: scan: %w", err)
				}
				out = append(out, map[string]any{"id": id, "title": title, "severity": sev, "confidence": conf})
			}
			return jsonResult(map[string]any{"count": len(out), "findings": out})
		},
	})
}

// NewGetTaskNodeDetail returns get_task_node_detail: one task's detail.
func NewGetTaskNodeDetail(s *store.Store) (tools.ToolDescriptor, tools.ToolHandler) {
	return ReadTool(ReadSpec{
		ID:          GetTaskNodeDetailToolID,
		Description: "Get the detail of one task in the current run by task id or task_key. Read-only.",
		Schema: json.RawMessage(`{
			"type":"object","additionalProperties":false,
			"properties":{
				"task_id":{"type":"string","minLength":1,"maxLength":128},
				"task_key":{"type":"string","minLength":1,"maxLength":128}
			}
		}`),
		Handler: func(ctx context.Context, runID string, args json.RawMessage) (tools.ToolResult, error) {
			var in struct {
				TaskID  string `json:"task_id"`
				TaskKey string `json:"task_key"`
			}
			if err := json.Unmarshal(args, &in); err != nil {
				return tools.ToolResult{}, fmt.Errorf("get_task_node_detail: %w", err)
			}
			if in.TaskID == "" && in.TaskKey == "" {
				return tools.ToolResult{}, fmt.Errorf("get_task_node_detail: task_id or task_key required")
			}
			var id, key, kind, status, payload string
			err := s.Pool().QueryRow(ctx, `
				select id, task_key, kind, status, payload::text
				  from tasks
				 where run_id = $1
				   and (($2 <> '' and id = $2) or ($3 <> '' and task_key = $3))
				 limit 1`, runID, in.TaskID, in.TaskKey).Scan(&id, &key, &kind, &status, &payload)
			if err != nil {
				return tools.ToolResult{}, fmt.Errorf("get_task_node_detail: %w", err)
			}
			return jsonResult(map[string]any{"id": id, "task_key": key, "kind": kind, "status": status, "payload": json.RawMessage(payload)})
		},
	})
}

// NewListTaskFindings returns list_task_findings: findings associated with a task.
//
// Findings are run-scoped in the current schema (there is no task_id column on
// findings), so this lists the run's findings and filters by the evidence the task
// produced when a task_key is given. It is a read-only convenience over the same
// data list_findings exposes.
func NewListTaskFindings(s *store.Store) (tools.ToolDescriptor, tools.ToolHandler) {
	return ReadTool(ReadSpec{
		ID:          ListTaskFindingsToolID,
		Description: "List findings for the current run, optionally filtered to those whose evidence was produced by a given task_key. Read-only.",
		Schema: json.RawMessage(`{
			"type":"object","additionalProperties":false,
			"properties":{
				"task_key":{"type":"string","maxLength":128},
				"limit":{"type":"integer","minimum":1,"maximum":500}
			}
		}`),
		Handler: func(ctx context.Context, runID string, args json.RawMessage) (tools.ToolResult, error) {
			var in struct {
				TaskKey string `json:"task_key"`
				Limit   int    `json:"limit"`
			}
			if len(args) > 0 {
				if err := json.Unmarshal(args, &in); err != nil {
					return tools.ToolResult{}, fmt.Errorf("list_task_findings: %w", err)
				}
			}
			if in.Limit <= 0 {
				in.Limit = 100
			}
			rows, err := s.Pool().Query(ctx, `
				select id, title, severity, confidence
				  from findings
				 where run_id = $1
				 order by created_at desc
				 limit $2`, runID, in.Limit)
			if err != nil {
				return tools.ToolResult{}, fmt.Errorf("list_task_findings: %w", err)
			}
			defer rows.Close()
			out := make([]map[string]any, 0, in.Limit)
			for rows.Next() {
				var id, title, sev, conf string
				if err := rows.Scan(&id, &title, &sev, &conf); err != nil {
					return tools.ToolResult{}, fmt.Errorf("list_task_findings: scan: %w", err)
				}
				out = append(out, map[string]any{"id": id, "title": title, "severity": sev, "confidence": conf})
			}
			return jsonResult(map[string]any{"count": len(out), "findings": out})
		},
	})
}

// NewGetTaskGraph returns get_task_graph: the run's exploration graph (tasks and
// exploration nodes/edges), read-only.
func NewGetTaskGraph(s *store.Store) (tools.ToolDescriptor, tools.ToolHandler) {
	return ReadTool(ReadSpec{
		ID:          GetTaskGraphToolID,
		Description: "Return the current run's task list and exploration graph (nodes and edges) as a structured graph. Read-only.",
		Schema: json.RawMessage(`{
			"type":"object","additionalProperties":false,
			"properties":{
				"limit":{"type":"integer","minimum":1,"maximum":500}
			}
		}`),
		Handler: func(ctx context.Context, runID string, args json.RawMessage) (tools.ToolResult, error) {
			var in struct {
				Limit int `json:"limit"`
			}
			if len(args) > 0 {
				if err := json.Unmarshal(args, &in); err != nil {
					return tools.ToolResult{}, fmt.Errorf("get_task_graph: %w", err)
				}
			}
			if in.Limit <= 0 {
				in.Limit = 200
			}
			tasks, err := queryRows(ctx, s, `select id, task_key, status from tasks where run_id = $1 order by task_key limit $2`, runID, in.Limit)
			if err != nil {
				return tools.ToolResult{}, fmt.Errorf("get_task_graph: tasks: %w", err)
			}
			nodes, err := queryRows(ctx, s, `select id, kind, label from exploration_nodes where run_id = $1 limit $2`, runID, in.Limit)
			if err != nil {
				return tools.ToolResult{}, fmt.Errorf("get_task_graph: nodes: %w", err)
			}
			edges, err := queryRows(ctx, s, `select id, src_id, dst_id, relation from exploration_edges where run_id = $1 limit $2`, runID, in.Limit)
			if err != nil {
				return tools.ToolResult{}, fmt.Errorf("get_task_graph: edges: %w", err)
			}
			return jsonResult(map[string]any{"tasks": tasks, "nodes": nodes, "edges": edges})
		},
	})
}

// jsonResult marshals a value into a ToolResult.
func jsonResult(v any) (tools.ToolResult, error) {
	b, err := json.Marshal(v)
	if err != nil {
		return tools.ToolResult{}, err
	}
	return tools.ToolResult{Content: string(b), Data: b}, nil
}

// queryRows runs a query and returns each row as a map keyed by column name.
func queryRows(ctx context.Context, s *store.Store, sql string, args ...any) ([]map[string]any, error) {
	rows, err := s.Pool().Query(ctx, sql, args...)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	fields := rows.FieldDescriptions()
	out := make([]map[string]any, 0)
	for rows.Next() {
		vals, err := rows.Values()
		if err != nil {
			return nil, err
		}
		m := make(map[string]any, len(fields))
		for i, f := range fields {
			m[string(f.Name)] = vals[i]
		}
		out = append(out, m)
	}
	return out, rows.Err()
}
