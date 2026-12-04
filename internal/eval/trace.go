package eval

// Trace statistics (T7-08 Phase 2): efficiency metrics extracted from a run's PERSISTED
// records (tasks, run_events, findings, evidence). These are facts, not model claims.

import (
	"context"
	"encoding/json"
	"sort"
	"strings"

	"github.com/Yvf3s/agentx/internal/store"
)

// TraceStats is the efficiency profile of one run.
type TraceStats struct {
	// Planner
	TotalTasks        int
	UniqueTasks       int
	DuplicateTasks    int
	DuplicateTaskRate float64
	TaskSucceeded     int
	TaskEnded         int
	TaskSuccessRate   float64
	PlannerRounds     int
	PendingTasks      int
	PendingRatio      float64
	// Worker
	TotalWorkers         int
	WorkerCompleted      int
	WorkerFailed         int
	WorkerCompletionRate float64
	// HTTP probes
	HTTPProbes         int
	UniqueProbes       int
	DuplicateProbes    int
	DuplicateProbeRate float64
	// Tool calls
	TotalToolCalls int
	ToolErrors     int
	// Findings / evidence
	Findings int
	Evidence int
	// Cost (USD, from budget.spend events)
	CostUSD float64
	// Derived
	ToolCallsPerFinding float64
	CostPerFinding      float64
}

// ExtractTrace computes TraceStats for a run from the database.
func ExtractTrace(ctx context.Context, s *store.Store, runID string) (TraceStats, error) {
	var t TraceStats
	pool := s.Pool()

	// Tasks: total, unique (by normalized objective), duplicate, status counts.
	rows, err := pool.Query(ctx, `
		select task_key, status, coalesce(payload->>'objective','')
		  from tasks where run_id=$1`, runID)
	if err != nil {
		return t, err
	}
	objSeen := map[string]bool{}
	var objs []string
	for rows.Next() {
		var key, status, obj string
		if err := rows.Scan(&key, &status, &obj); err != nil {
			rows.Close()
			return t, err
		}
		t.TotalTasks++
		switch status {
		case "SUCCEEDED":
			t.TaskSucceeded++
			t.TaskEnded++
		case "FAILED", "CANCELLED", "UNVERIFIED", "BLOCKED":
			t.TaskEnded++
		case "PENDING", "RUNNING":
			t.PendingTasks++
		}
		// Semantic duplicate detection by normalized objective.
		if obj != "" && !objectiveSeen(obj, objs) {
			objs = append(objs, obj)
			objSeen[key] = true
		}
	}
	rows.Close()
	t.UniqueTasks = len(objs)
	t.DuplicateTasks = t.TotalTasks - t.UniqueTasks
	if t.TotalTasks > 0 {
		t.DuplicateTaskRate = float64(t.DuplicateTasks) / float64(t.TotalTasks)
		t.PendingRatio = float64(t.PendingTasks) / float64(t.TotalTasks)
	}
	if t.TaskEnded > 0 {
		t.TaskSuccessRate = float64(t.TaskSucceeded) / float64(t.TaskEnded)
	}

	// Planner rounds + worker reports + tool calls + probes + cost from run_events.
	evRows, err := pool.Query(ctx, `
		select kind, payload::text from run_events where run_id=$1 order by seq`, runID)
	if err != nil {
		return t, err
	}
	defer evRows.Close()
	probeFPs := map[string]bool{}
	workerKeys := map[string]string{} // task_key -> last status
	for evRows.Next() {
		var kind, payload string
		if err := evRows.Scan(&kind, &payload); err != nil {
			return t, err
		}
		var p map[string]any
		_ = json.Unmarshal([]byte(payload), &p)
		switch kind {
		case "planner.decision":
			if a, _ := p["action"].(string); a == "add" || a == "done" {
				t.PlannerRounds++
			}
		case "worker.report":
			t.TotalWorkers++
			key, _ := p["key"].(string)
			st, _ := p["status"].(string)
			workerKeys[key] = st
		case "tool.call":
			t.TotalToolCalls++
			if ec, _ := p["error_category"].(string); ec != "" {
				t.ToolErrors++
			}
			if tool, _ := p["tool"].(string); tool == "http_probe" {
				t.HTTPProbes++
				if raw, ok := p["args_redacted"].(string); ok {
					var a struct {
						URL    string `json:"url"`
						Host   string `json:"host"`
						Method string `json:"method"`
					}
					_ = json.Unmarshal([]byte(raw), &a)
					fp := a.Method + " " + normProbeURL(a.URL, a.Host)
					if probeFPs[fp] {
						t.DuplicateProbes++
					} else {
						probeFPs[fp] = true
					}
				}
			}
		case "budget.spend":
			if c, ok := p["cost_usd"].(float64); ok {
				t.CostUSD += c
			}
		}
	}
	t.UniqueProbes = len(probeFPs)
	if t.HTTPProbes > 0 {
		t.DuplicateProbeRate = float64(t.DuplicateProbes) / float64(t.HTTPProbes)
	}
	for _, st := range workerKeys {
		switch st {
		case "COMPLETED", "SUCCEEDED":
			t.WorkerCompleted++
		case "FAILED":
			t.WorkerFailed++
		}
	}
	if t.TotalWorkers > 0 {
		t.WorkerCompletionRate = float64(t.WorkerCompleted) / float64(t.TotalWorkers)
	}

	// Findings + evidence counts.
	_ = pool.QueryRow(ctx, `select count(*) from findings where run_id=$1`, runID).Scan(&t.Findings)
	_ = pool.QueryRow(ctx, `select count(*) from evidence where run_id=$1`, runID).Scan(&t.Evidence)
	if t.Findings > 0 {
		t.ToolCallsPerFinding = float64(t.TotalToolCalls) / float64(t.Findings)
		t.CostPerFinding = t.CostUSD / float64(t.Findings)
	}
	return t, nil
}

// objectiveSeen reports whether obj is semantically a duplicate of any already-seen one
// (same Jaccard rule as the planner's dedup, so the metric matches the mechanism).
func objectiveSeen(obj string, seen []string) bool {
	nw := wordSet(obj)
	if len(nw) == 0 {
		return false
	}
	for _, e := range seen {
		ew := wordSet(e)
		if len(ew) == 0 {
			continue
		}
		inter := 0
		for w := range nw {
			if ew[w] {
				inter++
			}
		}
		union := len(nw) + len(ew) - inter
		if union > 0 && float64(inter)/float64(union) >= 0.8 {
			return true
		}
	}
	return false
}

func wordSet(s string) map[string]bool {
	out := map[string]bool{}
	for _, w := range strings.FieldsFunc(strings.ToLower(s), func(r rune) bool {
		return !(r >= 'a' && r <= 'z') && !(r >= '0' && r <= '9') && !(r >= 0x4e00 && r <= 0x9fff)
	}) {
		if len(w) >= 2 {
			out[w] = true
		}
	}
	return out
}

// normProbeURL normalizes a probe URL for fingerprinting: lower-case scheme+host, drop
// trailing slash, keep path+query (a different query is a different probe).
func normProbeURL(raw, host string) string {
	s := strings.TrimSpace(raw)
	if s == "" {
		return host
	}
	if i := strings.Index(s, "://"); i >= 0 {
		scheme := strings.ToLower(s[:i])
		rest := s[i+3:]
		hostEnd := strings.IndexAny(rest, "/?#")
		if hostEnd < 0 {
			return scheme + "://" + strings.ToLower(rest)
		}
		return scheme + "://" + strings.ToLower(rest[:hostEnd]) + rest[hostEnd:]
	}
	return s
}

// SortedKeys is a small helper for deterministic report ordering.
func SortedKeys(m map[string]bool) []string {
	out := make([]string, 0, len(m))
	for k := range m {
		out = append(out, k)
	}
	sort.Strings(out)
	return out
}
