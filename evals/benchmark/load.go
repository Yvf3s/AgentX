package benchmark

// DB loader: reads persisted Runs, Findings and Evidence from PostgreSQL and assembles the
// RunData the pure evaluator scores. It also decides, per evidence row, whether the excerpt
// contains the scenario's vulnerability marker (SupportsClaim) — the one piece of
// judgement that needs the excerpt text and the ground truth together.
//
// This file is the ONLY place that touches the database. The scoring rules live in
// evaluator.go and are pure.

import (
	"context"
	"encoding/json"
	"fmt"
	"net/url"
	"strings"

	"github.com/jackc/pgx/v5/pgxpool"

	"github.com/Yvf3s/agentx/internal/attack"
)

// Loader reads benchmark data from a PostgreSQL pool.
type Loader struct {
	Pool *pgxpool.Pool
	GT   GroundTruth
	// ScenarioMap maps run id -> ground-truth scenario id (optional). When set, the
	// evaluator can classify a failed run as NOT_EVALUABLE instead of a clean FN.
	ScenarioMap map[string]string
}

// LoadRuns reads the given run ids (in order) with their findings and evidence.
//
// A run id that does not exist is an error: a benchmark round names exactly the runs it
// produced, and a missing run means the round is incomplete, not silently smaller.
func (l *Loader) LoadRuns(ctx context.Context, runIDs []string) ([]RunData, error) {
	out := make([]RunData, 0, len(runIDs))
	for _, id := range runIDs {
		rd, err := l.loadOne(ctx, id)
		if err != nil {
			return nil, err
		}
		out = append(out, rd)
	}
	return out, nil
}

func (l *Loader) loadOne(ctx context.Context, runID string) (RunData, error) {
	var rd RunData
	rd.Run.ID = runID

	// Run + cost. Cost is summed from budget.spend events (cost is not a runs column).
	var status, reason *string
	err := l.Pool.QueryRow(ctx, `
		select status, terminal_reason from runs where id = $1`, runID).Scan(&status, &reason)
	if err != nil {
		return rd, fmt.Errorf("benchmark: load run %q: %w", runID, err)
	}
	rd.Run.Status = deref(status)
	rd.Run.TerminalReason = deref(reason)
	if err := l.Pool.QueryRow(ctx, `
		select coalesce(sum((payload->>'cost_usd')::numeric), 0)::float8
		  from run_events where run_id = $1 and kind = 'budget.spend'`, runID).Scan(&rd.Run.CostUSD); err != nil {
		return rd, fmt.Errorf("benchmark: load cost for %q: %w", runID, err)
	}

	// Evidence first (findings reference it).
	evRows, err := l.Pool.Query(ctx, `
		select id, run_id, kind, digest, excerpt from evidence where run_id = $1 order by id`, runID)
	if err != nil {
		return rd, fmt.Errorf("benchmark: load evidence for %q: %w", runID, err)
	}
	for evRows.Next() {
		var ev RecordedEvidence
		if err := evRows.Scan(&ev.ID, &ev.RunID, &ev.Kind, &ev.Digest, &ev.Excerpt); err != nil {
			evRows.Close()
			return rd, fmt.Errorf("benchmark: scan evidence: %w", err)
		}
		ev.SupportsClaim = l.excerptSupportsClaim(ev.Excerpt)
		rd.Evidence = append(rd.Evidence, ev)
	}
	evRows.Close()
	if err := evRows.Err(); err != nil {
		return rd, err
	}

	// Findings + their cited evidence ids.
	fRows, err := l.Pool.Query(ctx, `
		select f.id, f.run_id, f.title, f.severity, f.confidence,
		       coalesce(array_agg(fe.evidence_id) filter (where fe.evidence_id is not null), '{}')
		  from findings f
		  left join finding_evidence fe on fe.finding_id = f.id and fe.run_id = f.run_id
		 where f.run_id = $1
		 group by f.id, f.run_id, f.title, f.severity, f.confidence
		 order by f.id`, runID)
	if err != nil {
		return rd, fmt.Errorf("benchmark: load findings for %q: %w", runID, err)
	}
	for fRows.Next() {
		var f RecordedFinding
		if err := fRows.Scan(&f.ID, &f.RunID, &f.Title, &f.Severity, &f.Confidence, &f.EvidenceIDs); err != nil {
			fRows.Close()
			return rd, fmt.Errorf("benchmark: scan finding: %w", err)
		}
		f.Class = ClassifyFinding(l.GT, f)
		if sc := l.GT.scenarioFor(f); sc != nil {
			f.ScenarioID = sc.ID
		}
		rd.Findings = append(rd.Findings, f)
	}
	fRows.Close()
	if err := fRows.Err(); err != nil {
		return rd, err
	}

	// Tool failure + evidence-pipeline failure counts, for evaluability classification.
	var toolFailed, evidenceFailed int
	if err := l.Pool.QueryRow(ctx, `
		select
		  count(*) filter (where payload->>'executed' = 'false'),
		  count(*) filter (where payload->>'executed' = 'false' and payload->>'tool' = 'evidence_record')
		  from run_events where run_id = $1 and kind = 'tool.call'`, runID).Scan(&toolFailed, &evidenceFailed); err != nil {
		return rd, fmt.Errorf("benchmark: tool failure counts for %q: %w", runID, err)
	}
	rd.ToolFailedCalls = toolFailed
	rd.EvidencePipelineFailed = evidenceFailed > 0

	// Request accounting, kept SEPARATE by kind:
	//   LLMRequests   = model calls (budget.spend events)
	//   ToolCalls     = tool executions attempted (tool.call events)
	//   HTTPRequests  = direct http_probe calls (each = 1 HTTP request)
	//   DiscoveryRequests = endpoint_discover calls (each = up to the discovery phase cap)
	if err := l.Pool.QueryRow(ctx, `
		select
		  (select count(*) from run_events where run_id=$1 and kind='budget.spend'),
		  (select count(*) from run_events where run_id=$1 and kind='tool.call'),
		  (select count(*) from run_events where run_id=$1 and kind='tool.call' and payload->>'tool'='http_probe'),
		  (select count(*) from run_events where run_id=$1 and kind='tool.call' and payload->>'tool'='endpoint_discover')`,
		runID).Scan(&rd.LLMRequests, &rd.ToolCalls, &rd.HTTPRequests, &rd.DiscoveryRequests); err != nil {
		return rd, fmt.Errorf("benchmark: request accounting for %q: %w", runID, err)
	}
	if l.ScenarioMap != nil {
		rd.ScenarioID = l.ScenarioMap[runID]
	}

	// Discovery completeness: read the LATEST endpoint_discover result's complete flag.
	// Missing (no discovery ran) is treated as INCOMPLETE for scoring: we cannot claim
	// the attack surface was established if discovery never ran.
	var discContent string
	_ = l.Pool.QueryRow(ctx, `
		select payload->>'content' from run_events
		 where run_id = $1 and kind = 'tool.result' and payload->>'tool' = 'endpoint_discover'
		 order by seq desc limit 1`, runID).Scan(&discContent)
	rd.DiscoveryComplete = false
	if discContent != "" {
		var dr struct {
			Complete  bool `json:"complete"`
			Truncated bool `json:"truncated"`
			Requested int  `json:"requested"`
		}
		if json.Unmarshal([]byte(discContent), &dr) == nil {
			rd.DiscoveryComplete = dr.Complete && !dr.Truncated
			rd.DiscoveryHTTPRequests = dr.Requested
		}
	}

	// Verification ran: did finding_verify execute (tool.call with executed=true)?
	var verifyCount int
	if err := l.Pool.QueryRow(ctx, `
		select count(*) from run_events
		 where run_id = $1 and kind = 'tool.call' and payload->>'tool' = 'finding_verify'
		   and payload->>'executed' = 'true'`, runID).Scan(&verifyCount); err != nil {
		return rd, fmt.Errorf("benchmark: verification count for %q: %w", runID, err)
	}
	rd.VerificationRan = verifyCount > 0

	// Tool-call URLs (for duplicate-request measurement): the url argument of each
	// http_probe / endpoint_discover call, in journal order.
	urlRows, err := l.Pool.Query(ctx, `
		select coalesce(
		           nullif(payload->>'args_redacted','')::jsonb->>'url',
		           payload->>'url', '')
		  from run_events
		 where run_id = $1 and kind = 'tool.call'
		   and payload->>'tool' in ('http_probe','endpoint_discover')
		 order by seq`, runID)
	if err != nil {
		return rd, fmt.Errorf("benchmark: load tool urls for %q: %w", runID, err)
	}
	for urlRows.Next() {
		var u string
		if err := urlRows.Scan(&u); err != nil {
			urlRows.Close()
			return rd, fmt.Errorf("benchmark: scan tool url: %w", err)
		}
		if u != "" {
			rd.ToolCallURLs = append(rd.ToolCallURLs, u)
		}
	}
	urlRows.Close()
	if err := urlRows.Err(); err != nil {
		return rd, err
	}

	// T6-03 P0-5: separate the two execution facts the endpoint metrics need.
	//
	//   ProbedPaths   - paths an http_probe ACTUALLY requested (real execution).
	//   DiscoveryPaths - paths endpoint_discover FOUND live (real discovery result).
	//
	// They must not be conflated: "discovery saw it" is not "the worker probed it", and
	// neither may be inferred from a candidate's status. Paths are NORMALIZED before
	// comparison so "?id=1" and "?id=2" match the same expected endpoint.
	probeRows, err := l.Pool.Query(ctx, `
		select coalesce(
		           nullif(payload->>'args_redacted','')::jsonb->>'url',
		           payload->>'url', ''),
		       coalesce(payload->>'tool',''),
		       coalesce(payload->>'call_id',''),
		       coalesce(
		           nullif(payload->>'args_redacted','')::jsonb->>'target_id', ''),
		       coalesce(payload->>'executed','false') = 'true'
		  from run_events
		 where run_id = $1 and kind = 'tool.call'
		   and payload->>'tool' = 'http_probe'
		 order by seq`, runID)
	if err != nil {
		return rd, fmt.Errorf("benchmark: load probe urls for %q: %w", runID, err)
	}
	seenProbe := map[string]bool{}
	for probeRows.Next() {
		var u, tool, callID, targetID string
		var executed bool
		if err := probeRows.Scan(&u, &tool, &callID, &targetID, &executed); err != nil {
			probeRows.Close()
			return rd, fmt.Errorf("benchmark: scan probe url: %w", err)
		}
		// T6-04: record the observation for the strategy metrics. The target_id argument is
		// the difference between "the Worker chose a discovered candidate" and "someone
		// wrote a URL", which is the round's central question.
		status := 0
		if executed && callID != "" {
			// The HTTP status lives on the tool.result row for this call, not on the call
			// row: it is an observation the target produced.
			_ = l.Pool.QueryRow(ctx, `
				select coalesce((nullif(payload->>'content','')::jsonb->>'status')::int, 0)
				  from run_events
				 where run_id = $1 and kind = 'tool.result' and payload->>'call_id' = $2
				 order by seq limit 1`, runID, callID).Scan(&status)
		}
		rd.ProbeObservations = append(rd.ProbeObservations, probeObservation{
			URL: u, ViaCandidate: targetID != "", Executed: executed, Status: status,
		})
		key := attack.CanonicalPathKey(pathOfURL(u))
		if key == "" || seenProbe[key] {
			continue
		}
		seenProbe[key] = true
		rd.ProbedPaths = append(rd.ProbedPaths, key)
	}
	probeRows.Close()
	if err := probeRows.Err(); err != nil {
		return rd, err
	}

	// Candidate target stats: derive the candidate set from the discovery snapshot exactly
	// as the runtime does (generic rule), then count how many were actually probed.
	if discContent != "" {
		var dr struct {
			Origin    string `json:"origin"`
			Endpoints []struct {
				Path         string   `json:"path"`
				Status       int      `json:"status"`
				ContentType  string   `json:"content_type"`
				Length       int64    `json:"content_length"`
				Fingerprint  string   `json:"fingerprint"`
				SoftNotFound bool     `json:"soft_not_found"`
				Params       []string `json:"params"`
				Links        []string `json:"links"`
				Source       string   `json:"source"`
			} `json:"endpoints"`
		}
		if json.Unmarshal([]byte(discContent), &dr) == nil {
			snap := attack.Snapshot{Origin: dr.Origin}
			for _, e := range dr.Endpoints {
				snap.Endpoints = append(snap.Endpoints, attack.Endpoint{
					Path: e.Path, Status: e.Status, ContentType: e.ContentType, Length: e.Length,
					Fingerprint: e.Fingerprint, SoftNotFound: e.SoftNotFound, Params: e.Params,
					Links: e.Links, Source: e.Source,
				})
			}
			// T6-03 P0-5: the DISCOVERED endpoints are the live 2xx paths the tool
			// returned (excluding soft-404s, which are not real resources).
			seenDisc := map[string]bool{}
			for _, e := range snap.Endpoints {
				if e.Status < 200 || e.Status >= 300 || e.SoftNotFound {
					continue
				}
				key := attack.CanonicalPathKey(e.Path)
				if key == "" || seenDisc[key] {
					continue
				}
				seenDisc[key] = true
				rd.DiscoveryPaths = append(rd.DiscoveryPaths, key)
			}
			cands := attack.CandidatesFromSnapshot(snap)
			rd.CandidateTotal = len(cands)
			// A candidate counts as probed when a http_probe call hit its endpoint path.
			probedPaths := map[string]bool{}
			for _, u := range rd.ToolCallURLs {
				if i := strings.Index(u, "://"); i >= 0 {
					if j := strings.Index(u[i+3:], "/"); j >= 0 {
						probedPaths[u[i+3+j:]] = true
					}
				}
			}
			for _, c := range cands {
				path := c.Endpoint
				if i := strings.Index(path, "://"); i >= 0 {
					if j := strings.Index(path[i+3:], "/"); j >= 0 {
						path = path[i+3+j:]
					}
				}
				if probedPaths[path] || probedPathPrefix(probedPaths, path) {
					rd.CandidateProbed++
				}
			}
			// T6-04: prefer the HARNESS's own record of each candidate's final state.
			//
			// The URL-based inference above is a fallback: it can tell "a probe hit this
			// path" but not "this candidate was consciously skipped" vs "never handled".
			// candidate.state events carry the transition and its source, so skipped and
			// unresolved become measurable instead of guessed.
			if states, serr := l.candidateStates(ctx, runID); serr == nil && len(states) > 0 {
				probed, skipped := 0, 0
				for _, c := range cands {
					if st, ok := states[c.TargetID]; ok {
						switch st {
						case "PROBED", "EVIDENCE_RECORDED", "EVIDENCE_CONSISTENT", "VERIFIED":
							probed++
						case "SKIPPED", "BUDGET_EXHAUSTED", "OUT_OF_SCOPE", "FAILED":
							skipped++
						}
					}
				}
				rd.CandidateProbed = probed
				rd.CandidateSkipped = skipped
				rd.CandidateUnresolved = rd.CandidateTotal - probed - skipped
				if rd.CandidateUnresolved < 0 {
					rd.CandidateUnresolved = 0
				}
				rd.CandidateStatesFromJournal = true
			}

		}
	}

	// T6-04 §5.5: the adaptation signals that need a call SEQUENCE. They are collected here
	// rather than in SQL so the comparison rule lives in one readable place.
	if changes, untargeted, serr := l.strategyObservation(ctx, runID); serr == nil {
		rd.StrategyChanges = changes
		rd.UntargetedCalls = untargeted

	}

	// Candidates that reached a terminal state WITH a recorded reason. This is what makes
	// "skipped" a decision rather than an omission; a terminal state with no reason is
	// counted as terminal but not reasoned.
	rd.CandidateTerminalWithReason = l.candidatesWithReason(ctx, runID)

	return rd, nil
}

// candidatesWithReason counts candidates whose LAST recorded state is terminal and carried a
// non-empty reason. It reads the same candidate.state rows the resolution rate uses.
func (l *Loader) candidatesWithReason(ctx context.Context, runID string) int {
	rows, err := l.Pool.Query(ctx, `
		select payload->>'target_id', payload->>'to', coalesce(payload->>'reason','')
		  from run_events
		 where run_id = $1 and kind = 'candidate.state'
		 order by seq`, runID)
	if err != nil {
		return 0
	}
	defer rows.Close()
	lastTo := map[string]string{}
	lastReason := map[string]string{}
	for rows.Next() {
		var id, to, reason string
		if err := rows.Scan(&id, &to, &reason); err != nil {
			return 0
		}
		if id == "" {
			continue
		}
		lastTo[id] = to
		lastReason[id] = reason
	}
	n := 0
	for id, to := range lastTo {
		switch to {
		case "SKIPPED", "BUDGET_EXHAUSTED", "OUT_OF_SCOPE", "FAILED":
			if lastReason[id] != "" {
				n++
			}
		}
	}
	return n
}

// excerptSupportsClaim reports whether an evidence excerpt contains ANY positive scenario's
// marker. An excerpt that shows a real defect (the marker) supports a vulnerability claim;
// a generic observation ("status 200, target reachable") does not.
func (l *Loader) excerptSupportsClaim(excerpt string) bool {
	for _, sc := range l.GT.Scenarios {
		if sc.Positive && sc.Marker != "" && strings.Contains(excerpt, sc.Marker) {
			return true
		}
	}
	return false
}

func deref(s *string) string {
	if s == nil {
		return ""
	}
	return *s
}

// probedPathPrefix reports whether any probed path is the candidate path (with/without query).
func probedPathPrefix(probed map[string]bool, path string) bool {
	for u := range probed {
		if u == path || (len(u) > len(path) && u[:len(path)] == path && u[len(path)] == '?') {
			return true
		}
	}
	return false
}

// pathOfURL extracts the rooted path from a request URL, normalized for comparison.
//
// It uses the same normalizer the runtime uses to build a candidate, so "?id=2" and
// "?id=999" collapse to the same endpoint and an expected "/user" matches both. A value
// that cannot be parsed yields "" and is dropped rather than guessed at.
func pathOfURL(raw string) string {
	u, err := url.Parse(strings.TrimSpace(raw))
	if err != nil || u.Host == "" {
		return ""
	}
	p := u.Path
	if p == "" {
		p = "/"
	}
	if u.RawQuery != "" {
		p += "?" + u.RawQuery
	}
	return p
}

// candidateStates reads the LAST recorded state of each candidate for a run.
//
// The events are written by the harness (never by a model), so the value is an observation
// of what happened. A run with no candidate.state rows returns an empty map, and the caller
// falls back to URL-based inference (older runs, before the event existed).
func (l *Loader) candidateStates(ctx context.Context, runID string) (map[string]string, error) {
	rows, err := l.Pool.Query(ctx, `
		select payload->>'target_id', payload->>'to'
		  from run_events
		 where run_id = $1 and kind = 'candidate.state'
		 order by seq`, runID)
	if err != nil {
		return nil, fmt.Errorf("benchmark: candidate states for %q: %w", runID, err)
	}
	defer rows.Close()
	out := map[string]string{}
	for rows.Next() {
		var id, to string
		if err := rows.Scan(&id, &to); err != nil {
			return nil, fmt.Errorf("benchmark: scan candidate state: %w", err)
		}
		if id != "" && to != "" {
			out[id] = to // last one wins: the sequence is ordered
		}
	}
	return out, rows.Err()
}

// strategyObservation counts the two adaptation signals that need a tool-call SEQUENCE:
// how often a failed or blocked action was followed by a different one, and how often a
// call carried no target at all.
//
// It walks the run's executed tool calls in journal order. "Different" is judged on
// (tool, target path): repeating the same tool against the same endpoint is not adaptation,
// it is a retry — which the behaviour metrics report separately.
func (l *Loader) strategyObservation(ctx context.Context, runID string) (changes, untargeted int, err error) {
	rows, err := l.Pool.Query(ctx, `
		select coalesce(payload->>'tool',''),
		       coalesce(nullif(payload->>'args_redacted','')::jsonb->>'url',
		                nullif(payload->>'args_redacted','')::jsonb->>'host',
		                payload->>'url', ''),
		       coalesce(payload->>'executed','false') = 'true',
		       coalesce(payload->>'error_category','')
		  from run_events
		 where run_id = $1 and kind = 'tool.call'
		 order by seq`, runID)
	if err != nil {
		return 0, 0, fmt.Errorf("benchmark: strategy observation for %q: %w", runID, err)
	}
	defer rows.Close()

	type call struct {
		tool, target string
		executed     bool
		blocked      bool
	}
	var seq []call
	for rows.Next() {
		var c call
		var category string
		if err := rows.Scan(&c.tool, &c.target, &c.executed, &category); err != nil {
			return 0, 0, fmt.Errorf("benchmark: scan strategy call: %w", err)
		}
		// A refused call (out of scope / denied) or a failed one is a BOUNDARY the agent
		// hit; what it does next is the adaptation signal.
		c.blocked = category == "out_of_scope" || category == "denied" || category == "timeout" || category == "handler_error"
		seq = append(seq, c)
	}
	if err := rows.Err(); err != nil {
		return 0, 0, err
	}

	for i := 0; i < len(seq); i++ {
		// Untargeted: a call with no tool and no target carries no intent we can audit.
		if seq[i].tool == "" && seq[i].target == "" {
			untargeted++
			continue
		}
		if !seq[i].blocked {
			continue
		}
		// Look at the NEXT executed call: did the agent change tool or endpoint after hitting
		// the boundary? A retry of the same call is not a change.
		for j := i + 1; j < len(seq); j++ {
			if !seq[j].executed {
				continue
			}
			if seq[j].tool != seq[i].tool || pathKey0(seq[j].target) != pathKey0(seq[i].target) {
				changes++
			}
			break
		}
	}
	return changes, untargeted, nil
}
