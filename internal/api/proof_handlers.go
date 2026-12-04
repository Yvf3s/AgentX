package api

// Proof review: trace one VERIFIED goal back to the observation that proved it.
//
// THE GAP THIS CLOSES
// -------------------
// goals.status says VERIFIED and goals.verified_evidence holds a citation, but nothing
// joined the two into a reviewable path. An operator looking at a finished run could see
// "12 goals verified" and had no way to answer the question that actually matters: which
// observation proved this one, what did it say, and where was it observed?
//
// The rows were always there — goals.verified_evidence names an exploration node, the node
// carries the excerpt, and anchors link the node to assets. They were simply never joined,
// so "verified" was an assertion the operator had to take on faith.
//
// THE HONESTY RULE
// ----------------
// Finding a row is NOT the same as reviewing the evidence, so this endpoint reports the
// three facts SEPARATELY and classifies the trace:
//
//	traceable       node resolved, has an excerpt, and is anchored to assets
//	no_anchor       node resolved with an excerpt, but no asset link (pre-anchor runs)
//	no_excerpt      node resolved, but it carries no observation text
//	unresolved      the citation names a node that is not in this run
//	citation_missing the goal is VERIFIED but cites nothing
//
// A goal is never reported as reviewed. The endpoint says what the platform can prove
// about its own records; the operator still decides whether the evidence supports the
// conclusion.

import (
	"encoding/json"
	"net/http"
	"strings"
)

// ProofDTO is one goal traced back to its cited observation.
type ProofDTO struct {
	GoalSeq    int64  `json:"goal_seq"`
	GoalKey    string `json:"goal_key"`
	GoalStatus string `json:"status"`
	Required   bool   `json:"required"`
	// Citation is the raw value of goals.verified_evidence (a node seq, as text).
	Citation string `json:"citation,omitempty"`
	// Source resolves the citation. Nil when it names nothing in this run.
	Source *ProofSource `json:"source,omitempty"`
	// ProvesEdge is whether the graph carries the explicit (evidence -> goal, 'proves')
	// edge. It is the machine-checkable half of "why does this goal count as proven".
	ProvesEdge bool `json:"proves_edge"`
	// Assets are the assets the proving node is anchored to. Empty for pre-anchor runs.
	Assets []ProofAsset `json:"assets"`
	// Trace is the classification above.
	Trace string `json:"trace"`
	// Note explains a trace that is not `traceable`.
	Note string `json:"note,omitempty"`
}

// ProofSource is the exploration node a goal cites.
type ProofSource struct {
	Seq        int64  `json:"seq"`
	NodeID     string `json:"node_id"`
	Kind       string `json:"kind"`
	Label      string `json:"label"`
	Confidence string `json:"confidence,omitempty"`
	// Excerpt is the observation text the node recorded, truncated for display.
	Excerpt string `json:"excerpt,omitempty"`
	// ExcerptTruncated reports that Excerpt was cut, so the UI can say so.
	ExcerptTruncated bool   `json:"excerpt_truncated"`
	At               string `json:"at"`
}

// ProofAsset is one asset the proving observation was anchored to.
type ProofAsset struct {
	ID   string `json:"id"`
	Kind string `json:"kind"`
	Key  string `json:"key"`
}

// proofExcerptLimit bounds how much observation text one proof carries. A fact can hold
// 8000 characters of request/response; the review view needs enough to judge, not a dump.
const proofExcerptLimit = 2000

// handleGetProofs returns every goal of a run with its trace state.
func (s *Server) handleGetProofs(w http.ResponseWriter, r *http.Request) {
	runID := r.PathValue("id")
	if _, err := s.getRun(r.Context(), runID); err != nil {
		writeError(w, r, CodeNotFound, "run not found")
		return
	}
	ctx := r.Context()

	rows, err := s.deps.Store.Pool().Query(ctx, `
		select seq, id, goal_key, status, required, verified_evidence
		  from goals where run_id = $1 order by seq`, runID)
	if err != nil {
		writeError(w, r, CodeInternal, "cannot read goals")
		return
	}
	defer rows.Close()

	type goalRow struct {
		seq      int64
		id       string
		key      string
		status   string
		required bool
		citation string
	}
	var goals []goalRow
	for rows.Next() {
		var g goalRow
		if err := rows.Scan(&g.seq, &g.id, &g.key, &g.status, &g.required, &g.citation); err != nil {
			writeError(w, r, CodeInternal, "cannot read goals")
			return
		}
		goals = append(goals, g)
	}
	if err := rows.Err(); err != nil {
		writeError(w, r, CodeInternal, "cannot read goals")
		return
	}

	out := make([]ProofDTO, 0, len(goals))
	for _, g := range goals {
		dto := ProofDTO{
			GoalSeq: g.seq, GoalKey: g.key, GoalStatus: g.status,
			Required: g.required, Citation: strings.TrimSpace(g.citation),
			Assets: []ProofAsset{},
		}
		// Only a VERIFIED goal has a proof to review. An open goal is not a gap in the
		// audit trail, so it is reported as such rather than flagged.
		if g.status != "VERIFIED" {
			dto.Trace = "not_verified"
			out = append(out, dto)
			continue
		}
		if dto.Citation == "" {
			dto.Trace = "citation_missing"
			dto.Note = "目标标为已验证，但没有记录引用哪条证据"
			out = append(out, dto)
			continue
		}

		// Resolve the citation to the node it names, IN THIS RUN. A citation that points
		// at another run's node is not a proof of this run's goal.
		var src ProofSource
		var props json.RawMessage
		var at any
		qerr := s.deps.Store.Pool().QueryRow(ctx, `
			select seq, id, kind, coalesce(label,''), coalesce(properties->>'confidence',''),
			       coalesce(properties->>'evidence',''), properties, created_at
			  from exploration_nodes
			 where run_id = $1 and seq::text = $2`, runID, dto.Citation).
			Scan(&src.Seq, &src.NodeID, &src.Kind, &src.Label, &src.Confidence, &src.Excerpt, &props, &at)
		if qerr != nil {
			dto.Trace = "unresolved"
			dto.Note = "引用的节点在本运行中不存在（可能是历史数据或已被清理）"
			out = append(out, dto)
			continue
		}
		src.At = str(at)
		if len(src.Excerpt) > proofExcerptLimit {
			src.Excerpt = src.Excerpt[:proofExcerptLimit]
			src.ExcerptTruncated = true
		}
		dto.Source = &src

		// The explicit proves edge, if it was written.
		//
		// The edge's destination is the goal's exploration NODE, not the goals row id: the
		// edge table has a composite FK to exploration_nodes. The node is resolved through
		// ref_id (which holds the goal id) so this reader does not depend on how the writer
		// derives the node id.
		var goalNode string
		_ = s.deps.Store.Pool().QueryRow(ctx, `
			select id from exploration_nodes
			 where run_id = $1 and kind = 'goal' and ref_id = $2 limit 1`,
			runID, g.id).Scan(&goalNode)
		if goalNode != "" {
			var edgeCount int
			_ = s.deps.Store.Pool().QueryRow(ctx, `
				select count(*) from exploration_edges
				 where run_id = $1 and src_id = $2 and dst_id = $3 and relation = 'proves'`,
				runID, src.NodeID, goalNode).Scan(&edgeCount)
			dto.ProvesEdge = edgeCount > 0
		}

		// Assets the proving observation was anchored to.
		arows, aerr := s.deps.Store.Pool().Query(ctx, `
			select coalesce(a2.id,''), coalesce(a2.kind,''), coalesce(a2.key,'')
			  from anchors a
			  join asset_nodes a2 on a2.id = a.asset_id and a2.project_id = a.project_id
			 where a.run_id = $1 and a.exploration_node_id = $2
			 order by a2.key limit 20`, runID, src.NodeID)
		if aerr == nil {
			for arows.Next() {
				var pa ProofAsset
				if arows.Scan(&pa.ID, &pa.Kind, &pa.Key) == nil && pa.ID != "" {
					dto.Assets = append(dto.Assets, pa)
				}
			}
			arows.Close()
		}

		switch {
		case strings.TrimSpace(src.Excerpt) == "":
			dto.Trace = "no_excerpt"
			dto.Note = "引用节点存在，但没有记录观测内容"
		case len(dto.Assets) == 0:
			dto.Trace = "no_anchor"
			dto.Note = "证据存在，但该观测没有关联到任何资产（早于锚点功能的运行）"
		default:
			dto.Trace = "traceable"
		}
		out = append(out, dto)
	}

	// Summary counts, so the UI can headline the gap without recomputing it.
	summary := map[string]int{}
	for _, p := range out {
		summary[p.Trace]++
	}
	writeJSON(w, r, http.StatusOK, map[string]any{"items": out, "summary": summary})
}
