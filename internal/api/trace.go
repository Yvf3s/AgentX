package api

// Execution trace assembly.
//
// Everything here is derived from run_events. The handler never invents a step, and the
// client never has to guess which agent an event belongs to — that inference is exactly
// where a concurrent worker's events would end up in the wrong lane.
//
// ## Attribution rule
//
// Both event kinds carry their own labels, stamped by the code that dispatched the work:
//
//	step.agent  agent, and task_key for a worker
//	tool.call   agent, and task_key for a worker (ToolRequest.Agent/TaskKey)
//
// Lanes are therefore built from producer labels, never from position in the journal.
// This matters: an earlier version of this file attributed tool calls by "the most recent
// step wins", and an integration test with two interleaved workers showed it placing each
// call in the OTHER worker's lane. A trace that confidently misattributes a dangerous
// action is worse than one that admits it does not know.
//
// A tool call with no agent label is left out rather than guessed into a lane.

import (
	"context"
	"encoding/json"
	"time"
)

// tracePageMax bounds how many journal rows one trace request reads. The cockpit shows a
// recent window; the run's full history stays in the journal and in /events.
const tracePageMax = 2000

// callPayload is the subset of tool.call this file reads.
type callPayload struct {
	Agent   string `json:"agent"`
	TaskKey string `json:"task_key"`
}

// stepPayload is the subset of step.agent this file reads.
type stepPayload struct {
	Agent   string `json:"agent"`
	TaskKey string `json:"task_key"`
	Phase   string `json:"phase"`
}

// buildTrace assembles the trace for one run from its journal.
func (s *Server) buildTrace(ctx context.Context, runID string) TraceDTO {
	out := TraceDTO{RunID: runID, Lanes: []TraceLaneDTO{}, Events: []TraceEventDTO{}}

	rows, err := s.deps.Store.Pool().Query(ctx, `
		select seq, kind, payload, created_at
		  from run_events
		 where run_id = $1
		 order by seq
		 limit $2`, runID, tracePageMax+1)
	if err != nil {
		return out
	}
	defer rows.Close()

	laneIndex := map[string]int{} // lane key -> position in out.Lanes (append order = first-seen order)

	scanned := 0
	for rows.Next() {
		scanned++
		if scanned > tracePageMax {
			// The extra row is not published: its EXISTENCE is the only honest evidence that
			// something was cut. Publishing it would contradict the bound; ignoring it would
			// make "truncated" unprovable.
			out.Truncated = true
			break
		}
		var seq int
		var kind string
		var payload []byte
		var at = time.Time{}
		if err := rows.Scan(&seq, &kind, &payload, &at); err != nil {
			continue
		}
		ev := TraceEventDTO{Seq: seq, Kind: kind, Payload: json.RawMessage(payload), At: at}
		out.Events = append(out.Events, ev)

		switch kind {
		case "step.agent":
			var sp stepPayload
			if json.Unmarshal(payload, &sp) != nil || sp.Agent == "" {
				continue
			}
			key, title := laneKey(sp)
			if _, ok := laneIndex[key]; !ok {
				laneIndex[key] = len(out.Lanes)
				out.Lanes = append(out.Lanes, TraceLaneDTO{
					Key: key, Agent: sp.Agent, TaskKey: sp.TaskKey, Title: title,
					Steps: []TraceEventDTO{}, ToolCalls: []TraceEventDTO{},
				})
			}
			idx := laneIndex[key]
			if out.Lanes[idx].Steps == nil {
				out.Lanes[idx].Steps = []TraceEventDTO{}
			}
			out.Lanes[idx].Steps = append(out.Lanes[idx].Steps, ev)

		case "tool.call":
			// Exact attribution from the producer's own label. No position heuristics.
			var cp callPayload
			if json.Unmarshal(payload, &cp) != nil || cp.Agent == "" {
				continue
			}
			key, title := laneKey(stepPayload{Agent: cp.Agent, TaskKey: cp.TaskKey})
			idx, ok := laneIndex[key]
			if !ok {
				// A tool call for a lane whose steps have not been seen yet (a planner call
				// before its step, say): create the lane so the call is not lost.
				laneIndex[key] = len(out.Lanes)
				out.Lanes = append(out.Lanes, TraceLaneDTO{
					Key: key, Agent: cp.Agent, TaskKey: cp.TaskKey, Title: title,
					Steps: []TraceEventDTO{}, ToolCalls: []TraceEventDTO{},
				})
				idx = laneIndex[key]
			}
			if out.Lanes[idx].ToolCalls == nil {
				out.Lanes[idx].ToolCalls = []TraceEventDTO{}
			}
			out.Lanes[idx].ToolCalls = append(out.Lanes[idx].ToolCalls, ev)
		}
	}

	return out
}

// laneKey derives the lane identity and title from a step's own labels.
func laneKey(sp stepPayload) (key, title string) {
	switch sp.Agent {
	case "worker":
		k := sp.TaskKey
		if k == "" {
			k = "unassigned"
		}
		return "worker:" + k, k
	case "main":
		return "main", "MainAgent"
	case "planner":
		return "planner", "Planner"
	default:
		return sp.Agent, sp.Agent
	}
}
