package api

import (
	"encoding/json"
	"time"
)

// DTOs are the wire shapes. They are deliberately separate from store rows so a
// schema change does not silently change the API, and so internal fields never
// leak.

// Page is the pagination envelope.
type Page struct {
	// Limit is the page size actually applied.
	Limit int `json:"limit"`
	// Offset is the offset applied.
	Offset int `json:"offset"`
	// Total is the total count when known; -1 when not computed.
	Total int `json:"total"`
}

// ListResponse wraps a page of items.
type ListResponse[T any] struct {
	Items []T  `json:"items"`
	Page  Page `json:"page"`
}

// ProjectDTO is a project.
type ProjectDTO struct {
	ID        string    `json:"id"`
	Name      string    `json:"name"`
	ScopeNote string    `json:"scope_note,omitempty"`
	CreatedAt time.Time `json:"created_at"`
}

// RunDTO is a run summary.
type RunDTO struct {
	ID   string `json:"id"`
	Goal string `json:"goal"`
	// Target and Scope are the operator's target and the derived origin snapshot. Both
	// are empty for legacy runs created before V1.0.
	Target         string       `json:"target,omitempty"`
	Scope          *RunScopeDTO `json:"scope,omitempty"`
	Status         string       `json:"status"`
	ControlState   string       `json:"control_state"`
	TerminalReason string       `json:"terminal_reason,omitempty"`
	ProjectID      string       `json:"project_id,omitempty"`
	RoundCount     int          `json:"round_count"`
	ToolCallCount  int          `json:"tool_call_count"`
	CreatedAt      time.Time    `json:"created_at"`
	UpdatedAt      time.Time    `json:"updated_at"`
	ArchivedAt     *time.Time   `json:"archived_at,omitempty"`
}

// CreateRunRequest is the body of POST /runs.
type CreateRunRequest struct {
	Goal      string `json:"goal"`
	ProjectID string `json:"project_id,omitempty"`
	// Target is the operator's authorized target URL (V1.0). It is the sole
	// authorization input: the server derives the run's origin scope from it. Required
	// for a run that will touch the network.
	Target string `json:"target,omitempty"`
	// MaxBudgetUSD caps what this run may spend on the model, across every role and
	// worker. Omitted or 0 means unlimited.
	MaxBudgetUSD float64 `json:"max_budget_usd,omitempty"`
}

// IntentDTO is an intent.
type IntentDTO struct {
	ID        string    `json:"id"`
	RunID     string    `json:"run_id"`
	Key       string    `json:"key"`
	Goal      string    `json:"goal"`
	Status    string    `json:"status"`
	DependsOn []string  `json:"depends_on,omitempty"`
	CreatedAt time.Time `json:"created_at"`
}

// TaskDTO is a task.
type TaskDTO struct {
	ID          string    `json:"id"`
	IntentID    string    `json:"intent_id"`
	RunID       string    `json:"run_id"`
	Key         string    `json:"key"`
	Kind        string    `json:"kind"`
	Status      string    `json:"status"`
	Attempts    int       `json:"attempts"`
	MaxAttempts int       `json:"max_attempts"`
	LeaseOwner  string    `json:"lease_owner,omitempty"`
	LastError   string    `json:"last_error,omitempty"`
	CreatedAt   time.Time `json:"created_at"`
	UpdatedAt   time.Time `json:"updated_at"`
	// Budget is the planner's assignment for this task's worker and what it consumed.
	// Absent until the worker has run.
	Budget *WorkerBudgetDTO `json:"budget,omitempty"`
}

// WorkerBudgetDTO is one worker's allocation and consumption, for the cockpit.
type WorkerBudgetDTO struct {
	AllocatedRequests  int     `json:"allocated_requests"`
	UsedRequests       int     `json:"used_requests"`
	AllocatedCostUSD   float64 `json:"allocated_cost_usd"`
	UsedCostUSD        float64 `json:"used_cost_usd"`
	AllocatedToolCalls int     `json:"allocated_tool_calls"`
	UsedToolCalls      int     `json:"used_tool_calls"`
	AllocatedSeconds   float64 `json:"allocated_seconds"`
	ElapsedSeconds     float64 `json:"elapsed_seconds"`
	RemainingSeconds   float64 `json:"remaining_seconds"`
	// StoppedBy names the limit that ended the worker early, if any.
	StoppedBy string `json:"stopped_by,omitempty"`
}

// MessageDTO is one MainAgent conversation message.
type MessageDTO struct {
	ID        string    `json:"id"`
	RunID     string    `json:"run_id"`
	Role      string    `json:"role"`
	Content   string    `json:"content"`
	CreatedAt time.Time `json:"created_at"`
}

// SendMessageRequest is the body of POST /runs/{id}/messages.
type SendMessageRequest struct {
	Content string `json:"content"`
}

// EventDTO is one run event (journal row).
type EventDTO struct {
	ID        int64           `json:"id"`
	RunID     string          `json:"run_id"`
	Seq       int             `json:"seq"`
	Kind      string          `json:"kind"`
	Payload   json.RawMessage `json:"payload"`
	EventID   string          `json:"event_id,omitempty"`
	CreatedAt time.Time       `json:"created_at"`
}

// GraphNodeDTO is a graph node (asset or exploration).
type GraphNodeDTO struct {
	ID         string          `json:"id"`
	Graph      string          `json:"graph"` // "asset" | "exploration"
	Kind       string          `json:"kind"`
	Label      string          `json:"label"`
	ProjectID  string          `json:"project_id,omitempty"`
	RunID      string          `json:"run_id,omitempty"`
	Properties json.RawMessage `json:"properties,omitempty"`
	ObservedAt *time.Time      `json:"observed_at,omitempty"`
}

// GraphEdgeDTO is a graph edge.
type GraphEdgeDTO struct {
	ID       string `json:"id"`
	Graph    string `json:"graph"`
	SrcID    string `json:"src_id"`
	DstID    string `json:"dst_id"`
	Relation string `json:"relation"`
}

// GraphDTO is a graph view with nodes and edges.
type GraphDTO struct {
	Nodes []GraphNodeDTO `json:"nodes"`
	Edges []GraphEdgeDTO `json:"edges"`
}

// AnchorDTO is an anchor link.
type AnchorDTO struct {
	ID                string    `json:"id"`
	RunID             string    `json:"run_id"`
	ProjectID         string    `json:"project_id"`
	ExplorationNodeID string    `json:"exploration_node_id"`
	AssetID           string    `json:"asset_id"`
	Relation          string    `json:"relation"`
	CreatedAt         time.Time `json:"created_at"`
}

// FindingDTO is a finding.
type FindingDTO struct {
	ID         string    `json:"id"`
	RunID      string    `json:"run_id"`
	ProjectID  string    `json:"project_id,omitempty"`
	Title      string    `json:"title"`
	Detail     string    `json:"detail,omitempty"`
	Confidence string    `json:"confidence"`
	Severity   string    `json:"severity"`
	Basis      string    `json:"basis,omitempty"`
	CreatedAt  time.Time `json:"created_at"`
}

// EvidenceDTO is an evidence record's metadata (never the raw blob).
type EvidenceDTO struct {
	ID          string          `json:"id"`
	RunID       string          `json:"run_id"`
	ProjectID   string          `json:"project_id,omitempty"`
	Source      string          `json:"source"`
	Kind        string          `json:"kind"`
	Digest      string          `json:"digest"`
	SizeBytes   int64           `json:"size_bytes"`
	Excerpt     string          `json:"excerpt"`
	Metadata    json.RawMessage `json:"metadata,omitempty"`
	CollectedAt time.Time       `json:"collected_at"`
}

// ApprovalDTO is an approval's status.
type ApprovalDTO struct {
	ID         string     `json:"id"`
	RunID      string     `json:"run_id"`
	ToolID     string     `json:"tool_id"`
	ArgsDigest string     `json:"args_digest"`
	GrantedBy  string     `json:"granted_by"`
	ExpiresAt  time.Time  `json:"expires_at"`
	ConsumedAt *time.Time `json:"consumed_at,omitempty"`
	Revoked    bool       `json:"revoked"`
}

// RunScopeDTO is the derived, immutable origin a run authorizes.
type RunScopeDTO struct {
	Scheme string `json:"scheme"`
	Host   string `json:"host"`
	Port   int    `json:"port"`
}

// RunDetailDTO is a run with its task board summary.
type RunDetailDTO struct {
	Run       RunDTO       `json:"run"`
	Intents   []IntentDTO  `json:"intents"`
	Tasks     []TaskDTO    `json:"tasks"`
	Messages  []MessageDTO `json:"messages"`
	TaskStats TaskStats    `json:"task_stats"`
	// Budget is the run's spending ceiling and consumption. CeilingUSD == 0 means the
	// operator left the run unlimited.
	Budget RunBudgetDTO `json:"budget"`
	// Intent is the structured understanding the MainAgent confirmed, when the run has
	// reached that point. It is what the workspace shows as "what the agent understood".
	Intent *ConfirmedIntentDTO `json:"intent,omitempty"`
	// PlannerReviews are the periodic re-assessments, newest last.
	PlannerReviews []PlannerReviewDTO `json:"planner_reviews,omitempty"`
	// WorkerReports are the structured handoffs the planner reads.
	WorkerReports []WorkerReportDTO `json:"worker_reports,omitempty"`
	// Progress is how much of the plan has finished.
	Progress ProgressDTO `json:"progress"`
}

// ConfirmedIntentDTO is the structured intent the operator confirmed.
type ConfirmedIntentDTO struct {
	Goals           []string `json:"goals,omitempty"`
	Constraints     []string `json:"constraints,omitempty"`
	SuccessCriteria []string `json:"success_criteria,omitempty"`
	Targets         []string `json:"targets,omitempty"`
	RejectedTargets []string `json:"rejected_targets,omitempty"`
	Unknowns        []string `json:"unknowns,omitempty"`
}

// PlannerReviewDTO is one periodic check.
type PlannerReviewDTO struct {
	Round      int    `json:"round"`
	Action     string `json:"action"`
	Assessment string `json:"assessment"`
	Reason     string `json:"reason,omitempty"`
}

// WorkerReportDTO is one worker's structured handoff.
//
// It mirrors the journaled worker.report envelope field for field, so the workspace
// shows the report the planner actually read rather than a summary of it.
type WorkerReportDTO struct {
	TaskID           string   `json:"task_id"`
	Key              string   `json:"key"`
	Status           string   `json:"status"`
	Completed        []string `json:"completed,omitempty"`
	Observations     []string `json:"observations,omitempty"`
	EvidenceIDs      []string `json:"evidence_ids,omitempty"`
	FindingIDs       []string `json:"finding_ids,omitempty"`
	Unfinished       []string `json:"unfinished,omitempty"`
	StopReason       string   `json:"stop_reason,omitempty"`
	StoppedBy        string   `json:"stopped_by,omitempty"`
	FollowUpHint     string   `json:"follow_up_hint,omitempty"`
	ToolCalls        int      `json:"tool_calls"`
	Requests         int      `json:"requests"`
	CostUSD          float64  `json:"cost_usd"`
	ElapsedSeconds   float64  `json:"elapsed_seconds"`
	SuggestsFollowUp bool     `json:"suggests_follow_up"`
}

// ProgressDTO summarises how far the plan has got, for the workspace header.
type ProgressDTO struct {
	Total     int `json:"total"`
	Succeeded int `json:"succeeded"`
	Failed    int `json:"failed"`
	Pending   int `json:"pending"`
	// Percent is 0-100, computed from finished tasks over total.
	Percent int `json:"percent"`
}

// RunBudgetDTO is the run-level budget as the cockpit shows it.
type RunBudgetDTO struct {
	CeilingUSD   float64 `json:"ceiling_usd"`
	Unlimited    bool    `json:"unlimited"`
	SpentUSD     float64 `json:"spent_usd"`
	RemainingUSD float64 `json:"remaining_usd"`
}

// TaskStats is a small aggregate for the task board.
type TaskStats struct {
	Pending   int `json:"pending"`
	Running   int `json:"running"`
	Succeeded int `json:"succeeded"`
	Failed    int `json:"failed"`
	Other     int `json:"other"`
}

// OverviewDTO is the dashboard summary.
type OverviewDTO struct {
	Projects     int            `json:"projects"`
	ActiveRuns   int            `json:"active_runs"`
	TotalRuns    int            `json:"total_runs"`
	Findings     int            `json:"findings"`
	TasksByState map[string]int `json:"tasks_by_state"`
	RecentRuns   []RunDTO       `json:"recent_runs"`
}

// SessionDTO is returned by POST /session.
type SessionDTO struct {
	ExpiresAt time.Time `json:"expires_at"`
}

// TraceEventDTO is one event in an execution trace.
//
// It is the same journal row the SSE stream delivers, so a live step and a replayed step
// are the same object: the client must not have two shapes for one fact.
type TraceEventDTO struct {
	Seq     int             `json:"seq"`
	Kind    string          `json:"kind"`
	Payload json.RawMessage `json:"payload"`
	At      time.Time       `json:"at"`
}

// TraceLaneDTO is one agent's ordered slice of the trace.
//
// Lanes exist so the cockpit never has to infer attribution: the server groups by the
// agent/task_key the producer recorded, so a step cannot drift into another worker's lane
// because a client guessed wrong.
type TraceLaneDTO struct {
	// Key is the lane identity: "main", "planner", or "worker:<task_key>".
	Key string `json:"key"`
	// Agent is main | planner | worker.
	Agent string `json:"agent"`
	// TaskKey is the plan-local task for a worker lane; empty for main and planner.
	TaskKey string `json:"task_key,omitempty"`
	// Title is a human label the server can prove: the task key, or the agent's name.
	Title string `json:"title"`
	// Steps are the lane's step.agent rows, in order.
	Steps []TraceEventDTO `json:"steps"`
	// ToolCalls are the lane's tool.call rows, in order. A tool call is attributed to the
	// lane whose step preceded it when the producer did not label it directly; see
	// assignTools in handlers for the rule.
	ToolCalls []TraceEventDTO `json:"tool_calls"`
}

// TraceDTO is the whole execution trace of a run.
type TraceDTO struct {
	RunID string `json:"run_id"`
	// Lanes are the per-agent timelines, in the order the agents first appear.
	Lanes []TraceLaneDTO `json:"lanes"`
	// Events is the flat, ordered journal used for the global activity strip.
	Events []TraceEventDTO `json:"events"`
	// Truncated reports that the journal exceeded the page and older rows were dropped.
	Truncated bool `json:"truncated"`
}
