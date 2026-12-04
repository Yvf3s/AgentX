// Package engine owns Run lifecycle and the append-only run journal.
//
// Phase 1 scope: persist a Run, record every observable step, and transition to
// a terminal status. The transactional outbox, consumer cursors, intent
// scheduling and the graph live in Phase 2; this package deliberately does not
// pretend to provide them.
//
// Invariants:
//   - Status transitions are validated in Go and also constrained by the
//     database CHECK constraints; an invalid transition is an error, not a
//     silent correction.
//   - Every journal row is written inside a transaction with the state change it
//     describes, so a crash cannot leave a state change without its record.
package engine

import (
	"context"
	"crypto/rand"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"time"

	"github.com/jackc/pgx/v5"

	"github.com/Yvf3s/agentx/internal/store"
)

// Status is the Run lifecycle state as defined in PROJECT_SPEC §3.2.
type Status string

const (
	StatusCreated   Status = "CREATED"
	StatusRunning   Status = "RUNNING"
	StatusCompleted Status = "COMPLETED"
	StatusPartial   Status = "PARTIAL"
	StatusFailed    Status = "FAILED"
	StatusCancelled Status = "CANCELLED"
	// StatusPaused is a NON-TERMINAL state: the run stopped on a budget or context limit it
	// could not resolve, but the work is intact and can resume (T6-04 P0-5). It is deliberately
	// not Terminal(), so a paused run may transition back to RUNNING.
	StatusPaused Status = "PAUSED"
)

// Valid reports whether the status is known.
func (s Status) Valid() bool {
	switch s {
	case StatusCreated, StatusRunning, StatusCompleted, StatusPartial, StatusFailed, StatusCancelled, StatusPaused:
		return true
	default:
		return false
	}
}

// Terminal reports whether no further transition is allowed.
func (s Status) Terminal() bool {
	switch s {
	case StatusCompleted, StatusPartial, StatusFailed, StatusCancelled:
		return true
	default:
		return false
	}
}

// transitions is the complete allowed-transition matrix, enforced in Go by CanTransition.
// Anything not listed is rejected. (There is no database-level guard; the status column is
// a plain text CHECK on the vocabulary, not on the ordering.)
var transitions = map[Status][]Status{
	StatusCreated: {StatusRunning, StatusFailed, StatusCancelled, StatusPaused},
	StatusRunning: {StatusRunning, StatusCompleted, StatusPartial, StatusFailed, StatusCancelled, StatusPaused},
	// A paused run resumes into RUNNING, or is abandoned (FAILED/CANCELLED).
	StatusPaused:    {StatusRunning, StatusFailed, StatusCancelled},
	StatusCompleted: {},
	StatusPartial:   {},
	StatusFailed:    {},
	StatusCancelled: {},
}

// CanTransition reports whether from -> to is permitted.
func CanTransition(from, to Status) bool {
	for _, candidate := range transitions[from] {
		if candidate == to {
			return true
		}
	}
	return false
}

// Errors returned by the engine.
var (
	// ErrInvalidTransition reports an illegal state change.
	ErrInvalidTransition = errors.New("engine: invalid status transition")
	// ErrRunNotFound reports a missing run.
	ErrRunNotFound = errors.New("engine: run not found")
	// ErrInvalidRun reports an unsupported run value.
	ErrInvalidRun = errors.New("engine: invalid run")
)

// EventSchemaVersion is the version of the event envelope. It is written into
// every envelope; a consumer that does not understand the version must refuse
// the event rather than guess.
const EventSchemaVersion = 1

// EventKind enumerates journal entry kinds. Keeping the set closed makes the
// journal queryable without string matching in OLAP tools.
type EventKind string

const (
	KindRunCreated EventKind = "run.created"
	KindRunStarted EventKind = "run.started"
	KindModelTurn  EventKind = "model.turn"
	// KindModelReasoning records what the model THOUGHT in one round, before that round's
	// tools ran.
	//
	// A separate kind from model.turn on purpose: model.turn is a COUNTER row (one per round,
	// used for the round budget), and folding an 8 KiB reasoning blob into it would make the
	// accounting row carry display data. Two concerns, two kinds.
	//
	// The text is untrusted model output, stored for an operator to read. It is never sent
	// back to the provider and never consulted for authorization.
	KindModelReasoning EventKind = "model.reasoning"
	KindToolCall       EventKind = "tool.call"
	// KindToolResult records the bounded observation of a SUCCESSFUL tool call.
	//
	// It is a separate row from tool.call because tool.call is the audit of the
	// attempt (refused or not, with a digest only) and this is the citation record
	// for evidence. Keeping them apart means a refusal can never carry an
	// observation, and evidence can cite an output without parsing the audit trail.
	KindToolResult EventKind = "tool.result"
	// KindBudgetSpend records one charged model call's cost, so the run's spend is
	// durable and the cockpit can show it after a restart.
	KindBudgetSpend EventKind = "budget.spend"
	// KindIntentConfirmed records the structured intent the MainAgent confirmed with the
	// operator: goals, constraints, criteria, targets, and the targets it rejected as
	// outside scope. It is the audit trail for "parsing produced constraints, not
	// authority".
	KindIntentConfirmed EventKind = "intent.confirmed"
	// KindPlannerDecision records one periodic re-assessment: the action the planner
	// chose and why, so the cockpit can show the plan changing over time.
	KindPlannerDecision EventKind = "planner.decision"
	// KindWorkerReport records a worker's structured handoff to the planner.
	KindWorkerReport EventKind = "worker.report"
	// KindWorkerBudget records the planner's resource assignment for one worker and
	// what that worker consumed.
	KindWorkerBudget EventKind = "worker.budget"
	// KindCandidateState records one candidate lifecycle transition observed by the
	// harness (T6-04).
	//
	// Why it exists as an EVENT and not only as in-memory ledger state: the evaluator must
	// be able to recompute candidate metrics from the database, with the same authority the
	// rest of the audit trail has. Without this record, "candidates skipped / unresolved"
	// could only be inferred from tool-call URLs, which cannot tell a skipped candidate from
	// one that was never handled.
	//
	// The producer is the harness only: it is written from a real tool execution or a real
	// authorization decision, never from a model's statement. `source` names which.
	KindCandidateState EventKind = "candidate.state"
	// KindOperatorMessage records an operator message in the journal, distinct from
	// a model turn.
	KindOperatorMessage EventKind = "operator.message"
	// KindStepAgent records one agent step in a form the cockpit can render as a
	// timeline item: which agent, what it was trying to do, what it decided, and what
	// it intends next.
	//
	// Why a separate kind instead of overloading model.turn: model.turn answers "a model
	// was called" (role + round, no text). The trace needs the work's INTENT, which is
	// derived from platform data — the task the planner assigned, the tool calls the loop
	// requested, the worker's own closing summary. Recording it as its own event keeps
	// "a call happened" and "this is what the agent was doing" separable, and means a
	// reader never has to infer one from the other.
	//
	// It carries a SUMMARY, never raw chain-of-thought: the fields are bounded strings
	// the platform already holds (assigned objective, requested tool names, the worker's
	// final message). Model-private reasoning is not journalled and is not recoverable
	// from this event.
	KindStepAgent   EventKind = "step.agent"
	KindRunFinished EventKind = "run.finished"
)

// Run is a persisted run.
type Run struct {
	ID             string
	Goal           string
	Status         Status
	TerminalReason string
	RoundCount     int
	ToolCallCount  int
	CreatedAt      time.Time
	UpdatedAt      time.Time
	// Target is the operator-supplied target URL (V1.0). Empty for legacy runs.
	Target string
	// ScopeJSON is the derived immutable origin snapshot, e.g.
	// {"scheme":"http","host":"h","port":18542}. Empty when Target is empty.
	ScopeJSON string
}

// EventIdentity is the stable envelope identity of an event.
//
// Frozen in Phase 1 (ADR-0005 §5): event_id, schema_version, run_id, entity_id,
// kind, sequence, correlation_id, causation_id, timestamp, payload. The Phase 1
// journal does not yet persist correlation/causation; the type exists so the
// outbox in Phase 2 can populate them without changing consumers.
type EventIdentity struct {
	// EventID deduplicates delivery.
	EventID string
	// SchemaVersion is EventSchemaVersion at write time.
	SchemaVersion int
	// RunID groups events of one run.
	RunID string
	// EntityID is the business entity the event is about.
	EntityID string
	// Kind is the event kind.
	Kind EventKind
	// Sequence orders events within a stream; out-of-order or duplicate
	// sequences are stale and must be ignored.
	Sequence int
	// CorrelationID groups a causal chain.
	CorrelationID string
	// CausationID points at the event that caused this one.
	CausationID string
	// Timestamp is the wall-clock time of the state change.
	Timestamp time.Time
	// Payload is the event body.
	Payload json.RawMessage
}

// Validate checks the envelope invariants a consumer may rely on.
func (e EventIdentity) Validate() error {
	switch {
	case e.EventID == "":
		return fmt.Errorf("%w: EventID required", ErrInvalidRun)
	case e.SchemaVersion != EventSchemaVersion:
		return fmt.Errorf("%w: unsupported schema version %d", ErrInvalidRun, e.SchemaVersion)
	case e.RunID == "":
		return fmt.Errorf("%w: RunID required", ErrInvalidRun)
	case e.Kind == "":
		return fmt.Errorf("%w: Kind required", ErrInvalidRun)
	case e.Sequence < 0:
		return fmt.Errorf("%w: Sequence must be >= 0", ErrInvalidRun)
	}
	if len(e.Payload) > 0 && !json.Valid(e.Payload) {
		return fmt.Errorf("%w: Payload is not valid JSON", ErrInvalidRun)
	}
	return nil
}

// Event is one journal row.
type Event struct {
	ID        int64
	RunID     string
	Seq       int
	Kind      EventKind
	Payload   json.RawMessage
	CreatedAt time.Time
}

// EventSink receives one state change inside the caller's transaction. It is how
// engine writes run_events AND outbox atomically (ADR-0006 §6.2) without importing
// the outbox package (dependency direction: engine -> store only).
type EventSink interface {
	// Record appends the run_events row and the delivery row for one event.
	Record(ctx context.Context, tx store.Tx, ev Record) error
}

// Record is one recorded state change handed to an EventSink.
type Record struct {
	RunID    string
	EventID  string
	Kind     EventKind
	Payload  json.RawMessage
	IntentID string
	TaskID   string
}

// Repository persists runs and journal entries.
type Repository struct {
	store *store.Store
	now   func() time.Time
	sink  EventSink
}

// WithSink attaches the atomic journal sink. With a sink, every state change
// writes its run_events row and its outbox row in the same transaction.
func (r *Repository) WithSink(sink EventSink) *Repository {
	r.sink = sink
	return r
}

// NewRepository builds a repository bound to a store.
func NewRepository(s *store.Store) *Repository {
	return &Repository{store: s, now: time.Now}
}

// CreateWithProject inserts a run bound to a project (empty project = none), in
// CREATED state, with its creation event, in one transaction.
func (r *Repository) CreateWithProject(ctx context.Context, id, goal, projectID string, payload json.RawMessage) (Run, error) {
	if r == nil || r.store == nil {
		return Run{}, store.ErrNoDatabase
	}
	if id == "" || goal == "" {
		return Run{}, fmt.Errorf("%w: empty id or goal", ErrInvalidRun)
	}
	if len(payload) == 0 {
		payload = json.RawMessage(`{}`)
	}

	var out Run
	err := r.store.InTx(ctx, func(ctx context.Context, tx store.Tx) error {
		var run Run
		err := tx.QueryRow(ctx, `
			insert into runs (id, goal, status, project_id)
			values ($1, $2, $3, nullif($4, ''))
			returning id, goal, status, coalesce(terminal_reason, ''), round_count, tool_call_count, created_at, updated_at`,
			id, goal, string(StatusCreated), projectID,
		).Scan(&run.ID, &run.Goal, (*stringStatus)(&run.Status), &run.TerminalReason,
			&run.RoundCount, &run.ToolCallCount, &run.CreatedAt, &run.UpdatedAt)
		if err != nil {
			return mapPGError(err)
		}
		if err := r.recordInTx(ctx, tx, id, KindRunCreated, payload); err != nil {
			return err
		}
		out = run
		return nil
	})
	return out, err
}

// Create inserts a new run in CREATED state together with its creation event.
// The id must be supplied by the caller so ids remain deterministic in tests.
// CreateWithTarget creates a run bound to an operator Target and its derived scope.
//
// It is the V1.0 creation path: the target and the origin snapshot are written in the
// SAME transaction as the run, so a run can never exist without the scope the Guard will
// enforce, and the scope can never be set later by another path. The scope is immutable
// after this insert: no UPDATE path exists.
func (r *Repository) CreateWithTarget(ctx context.Context, id, goal, projectID, target string, scopeJSON json.RawMessage, payload json.RawMessage) (Run, error) {
	if r == nil || r.store == nil {
		return Run{}, store.ErrNoDatabase
	}
	if id == "" || goal == "" {
		return Run{}, fmt.Errorf("%w: empty id or goal", ErrInvalidRun)
	}
	if target == "" {
		return Run{}, fmt.Errorf("%w: target is required", ErrInvalidRun)
	}
	if len(scopeJSON) == 0 {
		scopeJSON = json.RawMessage(`{}`)
	}
	if len(payload) == 0 {
		payload = json.RawMessage(`{}`)
	}

	var out Run
	err := r.store.InTx(ctx, func(ctx context.Context, tx store.Tx) error {
		var run Run
		err := tx.QueryRow(ctx, `
			insert into runs (id, goal, status, project_id, target, scope)
			values ($1, $2, $3, nullif($4, ''), $5, $6)
			returning id, goal, status, coalesce(terminal_reason, ''), round_count, tool_call_count, created_at, updated_at`,
			id, goal, string(StatusCreated), projectID, target, []byte(scopeJSON),
		).Scan(&run.ID, &run.Goal, (*stringStatus)(&run.Status), &run.TerminalReason,
			&run.RoundCount, &run.ToolCallCount, &run.CreatedAt, &run.UpdatedAt)
		if err != nil {
			return mapPGError(err)
		}
		run.Target = target
		run.ScopeJSON = string(scopeJSON)
		if err := r.recordInTx(ctx, tx, id, KindRunCreated, payload); err != nil {
			return err
		}
		out = run
		return nil
	})
	return out, err
}

func (r *Repository) Create(ctx context.Context, id, goal string, payload json.RawMessage) (Run, error) {
	if r == nil || r.store == nil {
		return Run{}, store.ErrNoDatabase
	}
	if id == "" {
		return Run{}, fmt.Errorf("%w: empty id", ErrInvalidRun)
	}
	if goal == "" {
		return Run{}, fmt.Errorf("%w: empty goal", ErrInvalidRun)
	}
	if len(payload) > 0 && !json.Valid(payload) {
		return Run{}, fmt.Errorf("%w: payload is not valid JSON", ErrInvalidRun)
	}
	if len(payload) == 0 {
		payload = json.RawMessage(`{}`)
	}

	var out Run
	err := r.store.InTx(ctx, func(ctx context.Context, tx store.Tx) error {
		var run Run
		err := tx.QueryRow(ctx, `
			insert into runs (id, goal, status)
			values ($1, $2, $3)
			returning id, goal, status, coalesce(terminal_reason, ''), round_count, tool_call_count, created_at, updated_at`,
			id, goal, string(StatusCreated),
		).Scan(&run.ID, &run.Goal, (*stringStatus)(&run.Status), &run.TerminalReason,
			&run.RoundCount, &run.ToolCallCount, &run.CreatedAt, &run.UpdatedAt)
		if err != nil {
			return mapPGError(err)
		}
		if err := r.recordInTx(ctx, tx, id, KindRunCreated, payload); err != nil {
			return err
		}
		out = run
		return nil
	})
	return out, err
}

// Transition performs a validated status change and appends a journal entry in
// the same transaction. Going from CREATED to RUNNING records KindRunStarted;
// entering a terminal state records KindRunFinished.
func (r *Repository) Transition(ctx context.Context, id string, to Status, reason string, payload json.RawMessage) (Run, error) {
	if r == nil || r.store == nil {
		return Run{}, store.ErrNoDatabase
	}
	if !to.Valid() {
		return Run{}, fmt.Errorf("%w: unknown status %q", ErrInvalidTransition, to)
	}
	if len(payload) > 0 && !json.Valid(payload) {
		return Run{}, fmt.Errorf("%w: payload is not valid JSON", ErrInvalidRun)
	}
	if len(payload) == 0 {
		payload = json.RawMessage(`{}`)
	}

	var out Run
	err := r.store.InTx(ctx, func(ctx context.Context, tx store.Tx) error {
		var current Status
		var terminalReason string
		err := tx.QueryRow(ctx, `select status, coalesce(terminal_reason, '') from runs where id = $1 for update`, id).
			Scan((*stringStatus)(&current), &terminalReason)
		if errors.Is(err, pgx.ErrNoRows) {
			return fmt.Errorf("%w: %s", ErrRunNotFound, id)
		}
		if err != nil {
			return mapPGError(err)
		}

		if !CanTransition(current, to) {
			return fmt.Errorf("%w: %s -> %s", ErrInvalidTransition, current, to)
		}

		// terminal_reason is only meaningful for a TERMINAL status. A non-terminal
		// status (PAUSED) must store NULL: the DB CHECK runs_terminal_reason_requires_status
		// forbids a terminal_reason on a non-terminal status (T7-04: a context/budget
		// PAUSE failed to persist and the run stuck in RUNNING because this wrote the
		// pause reason onto a PAUSED row).
		terminalReasonArg := ""
		if to.Terminal() {
			terminalReasonArg = reason
		}
		var run Run
		err = tx.QueryRow(ctx, `
			update runs
			   set status = $2,
			       terminal_reason = case when $3 = '' then null else $3 end,
			       updated_at = now()
			 where id = $1
			returning id, goal, status, coalesce(terminal_reason, ''), round_count, tool_call_count, created_at, updated_at`,
			id, string(to), terminalReasonArg,
		).Scan(&run.ID, &run.Goal, (*stringStatus)(&run.Status), &run.TerminalReason,
			&run.RoundCount, &run.ToolCallCount, &run.CreatedAt, &run.UpdatedAt)
		if err != nil {
			return mapPGError(err)
		}

		kind := KindRunStarted
		if to.Terminal() {
			kind = KindRunFinished
		}
		// Always merge the resulting status into the event payload.
		//
		// Callers pass nil for the ordinary transitions, so run.started was journalled as
		// {} and a reader of the timeline had no status to show; run.finished relied on
		// whatever the caller happened to include, which differed between the CLI and the
		// cockpit. The status is the one fact every lifecycle event must carry, and the
		// engine is the only place that knows it for certain.
		merged := mergeStatus(payload, string(to))
		if err := r.recordInTx(ctx, tx, id, kind, merged); err != nil {
			return err
		}
		out = run
		return nil
	})
	return out, err
}

// AppendEvent adds a journal entry and, for model/tool events, folds the
// counter update into the same transaction.
func (r *Repository) AppendEvent(ctx context.Context, id string, kind EventKind, payload json.RawMessage, counters Counters) (int, error) {
	if r == nil || r.store == nil {
		return 0, store.ErrNoDatabase
	}
	if len(payload) > 0 && !json.Valid(payload) {
		return 0, fmt.Errorf("%w: payload is not valid JSON", ErrInvalidRun)
	}
	if len(payload) == 0 {
		payload = json.RawMessage(`{}`)
	}

	var seq int
	err := r.store.InTx(ctx, func(ctx context.Context, tx store.Tx) error {
		// Serialise journal writers per run. Without this row lock two
		// concurrent appends compute the same max(seq)+1 and one of them
		// violates UNIQUE (run_id, seq). The lock also orders counter updates.
		var lockedID string
		err := tx.QueryRow(ctx, `select id from runs where id = $1 for update`, id).Scan(&lockedID)
		if errors.Is(err, pgx.ErrNoRows) {
			return fmt.Errorf("%w: %s", ErrRunNotFound, id)
		}
		if err != nil {
			return mapPGError(err)
		}

		if counters.Rounds > 0 || counters.ToolCalls > 0 {
			if _, err := tx.Exec(ctx, `
				update runs
				   set round_count = round_count + $2,
				       tool_call_count = tool_call_count + $3,
				       updated_at = now()
				 where id = $1`, id, counters.Rounds, counters.ToolCalls); err != nil {
				return mapPGError(err)
			}
		}

		var written int
		if r.sink != nil {
			var sinkErr error
			written, sinkErr = r.recordViaSink(ctx, tx, id, kind, payload)
			if sinkErr != nil {
				return sinkErr
			}
		} else {
			written, err = r.recordDirect(ctx, tx, id, kind, payload)
			if err != nil {
				return err
			}
		}
		seq = written
		return nil
	})
	return seq, err
}

// Counters describes how a journal entry advances run counters.
type Counters struct {
	Rounds    int
	ToolCalls int
}

// Get loads one run.
func (r *Repository) Get(ctx context.Context, id string) (Run, error) {
	if r == nil || r.store == nil {
		return Run{}, store.ErrNoDatabase
	}
	var run Run
	err := r.store.Pool().QueryRow(ctx, `
		select id, goal, status, coalesce(terminal_reason, ''), round_count, tool_call_count, created_at, updated_at
		  from runs where id = $1`, id,
	).Scan(&run.ID, &run.Goal, (*stringStatus)(&run.Status), &run.TerminalReason,
		&run.RoundCount, &run.ToolCallCount, &run.CreatedAt, &run.UpdatedAt)
	if errors.Is(err, pgx.ErrNoRows) {
		return Run{}, fmt.Errorf("%w: %s", ErrRunNotFound, id)
	}
	if err != nil {
		return Run{}, mapPGError(err)
	}
	return run, nil
}

// Events returns the journal for a run in sequence order.
func (r *Repository) Events(ctx context.Context, id string) ([]Event, error) {
	if r == nil || r.store == nil {
		return nil, store.ErrNoDatabase
	}
	rows, err := r.store.Pool().Query(ctx, `
		select id, run_id, seq, kind, payload, created_at
		  from run_events where run_id = $1 order by seq`, id)
	if err != nil {
		return nil, mapPGError(err)
	}
	defer rows.Close()

	var out []Event
	for rows.Next() {
		var e Event
		var kind string
		if err := rows.Scan(&e.ID, &e.RunID, &e.Seq, &kind, &e.Payload, &e.CreatedAt); err != nil {
			return nil, fmt.Errorf("engine: scan event: %w", err)
		}
		e.Kind = EventKind(kind)
		out = append(out, e)
	}
	return out, rows.Err()
}

// recordInTx writes one journal event through the sink when configured, or
// directly to run_events when not. The run row is locked either way so the
// per-run sequence stays gapless under concurrent writers.
func (r *Repository) recordInTx(ctx context.Context, tx store.Tx, runID string, kind EventKind, payload json.RawMessage) error {
	_, err := r.record(ctx, tx, runID, kind, payload)
	return err
}

// record writes one journal event and returns the sequence it received.
func (r *Repository) record(ctx context.Context, tx store.Tx, runID string, kind EventKind, payload json.RawMessage) (int, error) {
	if len(payload) == 0 {
		payload = json.RawMessage(`{}`)
	}
	if r.sink != nil {
		return r.recordViaSink(ctx, tx, runID, kind, payload)
	}
	return r.recordDirect(ctx, tx, runID, kind, payload)
}

// recordViaSink delegates to the atomic sink, which also writes the outbox row.
func (r *Repository) recordViaSink(ctx context.Context, tx store.Tx, runID string, kind EventKind, payload json.RawMessage) (int, error) {
	eventID, err := newEventID()
	if err != nil {
		return 0, fmt.Errorf("engine: event id: %w", err)
	}
	if recErr := r.sink.Record(ctx, tx, Record{
		RunID: runID, EventID: eventID, Kind: kind, Payload: payload,
	}); recErr != nil {
		return 0, recErr
	}
	var seq int
	if scanErr := tx.QueryRow(ctx,
		`select seq from run_events where run_id = $1 and event_id = $2`, runID, eventID).Scan(&seq); scanErr != nil {
		return 0, fmt.Errorf("engine: read journaled sequence: %w", scanErr)
	}
	return seq, nil
}

// recordDirect writes run_events only (no outbox), used when no sink is wired.
// It still mints an event_id: the schema requires one for every new event, and a
// journal row without an identity cannot be deduplicated.
func (r *Repository) recordDirect(ctx context.Context, tx store.Tx, runID string, kind EventKind, payload json.RawMessage) (int, error) {
	var locked string
	if err := tx.QueryRow(ctx, `select id from runs where id = $1 for update`, runID).Scan(&locked); err != nil {
		return 0, fmt.Errorf("engine: lock run: %w", err)
	}
	var seq int
	if err := tx.QueryRow(ctx,
		`select coalesce(max(seq), 0) + 1 from run_events where run_id = $1`, runID).Scan(&seq); err != nil {
		return 0, fmt.Errorf("engine: next sequence: %w", err)
	}
	eventID, err := newEventID()
	if err != nil {
		return 0, fmt.Errorf("engine: event id: %w", err)
	}
	if _, err := tx.Exec(ctx, `
		insert into run_events (run_id, seq, kind, payload, event_id)
		values ($1, $2, $3, $4, $5)`, runID, seq, string(kind), []byte(payload), eventID); err != nil {
		return 0, fmt.Errorf("engine: append event: %w", err)
	}
	return seq, nil
}

func randRead(b []byte) (int, error) { return rand.Read(b) }

func hexEncode(b []byte) string { return hex.EncodeToString(b) }

// newEventID generates an event identity. A failure must abort the transaction:
// an event without identity cannot be deduplicated by consumers.
func newEventID() (string, error) {
	buf := make([]byte, 16)
	if _, err := randRead(buf); err != nil {
		return "", err
	}
	return "evt_" + hexEncode(buf), nil
}

// stringStatus adapts Status to database/sql scanning without a custom type
// leaking into the schema layer.
type stringStatus Status

// Scan implements sql.Scanner.
func (s *stringStatus) Scan(value any) error {
	raw, ok := value.(string)
	if !ok {
		if b, okBytes := value.([]byte); okBytes {
			raw = string(b)
		} else {
			return fmt.Errorf("engine: cannot scan %T into status", value)
		}
	}
	st := Status(raw)
	if !st.Valid() {
		return fmt.Errorf("engine: database returned unknown status %q", raw)
	}
	*s = stringStatus(st)
	return nil
}

// Value implements driver.Valuer.
func (s stringStatus) Value() (any, error) { return string(s), nil }

// mapPGError adds context while avoiding leaking connection details.
func mapPGError(err error) error {
	if err == nil {
		return nil
	}
	if errors.Is(err, pgx.ErrNoRows) {
		return ErrRunNotFound
	}
	return fmt.Errorf("engine: database: %w", err)
}

// StatusForReason maps an agent terminal reason to the persisted run status.
//
// The mapping is intentionally conservative: anything that is not a clean
// model-authored completion is recorded as FAILED (or CANCELLED), never as
// COMPLETED. Partial completion (PARTIAL) is Phase 2, when the task board can
// express which intents were left undone.
func StatusForReason(reason string) Status {
	switch reason {
	case "completed":
		return StatusCompleted
	case "partial":
		// T9: the run did work but did not prove its goals. PARTIAL is a terminal status
		// that is NOT success — see the completion rule in lifecycle.
		return StatusPartial
	case "cancelled":
		return StatusCancelled
	// A budget or context pause is NOT a failure: the work is intact and resumable (T6-04
	// P0-5). Mapping it to FAILED would be a false verdict.
	case "paused_budget", "paused_context_limit", "awaiting_operator":
		return StatusPaused
	default:
		return StatusFailed
	}
}

// mergeStatus adds the transition's resulting status to an event payload, preserving the
// caller's keys. A non-object payload (or none) becomes {"status": to}.
func mergeStatus(payload json.RawMessage, status string) json.RawMessage {
	obj := map[string]any{}
	if len(payload) > 0 && json.Valid(payload) {
		if err := json.Unmarshal(payload, &obj); err != nil {
			obj = map[string]any{}
		}
	}
	if _, exists := obj["status"]; !exists {
		obj["status"] = status
	}
	merged, err := json.Marshal(obj)
	if err != nil {
		return json.RawMessage(`{"status":"` + status + `"}`)
	}
	return merged
}
