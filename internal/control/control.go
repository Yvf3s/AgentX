// Package control implements pause, cancel and resume for a run (T2-10).
//
// # Semantics
//
//	Pause    stop dispatching new work; already-running work is allowed to finish
//	         its current step and its result is recorded. Status stays RUNNING.
//	Cancel   propagate to the model call and the worker: the run's context is
//	         cancelled, no new work is dispatched, and the run transitions to
//	         CANCELLED. Cancel is final: a cancelled run cannot be resumed.
//	Resume   allowed only from PAUSED, and only if the run's Scope is still valid.
//	         Resuming a run whose authorization was revoked is refused.
//
// # Why a separate control state
//
// Status says what happened; control state says what the operator asked for. A
// paused run has not failed, and a cancelled run's Status transition is recorded
// once while control state explains why nothing new starts.
package control

import (
	"context"
	"errors"
	"fmt"
	"sync"

	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgconn"

	"github.com/Yvf3s/agentx/internal/store"
)

// State is the run control state.
type State string

const (
	// StateActive means work may be dispatched.
	StateActive State = "ACTIVE"
	// StatePaused means no new work is dispatched; running work may finish.
	StatePaused State = "PAUSED"
	// StateCancelled means the run is cancelled and cannot be resumed.
	StateCancelled State = "CANCELLED"
)

// Valid reports whether the state is known.
func (s State) Valid() bool {
	switch s {
	case StateActive, StatePaused, StateCancelled:
		return true
	default:
		return false
	}
}

// Errors returned by this package.
var (
	// ErrRunNotFound reports a missing run.
	ErrRunNotFound = errors.New("control: run not found")
	// ErrInvalidTransition reports a control transition the schema forbids.
	ErrInvalidTransition = errors.New("control: invalid control transition")
	// ErrCancelled reports that the run is cancelled; no work may start.
	ErrCancelled = errors.New("control: run is cancelled")
	// ErrPaused reports that the run is paused; no new work may start.
	ErrPaused = errors.New("control: run is paused")
	// ErrScopeRevoked reports that a resume was refused because the run's
	// authorization is no longer valid.
	ErrScopeRevoked = errors.New("control: scope no longer authorizes this run")
	// ErrInvalidConfig reports an unusable call, e.g. a nil scope check.
	ErrInvalidConfig = errors.New("control: invalid configuration")
)

// ScopeCheck reports whether a run's authorization is still valid. Resume calls
// it; a nil check means "authorization is not re-validated" and is only
// acceptable in tests.
type ScopeCheck func(ctx context.Context, runID, projectID string) error

// Repository owns run control state.
//
// Thread safety: safe for concurrent use; each mutation is a short transaction.
// Ownership: holds the injected store; owns no goroutines.
type Repository struct {
	store *store.Store
	mu    sync.Mutex
	// cancels holds the cancel func of each live run so Cancel can propagate to
	// the run's context. It is in-process by design: a restart loses it, and the
	// durable control_state is what a restarted process reads.
	cancels map[string]context.CancelFunc
}

// NewRepository builds a control repository.
func NewRepository(s *store.Store) *Repository {
	return &Repository{store: s, cancels: make(map[string]context.CancelFunc)}
}

// Register records the cancel func for a run so Cancel can propagate. It returns
// a release that removes the registration.
func (r *Repository) Register(runID string, cancel context.CancelFunc) func() {
	r.mu.Lock()
	defer r.mu.Unlock()
	r.cancels[runID] = cancel
	return func() {
		r.mu.Lock()
		defer r.mu.Unlock()
		delete(r.cancels, runID)
	}
}

// Has reports whether this process is currently executing the run, i.e. whether a cancel
// registered for it exists.
//
// This is the honest meaning of "the run is live". A status column saying RUNNING does
// not prove THIS process is driving it: after a restart the row can still read RUNNING
// with no executor, and reporting that as "still executing" would tell an operator their
// cancel is in flight when nothing is running at all.
func (r *Repository) Has(runID string) bool {
	if r == nil {
		return false
	}
	r.mu.Lock()
	defer r.mu.Unlock()
	_, ok := r.cancels[runID]
	return ok
}

// State returns the run's control state.
func (r *Repository) State(ctx context.Context, runID string) (State, error) {
	if r == nil || r.store == nil {
		return "", store.ErrNoDatabase
	}
	var s State
	err := r.store.Pool().QueryRow(ctx,
		`select control_state from runs where id = $1`, runID).Scan((*stringState)(&s))
	if errors.Is(err, pgx.ErrNoRows) {
		return "", fmt.Errorf("%w: %s", ErrRunNotFound, runID)
	}
	if err != nil {
		return "", fmt.Errorf("control: state: %w", err)
	}
	return s, nil
}

// Allow implements the roles.Gate used by the agent assembler: work may proceed
// only while the run is ACTIVE.
func (r *Repository) Allow(ctx context.Context, runID string) error {
	s, err := r.State(ctx, runID)
	if err != nil {
		return err
	}
	switch s {
	case StateActive:
		return nil
	case StatePaused:
		return ErrPaused
	case StateCancelled:
		return ErrCancelled
	default:
		return fmt.Errorf("%w: unknown state %q", ErrInvalidTransition, s)
	}
}

// Pause stops new dispatch. Already-running work keeps its current step.
func (r *Repository) Pause(ctx context.Context, runID, reason string) (State, error) {
	return r.transition(ctx, runID, StatePaused, reason)
}

// Resume re-activates a paused run, but only when its authorization is still
// valid. A revoked scope must not be able to resume execution.
//
// The state read, the scope check and the state flip all happen inside ONE
// transaction holding a row lock, so a concurrent Cancel cannot slip between the
// check and the flip. check is mandatory: a nil check is a programming error, not
// a way to skip authorization.
func (r *Repository) Resume(ctx context.Context, runID string, check ScopeCheck) (State, error) {
	if r == nil || r.store == nil {
		return "", store.ErrNoDatabase
	}
	if check == nil {
		return "", fmt.Errorf("%w: resume requires a scope check", ErrInvalidConfig)
	}

	var out State
	err := r.store.InTx(ctx, func(ctx context.Context, tx store.Tx) error {
		var projectID string
		var current State
		err := tx.QueryRow(ctx,
			`select coalesce(project_id, ''), control_state from runs where id = $1 for update`, runID).
			Scan(&projectID, (*stringState)(&current))
		if errors.Is(err, pgx.ErrNoRows) {
			return fmt.Errorf("%w: %s", ErrRunNotFound, runID)
		}
		if err != nil {
			return fmt.Errorf("control: resume lock: %w", err)
		}

		switch current {
		case StateCancelled:
			return fmt.Errorf("%w: cancelled runs cannot be resumed", ErrInvalidTransition)
		case StateActive:
			out = StateActive
			return nil // idempotent
		}

		// Authorization is re-checked while the row is locked, so the state cannot
		// change between the check and the flip.
		if err := check(ctx, runID, projectID); err != nil {
			return fmt.Errorf("%w: %w", ErrScopeRevoked, err)
		}

		if _, err := tx.Exec(ctx, `
			update runs
			   set control_state = 'ACTIVE',
			       control_changed_at = now(),
			       control_reason = 'resumed',
			       updated_at = now()
			 where id = $1`, runID); err != nil {
			return fmt.Errorf("control: resume update: %w", err)
		}
		out = StateActive
		return nil
	})
	return out, err
}

// Cancel propagates to the run's context and marks the run cancelled. It is
// final: a cancelled run cannot be resumed.
func (r *Repository) Cancel(ctx context.Context, runID, reason string) (State, error) {
	// Record the durable state first. If the transition fails (already cancelled,
	// or a database error) the run's context must NOT be killed: a dead context
	// with no durable record is worse than a slightly later signal.
	st, err := r.transition(ctx, runID, StateCancelled, reason)
	if err != nil {
		return st, err
	}
	r.mu.Lock()
	cancel := r.cancels[runID]
	r.mu.Unlock()
	if cancel != nil {
		cancel()
	}
	return st, nil
}

// transition performs a validated control-state change.
func (r *Repository) transition(ctx context.Context, runID string, to State, reason string) (State, error) {
	if r == nil || r.store == nil {
		return "", store.ErrNoDatabase
	}
	if !to.Valid() {
		return "", fmt.Errorf("%w: unknown state %q", ErrInvalidTransition, to)
	}

	var out State
	err := r.store.InTx(ctx, func(ctx context.Context, tx store.Tx) error {
		var current State
		err := tx.QueryRow(ctx,
			`select control_state from runs where id = $1 for update`, runID).Scan((*stringState)(&current))
		if errors.Is(err, pgx.ErrNoRows) {
			return fmt.Errorf("%w: %s", ErrRunNotFound, runID)
		}
		if err != nil {
			return fmt.Errorf("control: lock run: %w", err)
		}

		// The allowed transitions live in the database, so the rule cannot drift
		// between Go and SQL.
		var allowed bool
		if err := tx.QueryRow(ctx,
			`select exists (select 1 from run_control_transitions where from_state = $1 and to_state = $2)`,
			string(current), string(to)).Scan(&allowed); err != nil {
			return fmt.Errorf("control: transition lookup: %w", err)
		}
		if !allowed {
			return fmt.Errorf("%w: %s -> %s", ErrInvalidTransition, current, to)
		}

		if _, err := tx.Exec(ctx, `
			update runs
			   set control_state = $2,
			       control_changed_at = now(),
			       control_reason = nullif($3, ''),
			       updated_at = now()
			 where id = $1`, runID, string(to), reason); err != nil {
			return fmt.Errorf("control: update: %w", err)
		}
		out = to
		return nil
	})
	return out, err
}

// stringState adapts State to scanning.
type stringState State

// Scan implements sql.Scanner.
func (s *stringState) Scan(v any) error {
	var raw string
	switch x := v.(type) {
	case string:
		raw = x
	case []byte:
		raw = string(x)
	default:
		return fmt.Errorf("control: unexpected type %T", v)
	}
	st := State(raw)
	if !st.Valid() {
		return fmt.Errorf("control: unknown state %q", raw)
	}
	*s = stringState(st)
	return nil
}

// PgCode returns the SQLSTATE of a PostgreSQL error, for tests.
func PgCode(err error) (string, bool) {
	var pgErr *pgconn.PgError
	if errors.As(err, &pgErr) {
		return pgErr.Code, true
	}
	return "", false
}
