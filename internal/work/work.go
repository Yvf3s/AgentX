// Package work implements the Phase 2 task board: intents, claimable tasks, and
// the atomic claim / lease / fencing protocol approved in ADR-0006 §5.
//
// # Why this exists
//
// A Run can produce several intents, and an intent can fan out into several
// tasks. Only the Task is claimable, and only the Task carries a lease, so the
// same lease is never maintained in two places. Intent.status is an aggregate
// recomputed inside the same transaction as the task change.
//
// # Claim protocol (approved)
//
//  1. Claim: `UPDATE tasks ... FROM (SELECT ... FOR UPDATE SKIP LOCKED)` gives each
//     worker a distinct row. The claim mints a fresh lease token, sets the owner,
//     sets an expiry and increments attempts. A worker can never receive a task
//     that is RUNNING or whose lease has not expired.
//  2. Heartbeat/extend: allowed only while the same token still holds the lease.
//  3. Complete/fail: a conditional update keyed on (id, lease_token, status). Zero
//     affected rows means the lease was lost (expired or reclaimed) and the
//     submission is rejected with ErrLeaseLost. That is the fencing guarantee.
//  4. Reclaim: expired leases return to PENDING with the lease cleared, unless
//     attempts >= max_attempts, in which case the task becomes FAILED.
//
// Fencing honesty: the conditional update rejects a *late database write*. It
// cannot undo a side effect that the late worker already performed. Phase 2 only
// schedules side-effect-free work, so this is sufficient here; Phase 3 must add
// target-side fencing or keep such capabilities disabled.
package work

import (
	"context"
	"crypto/rand"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"strings"
	"time"

	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgconn"

	"github.com/Yvf3s/agentx/internal/store"
)

// Task status values. The set is closed; the database CHECK mirrors it.
type TaskStatus string

const (
	TaskPending   TaskStatus = "PENDING"
	TaskRunning   TaskStatus = "RUNNING"
	TaskSucceeded TaskStatus = "SUCCEEDED"
	TaskFailed    TaskStatus = "FAILED"
	TaskCancelled TaskStatus = "CANCELLED"
	// TaskUnverified marks a task whose effect cannot be proven either way.
	// It is terminal: nothing is retried automatically (PROJECT_SPEC §3.2).
	TaskUnverified TaskStatus = "UNVERIFIED"
	TaskBlocked    TaskStatus = "BLOCKED"
)

// Valid reports whether the status is known.
func (s TaskStatus) Valid() bool {
	switch s {
	case TaskPending, TaskRunning, TaskSucceeded, TaskFailed, TaskCancelled, TaskUnverified, TaskBlocked:
		return true
	default:
		return false
	}
}

// Terminal reports whether no further transition is allowed.
func (s TaskStatus) Terminal() bool {
	switch s {
	case TaskSucceeded, TaskFailed, TaskCancelled, TaskUnverified:
		return true
	default:
		return false
	}
}

// IntentStatus is the aggregate view derived from tasks.
type IntentStatus string

const (
	IntentPending   IntentStatus = "PENDING"
	IntentActive    IntentStatus = "ACTIVE"
	IntentDone      IntentStatus = "DONE"
	IntentFailed    IntentStatus = "FAILED"
	IntentCancelled IntentStatus = "CANCELLED"
)

// RetryPolicy describes recovery after a lease expiry.
type RetryPolicy string

const (
	// RetryOnExpiry returns an expired task to the queue for another attempt.
	RetryOnExpiry RetryPolicy = ""
	// NoRetryOnExpiry sends an expired task to UNVERIFIED: its effect cannot be
	// proven either way, so nothing is redone automatically.
	NoRetryOnExpiry RetryPolicy = "no_retry"
)

// Valid reports whether the policy is known.
func (p RetryPolicy) Valid() bool { return p == RetryOnExpiry || p == NoRetryOnExpiry }

// DefaultMaxAttempts bounds automatic retries. ADR-0006 §7.4 keeps the exact
// number subject to owner confirmation; the schema column defaults to the same
// value so a change needs one migration rather than a code change in many spots.
const DefaultMaxAttempts = 3

// Errors returned by this package. Callers branch with errors.Is.
var (
	// ErrNoTaskAvailable means the claim found nothing claimable.
	ErrNoTaskAvailable = errors.New("work: no claimable task")
	// ErrLeaseLost means the caller no longer holds the lease: its token was
	// superseded, expired or reclaimed. The caller must stop and discard its work.
	ErrLeaseLost = errors.New("work: lease lost (late submission rejected)")
	// ErrTaskNotFound means the task id does not exist.
	ErrTaskNotFound = errors.New("work: task not found")
	// ErrInvalidTransition means the requested state change is not allowed.
	ErrInvalidTransition = errors.New("work: invalid transition")
	// ErrTerminal means the task already ended.
	ErrTerminal = errors.New("work: task is terminal")
)

// Project is the authorization container.
type Project struct {
	ID        string
	Name      string
	ScopeNote string
	CreatedAt time.Time
	UpdatedAt time.Time
}

// Intent is a logical unit. It holds no lease.
type Intent struct {
	ID        string
	RunID     string
	Key       string
	Goal      string
	Status    IntentStatus
	DependsOn []string
	CreatedAt time.Time
	UpdatedAt time.Time
}

// Task is the claimable execution unit.
type Task struct {
	ID           string
	IntentID     string
	RunID        string
	Key          string
	Kind         string
	Payload      json.RawMessage
	Status       TaskStatus
	Attempts     int
	MaxAttempts  int
	LeaseOwner   string
	LeaseToken   string
	LeaseExpires time.Time
	Result       json.RawMessage
	LastError    string
	// RetryPolicy declares what happens when a lease expires without a
	// completion. The zero value means "retryable", which is the common case;
	// work with side effects must say NonRetryable explicitly.
	RetryPolicy RetryPolicy
	CreatedAt   time.Time
	UpdatedAt   time.Time
}

// Lease is the exclusive right to work on one task until ExpiresAt.
type Lease struct {
	Task    Task
	Owner   string
	Token   string
	Expires time.Time
}

// ClaimOptions bound one claim call.
type ClaimOptions struct {
	// RunID restricts the claim to one run. Empty claims across all runs, which
	// is only appropriate for a dedicated test or maintenance process.
	RunID string
	// Owner identifies the claiming worker for audit and for reclaim diagnostics.
	Owner string
	// LeaseFor is how long the lease lasts before it is eligible for reclaim.
	LeaseFor time.Duration
	// Limit is how many tasks to claim at once (>= 1).
	Limit int
	// IntentID restricts the claim to one intent's tasks. Empty means no intent
	// filter.
	//
	// Why it exists: a run may hold tasks from more than one plan (a re-plan, or a
	// retry racing the original). Claiming by run and filtering afterwards leases
	// work the caller does not want, and every available disposition for such a row
	// is destructive — Fail is terminal, and there is no release-to-PENDING. Filtering
	// in the query means the caller never leases what it is not going to run.
	IntentID string
	// TaskKey restricts the claim to one task of that intent. Empty means any key.
	// Requires IntentID: (intent_id, task_key) is the board's uniqueness pair.
	TaskKey string
}

// Validate checks the claim options.
func (o ClaimOptions) Validate() error {
	switch {
	case o.Owner == "":
		return fmt.Errorf("%w: owner required", ErrInvalidTransition)
	case o.LeaseFor <= 0:
		return fmt.Errorf("%w: lease duration must be > 0", ErrInvalidTransition)
	case o.Limit < 1 || o.Limit > 32:
		return fmt.Errorf("%w: limit must be in [1,32]", ErrInvalidTransition)
	case o.TaskKey != "" && o.IntentID == "":
		return fmt.Errorf("%w: a task key requires an intent id", ErrInvalidTransition)
	}
	return nil
}

// Journal is the write path that keeps business state, run_events and the outbox
// atomic (ADR-0006 §6.2). Every task state change calls it inside its own
// transaction, so a committed task change always has its journal and delivery
// rows. A nil Journal disables journaling; production wiring must supply one.
type Journal interface {
	// Record writes the run_events row and the outbox row for one event, using
	// the caller's transaction. It must not open its own transaction.
	Record(ctx context.Context, tx store.Tx, ev JournalEvent) error
}

// JournalEvent is one recorded state change.
type JournalEvent struct {
	RunID    string
	IntentID string
	TaskID   string
	EventID  string
	Kind     string
	Payload  json.RawMessage
}

// Repository is the task board.
//
// Thread safety: every method is safe for concurrent use; operations are single
// statements or short transactions.
//
// Resource ownership: holds no connections beyond the injected store; owns no
// goroutines and has no Close.
type Repository struct {
	store   *store.Store
	now     func() time.Time
	newID   func() (string, error)
	journal Journal
}

// WithJournal attaches the journal so task transitions also emit events in the
// same transaction.
func (r *Repository) WithJournal(j Journal) *Repository {
	r.journal = j
	return r
}

// NewRepository builds a repository over a store.
func NewRepository(s *store.Store) *Repository {
	return &Repository{store: s, now: time.Now, newID: randomToken}
}

// WithClock injects a clock for tests.
func (r *Repository) WithClock(now func() time.Time) *Repository {
	r.now = now
	return r
}

// randomToken returns a 128-bit hex token. Tokens are never reused.
func randomToken() (string, error) {
	buf := make([]byte, 16)
	if _, err := rand.Read(buf); err != nil {
		return "", fmt.Errorf("work: generate token: %w", err)
	}
	return hex.EncodeToString(buf), nil
}

// CreateProject inserts a project.
func (r *Repository) CreateProject(ctx context.Context, id, name, scopeNote string) (Project, error) {
	if r == nil || r.store == nil {
		return Project{}, store.ErrNoDatabase
	}
	var p Project
	err := r.store.Pool().QueryRow(ctx, `
		insert into projects (id, name, scope_note)
		values ($1, $2, $3)
		returning id, name, scope_note, created_at, updated_at`,
		id, name, scopeNote,
	).Scan(&p.ID, &p.Name, &p.ScopeNote, &p.CreatedAt, &p.UpdatedAt)
	if err != nil {
		return Project{}, fmt.Errorf("work: create project: %w", err)
	}
	return p, nil
}

// AttachRunProject links a run to a project. Additive: Phase 1 runs stay valid
// with a null project.
func (r *Repository) AttachRunProject(ctx context.Context, runID, projectID string) error {
	if r == nil || r.store == nil {
		return store.ErrNoDatabase
	}
	tag, err := r.store.Pool().Exec(ctx,
		`update runs set project_id = $2, updated_at = now() where id = $1`, runID, projectID)
	if err != nil {
		return fmt.Errorf("work: attach run project: %w", err)
	}
	if tag.RowsAffected() == 0 {
		return fmt.Errorf("%w: %s", ErrTaskNotFound, runID)
	}
	return nil
}

// CreateIntent inserts an intent and recomputes its aggregate status.
func (r *Repository) CreateIntent(ctx context.Context, in Intent) (Intent, error) {
	if r == nil || r.store == nil {
		return Intent{}, store.ErrNoDatabase
	}
	if in.ID == "" || in.RunID == "" || in.Key == "" || in.Goal == "" {
		return Intent{}, fmt.Errorf("%w: intent requires id, run, key and goal", ErrInvalidTransition)
	}
	if in.DependsOn == nil {
		in.DependsOn = []string{}
	}

	var out Intent
	err := r.store.Pool().QueryRow(ctx, `
		insert into intents (id, run_id, intent_key, goal, status, depends_on)
		values ($1, $2, $3, $4, $5, $6)
		returning id, run_id, intent_key, goal, status, depends_on, created_at, updated_at`,
		in.ID, in.RunID, in.Key, in.Goal, string(IntentPending), in.DependsOn,
	).Scan(&out.ID, &out.RunID, &out.Key, &out.Goal, (*stringIntentStatus)(&out.Status),
		&out.DependsOn, &out.CreatedAt, &out.UpdatedAt)
	if err != nil {
		return Intent{}, fmt.Errorf("work: create intent: %w", err)
	}
	return out, nil
}

// CreateTask inserts a claimable task. The unique (intent_id, task_key) pair makes
// repeated planning idempotent: the second attempt returns the existing row.
func (r *Repository) CreateTask(ctx context.Context, t Task) (Task, bool, error) {
	if r == nil || r.store == nil {
		return Task{}, false, store.ErrNoDatabase
	}
	if t.ID == "" || t.IntentID == "" || t.RunID == "" || t.Key == "" || t.Kind == "" {
		return Task{}, false, fmt.Errorf("%w: task requires id, intent, run, key and kind", ErrInvalidTransition)
	}
	if len(t.Payload) == 0 {
		t.Payload = json.RawMessage(`{}`)
	}
	maxAttempts := t.MaxAttempts
	if maxAttempts <= 0 {
		maxAttempts = DefaultMaxAttempts
	}
	if !t.RetryPolicy.Valid() {
		return Task{}, false, fmt.Errorf("%w: unknown retry policy %q", ErrInvalidTransition, t.RetryPolicy)
	}
	retryable := t.RetryPolicy != NoRetryOnExpiry

	var out Task
	err := r.store.Pool().QueryRow(ctx, `
		insert into tasks (id, intent_id, run_id, task_key, kind, payload, max_attempts, retryable)
		values ($1, $2, $3, $4, $5, $6, $7, $8)
		on conflict (intent_id, task_key) do nothing
		returning id, intent_id, run_id, task_key, kind, payload, status, attempts,
		          max_attempts, coalesce(lease_owner, ''), coalesce(lease_token, ''),
		          coalesce(lease_expires_at, 'epoch'::timestamptz),
		          created_at, updated_at`,
		t.ID, t.IntentID, t.RunID, t.Key, t.Kind, []byte(t.Payload), maxAttempts, retryable,
	).Scan(&out.ID, &out.IntentID, &out.RunID, &out.Key, &out.Kind, &out.Payload,
		(*stringTaskStatus)(&out.Status), &out.Attempts, &out.MaxAttempts,
		&out.LeaseOwner, &out.LeaseToken, &out.LeaseExpires, &out.CreatedAt, &out.UpdatedAt)
	if errors.Is(err, pgx.ErrNoRows) {
		// Conflict: return the existing row so repeated planning is a no-op.
		existing, getErr := r.GetTaskByKey(ctx, t.IntentID, t.Key)
		return existing, false, getErr
	}
	if err != nil {
		return Task{}, false, fmt.Errorf("work: create task: %w", err)
	}
	return out, true, nil
}

// GetTaskByKey loads a task by its per-intent key.
func (r *Repository) GetTaskByKey(ctx context.Context, intentID, key string) (Task, error) {
	var t Task
	err := r.store.Pool().QueryRow(ctx, `
		select id, intent_id, run_id, task_key, kind, payload, status, attempts, max_attempts,
		       coalesce(lease_owner, ''), coalesce(lease_token, ''),
		       coalesce(lease_expires_at, 'epoch'::timestamptz),
		       coalesce(result, 'null'::jsonb), coalesce(last_error, ''),
		       created_at, updated_at
		  from tasks where intent_id = $1 and task_key = $2`, intentID, key,
	).Scan(&t.ID, &t.IntentID, &t.RunID, &t.Key, &t.Kind, &t.Payload,
		(*stringTaskStatus)(&t.Status), &t.Attempts, &t.MaxAttempts,
		&t.LeaseOwner, &t.LeaseToken, &t.LeaseExpires, &t.Result, &t.LastError,
		&t.CreatedAt, &t.UpdatedAt)
	if errors.Is(err, pgx.ErrNoRows) {
		return Task{}, fmt.Errorf("%w: intent=%s key=%s", ErrTaskNotFound, intentID, key)
	}
	if err != nil {
		return Task{}, fmt.Errorf("work: get task by key: %w", err)
	}
	return t, nil
}

// GetTask loads a task by id.
func (r *Repository) GetTask(ctx context.Context, id string) (Task, error) {
	var t Task
	var retryable bool
	err := r.store.Pool().QueryRow(ctx, `
		select id, intent_id, run_id, task_key, kind, payload, status, attempts, max_attempts,
		       coalesce(lease_owner, ''), coalesce(lease_token, ''),
		       coalesce(lease_expires_at, 'epoch'::timestamptz),
		       coalesce(result, 'null'::jsonb), coalesce(last_error, ''),
		       coalesce(last_accepted_token, ''), retryable, created_at, updated_at
		  from tasks where id = $1`, id,
	).Scan(&t.ID, &t.IntentID, &t.RunID, &t.Key, &t.Kind, &t.Payload,
		(*stringTaskStatus)(&t.Status), &t.Attempts, &t.MaxAttempts,
		&t.LeaseOwner, &t.LeaseToken, &t.LeaseExpires, &t.Result, &t.LastError,
		new(string), &retryable, &t.CreatedAt, &t.UpdatedAt)
	if !retryable {
		t.RetryPolicy = NoRetryOnExpiry
	}
	if errors.Is(err, pgx.ErrNoRows) {
		return Task{}, fmt.Errorf("%w: %s", ErrTaskNotFound, id)
	}
	if err != nil {
		return Task{}, fmt.Errorf("work: get task: %w", err)
	}
	return t, nil
}

// Claim atomically leases up to opts.Limit claimable tasks.
//
// One statement does the work: the CTE selects with FOR UPDATE SKIP LOCKED so two
// concurrent claimers never see the same row, and the UPDATE mints a fresh token.
// A task is claimable only when it is PENDING and has fewer attempts than its
// ceiling.
func (r *Repository) Claim(ctx context.Context, opts ClaimOptions) ([]Lease, error) {
	if r == nil || r.store == nil {
		return nil, store.ErrNoDatabase
	}
	if err := opts.Validate(); err != nil {
		return nil, err
	}

	var leases []Lease

	err := r.store.InTx(ctx, func(ctx context.Context, tx store.Tx) error {
		out, intentIDs, claimErr := claimInTx(ctx, tx, opts)
		if claimErr != nil {
			return claimErr
		}
		// The claim itself is a state change: the aggregate and the journal move
		// in the same transaction as the lease mint.
		for _, intentID := range intentIDs {
			if rErr := recomputeIntentStatusByIntent(ctx, tx, intentID); rErr != nil {
				return rErr
			}
		}
		if r.journal != nil {
			for _, l := range out {
				payload, _ := json.Marshal(map[string]any{
					"task_id": l.Task.ID, "intent_id": l.Task.IntentID,
					"owner": l.Owner, "attempt": l.Task.Attempts,
				})
				if jErr := r.record(ctx, tx, l.Task, "task.claimed", payload); jErr != nil {
					return jErr
				}
			}
		}
		leases = out
		return nil
	})
	if err != nil {
		return nil, err
	}
	if len(leases) == 0 {
		return nil, ErrNoTaskAvailable
	}
	return leases, nil
}

// claimInTx performs the SKIP LOCKED claim inside the caller's transaction.
func claimInTx(ctx context.Context, tx store.Tx, opts ClaimOptions) ([]Lease, []string, error) {
	rows, err := tx.Query(ctx, `
		with candidates as (
			select id
			  from tasks
			 where status = 'PENDING'
			   and attempts < max_attempts
			   and ($1 = '' or run_id = $1)
			   and ($5 = '' or intent_id = $5)
			   and ($6 = '' or task_key = $6)
			 order by created_at, id
			 for update skip locked
			 limit $2
		), leased as (
			update tasks t
			   set status = 'RUNNING',
			       lease_owner = $3,
			       lease_token = gen_random_uuid()::text,
			       lease_expires_at = now() + make_interval(secs => $4),
			       attempts = t.attempts + 1,
			       last_error = null,
			       updated_at = now()
			  from candidates c
			 where t.id = c.id
			   -- The ceiling is re-checked on the row itself: a concurrent
			   -- reclaimer may have changed attempts between selection and update.
			   and t.attempts < t.max_attempts
			returning t.id, t.intent_id, t.run_id, t.task_key, t.kind, t.payload,
			          t.attempts, t.max_attempts, t.lease_owner, t.lease_token,
			          t.lease_expires_at, t.created_at, t.updated_at
		)
		select id, intent_id, run_id, task_key, kind, payload, attempts, max_attempts,
		       lease_owner, lease_token, lease_expires_at, created_at, updated_at
		  from leased`,
		opts.RunID, opts.Limit, opts.Owner, opts.LeaseFor.Seconds(), opts.IntentID, opts.TaskKey,
	)
	if err != nil {
		return nil, nil, fmt.Errorf("work: claim: %w", err)
	}
	defer rows.Close()

	var out []Lease
	var intents []string
	seenIntent := make(map[string]bool, 4)
	for rows.Next() {
		var t Task
		var lease Lease
		if err := rows.Scan(&t.ID, &t.IntentID, &t.RunID, &t.Key, &t.Kind, &t.Payload,
			&t.Attempts, &t.MaxAttempts, &lease.Owner, &lease.Token, &lease.Expires,
			&t.CreatedAt, &t.UpdatedAt); err != nil {
			return nil, nil, fmt.Errorf("work: scan claim: %w", err)
		}
		t.Status = TaskRunning
		t.LeaseOwner = lease.Owner
		t.LeaseToken = lease.Token
		t.LeaseExpires = lease.Expires
		lease.Task = t
		out = append(out, lease)
		if !seenIntent[t.IntentID] {
			seenIntent[t.IntentID] = true
			intents = append(intents, t.IntentID)
		}
	}
	if err := rows.Err(); err != nil {
		return nil, nil, fmt.Errorf("work: claim rows: %w", err)
	}
	return out, intents, nil
}

// Extend renews the lease while the same token still holds it. It is how a long
// task proves liveness without letting an expired worker back in.
func (r *Repository) Extend(ctx context.Context, taskID, token string, leaseFor time.Duration) (time.Time, error) {
	if r == nil || r.store == nil {
		return time.Time{}, store.ErrNoDatabase
	}
	if leaseFor <= 0 {
		return time.Time{}, fmt.Errorf("%w: lease duration must be > 0", ErrInvalidTransition)
	}
	var expires time.Time
	err := r.store.Pool().QueryRow(ctx, `
		update tasks
		   set lease_expires_at = now() + make_interval(secs => $3),
		       updated_at = now()
		 where id = $1 and lease_token = $2 and status = 'RUNNING'
		   -- An expired lease must not be revived: the reclaimer may already have
		   -- classified this attempt as dead.
		   and lease_expires_at > now()
		returning lease_expires_at`, taskID, token, leaseFor.Seconds()).Scan(&expires)
	if errors.Is(err, pgx.ErrNoRows) {
		return time.Time{}, ErrLeaseLost
	}
	if err != nil {
		return time.Time{}, fmt.Errorf("work: extend lease: %w", err)
	}
	return expires, nil
}

// Complete records a successful task result.
//
// The conditional update is the fencing check: it only succeeds when the caller
// still holds the current token on a RUNNING row. Any other caller gets
// ErrLeaseLost and must discard its work.
func (r *Repository) Complete(ctx context.Context, taskID, token string, result json.RawMessage) (Task, error) {
	if len(result) == 0 {
		result = json.RawMessage(`{}`)
	}
	if !json.Valid(result) {
		return Task{}, fmt.Errorf("%w: result is not valid JSON", ErrInvalidTransition)
	}
	return r.finish(ctx, taskID, token, TaskSucceeded, result, "")
}

// Fail records a task failure. A task that still has attempts left returns to
// PENDING so it can be claimed again with a NEW token; otherwise it becomes
// terminal FAILED.
func (r *Repository) Fail(ctx context.Context, taskID, token, reason string) (Task, error) {
	return r.finish(ctx, taskID, token, TaskFailed, nil, reason)
}

// MarkUnverified ends a task whose effect cannot be proven (no automatic retry).
func (r *Repository) MarkUnverified(ctx context.Context, taskID, token, reason string) (Task, error) {
	return r.finish(ctx, taskID, token, TaskUnverified, nil, reason)
}

func (r *Repository) finish(ctx context.Context, taskID, token string, status TaskStatus, result json.RawMessage, lastError string) (Task, error) {
	if r == nil || r.store == nil {
		return Task{}, store.ErrNoDatabase
	}
	if !status.Terminal() {
		return Task{}, fmt.Errorf("%w: finish requires a terminal status, got %s", ErrInvalidTransition, status)
	}

	var out Task
	err := r.store.InTx(ctx, func(ctx context.Context, tx store.Tx) error {
		var attempts, maxAttempts int
		var current TaskStatus
		err := tx.QueryRow(ctx, `
			update tasks
			   set status = case when $3 = 'FAILED' and attempts < max_attempts then 'PENDING' else $3 end,
			       lease_owner = null,
			       lease_token = null,
			       lease_expires_at = null,
			       last_accepted_token = $2,
			       result = coalesce($4, result),
			       last_error = nullif($5, ''),
			       updated_at = now()
			 where id = $1 and lease_token = $2 and status = 'RUNNING'
			   -- Fencing against replay: a token that was already accepted once can
			   -- never be accepted again, even if it somehow still matched.
			   and coalesce(last_accepted_token, '') <> $2
			returning status, attempts, max_attempts`,
			taskID, token, string(status), jsonOrNil(result), lastError,
		).Scan((*stringTaskStatus)(&current), &attempts, &maxAttempts)
		if errors.Is(err, pgx.ErrNoRows) {
			return ErrLeaseLost
		}
		if err != nil {
			return fmt.Errorf("work: finish task: %w", err)
		}

		if err := recomputeIntentStatus(ctx, tx, taskID); err != nil {
			return err
		}
		if r.journal != nil {
			payload, _ := json.Marshal(map[string]any{
				"status": string(current), "attempts": attempts, "error": lastError,
			})
			task := Task{ID: taskID}
			if loadErr := tx.QueryRow(ctx, `select intent_id, run_id from tasks where id = $1`, taskID).
				Scan(&task.IntentID, &task.RunID); loadErr != nil {
				return fmt.Errorf("work: journal locate task: %w", loadErr)
			}
			if jErr := r.record(ctx, tx, task, "task."+strings.ToLower(string(current)), payload); jErr != nil {
				return jErr
			}
		}
		out, err = loadTaskTx(ctx, tx, taskID)
		return err
	})
	return out, err
}

// ReclaimExpired returns tasks whose lease elapsed.
//
// One UPDATE decides PENDING versus FAILED in the same statement, so the two
// branches can never disagree about the same row, and a bounded batch keeps a
// sweep from locking the whole table.
func (r *Repository) ReclaimExpired(ctx context.Context, limit int) (reclaimed, failed int, err error) {
	if r == nil || r.store == nil {
		return 0, 0, store.ErrNoDatabase
	}
	if limit <= 0 || limit > 256 {
		return 0, 0, fmt.Errorf("%w: reclaim limit must be in [1,256], got %d", ErrInvalidTransition, limit)
	}

	type outcome struct {
		id     string
		intent string
		runID  string
		status TaskStatus
	}
	var outcomes []outcome

	err = r.store.InTx(ctx, func(ctx context.Context, tx store.Tx) error {
		rows, qErr := tx.Query(ctx, `
			update tasks
			   set status = case
			                  when not retryable then 'UNVERIFIED'
			                  when attempts >= max_attempts then 'FAILED'
			                  else 'PENDING'
			                end,
			       lease_owner = null,
			       lease_token = null,
			       lease_expires_at = null,
			       last_error = coalesce(last_error, 'lease expired'),
			       updated_at = now()
			 where id in (
			     select id from tasks
			      where status = 'RUNNING' and lease_expires_at < now()
			      order by lease_expires_at
			      for update skip locked
			      limit $1
			 )
			returning id, intent_id, run_id, status`, limit)
		if qErr != nil {
			return fmt.Errorf("work: reclaim: %w", qErr)
		}
		for rows.Next() {
			var o outcome
			if scanErr := rows.Scan(&o.id, &o.intent, &o.runID, (*stringTaskStatus)(&o.status)); scanErr != nil {
				rows.Close()
				return fmt.Errorf("work: reclaim scan: %w", scanErr)
			}
			outcomes = append(outcomes, o)
		}
		rows.Close()
		if rowsErr := rows.Err(); rowsErr != nil {
			return fmt.Errorf("work: reclaim rows: %w", rowsErr)
		}

		// Recompute each touched intent exactly once, then journal the change.
		seen := make(map[string]bool, len(outcomes))
		for _, o := range outcomes {
			if seen[o.intent] {
				continue
			}
			seen[o.intent] = true
			if rErr := recomputeIntentStatusByIntent(ctx, tx, o.intent); rErr != nil {
				return rErr
			}
		}
		if r.journal != nil {
			for _, o := range outcomes {
				payload, _ := json.Marshal(map[string]any{"task_id": o.id, "status": string(o.status)})
				if jErr := r.record(ctx, tx, Task{ID: o.id, IntentID: o.intent, RunID: o.runID},
					"task."+strings.ToLower(string(o.status)), payload); jErr != nil {
					return jErr
				}
			}
		}
		for _, o := range outcomes {
			if o.status == TaskFailed {
				failed++
			} else {
				reclaimed++
			}
		}
		return nil
	})
	return reclaimed, failed, err
}

// record writes the run_events row and the outbox row for one task event inside
// the caller's transaction, so business state, journal and delivery commit
// together (ADR-0006 §6.2).
func (r *Repository) record(ctx context.Context, tx store.Tx, task Task, kind string, payload json.RawMessage) error {
	if r.journal == nil {
		return nil
	}
	if len(payload) == 0 {
		payload = json.RawMessage(`{}`)
	}
	eventID, idErr := r.eventID()
	if idErr != nil {
		return idErr
	}
	return r.journal.Record(ctx, tx, JournalEvent{
		RunID:    task.RunID,
		IntentID: task.IntentID,
		TaskID:   task.ID,
		EventID:  eventID,
		Kind:     kind,
		Payload:  payload,
	})
}

// eventID generates a stable identifier for one journal record.
//
// A failure must abort the transaction: an event without a trustworthy identity
// cannot be deduplicated by consumers, and a timestamp fallback could collide
// within the same nanosecond and fail the whole business transaction with a
// unique violation instead.
func (r *Repository) eventID() (string, error) {
	id, err := r.newID()
	if err != nil {
		return "", fmt.Errorf("work: event id: %w", err)
	}
	return "evt_" + id, nil
}

// IntentStatusOf recomputes and returns the aggregate status of an intent.
func (r *Repository) IntentStatusOf(ctx context.Context, intentID string) (IntentStatus, error) {
	if r == nil || r.store == nil {
		return "", store.ErrNoDatabase
	}
	var st IntentStatus
	err := r.store.Pool().QueryRow(ctx, `select status from intents where id = $1`, intentID).
		Scan((*stringIntentStatus)(&st))
	if errors.Is(err, pgx.ErrNoRows) {
		return "", fmt.Errorf("%w: intent %s", ErrTaskNotFound, intentID)
	}
	if err != nil {
		return "", fmt.Errorf("work: intent status: %w", err)
	}
	return st, nil
}

// ListTasks returns a run's tasks ordered by creation, for the task board view.
func (r *Repository) ListTasks(ctx context.Context, runID string) ([]Task, error) {
	rows, err := r.store.Pool().Query(ctx, `
		select id, intent_id, run_id, task_key, kind, status, attempts, max_attempts,
		       coalesce(lease_owner, ''), created_at, updated_at
		  from tasks where run_id = $1 order by created_at, id`, runID)
	if err != nil {
		return nil, fmt.Errorf("work: list tasks: %w", err)
	}
	defer rows.Close()

	var out []Task
	for rows.Next() {
		var t Task
		if err := rows.Scan(&t.ID, &t.IntentID, &t.RunID, &t.Key, &t.Kind,
			(*stringTaskStatus)(&t.Status), &t.Attempts, &t.MaxAttempts,
			&t.LeaseOwner, &t.CreatedAt, &t.UpdatedAt); err != nil {
			return nil, fmt.Errorf("work: scan task: %w", err)
		}
		out = append(out, t)
	}
	return out, rows.Err()
}

// recomputeIntentStatus derives the intent aggregate inside the caller's tx.
//
// Rules (documented so they are reviewable):
//   - any task RUNNING or PENDING                 -> ACTIVE (PENDING only if none started)
//   - all terminal and at least one SUCCEEDED    -> DONE
//   - all terminal and none SUCCEEDED, any FAILED/UNVERIFIED -> FAILED
//   - all terminal and all CANCELLED             -> CANCELLED
func recomputeIntentStatus(ctx context.Context, tx store.Tx, taskID string) error {
	var intentID string
	if err := tx.QueryRow(ctx, `select intent_id from tasks where id = $1`, taskID).Scan(&intentID); err != nil {
		return fmt.Errorf("work: locate intent: %w", err)
	}
	return recomputeIntentStatusByIntent(ctx, tx, intentID)
}

// recomputeIntentStatusByIntent derives the aggregate when the intent id is known.
func recomputeIntentStatusByIntent(ctx context.Context, tx store.Tx, intentID string) error {

	var total, running, pending, succeeded, failed, cancelled int
	err := tx.QueryRow(ctx, `
		select count(*),
		       count(*) filter (where status = 'RUNNING'),
		       count(*) filter (where status = 'PENDING'),
		       count(*) filter (where status = 'SUCCEEDED'),
		       count(*) filter (where status in ('FAILED', 'UNVERIFIED', 'BLOCKED')),
		       count(*) filter (where status = 'CANCELLED')
		  from tasks where intent_id = $1`, intentID,
	).Scan(&total, &running, &pending, &succeeded, &failed, &cancelled)
	if err != nil {
		return fmt.Errorf("work: aggregate intent: %w", err)
	}

	status := IntentPending
	switch {
	case running > 0:
		status = IntentActive
	case pending > 0 && (succeeded > 0 || failed > 0 || cancelled > 0):
		status = IntentActive
	case pending > 0:
		status = IntentPending
	case succeeded == total && total > 0:
		status = IntentDone
	case cancelled == total && total > 0:
		status = IntentCancelled
	case failed > 0 || succeeded > 0:
		status = IntentFailed
	case total == 0:
		status = IntentPending
	}

	if _, err := tx.Exec(ctx,
		`update intents set status = $2, updated_at = now() where id = $1`,
		intentID, string(status)); err != nil {
		return fmt.Errorf("work: update intent status: %w", err)
	}
	return nil
}

func loadTaskTx(ctx context.Context, tx store.Tx, id string) (Task, error) {
	var t Task
	var retryable bool
	err := tx.QueryRow(ctx, `
		select id, intent_id, run_id, task_key, kind, payload, status, attempts, max_attempts,
		       coalesce(lease_owner, ''), coalesce(lease_token, ''),
		       coalesce(lease_expires_at, 'epoch'::timestamptz),
		       coalesce(result, 'null'::jsonb), coalesce(last_error, ''),
		       retryable, created_at, updated_at
		  from tasks where id = $1`, id,
	).Scan(&t.ID, &t.IntentID, &t.RunID, &t.Key, &t.Kind, &t.Payload,
		(*stringTaskStatus)(&t.Status), &t.Attempts, &t.MaxAttempts,
		&t.LeaseOwner, &t.LeaseToken, &t.LeaseExpires, &t.Result, &t.LastError,
		&retryable, &t.CreatedAt, &t.UpdatedAt)
	if !retryable {
		t.RetryPolicy = NoRetryOnExpiry
	}
	if err != nil {
		return Task{}, fmt.Errorf("work: load task: %w", err)
	}
	return t, nil
}

// jsonOrNil passes nil to the database when the payload is empty, so a finished
// task keeps whatever result was recorded before.
func jsonOrNil(raw json.RawMessage) any {
	if len(raw) == 0 {
		return nil
	}
	return []byte(raw)
}

// --- scanning adapters -----------------------------------------------------

type stringTaskStatus TaskStatus

// Scan implements sql.Scanner.
func (s *stringTaskStatus) Scan(value any) error {
	raw, err := asString(value)
	if err != nil {
		return fmt.Errorf("work: scan task status: %w", err)
	}
	st := TaskStatus(raw)
	if !st.Valid() {
		return fmt.Errorf("work: database returned unknown task status %q", raw)
	}
	*s = stringTaskStatus(st)
	return nil
}

type stringIntentStatus IntentStatus

// Scan implements sql.Scanner.
func (s *stringIntentStatus) Scan(value any) error {
	raw, err := asString(value)
	if err != nil {
		return fmt.Errorf("work: scan intent status: %w", err)
	}
	switch IntentStatus(raw) {
	case IntentPending, IntentActive, IntentDone, IntentFailed, IntentCancelled:
		*s = stringIntentStatus(raw)
		return nil
	default:
		return fmt.Errorf("work: database returned unknown intent status %q", raw)
	}
}

func asString(value any) (string, error) {
	switch v := value.(type) {
	case string:
		return v, nil
	case []byte:
		return string(v), nil
	default:
		return "", fmt.Errorf("unexpected type %T", value)
	}
}

// PgErrorCode returns the SQLSTATE of a PostgreSQL error, for tests that assert
// constraint violations without matching message text.
func PgErrorCode(err error) (string, bool) {
	var pgErr *pgconn.PgError
	if errors.As(err, &pgErr) {
		return pgErr.Code, true
	}
	return "", false
}
