//go:build integration

package integration

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/Yvf3s/agentx/internal/engine"
	"github.com/Yvf3s/agentx/internal/store"
	"github.com/Yvf3s/agentx/internal/work"
)

// workFixture is a migrated test database with one run and one intent.
type workFixture struct {
	repo     *work.Repository
	store    *store.Store
	runID    string
	intentID string
}

func newWorkFixture(t *testing.T, taskCount int) *workFixture {
	t.Helper()
	dsn := testDSN(t)
	var result *workFixture
	lockSchemaForTest(t, dsn)
	{
		resetSchemaUnlocked(t, dsn)
		db := testDBConfig(dsn)
		if _, err := store.MigrateUp(context.Background(), db); err != nil {
			t.Fatalf("MigrateUp: %v", err)
		}
		s, err := store.Open(context.Background(), db)
		if err != nil {
			t.Fatalf("Open: %v", err)
		}
		t.Cleanup(s.Close)

		ctx := context.Background()
		runs := engine.NewRepository(s)

		project, err := work.NewRepository(s).CreateProject(ctx, "proj-"+t.Name(), "test project", "127.0.0.1")
		if err != nil {
			t.Fatalf("CreateProject: %v", err)
		}

		runID := "run-" + sanitize(t.Name())
		if _, err := runs.Create(ctx, runID, "phase 2 work model test", nil); err != nil {
			t.Fatalf("Create run: %v", err)
		}

		repo := work.NewRepository(s)
		if err := repo.AttachRunProject(ctx, runID, project.ID); err != nil {
			t.Fatalf("AttachRunProject: %v", err)
		}

		intent, err := repo.CreateIntent(ctx, work.Intent{
			ID:    "intent-" + sanitize(t.Name()),
			RunID: runID,
			Key:   "intent-key",
			Goal:  "claim test",
		})
		if err != nil {
			t.Fatalf("CreateIntent: %v", err)
		}

		for i := 0; i < taskCount; i++ {
			if _, _, err := repo.CreateTask(ctx, work.Task{
				ID:       fmt.Sprintf("task-%s-%02d", sanitize(t.Name()), i),
				IntentID: intent.ID,
				RunID:    runID,
				Key:      fmt.Sprintf("task-%02d", i),
				Kind:     "echo",
			}); err != nil {
				t.Fatalf("CreateTask %d: %v", i, err)
			}
		}

		result = &workFixture{repo: repo, store: s, runID: runID, intentID: intent.ID}
	}
	return result
}

func sanitize(name string) string {
	repl := strings.NewReplacer("/", "-", "_", "-", " ", "-")
	out := repl.Replace(name)
	if len(out) > 40 {
		out = out[:40]
	}
	return out
}

// --- claim ------------------------------------------------------------------

func TestClaimIsAtomicUnderConcurrency(t *testing.T) {
	const tasks, workers = 40, 8
	fx := newWorkFixture(t, tasks)

	ctx := context.Background()
	var (
		mu       sync.Mutex
		claimed  []string
		owners   = make(map[string]string)
		failures int
		wg       sync.WaitGroup
	)

	for w := 0; w < workers; w++ {
		wg.Add(1)
		go func(w int) {
			defer wg.Done()
			owner := fmt.Sprintf("worker-%d", w)
			for {
				leases, err := fx.repo.Claim(ctx, work.ClaimOptions{
					RunID: fx.runID, Owner: owner, LeaseFor: time.Minute, Limit: 5,
				})
				if errors.Is(err, work.ErrNoTaskAvailable) {
					return
				}
				if err != nil {
					mu.Lock()
					failures++
					mu.Unlock()
					t.Errorf("claim: %v", err)
					return
				}
				mu.Lock()
				for _, l := range leases {
					if prev, dup := owners[l.Task.ID]; dup {
						t.Errorf("task %s claimed twice: %s and %s", l.Task.ID, prev, owner)
					}
					owners[l.Task.ID] = owner
					claimed = append(claimed, l.Task.ID)
					if l.Token == "" {
						t.Errorf("lease %s has no token", l.Task.ID)
					}
					if l.Owner != owner {
						t.Errorf("lease %s owner = %q, want %q", l.Task.ID, l.Owner, owner)
					}
				}
				mu.Unlock()
			}
		}(w)
	}
	wg.Wait()

	if failures != 0 {
		t.Fatalf("%d claim failures", failures)
	}
	if len(claimed) != tasks {
		t.Fatalf("claimed %d tasks, want %d", len(claimed), tasks)
	}
	seen := make(map[string]bool, tasks)
	for _, id := range claimed {
		if seen[id] {
			t.Fatalf("task %s claimed more than once", id)
		}
		seen[id] = true
	}

	// Every task must be RUNNING with exactly one attempt recorded.
	tasksList, err := fx.repo.ListTasks(ctx, fx.runID)
	if err != nil {
		t.Fatalf("ListTasks: %v", err)
	}
	for _, task := range tasksList {
		if task.Status != work.TaskRunning {
			t.Errorf("task %s status = %s, want RUNNING", task.ID, task.Status)
		}
		if task.Attempts != 1 {
			t.Errorf("task %s attempts = %d, want 1", task.ID, task.Attempts)
		}
	}
}

func TestClaimLeaseTokensAreUnique(t *testing.T) {
	fx := newWorkFixture(t, 6)
	ctx := context.Background()

	leases, err := fx.repo.Claim(ctx, work.ClaimOptions{RunID: fx.runID, Owner: "w", LeaseFor: time.Minute, Limit: 6})
	if err != nil {
		t.Fatalf("claim: %v", err)
	}
	seen := make(map[string]bool)
	for _, l := range leases {
		if seen[l.Token] {
			t.Fatalf("duplicate lease token %q", l.Token)
		}
		seen[l.Token] = true
		if l.Expires.Before(time.Now()) {
			t.Errorf("lease already expired: %s", l.Expires)
		}
	}
}

func TestClaimRefusesOptions(t *testing.T) {
	fx := newWorkFixture(t, 1)
	ctx := context.Background()

	cases := []work.ClaimOptions{
		{RunID: fx.runID, Owner: "", LeaseFor: time.Minute, Limit: 1},
		{RunID: fx.runID, Owner: "w", LeaseFor: 0, Limit: 1},
		{RunID: fx.runID, Owner: "w", LeaseFor: time.Minute, Limit: 0},
		{RunID: fx.runID, Owner: "w", LeaseFor: time.Minute, Limit: 33},
	}
	for i, opts := range cases {
		if _, err := fx.repo.Claim(ctx, opts); err == nil {
			t.Errorf("case %d: invalid options accepted", i)
		}
	}
}

func TestClaimOnEmptyBoard(t *testing.T) {
	fx := newWorkFixture(t, 0)
	if _, err := fx.repo.Claim(context.Background(), work.ClaimOptions{
		RunID: fx.runID, Owner: "w", LeaseFor: time.Minute, Limit: 1,
	}); !errors.Is(err, work.ErrNoTaskAvailable) {
		t.Fatalf("claim empty = %v, want ErrNoTaskAvailable", err)
	}
}

// --- lease expiry and reclaim -----------------------------------------------

func TestExpiredLeaseIsReclaimed(t *testing.T) {
	fx := newWorkFixture(t, 1)
	ctx := context.Background()

	leases, err := fx.repo.Claim(ctx, work.ClaimOptions{RunID: fx.runID, Owner: "w1", LeaseFor: 1 * time.Second, Limit: 1})
	if err != nil {
		t.Fatalf("claim: %v", err)
	}
	taskID := leases[0].Task.ID

	// Not yet expired: reclaim must be a no-op.
	reclaimed, failed, err := fx.repo.ReclaimExpired(ctx, 64)
	if err != nil {
		t.Fatalf("reclaim: %v", err)
	}
	if reclaimed != 0 || failed != 0 {
		t.Fatalf("reclaim before expiry = %d/%d, want 0/0", reclaimed, failed)
	}

	// A second claimer cannot take a leased task.
	if _, err := fx.repo.Claim(ctx, work.ClaimOptions{RunID: fx.runID, Owner: "w2", LeaseFor: time.Minute, Limit: 1}); !errors.Is(err, work.ErrNoTaskAvailable) {
		t.Fatalf("claim while leased = %v, want ErrNoTaskAvailable", err)
	}

	time.Sleep(1100 * time.Millisecond)

	reclaimed, failed, err = fx.repo.ReclaimExpired(ctx, 64)
	if err != nil {
		t.Fatalf("reclaim after expiry: %v", err)
	}
	if reclaimed != 1 || failed != 0 {
		t.Fatalf("reclaim = %d/%d, want 1/0", reclaimed, failed)
	}

	task, err := fx.repo.GetTask(ctx, taskID)
	if err != nil {
		t.Fatalf("GetTask: %v", err)
	}
	if task.Status != work.TaskPending {
		t.Fatalf("status after reclaim = %s, want PENDING", task.Status)
	}
	if task.LeaseToken != "" || task.LeaseOwner != "" {
		t.Fatalf("lease not cleared: owner=%q token=%q", task.LeaseOwner, task.LeaseToken)
	}
	if task.Attempts != 1 {
		t.Fatalf("attempts = %d, want 1 (reclaim does not add an attempt)", task.Attempts)
	}

	// Re-claiming mints a NEW token: the old worker must not get the same one.
	again, err := fx.repo.Claim(ctx, work.ClaimOptions{RunID: fx.runID, Owner: "w3", LeaseFor: time.Minute, Limit: 1})
	if err != nil {
		t.Fatalf("re-claim: %v", err)
	}
	if again[0].Token == leases[0].Token {
		t.Fatal("lease token was reused after reclaim")
	}
	if again[0].Task.Attempts != 2 {
		t.Fatalf("attempts after re-claim = %d, want 2", again[0].Task.Attempts)
	}
}

func TestReclaimFailsWhenRetryCeilingReached(t *testing.T) {
	fx := newWorkFixture(t, 1)
	ctx := context.Background()

	// Consume every attempt by claiming and letting the lease expire.
	for attempt := 1; attempt <= work.DefaultMaxAttempts; attempt++ {
		leases, err := fx.repo.Claim(ctx, work.ClaimOptions{
			RunID: fx.runID, Owner: "w", LeaseFor: 1 * time.Second, Limit: 1,
		})
		if err != nil {
			t.Fatalf("claim attempt %d: %v", attempt, err)
		}
		if leases[0].Task.Attempts != attempt {
			t.Fatalf("attempt counter = %d, want %d", leases[0].Task.Attempts, attempt)
		}
		time.Sleep(1050 * time.Millisecond)
		if _, _, err := fx.repo.ReclaimExpired(ctx, 64); err != nil {
			t.Fatalf("reclaim: %v", err)
		}
	}

	// The ceiling is reached: the task must be terminal and unclaimable.
	task, err := fx.repo.GetTask(ctx, fmt.Sprintf("task-%s-00", sanitize(t.Name())))
	if err != nil {
		t.Fatalf("GetTask: %v", err)
	}
	if task.Status != work.TaskFailed {
		t.Fatalf("status after exceeded retries = %s, want FAILED", task.Status)
	}
	if _, err := fx.repo.Claim(ctx, work.ClaimOptions{RunID: fx.runID, Owner: "w", LeaseFor: time.Minute, Limit: 1}); !errors.Is(err, work.ErrNoTaskAvailable) {
		t.Fatalf("claim after ceiling = %v, want ErrNoTaskAvailable", err)
	}
}

func TestExtendRequiresCurrentToken(t *testing.T) {
	fx := newWorkFixture(t, 1)
	ctx := context.Background()

	leases, err := fx.repo.Claim(ctx, work.ClaimOptions{RunID: fx.runID, Owner: "w", LeaseFor: time.Second, Limit: 1})
	if err != nil {
		t.Fatalf("claim: %v", err)
	}
	taskID, token := leases[0].Task.ID, leases[0].Token

	if _, err := fx.repo.Extend(ctx, taskID, token, time.Minute); err != nil {
		t.Fatalf("extend with current token: %v", err)
	}
	if _, err := fx.repo.Extend(ctx, taskID, "not-the-token", time.Minute); !errors.Is(err, work.ErrLeaseLost) {
		t.Fatalf("extend with wrong token = %v, want ErrLeaseLost", err)
	}
}

// --- fencing: late submissions ----------------------------------------------

func TestLateSubmissionAfterReclaimIsRejected(t *testing.T) {
	fx := newWorkFixture(t, 1)
	ctx := context.Background()

	old, err := fx.repo.Claim(ctx, work.ClaimOptions{RunID: fx.runID, Owner: "old-worker", LeaseFor: time.Second, Limit: 1})
	if err != nil {
		t.Fatalf("claim: %v", err)
	}
	oldTask, oldToken := old[0].Task.ID, old[0].Token

	time.Sleep(1050 * time.Millisecond)
	if _, _, err := fx.repo.ReclaimExpired(ctx, 64); err != nil {
		t.Fatalf("reclaim: %v", err)
	}
	fresh, err := fx.repo.Claim(ctx, work.ClaimOptions{RunID: fx.runID, Owner: "new-worker", LeaseFor: time.Minute, Limit: 1})
	if err != nil {
		t.Fatalf("re-claim: %v", err)
	}

	// The old worker finishes late. Its token no longer holds the lease.
	if _, err := fx.repo.Complete(ctx, oldTask, oldToken, json.RawMessage(`{"stale":true}`)); !errors.Is(err, work.ErrLeaseLost) {
		t.Fatalf("late completion = %v, want ErrLeaseLost", err)
	}

	task, err := fx.repo.GetTask(ctx, oldTask)
	if err != nil {
		t.Fatalf("GetTask: %v", err)
	}
	if task.Status != work.TaskRunning {
		t.Fatalf("late submission changed status to %s", task.Status)
	}
	if task.LastError == "stale" {
		t.Fatal("late submission wrote its result")
	}

	// The new holder can still finish.
	if _, err := fx.repo.Complete(ctx, fresh[0].Task.ID, fresh[0].Token, json.RawMessage(`{"ok":true}`)); err != nil {
		t.Fatalf("new worker completion: %v", err)
	}
}

func TestLateFailureAfterReclaimIsRejected(t *testing.T) {
	fx := newWorkFixture(t, 1)
	ctx := context.Background()

	old, err := fx.repo.Claim(ctx, work.ClaimOptions{RunID: fx.runID, Owner: "old", LeaseFor: time.Second, Limit: 1})
	if err != nil {
		t.Fatalf("claim: %v", err)
	}
	time.Sleep(1050 * time.Millisecond)
	if _, _, err := fx.repo.ReclaimExpired(ctx, 64); err != nil {
		t.Fatalf("reclaim: %v", err)
	}

	if _, err := fx.repo.Fail(ctx, old[0].Task.ID, old[0].Token, "late failure"); !errors.Is(err, work.ErrLeaseLost) {
		t.Fatalf("late failure = %v, want ErrLeaseLost", err)
	}
	if _, err := fx.repo.MarkUnverified(ctx, old[0].Task.ID, old[0].Token, "late"); !errors.Is(err, work.ErrLeaseLost) {
		t.Fatalf("late unverified = %v, want ErrLeaseLost", err)
	}
}

func TestDoubleCompletionIsFenced(t *testing.T) {
	fx := newWorkFixture(t, 1)
	ctx := context.Background()

	leases, err := fx.repo.Claim(ctx, work.ClaimOptions{RunID: fx.runID, Owner: "w", LeaseFor: time.Minute, Limit: 1})
	if err != nil {
		t.Fatalf("claim: %v", err)
	}
	taskID, token := leases[0].Task.ID, leases[0].Token

	if _, err := fx.repo.Complete(ctx, taskID, token, json.RawMessage(`{"n":1}`)); err != nil {
		t.Fatalf("first completion: %v", err)
	}
	// The same token cannot complete twice: the row is no longer RUNNING.
	if _, err := fx.repo.Complete(ctx, taskID, token, json.RawMessage(`{"n":2}`)); !errors.Is(err, work.ErrLeaseLost) {
		t.Fatalf("second completion = %v, want ErrLeaseLost", err)
	}

	task, err := fx.repo.GetTask(ctx, taskID)
	if err != nil {
		t.Fatalf("GetTask: %v", err)
	}
	if string(task.Result) != `{"n": 1}` && string(task.Result) != `{"n":1}` {
		t.Fatalf("result overwritten: %s", task.Result)
	}
}

// --- retry semantics --------------------------------------------------------

func TestFailReturnsTaskToQueueWithNewToken(t *testing.T) {
	fx := newWorkFixture(t, 1)
	ctx := context.Background()

	lease, err := fx.repo.Claim(ctx, work.ClaimOptions{RunID: fx.runID, Owner: "w", LeaseFor: time.Minute, Limit: 1})
	if err != nil {
		t.Fatalf("claim: %v", err)
	}

	task, err := fx.repo.Fail(ctx, lease[0].Task.ID, lease[0].Token, "transient error")
	if err != nil {
		t.Fatalf("fail: %v", err)
	}
	if task.Status != work.TaskPending {
		t.Fatalf("status after fail with retries left = %s, want PENDING", task.Status)
	}
	if task.LastError != "transient error" {
		t.Errorf("last_error = %q", task.LastError)
	}

	again, err := fx.repo.Claim(ctx, work.ClaimOptions{RunID: fx.runID, Owner: "w", LeaseFor: time.Minute, Limit: 1})
	if err != nil {
		t.Fatalf("re-claim: %v", err)
	}
	if again[0].Token == lease[0].Token {
		t.Fatal("retry reused the previous lease token")
	}
	if again[0].Task.Attempts != 2 {
		t.Fatalf("attempts = %d, want 2", again[0].Task.Attempts)
	}
}

func TestFailAtCeilingBecomesTerminal(t *testing.T) {
	fx := newWorkFixture(t, 1)
	ctx := context.Background()

	var last work.Task
	for attempt := 0; attempt < work.DefaultMaxAttempts; attempt++ {
		lease, err := fx.repo.Claim(ctx, work.ClaimOptions{RunID: fx.runID, Owner: "w", LeaseFor: time.Minute, Limit: 1})
		if err != nil {
			t.Fatalf("claim attempt %d: %v", attempt, err)
		}
		last, err = fx.repo.Fail(ctx, lease[0].Task.ID, lease[0].Token, "boom")
		if err != nil {
			t.Fatalf("fail attempt %d: %v", attempt, err)
		}
	}

	if last.Status != work.TaskFailed {
		t.Fatalf("status at ceiling = %s, want FAILED", last.Status)
	}
	if _, err := fx.repo.Claim(ctx, work.ClaimOptions{RunID: fx.runID, Owner: "w", LeaseFor: time.Minute, Limit: 1}); !errors.Is(err, work.ErrNoTaskAvailable) {
		t.Fatalf("claim after ceiling = %v, want ErrNoTaskAvailable", err)
	}
}

func TestUnverifiedIsTerminalAndNeverRetried(t *testing.T) {
	fx := newWorkFixture(t, 1)
	ctx := context.Background()

	lease, err := fx.repo.Claim(ctx, work.ClaimOptions{RunID: fx.runID, Owner: "w", LeaseFor: time.Minute, Limit: 1})
	if err != nil {
		t.Fatalf("claim: %v", err)
	}
	task, err := fx.repo.MarkUnverified(ctx, lease[0].Task.ID, lease[0].Token, "outcome unknown")
	if err != nil {
		t.Fatalf("mark unverified: %v", err)
	}
	if task.Status != work.TaskUnverified {
		t.Fatalf("status = %s, want UNVERIFIED", task.Status)
	}
	if _, err := fx.repo.Claim(ctx, work.ClaimOptions{RunID: fx.runID, Owner: "w", LeaseFor: time.Minute, Limit: 1}); !errors.Is(err, work.ErrNoTaskAvailable) {
		t.Fatalf("claim after unverified = %v, want ErrNoTaskAvailable", err)
	}
}

// --- idempotent planning ----------------------------------------------------

func TestCreateTaskIsIdempotentPerIntentKey(t *testing.T) {
	fx := newWorkFixture(t, 0)
	ctx := context.Background()

	task := work.Task{
		ID: "task-idem-1", IntentID: fx.intentID, RunID: fx.runID, Key: "same-key", Kind: "echo",
	}
	first, created, err := fx.repo.CreateTask(ctx, task)
	if err != nil || !created {
		t.Fatalf("first create: created=%v err=%v", created, err)
	}

	// Same intent+key, different id: must NOT create a second executable unit.
	task.ID = "task-idem-2"
	second, created, err := fx.repo.CreateTask(ctx, task)
	if err != nil {
		t.Fatalf("second create: %v", err)
	}
	if created {
		t.Fatal("duplicate planning created a second task")
	}
	if second.ID != first.ID {
		t.Fatalf("returned task = %s, want the existing %s", second.ID, first.ID)
	}

	tasks, err := fx.repo.ListTasks(ctx, fx.runID)
	if err != nil {
		t.Fatalf("ListTasks: %v", err)
	}
	if len(tasks) != 1 {
		t.Fatalf("task count = %d, want 1", len(tasks))
	}
}

// --- intent aggregate -------------------------------------------------------

func TestIntentStatusAggregatesTaskOutcomes(t *testing.T) {
	fx := newWorkFixture(t, 2)
	ctx := context.Background()

	assertIntent := func(want work.IntentStatus) {
		t.Helper()
		got, err := fx.repo.IntentStatusOf(ctx, fx.intentID)
		if err != nil {
			t.Fatalf("IntentStatusOf: %v", err)
		}
		if got != want {
			t.Fatalf("intent status = %s, want %s", got, want)
		}
	}

	assertIntent(work.IntentPending)

	first, err := fx.repo.Claim(ctx, work.ClaimOptions{RunID: fx.runID, Owner: "w", LeaseFor: time.Minute, Limit: 1})
	if err != nil {
		t.Fatalf("claim: %v", err)
	}
	assertIntent(work.IntentActive)

	if _, err := fx.repo.Complete(ctx, first[0].Task.ID, first[0].Token, nil); err != nil {
		t.Fatalf("complete: %v", err)
	}
	assertIntent(work.IntentActive) // one task still pending

	second, err := fx.repo.Claim(ctx, work.ClaimOptions{RunID: fx.runID, Owner: "w", LeaseFor: time.Minute, Limit: 1})
	if err != nil {
		t.Fatalf("claim 2: %v", err)
	}
	if _, err := fx.repo.Complete(ctx, second[0].Task.ID, second[0].Token, nil); err != nil {
		t.Fatalf("complete 2: %v", err)
	}
	assertIntent(work.IntentDone)
}

func TestIntentFailsWhenAnyTaskFails(t *testing.T) {
	fx := newWorkFixture(t, 1)
	ctx := context.Background()

	lease, err := fx.repo.Claim(ctx, work.ClaimOptions{RunID: fx.runID, Owner: "w", LeaseFor: time.Minute, Limit: 1})
	if err != nil {
		t.Fatalf("claim: %v", err)
	}
	// Exhaust retries so the task is terminally FAILED.
	var last work.Task
	for attempt := 0; attempt < work.DefaultMaxAttempts; attempt++ {
		if attempt > 0 {
			again, claimErr := fx.repo.Claim(ctx, work.ClaimOptions{RunID: fx.runID, Owner: "w", LeaseFor: time.Minute, Limit: 1})
			if claimErr != nil {
				t.Fatalf("claim %d: %v", attempt, claimErr)
			}
			lease = again
		}
		last, err = fx.repo.Fail(ctx, lease[0].Task.ID, lease[0].Token, "boom")
		if err != nil {
			t.Fatalf("fail: %v", err)
		}
	}
	if last.Status != work.TaskFailed {
		t.Fatalf("task status = %s", last.Status)
	}
	got, err := fx.repo.IntentStatusOf(ctx, fx.intentID)
	if err != nil {
		t.Fatalf("IntentStatusOf: %v", err)
	}
	if got != work.IntentFailed {
		t.Fatalf("intent status = %s, want FAILED", got)
	}
}

// --- schema invariants ------------------------------------------------------

func TestTaskLeaseConstraints(t *testing.T) {
	fx := newWorkFixture(t, 1)
	ctx := context.Background()

	pool := fx.store.Pool()
	taskID := fmt.Sprintf("task-%s-00", sanitize(t.Name()))

	// RUNNING without a lease must be rejected by the schema.
	_, err := pool.Exec(ctx, `update tasks set status = 'RUNNING' where id = $1`, taskID)
	if err == nil {
		t.Fatal("schema accepted RUNNING without a lease")
	}
	if code, ok := work.PgErrorCode(err); !ok || code != "23514" {
		t.Fatalf("expected check_violation, got %v", err)
	}

	// Partial lease must be rejected.
	_, err = pool.Exec(ctx, `update tasks set lease_owner = 'w' where id = $1`, taskID)
	if err == nil {
		t.Fatal("schema accepted a partial lease")
	}

	// Unknown status must be rejected.
	_, err = pool.Exec(ctx, `update tasks set status = 'WHATEVER' where id = $1`, taskID)
	if err == nil {
		t.Fatal("schema accepted an unknown task status")
	}
}

func TestIntentStatusIsNotALeaseHolder(t *testing.T) {
	fx := newWorkFixture(t, 0)
	ctx := context.Background()

	// intents must have no lease columns at all: the lease lives on tasks only.
	rows, err := fx.store.Pool().Query(ctx, `
		select column_name from information_schema.columns
		 where table_schema = 'public' and table_name = 'intents'`)
	if err != nil {
		t.Fatalf("columns: %v", err)
	}
	defer rows.Close()

	for rows.Next() {
		var name string
		if err := rows.Scan(&name); err != nil {
			t.Fatalf("scan: %v", err)
		}
		if strings.HasPrefix(name, "lease_") {
			t.Fatalf("intents must not carry lease columns, found %q", name)
		}
	}
	if err := rows.Err(); err != nil {
		t.Fatalf("rows: %v", err)
	}
}

func TestClaimDoesNotCrossRunBoundary(t *testing.T) {
	fx := newWorkFixture(t, 2)
	ctx := context.Background()

	// A second run in the same database must be invisible to a run-scoped claim.
	runs := engine.NewRepository(fx.store)
	if _, err := runs.Create(ctx, "run-other", "other run", nil); err != nil {
		t.Fatalf("create other run: %v", err)
	}
	if _, err := fx.repo.CreateIntent(ctx, work.Intent{
		ID: "intent-other", RunID: "run-other", Key: "k", Goal: "g",
	}); err != nil {
		t.Fatalf("create other intent: %v", err)
	}
	if _, _, err := fx.repo.CreateTask(ctx, work.Task{
		ID: "task-other", IntentID: "intent-other", RunID: "run-other", Key: "k", Kind: "echo",
	}); err != nil {
		t.Fatalf("create other task: %v", err)
	}

	leases, err := fx.repo.Claim(ctx, work.ClaimOptions{
		RunID: fx.runID, Owner: "w", LeaseFor: time.Minute, Limit: 10,
	})
	if err != nil {
		t.Fatalf("claim: %v", err)
	}
	for _, l := range leases {
		if l.Task.RunID != fx.runID {
			t.Fatalf("claim leaked across runs: got %s", l.Task.RunID)
		}
	}
	if len(leases) != 2 {
		t.Fatalf("claimed %d, want 2", len(leases))
	}
}

// TestClaimFiltersByIntentAndKey pins the additive claim filters added for T6-01 D1.
//
// Without them a caller could only claim by run and then discard unwanted leases,
// and every available disposition for an unwanted lease is destructive (Fail is
// terminal; there is no release-to-PENDING). The filter must therefore be exact.
func TestClaimFiltersByIntentAndKey(t *testing.T) {
	fx := newWorkFixture(t, 1)
	ctx := context.Background()

	// A second intent in the same run, with its own task.
	if _, err := fx.repo.CreateIntent(ctx, work.Intent{
		ID: "intent-other-" + sanitize(t.Name()), RunID: fx.runID, Key: "other", Goal: "other",
	}); err != nil {
		t.Fatalf("other intent: %v", err)
	}
	otherIntent := "intent-other-" + sanitize(t.Name())
	if _, _, err := fx.repo.CreateTask(ctx, work.Task{
		ID: "task-other", IntentID: otherIntent, RunID: fx.runID, Key: "other-key", Kind: "echo",
	}); err != nil {
		t.Fatalf("other task: %v", err)
	}

	// Filter by intent: only that intent's task is leased.
	leases, err := fx.repo.Claim(ctx, work.ClaimOptions{
		RunID: fx.runID, IntentID: otherIntent, Owner: "w", LeaseFor: time.Minute, Limit: 5,
	})
	if err != nil {
		t.Fatalf("claim by intent: %v", err)
	}
	if len(leases) != 1 || leases[0].Task.IntentID != otherIntent {
		t.Fatalf("claim by intent leased %+v, want exactly the other intent's task", leases)
	}

	// Filter by intent+key: an unknown key yields nothing and leases nothing.
	leases, err = fx.repo.Claim(ctx, work.ClaimOptions{
		RunID: fx.runID, IntentID: fx.intentID, TaskKey: "no-such-key",
		Owner: "w", LeaseFor: time.Minute, Limit: 5,
	})
	// No claimable row is reported as ErrNoTaskAvailable (the documented zero result),
	// and nothing is leased.
	if !errors.Is(err, work.ErrNoTaskAvailable) {
		t.Fatalf("claim by missing key = %v, want ErrNoTaskAvailable", err)
	}
	if len(leases) != 0 {
		t.Fatalf("claim by missing key leased %d tasks, want 0", len(leases))
	}
}

// TestClaimRejectsATaskKeyWithoutAnIntent pins the validation that keeps the filter
// from being used to select a key across every intent of the run.
func TestClaimRejectsATaskKeyWithoutAnIntent(t *testing.T) {
	err := work.ClaimOptions{Owner: "w", LeaseFor: time.Minute, Limit: 1, TaskKey: "k"}.Validate()
	if err == nil {
		t.Fatal("a task key without an intent must be rejected")
	}
	if err := (work.ClaimOptions{Owner: "w", LeaseFor: time.Minute, Limit: 1, IntentID: "i", TaskKey: "k"}).Validate(); err != nil {
		t.Fatalf("intent+key must be valid: %v", err)
	}
}
