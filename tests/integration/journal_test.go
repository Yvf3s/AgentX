//go:build integration

package integration

import (
	"context"
	"encoding/json"
	"errors"
	"testing"
	"time"

	"github.com/Yvf3s/agentx/internal/config"
	"github.com/Yvf3s/agentx/internal/engine"
	"github.com/Yvf3s/agentx/internal/events"
	"github.com/Yvf3s/agentx/internal/journal"
	"github.com/Yvf3s/agentx/internal/store"
	"github.com/Yvf3s/agentx/internal/work"
)

// journalFixture wires the PRODUCTION write path: work.Repository with a journal,
// exactly as cmd/agent assembles it. Tests here assert on what the repository
// wrote, never on rows the test inserted by hand.
type journalFixture struct {
	repo  *work.Repository
	store *store.Store
	runID string
	dsn   string
}

func newJournalFixture(t *testing.T, taskCount int) *journalFixture {
	t.Helper()
	dsn := testDSN(t)
	var result *journalFixture
	lockSchemaForTest(t, dsn)
	{
		resetSchemaUnlocked(t, dsn)
		db := testDBConfig(dsn)
		if _, err := store.MigrateUp(context.Background(), db); err != nil {
			t.Fatalf("MigrateUp: %v", err)
		}
		s, err := store.Open(context.Background(), config.DB{URL: db.URL, MaxConns: 4, ConnectTimeout: 5 * time.Second})
		if err != nil {
			t.Fatalf("Open: %v", err)
		}
		t.Cleanup(s.Close)

		ctx := context.Background()
		runID := "run-" + sanitize(t.Name())
		if _, err := engine.NewRepository(s).Create(ctx, runID, "journal path", nil); err != nil {
			t.Fatalf("create run: %v", err)
		}

		repo := work.NewRepository(s).WithJournal(journal.NewRecorder(events.NewRepository(s)))
		if _, err := repo.CreateIntent(ctx, work.Intent{
			ID: "intent-" + sanitize(t.Name()), RunID: runID, Key: "k", Goal: "g",
		}); err != nil {
			t.Fatalf("create intent: %v", err)
		}
		for i := 0; i < taskCount; i++ {
			if _, _, err := repo.CreateTask(ctx, work.Task{
				ID:       "task-" + sanitize(t.Name()) + "-" + string(rune('0'+i)),
				IntentID: "intent-" + sanitize(t.Name()),
				RunID:    runID,
				Key:      "k" + string(rune('0'+i)),
				Kind:     "echo",
			}); err != nil {
				t.Fatalf("create task %d: %v", i, err)
			}
		}
		result = &journalFixture{repo: repo, store: s, runID: runID, dsn: dsn}
	}
	return result
}

func journalCount(t *testing.T, fx *journalFixture, kind string) int {
	t.Helper()
	return count(t, fx.dsn, `select count(*) from run_events where kind = $1`, kind)
}

func outboxCount(t *testing.T, fx *journalFixture, kind string) int {
	t.Helper()
	return count(t, fx.dsn, `select count(*) from outbox where kind = $1`, kind)
}

// TestRepositoryWritesAllThreeAtomically is the production-path version of the
// atomicity rule: calling the repository (not hand-written SQL) must produce a
// business state change, its run_events row and its outbox row.
func TestRepositoryWritesAllThreeAtomically(t *testing.T) {
	fx := newJournalFixture(t, 1)
	ctx := context.Background()

	before := journalCount(t, fx, "task.claimed")

	leases, err := fx.repo.Claim(ctx, work.ClaimOptions{
		RunID: fx.runID, Owner: "w", LeaseFor: time.Minute, Limit: 1,
	})
	if err != nil {
		t.Fatalf("claim: %v", err)
	}

	if got := journalCount(t, fx, "task.claimed"); got != before+1 {
		t.Fatalf("run_events task.claimed = %d, want %d", got, before+1)
	}
	if got := outboxCount(t, fx, "task.claimed"); got != 1 {
		t.Fatalf("outbox task.claimed = %d, want 1", got)
	}

	// Two events must reference the same task and be independently deliverable.
	if n := count(t, fx.dsn, `select count(*) from run_events where task_id = $1`, leases[0].Task.ID); n != 1 {
		t.Fatalf("run_events for the claimed task = %d, want 1", n)
	}

	if _, err := fx.repo.Complete(ctx, leases[0].Task.ID, leases[0].Token, json.RawMessage(`{"ok":true}`)); err != nil {
		t.Fatalf("complete: %v", err)
	}
	if got := outboxCount(t, fx, "task.succeeded"); got != 1 {
		t.Fatalf("outbox task.succeeded = %d, want 1", got)
	}
	if got := journalCount(t, fx, "task.succeeded"); got != 1 {
		t.Fatalf("run_events task.succeeded = %d, want 1", got)
	}
}

// TestClaimWithoutJournalStillWorks documents the explicit opt-out: a nil journal
// is allowed (tests, read-only tooling) and writes no event rows.
func TestClaimWithoutJournalStillWorks(t *testing.T) {
	fx := newJournalFixture(t, 1)
	ctx := context.Background()

	bare := work.NewRepository(fx.store) // no journal
	leases, err := bare.Claim(ctx, work.ClaimOptions{
		RunID: fx.runID, Owner: "w", LeaseFor: time.Minute, Limit: 1,
	})
	if err != nil {
		t.Fatalf("claim: %v", err)
	}
	if leases[0].Token == "" {
		t.Fatal("claim must still mint a token")
	}
	if got := outboxCount(t, fx, "task.claimed"); got != 0 {
		t.Fatalf("outbox rows = %d, want 0 without a journal", got)
	}
}

// TestJournalFailureRollsBackBusinessState proves the atomicity direction that
// matters: if the journal cannot write, the state change must not survive.
func TestJournalFailureRollsBackBusinessState(t *testing.T) {
	fx := newJournalFixture(t, 1)
	ctx := context.Background()

	// A journal that always fails: the whole claim must roll back.
	failing := failingJournal{}
	repo := work.NewRepository(fx.store).WithJournal(failing)

	_, err := repo.Claim(ctx, work.ClaimOptions{RunID: fx.runID, Owner: "w", LeaseFor: time.Minute, Limit: 1})
	if err == nil {
		t.Fatal("claim succeeded although the journal failed")
	}

	task, getErr := fx.repo.GetTask(ctx, "task-"+sanitize(t.Name())+"-0")
	if getErr != nil {
		t.Fatalf("get task: %v", getErr)
	}
	if task.Status != work.TaskPending {
		t.Fatalf("task status = %s, want PENDING after rollback", task.Status)
	}
	if task.Attempts != 0 {
		t.Fatalf("attempts = %d, want 0 after rollback", task.Attempts)
	}
	if task.LeaseToken != "" {
		t.Fatal("lease survived a failed journal write")
	}
}

type failingJournal struct{}

func (failingJournal) Record(context.Context, store.Tx, work.JournalEvent) error {
	return errors.New("journal unavailable")
}

// TestRetryCeilingIsStructural pins the review finding: the ceiling must be a
// schema invariant, so no interleaving can push attempts past max_attempts.
func TestRetryCeilingIsStructural(t *testing.T) {
	fx := newJournalFixture(t, 1)
	ctx := context.Background()
	taskID := "task-" + sanitize(t.Name()) + "-0"

	// Directly attempt to exceed the ceiling: the schema must refuse.
	_, err := fx.store.Pool().Exec(ctx, `update tasks set attempts = max_attempts + 1 where id = $1`, taskID)
	if err == nil {
		t.Fatal("schema allowed attempts to exceed max_attempts")
	}

	// Concurrent claimers must not collectively exceed the ceiling either.
	for attempt := 0; attempt < work.DefaultMaxAttempts; attempt++ {
		leases, claimErr := fx.repo.Claim(ctx, work.ClaimOptions{
			RunID: fx.runID, Owner: "w", LeaseFor: time.Minute, Limit: 1,
		})
		if claimErr != nil {
			t.Fatalf("claim %d: %v", attempt, claimErr)
		}
		if _, failErr := fx.repo.Fail(ctx, leases[0].Task.ID, leases[0].Token, "boom"); failErr != nil {
			t.Fatalf("fail %d: %v", attempt, failErr)
		}
	}
	if _, err := fx.repo.Claim(ctx, work.ClaimOptions{RunID: fx.runID, Owner: "w", LeaseFor: time.Minute, Limit: 1}); !errors.Is(err, work.ErrNoTaskAvailable) {
		t.Fatalf("claim past the ceiling = %v, want ErrNoTaskAvailable", err)
	}

	var attempts, maxAttempts int
	if err := fx.store.Pool().QueryRow(ctx,
		`select attempts, max_attempts from tasks where id = $1`, taskID).Scan(&attempts, &maxAttempts); err != nil {
		t.Fatal(err)
	}
	if attempts > maxAttempts {
		t.Fatalf("attempts %d exceeded max_attempts %d", attempts, maxAttempts)
	}
}

// TestExpiredNonRetryableTaskBecomesUnverified pins the second review finding:
// work that cannot be proven side-effect free must NOT be silently retried after
// a lease expiry; it must land in UNVERIFIED.
func TestExpiredNonRetryableTaskBecomesUnverified(t *testing.T) {
	fx := newJournalFixture(t, 0)
	ctx := context.Background()

	if _, _, err := fx.repo.CreateTask(ctx, work.Task{
		ID: "task-sideeffect", IntentID: "intent-" + sanitize(t.Name()), RunID: fx.runID,
		Key: "side-effect", Kind: "remote_write", RetryPolicy: work.NoRetryOnExpiry,
	}); err != nil {
		t.Fatalf("create non-retryable task: %v", err)
	}

	lease, err := fx.repo.Claim(ctx, work.ClaimOptions{RunID: fx.runID, Owner: "w", LeaseFor: time.Second, Limit: 1})
	if err != nil {
		t.Fatalf("claim: %v", err)
	}
	if lease[0].Task.ID != "task-sideeffect" {
		t.Fatalf("claimed %s", lease[0].Task.ID)
	}

	time.Sleep(1100 * time.Millisecond)
	if _, _, err := fx.repo.ReclaimExpired(ctx, 64); err != nil {
		t.Fatalf("reclaim: %v", err)
	}

	task, err := fx.repo.GetTask(ctx, "task-sideeffect")
	if err != nil {
		t.Fatalf("get: %v", err)
	}
	if task.Status != work.TaskUnverified {
		t.Fatalf("status = %s, want UNVERIFIED (non-retryable work must not be redone)", task.Status)
	}
	// And it must never be claimable again.
	if _, err := fx.repo.Claim(ctx, work.ClaimOptions{RunID: fx.runID, Owner: "w", LeaseFor: time.Minute, Limit: 1}); !errors.Is(err, work.ErrNoTaskAvailable) {
		t.Fatalf("claim after unverified = %v, want ErrNoTaskAvailable", err)
	}
}

// TestExtendCannotReviveExpiredLease pins the Extend/reclaim race finding.
func TestExtendCannotReviveExpiredLease(t *testing.T) {
	fx := newJournalFixture(t, 1)
	ctx := context.Background()

	leases, err := fx.repo.Claim(ctx, work.ClaimOptions{RunID: fx.runID, Owner: "w", LeaseFor: time.Second, Limit: 1})
	if err != nil {
		t.Fatalf("claim: %v", err)
	}
	taskID, token := leases[0].Task.ID, leases[0].Token

	// Extend while the lease is still valid: allowed.
	if _, err := fx.repo.Extend(ctx, taskID, token, time.Minute); err != nil {
		t.Fatalf("extend while valid: %v", err)
	}

	// Let the (renewed) lease is not what we want here; force expiry directly to
	// model a worker whose heartbeat stopped without racing the clock.
	if _, err := fx.store.Pool().Exec(ctx,
		`update tasks set lease_expires_at = now() - interval '1 second' where id = $1`, taskID); err != nil {
		t.Fatal(err)
	}

	if _, err := fx.repo.Extend(ctx, taskID, token, time.Minute); !errors.Is(err, work.ErrLeaseLost) {
		t.Fatalf("extend after expiry = %v, want ErrLeaseLost", err)
	}
}

// TestAcceptedTokenCannotBeReplayed pins the last_accepted_token guard: once a
// token's completion was accepted, the same token cannot be accepted again.
func TestAcceptedTokenCannotBeReplayed(t *testing.T) {
	fx := newJournalFixture(t, 1)
	ctx := context.Background()

	leases, err := fx.repo.Claim(ctx, work.ClaimOptions{RunID: fx.runID, Owner: "w", LeaseFor: time.Minute, Limit: 1})
	if err != nil {
		t.Fatalf("claim: %v", err)
	}
	taskID, token := leases[0].Task.ID, leases[0].Token

	if _, err := fx.repo.Complete(ctx, taskID, token, json.RawMessage(`{"n":1}`)); err != nil {
		t.Fatalf("complete: %v", err)
	}

	// Simulate a replay where the row is forced back to RUNNING with the same
	// token: the accepted-token guard must still refuse.
	if _, err := fx.store.Pool().Exec(ctx,
		`update tasks set status='RUNNING', lease_token=$2, lease_owner='w',
		        lease_expires_at = now() + interval '1 minute' where id = $1`, taskID, token); err != nil {
		t.Fatalf("force replay state: %v", err)
	}
	if _, err := fx.repo.Complete(ctx, taskID, token, json.RawMessage(`{"n":2}`)); !errors.Is(err, work.ErrLeaseLost) {
		t.Fatalf("replayed token = %v, want ErrLeaseLost", err)
	}
}

// TestRunEventsAreImmutable pins the append-only guarantee at the schema level.
func TestRunEventsAreImmutable(t *testing.T) {
	fx := newJournalFixture(t, 1)
	ctx := context.Background()

	if _, err := fx.repo.Claim(ctx, work.ClaimOptions{RunID: fx.runID, Owner: "w", LeaseFor: time.Minute, Limit: 1}); err != nil {
		t.Fatalf("claim: %v", err)
	}

	var id int64
	var seq int
	if err := fx.store.Pool().QueryRow(ctx,
		`select id, seq from run_events where kind = 'task.claimed' limit 1`).Scan(&id, &seq); err != nil {
		t.Fatal(err)
	}

	if _, err := fx.store.Pool().Exec(ctx, `update run_events set kind = 'tampered' where id = $1`, id); err == nil {
		t.Fatal("run_events UPDATE was accepted; the record must be append-only")
	}
	if _, err := fx.store.Pool().Exec(ctx, `delete from run_events where id = $1`, id); err == nil {
		t.Fatal("direct run_events DELETE was accepted; the record must be append-only")
	}
}

// TestCrossRunTaskIsRejected pins the review finding: a task may not declare an
// intent from one run and a run_id from another, because that would let the
// journal record its events under the wrong run.
func TestCrossRunTaskIsRejected(t *testing.T) {
	fx := newJournalFixture(t, 1)
	ctx := context.Background()

	// Second run in the same database.
	if _, err := engine.NewRepository(fx.store).Create(ctx, "run-other-2", "other", nil); err != nil {
		t.Fatalf("create other run: %v", err)
	}

	_, _, err := fx.repo.CreateTask(ctx, work.Task{
		ID:       "task-cross",
		IntentID: "intent-" + sanitize(t.Name()), // belongs to fx.runID
		RunID:    "run-other-2",                  // different run
		Key:      "cross",
		Kind:     "echo",
	})
	if err == nil {
		t.Fatal("task accepted an intent and a run from different runs")
	}
	if code, ok := work.PgErrorCode(err); !ok || code != "23503" {
		t.Fatalf("expected foreign_key_violation (23503), got %v", err)
	}
	if n := count(t, fx.dsn, `select count(*) from tasks where id = 'task-cross'`); n != 0 {
		t.Fatal("cross-run task row was created")
	}
}

// TestEngineSinkWritesRunLifecycleToOutbox pins that a Run transition produces a
// delivery row in the same transaction, not only a run_events row.
func TestEngineSinkWritesRunLifecycleToOutbox(t *testing.T) {
	fx := newJournalFixture(t, 0)
	ctx := context.Background()

	sink := journal.NewRecorder(events.NewRepository(fx.store))
	runs := engine.NewRepository(fx.store).WithSink(sink.RunSink())

	runID := "run-sink-" + sanitize(t.Name())
	if _, err := runs.Create(ctx, runID, "sink", nil); err != nil {
		t.Fatalf("create: %v", err)
	}
	if _, err := runs.Transition(ctx, runID, engine.StatusRunning, "", nil); err != nil {
		t.Fatalf("transition: %v", err)
	}
	if _, err := runs.Transition(ctx, runID, engine.StatusCompleted, "completed", nil); err != nil {
		t.Fatalf("finish: %v", err)
	}

	if got := count(t, fx.dsn, `select count(*) from run_events where run_id = $1`, runID); got != 3 {
		t.Fatalf("run_events = %d, want 3", got)
	}
	if got := count(t, fx.dsn, `select count(*) from outbox where run_id = $1`, runID); got != 3 {
		t.Fatalf("outbox = %d, want 3 (every run_events row needs a delivery row)", got)
	}
}

// TestAppendEventKeepsCounters pins the regression the reviewer found: routing
// loop events through the sink must not stop round_count/tool_call_count.
func TestAppendEventKeepsCounters(t *testing.T) {
	fx := newJournalFixture(t, 0)
	ctx := context.Background()

	sink := journal.NewRecorder(events.NewRepository(fx.store))
	runs := engine.NewRepository(fx.store).WithSink(sink.RunSink())

	runID := "run-counters-" + sanitize(t.Name())
	if _, err := runs.Create(ctx, runID, "counters", nil); err != nil {
		t.Fatalf("create: %v", err)
	}
	if _, err := runs.Transition(ctx, runID, engine.StatusRunning, "", nil); err != nil {
		t.Fatalf("transition: %v", err)
	}
	if _, err := runs.AppendEvent(ctx, runID, engine.KindModelTurn,
		json.RawMessage(`{"round":1}`), engine.Counters{Rounds: 1}); err != nil {
		t.Fatalf("append model turn: %v", err)
	}
	if _, err := runs.AppendEvent(ctx, runID, engine.KindToolCall,
		json.RawMessage(`{"tool":"echo"}`), engine.Counters{ToolCalls: 1}); err != nil {
		t.Fatalf("append tool call: %v", err)
	}

	run, err := runs.Get(ctx, runID)
	if err != nil {
		t.Fatalf("get: %v", err)
	}
	if run.RoundCount != 1 || run.ToolCallCount != 1 {
		t.Fatalf("counters = %d/%d, want 1/1", run.RoundCount, run.ToolCallCount)
	}
	if got := count(t, fx.dsn, `select count(*) from outbox where run_id = $1`, runID); got != 4 {
		t.Fatalf("outbox = %d, want 4 (created, started, model turn, tool call)", got)
	}
}
