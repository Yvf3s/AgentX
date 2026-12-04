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
	"github.com/Yvf3s/agentx/internal/store"
	"github.com/Yvf3s/agentx/internal/work"
)

// TestRecoveryAfterProcessDeath simulates a worker that dies mid-lease: a new
// process opens its own pool and must be able to continue from the durable state
// without touching the dead process's memory.
func TestRecoveryAfterProcessDeath(t *testing.T) {
	dsn := testDSN(t)
	resetSchema(t, dsn)
	db := testDBConfig(dsn)
	if _, err := store.MigrateUp(context.Background(), db); err != nil {
		t.Fatalf("MigrateUp: %v", err)
	}
	ctx := context.Background()

	// --- process 1: creates the work and claims it, then "dies" ---
	first, err := store.Open(ctx, config.DB{URL: dsn, MaxConns: 2, ConnectTimeout: 5 * time.Second})
	if err != nil {
		t.Fatalf("open first pool: %v", err)
	}
	if _, err := engine.NewRepository(first).Create(ctx, "run-recovery", "recovery", nil); err != nil {
		t.Fatalf("create run: %v", err)
	}
	p1 := work.NewRepository(first)
	if _, err := p1.CreateIntent(ctx, work.Intent{ID: "intent-r", RunID: "run-recovery", Key: "k", Goal: "g"}); err != nil {
		t.Fatalf("create intent: %v", err)
	}
	for i := 0; i < 3; i++ {
		if _, _, err := p1.CreateTask(ctx, work.Task{
			ID: "task-r-" + string(rune('0'+i)), IntentID: "intent-r", RunID: "run-recovery",
			Key: "k" + string(rune('0'+i)), Kind: "echo",
		}); err != nil {
			t.Fatalf("create task %d: %v", i, err)
		}
	}

	leases, err := p1.Claim(ctx, work.ClaimOptions{RunID: "run-recovery", Owner: "dead-worker", LeaseFor: time.Second, Limit: 2})
	if err != nil {
		t.Fatalf("claim: %v", err)
	}
	// One task is finished before the crash, proving finished work is not redone.
	if _, err := p1.Complete(ctx, leases[0].Task.ID, leases[0].Token, json.RawMessage(`{"done":true}`)); err != nil {
		t.Fatalf("complete: %v", err)
	}
	deadToken := leases[1].Token
	deadTask := leases[1].Task.ID

	// The process dies: closing the pool is the only cleanup it gets.
	first.Close()

	// --- process 2: a brand-new pool, no shared memory ---
	second, err := store.Open(ctx, config.DB{URL: dsn, MaxConns: 2, ConnectTimeout: 5 * time.Second})
	if err != nil {
		t.Fatalf("open second pool: %v", err)
	}
	defer second.Close()
	p2 := work.NewRepository(second)

	// The finished task is never handed out again.
	all, err := p2.ListTasks(ctx, "run-recovery")
	if err != nil {
		t.Fatalf("list: %v", err)
	}
	var succeeded, running int
	for _, tk := range all {
		switch tk.Status {
		case work.TaskSucceeded:
			succeeded++
		case work.TaskRunning:
			running++
		}
	}
	if succeeded != 1 || running != 1 {
		t.Fatalf("after crash: succeeded=%d running=%d, want 1/1", succeeded, running)
	}

	// The dead worker cannot claim its own expired lease while it still holds it.
	time.Sleep(1100 * time.Millisecond)
	if err := second.Ping(ctx); err != nil {
		t.Fatalf("second process connectivity: %v", err)
	}

	reclaimed, failed, err := p2.ReclaimExpired(ctx, 64)
	if err != nil {
		t.Fatalf("reclaim: %v", err)
	}
	if reclaimed != 1 || failed != 0 {
		t.Fatalf("reclaim = %d/%d, want 1/0", reclaimed, failed)
	}

	// The new process picks up the recovered task and the never-started one.
	picked, err := p2.Claim(ctx, work.ClaimOptions{RunID: "run-recovery", Owner: "new-worker", LeaseFor: time.Minute, Limit: 5})
	if err != nil {
		t.Fatalf("claim after recovery: %v", err)
	}
	if len(picked) != 2 {
		t.Fatalf("claimed %d, want 2 (recovered + untouched)", len(picked))
	}

	// The dead worker's late write arrives after recovery and must be fenced.
	if _, err := p2.Complete(ctx, deadTask, deadToken, json.RawMessage(`{"stale":true}`)); !errors.Is(err, work.ErrLeaseLost) {
		t.Fatalf("dead worker completion = %v, want ErrLeaseLost", err)
	}
}

// TestOutboxSurvivesRestart: a producer that commits events and a process that
// dies before delivering must leave the events deliverable for the next process.
func TestOutboxSurvivesRestart(t *testing.T) {
	dsn := testDSN(t)
	resetSchema(t, dsn)
	db := testDBConfig(dsn)
	if _, err := store.MigrateUp(context.Background(), db); err != nil {
		t.Fatalf("MigrateUp: %v", err)
	}
	ctx := context.Background()

	first, err := store.Open(ctx, config.DB{URL: dsn, MaxConns: 2, ConnectTimeout: 5 * time.Second})
	if err != nil {
		t.Fatalf("open: %v", err)
	}
	if _, err := engine.NewRepository(first).Create(ctx, "run-restart", "restart", nil); err != nil {
		t.Fatalf("create run: %v", err)
	}
	p1 := events.NewRepository(first)

	want := 3
	for i := 0; i < want; i++ {
		id, idErr := events.NewEventID()
		if idErr != nil {
			t.Fatalf("event id: %v", idErr)
		}
		if _, err := p1.AppendInTx(ctx, events.Draft{EventID: id, Kind: "task.created", RunID: "run-restart"}); err != nil {
			t.Fatalf("append %d: %v", i, err)
		}
	}
	first.Close()

	second, err := store.Open(ctx, config.DB{URL: dsn, MaxConns: 2, ConnectTimeout: 5 * time.Second})
	if err != nil {
		t.Fatalf("open second: %v", err)
	}
	defer second.Close()
	p2 := events.NewRepository(second)

	pending, err := p2.PendingCount(ctx)
	if err != nil {
		t.Fatalf("pending: %v", err)
	}
	if pending != want {
		t.Fatalf("pending after restart = %d, want %d", pending, want)
	}

	delivered := 0
	for {
		res, claimErr := p2.ClaimNext(ctx, "recovery-consumer")
		if errors.Is(claimErr, events.ErrNoEvent) {
			break
		}
		if claimErr != nil {
			t.Fatalf("claim: %v", claimErr)
		}
		// Consumer work must be idempotent even across restarts.
		var first bool
		consumeErr := second.InTx(ctx, func(c context.Context, tx store.Tx) error {
			var cErr error
			first, cErr = p2.ConsumeOnce(c, tx, "recovery-consumer", res.Event.EventID)
			return cErr
		})
		if consumeErr != nil {
			t.Fatalf("consume: %v", consumeErr)
		}
		if first {
			delivered++
		}
		if err := p2.MarkPublished(ctx, res.Event.EventID, res.Token); err != nil {
			t.Fatalf("publish: %v", err)
		}
	}
	if delivered != want {
		t.Fatalf("delivered %d of %d after restart", delivered, want)
	}
	if n, _ := p2.PendingCount(ctx); n != 0 {
		t.Fatalf("pending after drain = %d", n)
	}
}

// TestRecoveryIsIdempotentUnderRepeatedRestarts runs the recovery cycle twice to
// prove reclaiming does not lose or duplicate work.
func TestRecoveryIsIdempotentUnderRepeatedRestarts(t *testing.T) {
	dsn := testDSN(t)
	resetSchema(t, dsn)
	db := testDBConfig(dsn)
	if _, err := store.MigrateUp(context.Background(), db); err != nil {
		t.Fatalf("MigrateUp: %v", err)
	}
	ctx := context.Background()

	s, err := store.Open(ctx, config.DB{URL: dsn, MaxConns: 2, ConnectTimeout: 5 * time.Second})
	if err != nil {
		t.Fatalf("open: %v", err)
	}
	defer s.Close()

	if _, err := engine.NewRepository(s).Create(ctx, "run-idem", "idem", nil); err != nil {
		t.Fatalf("create run: %v", err)
	}
	repo := work.NewRepository(s)
	if _, err := repo.CreateIntent(ctx, work.Intent{ID: "intent-i", RunID: "run-idem", Key: "k", Goal: "g"}); err != nil {
		t.Fatalf("create intent: %v", err)
	}
	if _, _, err := repo.CreateTask(ctx, work.Task{
		ID: "task-i", IntentID: "intent-i", RunID: "run-idem", Key: "k", Kind: "echo",
	}); err != nil {
		t.Fatalf("create task: %v", err)
	}

	// Reclaim on a clean board is a no-op and must not error.
	if reclaimed, failed, err := repo.ReclaimExpired(ctx, 64); err != nil || reclaimed != 0 || failed != 0 {
		t.Fatalf("no-op reclaim = %d/%d err=%v", reclaimed, failed, err)
	}

	// Claim, let it expire, reclaim: exactly one recovery.
	if _, err := repo.Claim(ctx, work.ClaimOptions{RunID: "run-idem", Owner: "w", LeaseFor: time.Second, Limit: 1}); err != nil {
		t.Fatalf("claim: %v", err)
	}
	time.Sleep(1100 * time.Millisecond)
	first, _, err := repo.ReclaimExpired(ctx, 64)
	if err != nil {
		t.Fatalf("reclaim 1: %v", err)
	}
	second, _, err := repo.ReclaimExpired(ctx, 64)
	if err != nil {
		t.Fatalf("reclaim 2: %v", err)
	}
	if first != 1 || second != 0 {
		t.Fatalf("reclaim counts = %d then %d, want 1 then 0 (no double recovery)", first, second)
	}

	task, err := repo.GetTask(ctx, "task-i")
	if err != nil {
		t.Fatalf("get: %v", err)
	}
	if task.Attempts != 1 || task.Status != work.TaskPending {
		t.Fatalf("task after recovery: status=%s attempts=%d, want PENDING/1", task.Status, task.Attempts)
	}
}
