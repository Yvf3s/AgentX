//go:build integration

package integration

import (
	"context"
	"encoding/json"
	"errors"
	"testing"

	"github.com/jackc/pgx/v5/pgconn"

	"github.com/Yvf3s/agentx/internal/engine"
	"github.com/Yvf3s/agentx/internal/store"
)

// newEngineRepo migrates a clean test database and returns a repository.
func newEngineRepo(t *testing.T) (*engine.Repository, *store.Store) {
	t.Helper()
	dsn := testDSN(t)
	resetSchema(t, dsn)
	db := testDBConfig(dsn)
	if _, err := store.MigrateUp(context.Background(), db); err != nil {
		t.Fatalf("MigrateUp: %v", err)
	}
	s, err := store.Open(context.Background(), db)
	if err != nil {
		t.Fatalf("Open: %v", err)
	}
	t.Cleanup(s.Close)
	return engine.NewRepository(s), s
}

func TestRunLifecycle(t *testing.T) {
	repo, _ := newEngineRepo(t)
	ctx := context.Background()

	run, err := repo.Create(ctx, "run-1", "inventory the demo asset", json.RawMessage(`{"source":"test"}`))
	if err != nil {
		t.Fatalf("Create: %v", err)
	}
	if run.Status != engine.StatusCreated {
		t.Fatalf("status = %s, want CREATED", run.Status)
	}

	running, err := repo.Transition(ctx, "run-1", engine.StatusRunning, "", nil)
	if err != nil {
		t.Fatalf("Transition to RUNNING: %v", err)
	}
	if running.Status != engine.StatusRunning {
		t.Fatalf("status = %s", running.Status)
	}

	if _, err := repo.Transition(ctx, "run-1", engine.StatusRunning, "", nil); err != nil {
		t.Fatalf("RUNNING -> RUNNING should be allowed: %v", err)
	}

	done, err := repo.Transition(ctx, "run-1", engine.StatusCompleted, "completed", json.RawMessage(`{"rounds":2}`))
	if err != nil {
		t.Fatalf("Transition to COMPLETED: %v", err)
	}
	if done.Status != engine.StatusCompleted || done.TerminalReason != "completed" {
		t.Fatalf("terminal run = %+v", done)
	}

	// Terminal states are final.
	if _, err := repo.Transition(ctx, "run-1", engine.StatusRunning, "", nil); !errors.Is(err, engine.ErrInvalidTransition) {
		t.Fatalf("transition out of COMPLETED = %v, want ErrInvalidTransition", err)
	}

	events, err := repo.Events(ctx, "run-1")
	if err != nil {
		t.Fatalf("Events: %v", err)
	}
	wantKinds := []engine.EventKind{
		engine.KindRunCreated, engine.KindRunStarted, engine.KindRunStarted, engine.KindRunFinished,
	}
	if len(events) != len(wantKinds) {
		t.Fatalf("events = %d, want %d: %+v", len(events), len(wantKinds), events)
	}
	for i, want := range wantKinds {
		if events[i].Kind != want {
			t.Errorf("event[%d].kind = %s, want %s", i, events[i].Kind, want)
		}
		if events[i].Seq != i+1 {
			t.Errorf("event[%d].seq = %d, want %d (journal must be gapless)", i, events[i].Seq, i+1)
		}
	}
}

func TestRunInvalidTransitionsRejected(t *testing.T) {
	repo, _ := newEngineRepo(t)
	ctx := context.Background()

	if _, err := repo.Create(ctx, "run-2", "goal", nil); err != nil {
		t.Fatalf("Create: %v", err)
	}
	// CREATED -> COMPLETED skips RUNNING.
	if _, err := repo.Transition(ctx, "run-2", engine.StatusCompleted, "completed", nil); !errors.Is(err, engine.ErrInvalidTransition) {
		t.Fatalf("CREATED -> COMPLETED = %v, want rejection", err)
	}
	if _, err := repo.Transition(ctx, "run-2", engine.Status("DONE"), "", nil); !errors.Is(err, engine.ErrInvalidTransition) {
		t.Fatalf("unknown status = %v, want rejection", err)
	}
	if _, err := repo.Transition(ctx, "missing-run", engine.StatusRunning, "", nil); !errors.Is(err, engine.ErrRunNotFound) {
		t.Fatalf("missing run = %v, want ErrRunNotFound", err)
	}
}

// TestDatabaseConstraintsActAsSecondLineOfDefence proves the schema itself
// rejects values the Go layer would never produce.
func TestDatabaseConstraintsActAsSecondLineOfDefence(t *testing.T) {
	repo, s := newEngineRepo(t)
	ctx := context.Background()

	if _, err := repo.Create(ctx, "run-3", "goal", nil); err != nil {
		t.Fatalf("Create: %v", err)
	}

	_, err := s.Pool().Exec(ctx, `update runs set status = 'WHATEVER' where id = 'run-3'`)
	if err == nil {
		t.Fatal("database accepted an invalid status; CHECK constraint missing")
	}
	var pgErr *pgconn.PgError
	if !errorsAs(err, &pgErr) || pgErr.Code != "23514" {
		t.Fatalf("expected check_violation (23514), got %v", err)
	}

	// terminal_reason on a non-terminal run must be rejected.
	_, err = s.Pool().Exec(ctx, `update runs set terminal_reason = 'completed' where id = 'run-3'`)
	if err == nil {
		t.Fatal("database accepted terminal_reason on a CREATED run")
	}

	// Duplicate journal sequence must be rejected.
	_, err = s.Pool().Exec(ctx, `insert into run_events (run_id, seq, kind) values ('run-3', 1, 'duplicate')`)
	if err == nil {
		t.Fatal("database accepted a duplicate (run_id, seq)")
	}

	// Unknown event kind shape is allowed by design (kind is free text), but an
	// empty kind is not.
	_, err = s.Pool().Exec(ctx, `insert into run_events (run_id, seq, kind) values ('run-3', 9, '')`)
	if err == nil {
		t.Fatal("database accepted an empty event kind")
	}
}

func TestAppendEventAdvancesCounters(t *testing.T) {
	repo, _ := newEngineRepo(t)
	ctx := context.Background()

	if _, err := repo.Create(ctx, "run-4", "goal", nil); err != nil {
		t.Fatalf("Create: %v", err)
	}
	if _, err := repo.Transition(ctx, "run-4", engine.StatusRunning, "", nil); err != nil {
		t.Fatalf("Transition: %v", err)
	}

	seq, err := repo.AppendEvent(ctx, "run-4", engine.KindModelTurn,
		json.RawMessage(`{"round":1}`), engine.Counters{Rounds: 1})
	if err != nil {
		t.Fatalf("AppendEvent model: %v", err)
	}
	if seq != 3 {
		t.Errorf("seq = %d, want 3", seq)
	}

	if _, err := repo.AppendEvent(ctx, "run-4", engine.KindToolCall,
		json.RawMessage(`{"tool":"echo"}`), engine.Counters{ToolCalls: 1}); err != nil {
		t.Fatalf("AppendEvent tool: %v", err)
	}

	run, err := repo.Get(ctx, "run-4")
	if err != nil {
		t.Fatalf("Get: %v", err)
	}
	if run.RoundCount != 1 || run.ToolCallCount != 1 {
		t.Fatalf("counters = rounds:%d tools:%d, want 1/1", run.RoundCount, run.ToolCallCount)
	}

	if _, err := repo.AppendEvent(ctx, "no-such-run", engine.KindModelTurn, nil, engine.Counters{}); !errors.Is(err, engine.ErrRunNotFound) {
		t.Fatalf("AppendEvent on missing run = %v, want ErrRunNotFound", err)
	}
}

// TestConcurrentEventAppendsStayGapless is a concurrency test against the real
// database: the journal sequence must stay unique under concurrent writers.
func TestConcurrentEventAppendsStayGapless(t *testing.T) {
	repo, _ := newEngineRepo(t)
	ctx := context.Background()

	if _, err := repo.Create(ctx, "run-5", "goal", nil); err != nil {
		t.Fatalf("Create: %v", err)
	}

	const writers = 8
	errs := make(chan error, writers)
	for i := 0; i < writers; i++ {
		go func() {
			_, err := repo.AppendEvent(ctx, "run-5", engine.KindModelTurn, json.RawMessage(`{"r":1}`), engine.Counters{Rounds: 1})
			errs <- err
		}()
	}

	var failures int
	for i := 0; i < writers; i++ {
		if err := <-errs; err != nil {
			failures++
			t.Logf("concurrent append: %v", err)
		}
	}
	if failures != 0 {
		t.Fatalf("%d/%d concurrent appends failed; the journal must serialise safely", failures, writers)
	}

	events, err := repo.Events(ctx, "run-5")
	if err != nil {
		t.Fatalf("Events: %v", err)
	}
	if len(events) != writers+1 {
		t.Fatalf("events = %d, want %d", len(events), writers+1)
	}
	for i, e := range events {
		if e.Seq != i+1 {
			t.Fatalf("event[%d].seq = %d, want %d", i, e.Seq, i+1)
		}
	}

	run, err := repo.Get(ctx, "run-5")
	if err != nil {
		t.Fatalf("Get: %v", err)
	}
	if run.RoundCount != writers {
		t.Fatalf("round_count = %d, want %d", run.RoundCount, writers)
	}
}
func errorsAs(err error, target any) bool {
	return errors.As(err, target)
}
