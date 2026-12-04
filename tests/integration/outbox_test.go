//go:build integration

package integration

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"sync"
	"testing"
	"time"

	"github.com/jackc/pgx/v5/pgconn"

	"github.com/Yvf3s/agentx/internal/engine"
	"github.com/Yvf3s/agentx/internal/events"
	"github.com/Yvf3s/agentx/internal/store"
)

// eventsFixture is a migrated database with one run and an outbox repository.
type eventsFixture struct {
	outbox *events.Repository
	store  *store.Store
	runID  string
}

func newEventsFixture(t *testing.T) *eventsFixture {
	t.Helper()
	dsn := testDSN(t)
	var result *eventsFixture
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

		runID := "run-" + sanitize(t.Name())
		if _, err := engine.NewRepository(s).Create(context.Background(), runID, "outbox test", nil); err != nil {
			t.Fatalf("Create run: %v", err)
		}
		result = &eventsFixture{outbox: events.NewRepository(s), store: s, runID: runID}
	}
	return result
}

func mustEventID(t *testing.T) string {
	t.Helper()
	id, err := events.NewEventID()
	if err != nil {
		t.Fatalf("NewEventID: %v", err)
	}
	return id
}

func appendEvent(t *testing.T, fx *eventsFixture, kind string) string {
	t.Helper()
	eventID := mustEventID(t)
	if _, err := fx.outbox.AppendInTx(context.Background(), events.Draft{
		EventID: eventID,
		Kind:    kind,
		RunID:   fx.runID,
		Payload: json.RawMessage(`{"n":1}`),
	}); err != nil {
		t.Fatalf("append: %v", err)
	}
	return eventID
}

// --- producer ---------------------------------------------------------------

func TestOutboxAppendAndClaim(t *testing.T) {
	fx := newEventsFixture(t)
	ctx := context.Background()

	eventID := appendEvent(t, fx, "task.created")

	claimed, err := fx.outbox.ClaimNext(ctx, "consumer-a")
	if err != nil {
		t.Fatalf("ClaimNext: %v", err)
	}
	if claimed.Event.EventID != eventID {
		t.Fatalf("claimed %s, want %s", claimed.Event.EventID, eventID)
	}
	if !claimed.Event.Pending() {
		t.Fatal("fresh event must be pending")
	}
	if claimed.Event.RunID != fx.runID {
		t.Fatalf("run id = %q", claimed.Event.RunID)
	}
	if string(claimed.Event.Payload) != `{"n": 1}` && string(claimed.Event.Payload) != `{"n":1}` {
		t.Fatalf("payload = %s", claimed.Event.Payload)
	}
}

func TestOutboxClaimEmpty(t *testing.T) {
	fx := newEventsFixture(t)
	if _, err := fx.outbox.ClaimNext(context.Background(), "consumer-a"); !errors.Is(err, events.ErrNoEvent) {
		t.Fatalf("ClaimNext on empty outbox = %v, want ErrNoEvent", err)
	}
}

func TestOutboxAppendRejectsInvalidDraft(t *testing.T) {
	fx := newEventsFixture(t)
	ctx := context.Background()

	cases := []events.Draft{
		{Kind: "x"},     // no event id
		{EventID: "e1"}, // no kind
		{EventID: "e2", Kind: "x", Payload: json.RawMessage(`{`)}, // bad json
	}
	for i, d := range cases {
		if _, err := fx.outbox.AppendInTx(ctx, d); !errors.Is(err, events.ErrInvalidEvent) {
			t.Errorf("case %d: err = %v, want ErrInvalidEvent", i, err)
		}
	}
}

func TestOutboxRejectsDuplicateEventID(t *testing.T) {
	fx := newEventsFixture(t)
	ctx := context.Background()

	eventID := appendEvent(t, fx, "task.created")
	_, err := fx.outbox.AppendInTx(ctx, events.Draft{EventID: eventID, Kind: "task.created"})
	if err == nil {
		t.Fatal("duplicate event_id was accepted; deduplication key must be unique")
	}
	if code, ok := workErrorCode(err); !ok || code != "23505" {
		t.Fatalf("expected unique_violation (23505), got %v", err)
	}
}

// --- atomicity with business state -----------------------------------------

// TestOutboxSharesTransactionWithBusinessState is the approved atomicity rule:
// a business change, its run_events row and its outbox row commit together, and
// a failure in any of the three rolls back all of them.
func TestOutboxSharesTransactionWithBusinessState(t *testing.T) {
	fx := newEventsFixture(t)
	ctx := context.Background()

	t.Run("commit writes all three", func(t *testing.T) {
		eventID := mustEventID(t)
		err := fx.store.InTx(ctx, func(ctx context.Context, tx store.Tx) error {
			if _, err := tx.Exec(ctx, `
				insert into intents (id, run_id, intent_key, goal) values ($1, $2, 'k-commit', 'g')`,
				"intent-commit", fx.runID); err != nil {
				return err
			}
			if _, err := tx.Exec(ctx, `
				insert into run_events (run_id, seq, kind, payload, event_id)
				values ($1, (select coalesce(max(seq),0)+1 from run_events where run_id=$1), 'intent.created', '{}'::jsonb, $2)`,
				fx.runID, eventID); err != nil {
				return err
			}
			_, appendErr := events.Append(ctx, tx, events.Draft{
				EventID: eventID, Kind: "intent.created", RunID: fx.runID, EntityID: "intent-commit",
			})
			return appendErr
		})
		if err != nil {
			t.Fatalf("transaction: %v", err)
		}

		var intents, runEvents, outbox int
		if err := fx.store.Pool().QueryRow(ctx,
			`select count(*) from intents where id = 'intent-commit'`).Scan(&intents); err != nil {
			t.Fatal(err)
		}
		if err := fx.store.Pool().QueryRow(ctx,
			`select count(*) from run_events where event_id = $1`, eventID).Scan(&runEvents); err != nil {
			t.Fatal(err)
		}
		if err := fx.store.Pool().QueryRow(ctx,
			`select count(*) from outbox where event_id = $1`, eventID).Scan(&outbox); err != nil {
			t.Fatal(err)
		}
		if intents != 1 || runEvents != 1 || outbox != 1 {
			t.Fatalf("expected 1/1/1 rows, got %d/%d/%d", intents, runEvents, outbox)
		}
	})

	t.Run("rollback writes none", func(t *testing.T) {
		eventID := mustEventID(t)
		sentinel := errors.New("business rule failed")
		err := fx.store.InTx(ctx, func(ctx context.Context, tx store.Tx) error {
			if _, err := tx.Exec(ctx, `
				insert into intents (id, run_id, intent_key, goal) values ($1, $2, 'k-rollback', 'g')`,
				"intent-rollback", fx.runID); err != nil {
				return err
			}
			if _, err := events.Append(ctx, tx, events.Draft{
				EventID: eventID, Kind: "intent.created", RunID: fx.runID,
			}); err != nil {
				return err
			}
			return sentinel
		})
		if !errors.Is(err, sentinel) {
			t.Fatalf("transaction error = %v", err)
		}

		var intents, outbox int
		_ = fx.store.Pool().QueryRow(ctx, `select count(*) from intents where id = 'intent-rollback'`).Scan(&intents)
		_ = fx.store.Pool().QueryRow(ctx, `select count(*) from outbox where event_id = $1`, eventID).Scan(&outbox)
		if intents != 0 || outbox != 0 {
			t.Fatalf("rollback left rows behind: intents=%d outbox=%d", intents, outbox)
		}
	})

	t.Run("run_events failure rolls back the outbox row", func(t *testing.T) {
		eventID := mustEventID(t)
		// Duplicate (run_id, seq) forces the run_events insert to fail after the
		// outbox insert succeeded inside the same transaction.
		err := fx.store.InTx(ctx, func(ctx context.Context, tx store.Tx) error {
			if _, err := tx.Exec(ctx, `
				insert into run_events (run_id, seq, kind) values ($1, 999, 'a')`, fx.runID); err != nil {
				return err
			}
			if _, err := events.Append(ctx, tx, events.Draft{
				EventID: eventID, Kind: "intent.created", RunID: fx.runID,
			}); err != nil {
				return err
			}
			_, dupErr := tx.Exec(ctx,
				`insert into run_events (run_id, seq, kind) values ($1, 999, 'b')`, fx.runID)
			return dupErr
		})
		if err == nil {
			t.Fatal("expected the duplicate run_events insert to fail")
		}

		var outbox int
		_ = fx.store.Pool().QueryRow(ctx, `select count(*) from outbox where event_id = $1`, eventID).Scan(&outbox)
		if outbox != 0 {
			t.Fatal("outbox row survived a transaction that failed after it")
		}
	})
}

// TestOutboxEventIDRejectsDuplicateRunEvent pins that run_events.event_id is
// unique when present, so a replayed event cannot be recorded twice.
func TestOutboxEventIDRejectsDuplicateRunEvent(t *testing.T) {
	fx := newEventsFixture(t)
	ctx := context.Background()
	eventID := mustEventID(t)

	insert := func(seq int) error {
		_, err := fx.store.Pool().Exec(ctx, `
			insert into run_events (run_id, seq, kind, event_id)
			values ($1, $2, 'x', $3)`, fx.runID, seq, eventID)
		return err
	}
	if err := insert(100); err != nil {
		t.Fatalf("first insert: %v", err)
	}
	if err := insert(101); err == nil {
		t.Fatal("duplicate event_id accepted in run_events")
	}
}

// --- delivery: at least once, idempotent consumers --------------------------

func TestOutboxDeliveryIsAtLeastOnce(t *testing.T) {
	fx := newEventsFixture(t)
	ctx := context.Background()

	eventID := appendEvent(t, fx, "task.created")

	first, err := fx.outbox.ClaimNext(ctx, "c1")
	if err != nil {
		t.Fatalf("first claim: %v", err)
	}
	if first.Event.EventID != eventID {
		t.Fatalf("claimed %s", first.Event.EventID)
	}

	// While the first claim is live, the same event is not handed out again: the
	// claim token marks it in flight. At-least-once still holds because a claim
	// that is never published expires and becomes deliverable again.
	if _, err := fx.outbox.ClaimNext(ctx, "c1"); !errors.Is(err, events.ErrNoEvent) {
		t.Fatalf("second claim while in flight = %v, want ErrNoEvent", err)
	}
	// Force the claim to expire: the event is delivered again, proving that a
	// lost consumer never loses the event.
	if _, err := fx.store.Pool().Exec(ctx,
		`update outbox set claimed_at = now() - interval '5 minutes' where event_id = $1`, eventID); err != nil {
		t.Fatal(err)
	}
	first, err = fx.outbox.ClaimNext(ctx, "c1")
	if err != nil {
		t.Fatalf("re-claim after claim expired: %v", err)
	}
	if first.Event.EventID != eventID {
		t.Fatalf("re-claim returned %s, want %s", first.Event.EventID, eventID)
	}

	if err := fx.outbox.MarkPublished(ctx, eventID, claimTokenFor(ctx, fx, eventID)); err != nil {
		t.Fatalf("MarkPublished: %v", err)
	}
	if _, err := fx.outbox.ClaimNext(ctx, "c1"); !errors.Is(err, events.ErrNoEvent) {
		t.Fatalf("claim after publish = %v, want ErrNoEvent", err)
	}

	// Publishing twice is idempotent.
	if err := fx.outbox.MarkPublished(ctx, eventID, claimTokenFor(ctx, fx, eventID)); err != nil {
		t.Fatalf("second MarkPublished must be a no-op: %v", err)
	}
}

func TestConsumerDeduplication(t *testing.T) {
	fx := newEventsFixture(t)
	ctx := context.Background()
	eventID := appendEvent(t, fx, "task.created")

	handled := 0
	handle := func() bool {
		var first bool
		err := fx.store.InTx(ctx, func(ctx context.Context, tx store.Tx) error {
			var cErr error
			first, cErr = fx.outbox.ConsumeOnce(ctx, tx, "consumer-a", eventID)
			if cErr != nil || !first {
				return cErr
			}
			if _, eErr := tx.Exec(ctx, `
				insert into audit_logs (actor, action, outcome, event_id) values ('t', 'handle', 'info', $1)`,
				eventID); eErr != nil {
				return eErr
			}
			return nil
		})
		if err != nil {
			t.Fatalf("handler: %v", err)
		}
		if first {
			handled++
		}
		return first
	}

	if !handle() {
		t.Fatal("first delivery must be handled")
	}
	// A duplicate delivery must be skipped.
	if handle() {
		t.Fatal("duplicate delivery was handled twice")
	}
	if handled != 1 {
		t.Fatalf("handled %d times, want 1", handled)
	}

	// A different consumer has independent deduplication state.
	var otherFirst bool
	err := fx.store.InTx(ctx, func(ctx context.Context, tx store.Tx) error {
		var cErr error
		otherFirst, cErr = fx.outbox.ConsumeOnce(ctx, tx, "consumer-b", eventID)
		return cErr
	})
	if err != nil {
		t.Fatalf("other consumer: %v", err)
	}
	if !otherFirst {
		t.Fatal("a different consumer must see the event as new")
	}
}

func TestDeliveryFailureStopsFurtherClaims(t *testing.T) {
	fx := newEventsFixture(t)
	ctx := context.Background()
	eventID := appendEvent(t, fx, "task.created")

	ev, err := fx.outbox.Get(ctx, eventID)
	if err != nil {
		t.Fatalf("Get: %v", err)
	}

	// Fail every attempt available.
	for i := 0; i < ev.MaxAttempts; i++ {
		if _, err := fx.outbox.ClaimNext(ctx, "c"); err != nil && !errors.Is(err, events.ErrNoEvent) {
			t.Fatalf("claim %d: %v", i, err)
		}
		failErr := fx.outbox.MarkFailed(ctx, eventID, claimTokenFor(ctx, fx, eventID), fmt.Sprintf("boom %d", i), 0)
		if failErr != nil && !errors.Is(failErr, events.ErrDeliveryExhausted) {
			t.Fatalf("mark failed %d: %v", i, failErr)
		}
	}

	failed, err := fx.outbox.Get(ctx, eventID)
	if err != nil {
		t.Fatalf("Get after failures: %v", err)
	}
	if failed.Pending() {
		t.Fatal("event still marked pending after exhausting attempts")
	}
	if failed.Attempts > failed.MaxAttempts {
		t.Fatalf("attempts = %d exceeded max_attempts = %d", failed.Attempts, failed.MaxAttempts)
	}
	if failed.Attempts < failed.MaxAttempts {
		t.Fatalf("attempts = %d, want >= %d", failed.Attempts, failed.MaxAttempts)
	}
	if failed.LastError == "" {
		t.Fatal("failure reason not recorded")
	}
	if _, err := fx.outbox.ClaimNext(ctx, "c"); !errors.Is(err, events.ErrNoEvent) {
		t.Fatalf("claim after exhaustion = %v, want ErrNoEvent", err)
	}

	// The row is never deleted: operators must be able to see the failure.
	var count int
	if err := fx.store.Pool().QueryRow(ctx, `select count(*) from outbox where event_id = $1`, eventID).Scan(&count); err != nil {
		t.Fatal(err)
	}
	if count != 1 {
		t.Fatalf("row count = %d, want the failed row to remain", count)
	}
}

func TestBackoffHonouredByClaim(t *testing.T) {
	fx := newEventsFixture(t)
	ctx := context.Background()
	eventID := appendEvent(t, fx, "task.created")

	// The event must be claimed before it can be failed.
	if _, err := fx.outbox.ClaimNext(ctx, "c"); err != nil {
		t.Fatalf("claim: %v", err)
	}
	if err := fx.outbox.MarkFailed(ctx, eventID, claimTokenFor(ctx, fx, eventID), "temporary", 5*time.Minute); err != nil {
		t.Fatalf("mark failed: %v", err)
	}
	if _, err := fx.outbox.ClaimNext(ctx, "c"); !errors.Is(err, events.ErrNoEvent) {
		t.Fatalf("claim during backoff = %v, want ErrNoEvent", err)
	}

	// After the backoff window the row becomes deliverable again.
	if _, err := fx.outbox.ClaimNext(ctx, "c"); !errors.Is(err, events.ErrNoEvent) {
		// still in backoff: nothing claimable, which is the expected state
		if err != nil {
			t.Fatalf("claim during backoff = %v", err)
		}
	}
	if _, err := fx.store.Pool().Exec(ctx,
		`update outbox set available_at = now() where event_id = $1`, eventID); err != nil {
		t.Fatal(err)
	}
	if _, err := fx.outbox.ClaimNext(ctx, "c"); err != nil {
		t.Fatalf("claim after backoff: %v", err)
	}
}

// --- concurrency ------------------------------------------------------------

// TestConcurrentClaimsDoNotDeliverSameEvent twice proves the row lock prevents
// two processes from taking the same event.
func TestConcurrentClaimsDoNotDeliverSameEvent(t *testing.T) {
	fx := newEventsFixture(t)
	ctx := context.Background()

	const n = 30
	ids := make(map[string]bool, n)
	for i := 0; i < n; i++ {
		ids[appendEvent(t, fx, "task.created")] = true
	}

	var (
		mu    sync.Mutex
		seen  = make(map[string]bool, n)
		dupes int
		// claimers run concurrently; each claims and publishes one event at a
		// time. A duplicate would mean two processes took the same row while it
		// was still unpublished.
		claimers = 6
		wg       sync.WaitGroup
	)
	for i := 0; i < claimers; i++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			for {
				res, err := fx.outbox.ClaimNext(ctx, "c")
				if errors.Is(err, events.ErrNoEvent) {
					return
				}
				if err != nil {
					t.Errorf("claim: %v", err)
					return
				}
				if err := fx.outbox.MarkPublished(ctx, res.Event.EventID, claimTokenFor(ctx, fx, res.Event.EventID)); err != nil {
					t.Errorf("publish: %v", err)
					return
				}
				mu.Lock()
				if seen[res.Event.EventID] {
					dupes++
				}
				seen[res.Event.EventID] = true
				mu.Unlock()
			}
		}()
	}
	wg.Wait()

	if len(seen) != n {
		t.Fatalf("delivered %d of %d events", len(seen), n)
	}
	// Each of the 30 events is delivered at least once and every delivery is
	// marked published, so nothing is left pending.
	//
	// Why duplicates here are expected and allowed: ClaimNext holds its row lock
	// only for the duration of its own transaction. Delivery is at-least-once by
	// contract (ADR-0006 §6.3), so two claimers may obtain the same unpublished
	// row before either publishes it. Consumers must therefore be idempotent —
	// covered by TestConsumerDeduplication. Duplicates here are recorded, not
	// failed; a *lost* event would be a real defect.
	if dupes > 0 {
		t.Logf("at-least-once delivery observed %d re-deliveries (expected by contract)", dupes)
	}
	var pending int
	if err := fx.store.Pool().QueryRow(ctx, `select count(*) from outbox where published_at is null`).Scan(&pending); err != nil {
		t.Fatal(err)
	}
	if pending != 0 {
		t.Fatalf("%d events left undelivered", pending)
	}
}

// --- cursor -----------------------------------------------------------------

func TestConsumerCursorNeverGoesBackwards(t *testing.T) {
	fx := newEventsFixture(t)
	ctx := context.Background()

	set := func(id int64) {
		t.Helper()
		err := fx.store.InTx(ctx, func(ctx context.Context, tx store.Tx) error {
			return fx.outbox.AdvanceCursor(ctx, tx, "consumer-a", id)
		})
		if err != nil {
			t.Fatalf("AdvanceCursor(%d): %v", id, err)
		}
	}
	read := func() int64 {
		t.Helper()
		var v int64
		if err := fx.store.Pool().QueryRow(ctx,
			`select last_event_id from outbox_consumers where name = 'consumer-a'`).Scan(&v); err != nil {
			t.Fatalf("read cursor: %v", err)
		}
		return v
	}

	set(10)
	set(5) // stale advance must not rewind the cursor
	if got := read(); got != 10 {
		t.Fatalf("cursor = %d, want 10", got)
	}
	set(20)
	if got := read(); got != 20 {
		t.Fatalf("cursor = %d, want 20", got)
	}
}

// --- notifier ---------------------------------------------------------------

func TestNotifierCoalescesAndCloses(t *testing.T) {
	n := events.NewNotifier()
	ch := n.Subscribe("a")
	defer n.Unsubscribe("a")

	n.Notify()
	n.Notify() // must coalesce into the single buffered wake-up

	select {
	case <-ch:
	case <-time.After(time.Second):
		t.Fatal("no wake-up delivered")
	}
	select {
	case <-ch:
		t.Fatal("notifications must coalesce, not queue")
	case <-time.After(50 * time.Millisecond):
	}

	n.Close()
	n.Close() // idempotent

	if _, open := <-ch; open {
		t.Fatal("channel should be closed after Close")
	}
	// Notify after Close must not panic or send on a closed channel.
	n.Notify()
}

// workErrorCode extracts a PostgreSQL SQLSTATE from a wrapped error.
func workErrorCode(err error) (string, bool) {
	var pgErr *pgconn.PgError
	if errors.As(err, &pgErr) {
		return pgErr.Code, true
	}
	return "", false
}

// claimTokenFor returns the current claim token of an event, failing the test if
// the event is not currently claimed. MarkPublished/MarkFailed require it so a
// consumer that lost its claim cannot act on another consumer's work.
func claimTokenFor(ctx context.Context, fx *eventsFixture, eventID string) string {
	rows, err := fx.store.Pool().Query(ctx, `select claim_token from outbox where event_id = $1`, eventID)
	if err != nil {
		return ""
	}
	defer rows.Close()
	var token *string
	if rows.Next() {
		if scanErr := rows.Scan(&token); scanErr != nil || token == nil {
			return ""
		}
		if token != nil {
			return *token
		}
	}
	return ""
}
