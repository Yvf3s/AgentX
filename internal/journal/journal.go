// Package journal is the production wiring of the atomic write path required by
// ADR-0006 §6.2: business state + run_events + outbox commit in ONE transaction.
//
// Why a separate package instead of putting it in engine or work: both of them
// need it, and having either own it would either create an import cycle
// (work <-> events) or make one of them depend on the store layout of the other.
// journal depends on both, and nothing depends on journal except cmd/agent.
package journal

import (
	"context"
	"encoding/json"
	"fmt"
	"time"

	"github.com/Yvf3s/agentx/internal/engine"
	"github.com/Yvf3s/agentx/internal/events"
	"github.com/Yvf3s/agentx/internal/store"
	"github.com/Yvf3s/agentx/internal/work"
)

// Recorder writes one journal event inside a caller-owned transaction.
//
// Thread safety: safe for concurrent use.
// Ownership: holds no connections or goroutines.
type Recorder struct {
	outbox *events.Repository
	now    func() time.Time
}

// NewRecorder builds a recorder over the outbox repository.
func NewRecorder(outbox *events.Repository) *Recorder {
	return &Recorder{outbox: outbox, now: time.Now}
}

// Record implements work.Journal.
//
// It appends the run_events row (the immutable business record, appending to the
// run's sequence) and the outbox row (the delivery record) using the SAME
// transaction the caller used for the business state change. If either insert
// fails the caller's transaction fails, taking the state change with it.
func (r *Recorder) Record(ctx context.Context, tx store.Tx, ev work.JournalEvent) error {
	return r.record(ctx, tx, work.JournalEvent{
		RunID: ev.RunID, IntentID: ev.IntentID, TaskID: ev.TaskID,
		EventID: ev.EventID, Kind: ev.Kind, Payload: ev.Payload,
	})
}

// RunSink adapts the recorder to engine.EventSink. Go methods cannot overload, so
// the adapter is a distinct type rather than a second method name.
func (r *Recorder) RunSink() engine.EventSink { return engineSink{r: r} }

type engineSink struct{ r *Recorder }

// Record implements engine.EventSink using the identical atomic path.
func (s engineSink) Record(ctx context.Context, tx store.Tx, ev engine.Record) error {
	return s.r.RecordRun(ctx, tx, ev)
}

// RecordRun implements the run lifecycle flavour of the same write path.
func (r *Recorder) RecordRun(ctx context.Context, tx store.Tx, ev engine.Record) error {
	return r.record(ctx, tx, work.JournalEvent{
		RunID: ev.RunID, IntentID: ev.IntentID, TaskID: ev.TaskID,
		EventID: ev.EventID, Kind: string(ev.Kind), Payload: ev.Payload,
	})
}

// record is the single write path: run_events row plus outbox row, same tx.
func (r *Recorder) record(ctx context.Context, tx store.Tx, ev work.JournalEvent) error {
	if ev.EventID == "" {
		return fmt.Errorf("journal: event id required")
	}
	payload := ev.Payload
	if len(payload) == 0 {
		payload = json.RawMessage(`{}`)
	}

	// run_events: immutable business record. The sequence is per run and
	// gapless; the row lock on the run serialises concurrent writers.
	if ev.RunID != "" {
		var lockedID string
		if err := tx.QueryRow(ctx,
			`select id from runs where id = $1 for update`, ev.RunID).Scan(&lockedID); err != nil {
			return fmt.Errorf("journal: lock run %s: %w", ev.RunID, err)
		}
		if _, err := tx.Exec(ctx, `
			insert into run_events (run_id, seq, kind, payload, event_id, intent_id, task_id, schema_version)
			values ($1,
			        (select coalesce(max(seq), 0) + 1 from run_events where run_id = $1),
			        $2, $3, $4, nullif($5, ''), nullif($6, ''), 1)`,
			ev.RunID, ev.Kind, []byte(payload), ev.EventID, ev.IntentID, ev.TaskID,
		); err != nil {
			return fmt.Errorf("journal: append run_event: %w", err)
		}
	}

	// outbox: delivery record. Same transaction, so a committed state change
	// always has a pending delivery.
	if _, err := events.Append(ctx, tx, events.Draft{
		EventID:  ev.EventID,
		Kind:     ev.Kind,
		RunID:    ev.RunID,
		EntityID: entityOf(ev),
		Payload:  payload,
	}); err != nil {
		return fmt.Errorf("journal: append outbox: %w", err)
	}
	return nil
}

func entityOf(ev work.JournalEvent) string {
	switch {
	case ev.TaskID != "":
		return ev.TaskID
	case ev.IntentID != "":
		return ev.IntentID
	default:
		return ev.RunID
	}
}

var _ work.Journal = (*Recorder)(nil)
