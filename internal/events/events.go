// Package events implements the transactional outbox approved in ADR-0006 §6.
//
// # Responsibilities (deliberately separate)
//
//	outbox       delivery state and retries (published_at, attempts, backoff)
//	run_events   immutable business record and replay source (owned by engine)
//	audit_logs   security audit (immutable)
//
// A business state change, its run_events row and its outbox row are written in
// ONE transaction. Either all three exist or none does.
//
// # Delivery semantics
//
//   - At-least-once. `Publish` makes rows visible; a consumer marks them
//     published only after its handler returned success.
//   - Idempotent consumers. The same event_id may be delivered more than once;
//     consumers deduplicate via `consumed_events` (helper provided here).
//   - No exactly-once claim is made anywhere in this package, the docs or the
//     tests. Failure is recorded and retried with backoff until max_attempts,
//     after which the row is observable as permanently failed.
//   - In-process notification is only a wake-up hint; the durable row is the
//     record. A lost notification delays delivery, it never loses an event.
package events

import (
	"context"
	"crypto/rand"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"sync"
	"time"

	"github.com/jackc/pgx/v5"

	"github.com/Yvf3s/agentx/internal/store"
)

// Errors returned by this package.
var (
	// ErrNoEvent means no deliverable event is pending.
	ErrNoEvent = errors.New("events: no pending event")
	// ErrInvalidEvent reports an unusable event.
	ErrInvalidEvent = errors.New("events: invalid event")
	// ErrDeliveryExhausted reports a row that reached max_attempts. The row is
	// marked abandoned and will not be delivered again.
	ErrDeliveryExhausted = errors.New("events: delivery attempts exhausted")
	// ErrClaimLost reports that the caller no longer holds the delivery claim.
	ErrClaimLost = errors.New("events: delivery claim lost")
)

// Event is one outbox row.
type Event struct {
	ID            int64
	EventID       string
	Kind          string
	RunID         string
	ProjectID     string
	EntityID      string
	Payload       json.RawMessage
	SchemaVersion int
	PublishedAt   time.Time
	Attempts      int
	MaxAttempts   int
	LastError     string
	AvailableAt   time.Time
	AbandonedAt   time.Time
	CreatedAt     time.Time
}

// Pending reports whether the event still needs delivery. An abandoned event is
// NOT pending: it will never be delivered again and needs operator attention.
func (e Event) Pending() bool { return e.PublishedAt.IsZero() && !e.Abandoned() }

// Abandoned reports whether delivery was given up after the attempt ceiling.
func (e Event) Abandoned() bool { return !e.AbandonedAt.IsZero() }

// Delivered reports whether a consumer confirmed the event.
func (e Event) Delivered() bool { return !e.PublishedAt.IsZero() }

// NewEventID returns a fresh event identifier. Duplicated identifiers are
// rejected by the schema, so generating them is the producer's responsibility.
func NewEventID() (string, error) {
	buf := make([]byte, 16)
	if _, err := rand.Read(buf); err != nil {
		return "", fmt.Errorf("events: generate event id: %w", err)
	}
	return "evt_" + hex.EncodeToString(buf), nil
}

// Draft is an event about to be appended.
type Draft struct {
	EventID       string
	Kind          string
	RunID         string
	ProjectID     string
	EntityID      string
	Payload       json.RawMessage
	SchemaVersion int
}

// Validate checks the draft.
func (d Draft) Validate() error {
	switch {
	case d.EventID == "":
		return fmt.Errorf("%w: EventID required", ErrInvalidEvent)
	case d.Kind == "":
		return fmt.Errorf("%w: Kind required", ErrInvalidEvent)
	}
	if len(d.Payload) > 0 && !json.Valid(d.Payload) {
		return fmt.Errorf("%w: Payload is not valid JSON", ErrInvalidEvent)
	}
	return nil
}

// Repository owns the outbox.
//
// Thread safety: all methods are safe for concurrent use; each is a short
// transaction.
//
// Resource ownership: holds the injected store only, owns no goroutines.
type Repository struct {
	store  *store.Store
	now    func() time.Time
	notify func(kind string)
}

// NewRepository builds an outbox repository.
func NewRepository(s *store.Store) *Repository {
	return &Repository{store: s, now: time.Now}
}

// Append inserts an event inside the caller's transaction.
//
// This is the only way to write the outbox: the caller passes the tx that also
// carries the business state change, which is what makes the write atomic.
func Append(ctx context.Context, tx store.Tx, d Draft) (int64, error) {
	if err := d.Validate(); err != nil {
		return 0, err
	}
	payload := d.Payload
	if len(payload) == 0 {
		payload = json.RawMessage(`{}`)
	}
	version := d.SchemaVersion
	if version == 0 {
		version = 1
	}

	var id int64
	err := tx.QueryRow(ctx, `
		insert into outbox (event_id, kind, run_id, project_id, entity_id, payload, schema_version)
		values ($1, $2, nullif($3, ''), nullif($4, ''), $5, $6, $7)
		returning id`,
		d.EventID, d.Kind, d.RunID, d.ProjectID, d.EntityID, []byte(payload), version,
	).Scan(&id)
	if err != nil {
		// A duplicate event_id is a producer bug, not a transient failure: the
		// caller must not retry with the same id.
		return 0, fmt.Errorf("events: append: %w", err)
	}
	return id, nil
}

// AppendInTx is a convenience wrapper for callers that own a store rather than a
// transaction.
func (r *Repository) AppendInTx(ctx context.Context, d Draft) (int64, error) {
	if r == nil || r.store == nil {
		return 0, store.ErrNoDatabase
	}
	var id int64
	err := r.store.InTx(ctx, func(ctx context.Context, tx store.Tx) error {
		var appendErr error
		id, appendErr = Append(ctx, tx, d)
		return appendErr
	})
	if err != nil {
		return 0, err
	}
	if r.notify != nil {
		r.notify(d.Kind)
	}
	return id, nil
}

// ClaimResult is one event handed to a consumer together with its claim token.
type ClaimResult struct {
	Event Event
	// Token must be presented to MarkPublished/MarkFailed. A stale token (the
	// claim expired and another consumer took over) is refused.
	Token string
}

// ClaimNext takes the oldest deliverable event for a consumer.
//
// The claim is recorded in the row (claimed_by, claim_token, claimed_at) inside
// the same statement that selects it with FOR UPDATE SKIP LOCKED, so two
// consumers observing the same unpublished row cannot both obtain it: the
// second sees claim_token set and skips it until the claim TTL elapses.
//
// Honest limit: this is a lease, not distributed exclusion across a network
// partition. Delivery remains at-least-once, so consumers MUST still deduplicate
// with ConsumeOnce. The claim reduces duplicate work; it does not make delivery
// exactly-once.
func (r *Repository) ClaimNext(ctx context.Context, consumer string) (ClaimResult, error) {
	if r == nil || r.store == nil {
		return ClaimResult{}, store.ErrNoDatabase
	}

	var (
		ev    Event
		token string
	)

	err := r.store.InTx(ctx, func(ctx context.Context, tx store.Tx) error {
		rows, err := tx.Query(ctx, `
			update outbox o
			   set claimed_by = $1,
			       claim_token = gen_random_uuid()::text,
			       claimed_at = now()
			  from (
			      select id from outbox
			       where published_at is null
			         and abandoned_at is null
			         and available_at <= now()
			         and attempts <= max_attempts
			         -- not currently claimed by a live consumer
			         and (claim_token is null or claimed_at < now() - interval '60 seconds')
			       order by id
			       for update skip locked
			       limit 1
			  ) candidate
			 where o.id = candidate.id
			returning o.id, o.event_id, o.kind, coalesce(o.run_id, ''), coalesce(o.project_id, ''),
			          o.entity_id, o.payload, o.schema_version, o.published_at, o.attempts,
			          o.max_attempts, o.last_error, o.available_at, o.created_at, o.claim_token`,
			consumer)
		if err != nil {
			return fmt.Errorf("events: claim next: %w", err)
		}
		defer rows.Close()

		if !rows.Next() {
			if rowsErr := rows.Err(); rowsErr != nil {
				return fmt.Errorf("events: claim rows: %w", rowsErr)
			}
			return ErrNoEvent
		}
		var pay []byte
		var publishedAt *time.Time
		var lastErr *string
		if scanErr := rows.Scan(&ev.ID, &ev.EventID, &ev.Kind, &ev.RunID, &ev.ProjectID,
			&ev.EntityID, &pay, &ev.SchemaVersion, &publishedAt, &ev.Attempts,
			&ev.MaxAttempts, &lastErr, &ev.AvailableAt, &ev.CreatedAt, &token); scanErr != nil {
			return fmt.Errorf("events: scan claim: %w", scanErr)
		}
		ev.Payload = json.RawMessage(pay)
		if publishedAt != nil {
			ev.PublishedAt = *publishedAt
		}
		if lastErr != nil {
			ev.LastError = *lastErr
		}
		return nil
	})
	if err != nil {
		return ClaimResult{}, err
	}
	return ClaimResult{Event: ev, Token: token}, nil
}

// MarkPublished records successful delivery for the holder of the claim token.
// Re-publishing with the same token is a no-op (idempotent); a stale token is
// refused with ErrClaimLost so a consumer that lost its claim cannot mark
// another consumer's work as done.
func (r *Repository) MarkPublished(ctx context.Context, eventID, token string) error {
	if r == nil || r.store == nil {
		return store.ErrNoDatabase
	}
	tag, err := r.store.Pool().Exec(ctx, `
		update outbox
		   set published_at = coalesce(published_at, now()),
		       claim_token = null, claimed_by = null, claimed_at = null
		 where event_id = $1
		   and (published_at is not null or claim_token = $2)`, eventID, token)
	if err != nil {
		return fmt.Errorf("events: mark published: %w", err)
	}
	if tag.RowsAffected() == 0 {
		return ErrClaimLost
	}
	return nil
}

// MarkFailed records a delivery failure for the claim holder, increments attempts
// and schedules a backoff. When the attempt ceiling is reached the row is marked
// abandoned (never published, never deleted) and ErrDeliveryExhausted is
// returned so the caller knows the event will not be retried.
func (r *Repository) MarkFailed(ctx context.Context, eventID, token, reason string, backoff time.Duration) error {
	if r == nil || r.store == nil {
		return store.ErrNoDatabase
	}
	if backoff < 0 {
		backoff = 0
	}

	var abandoned bool
	err := r.store.Pool().QueryRow(ctx, `
		update outbox
		   set attempts = least(attempts + 1, max_attempts),
		       last_error = $3,
		       available_at = now() + make_interval(secs => $4),
		       abandoned_at = case when attempts + 1 >= max_attempts then now() else abandoned_at end,
		       claim_token = null, claimed_by = null, claimed_at = null
		 where event_id = $1 and claim_token = $2 and published_at is null
		returning abandoned_at is not null`, eventID, token, reason, backoff.Seconds()).Scan(&abandoned)
	if errors.Is(err, pgx.ErrNoRows) {
		return ErrClaimLost
	}
	if err != nil {
		return fmt.Errorf("events: mark failed: %w", err)
	}
	if abandoned {
		return ErrDeliveryExhausted
	}
	return nil
}

// PendingCount reports how many events still need delivery.
func (r *Repository) PendingCount(ctx context.Context) (int, error) {
	if r == nil || r.store == nil {
		return 0, store.ErrNoDatabase
	}
	var n int
	if err := r.store.Pool().QueryRow(ctx,
		`select count(*) from outbox where published_at is null and abandoned_at is null`).Scan(&n); err != nil {
		return 0, fmt.Errorf("events: pending count: %w", err)
	}
	return n, nil
}

// Get loads one event by its event id.
func (r *Repository) Get(ctx context.Context, eventID string) (Event, error) {
	if r == nil || r.store == nil {
		return Event{}, store.ErrNoDatabase
	}
	var ev Event
	var pay []byte
	var publishedAt, abandonedAt *time.Time
	var lastErr *string
	err := r.store.Pool().QueryRow(ctx, `
		select id, event_id, kind, coalesce(run_id, ''), coalesce(project_id, ''), entity_id,
		       payload, schema_version, published_at, attempts, max_attempts,
		       last_error, available_at, abandoned_at, created_at
		  from outbox where event_id = $1`, eventID,
	).Scan(&ev.ID, &ev.EventID, &ev.Kind, &ev.RunID, &ev.ProjectID, &ev.EntityID, &pay,
		&ev.SchemaVersion, &publishedAt, &ev.Attempts, &ev.MaxAttempts, &lastErr,
		&ev.AvailableAt, &abandonedAt, &ev.CreatedAt)
	if abandonedAt != nil {
		ev.AbandonedAt = *abandonedAt
	}
	if errors.Is(err, pgx.ErrNoRows) {
		return Event{}, ErrNoEvent
	}
	if err != nil {
		return Event{}, fmt.Errorf("events: get: %w", err)
	}
	ev.Payload = json.RawMessage(pay)
	if publishedAt != nil {
		ev.PublishedAt = *publishedAt
	}
	if lastErr != nil {
		ev.LastError = *lastErr
	}
	return ev, nil
}

// --- consumer side ---------------------------------------------------------

// ConsumeOnce records that a consumer handled an event, returning true the first
// time. A duplicate delivery returns false and the caller must skip the effect.
//
// This is the only supported deduplication mechanism: at-least-once delivery
// means a consumer WILL occasionally see the same event twice.
func (r *Repository) ConsumeOnce(ctx context.Context, tx store.Tx, consumer, eventID string) (bool, error) {
	// Register the consumer first: consumed_events references outbox_consumers,
	// so a first delivery would otherwise violate the foreign key.
	if _, err := tx.Exec(ctx, `
		insert into outbox_consumers (name) values ($1)
		on conflict (name) do nothing`, consumer); err != nil {
		return false, fmt.Errorf("events: register consumer: %w", err)
	}

	var inserted bool
	err := tx.QueryRow(ctx, `
		insert into consumed_events (consumer_name, event_id)
		values ($1, $2)
		on conflict do nothing
		returning true`, consumer, eventID).Scan(&inserted)
	if errors.Is(err, pgx.ErrNoRows) {
		return false, nil
	}
	if err != nil {
		return false, fmt.Errorf("events: consume once: %w", err)
	}
	return inserted, nil
}

// AdvanceCursor moves a consumer's cursor forward (never backwards).
//
// The cursor is a draining hint, NOT proof that every id below it was handled:
// a consumer that processes events out of order would advance past unhandled
// ones. Consumption is proven by consumed_events, never by the cursor.
func (r *Repository) AdvanceCursor(ctx context.Context, tx store.Tx, consumer string, outboxID int64) error {
	_, err := tx.Exec(ctx, `
		insert into outbox_consumers (name, last_event_id)
		values ($1, $2)
		on conflict (name) do update
		   set last_event_id = greatest(outbox_consumers.last_event_id, excluded.last_event_id),
		       updated_at = now()`, consumer, outboxID)
	if err != nil {
		return fmt.Errorf("events: advance cursor: %w", err)
	}
	return nil
}

// --- in-process notification (a hint, not a guarantee) ---------------------

// Notifier fans out wake-up hints to in-process subscribers.
//
// It carries no event data on purpose: a subscriber that needs the event reads
// the durable row. A dropped notification delays delivery; it never loses data.
type Notifier struct {
	mu     sync.Mutex
	subs   map[string]chan struct{}
	closed bool
}

// NewNotifier returns an empty notifier.
func NewNotifier() *Notifier {
	return &Notifier{subs: make(map[string]chan struct{})}
}

// Subscribe registers a wake-up channel. The caller must call Unsubscribe.
func (n *Notifier) Subscribe(name string) <-chan struct{} {
	n.mu.Lock()
	defer n.mu.Unlock()
	ch := make(chan struct{}, 1)
	n.subs[name] = ch
	return ch
}

// Unsubscribe removes a subscriber and closes its channel.
func (n *Notifier) Unsubscribe(name string) {
	n.mu.Lock()
	defer n.mu.Unlock()
	if ch, ok := n.subs[name]; ok {
		delete(n.subs, name)
		close(ch)
	}
}

// Notify wakes every subscriber without blocking. Repeated notifications while a
// subscriber is busy collapse into one pending wake-up, which is the intended
// coalescing behaviour.
func (n *Notifier) Notify() {
	n.mu.Lock()
	defer n.mu.Unlock()
	if n.closed {
		return
	}
	for _, ch := range n.subs {
		select {
		case ch <- struct{}{}:
		default:
		}
	}
}

// Close stops all delivery of notifications. Idempotent.
func (n *Notifier) Close() {
	n.mu.Lock()
	defer n.mu.Unlock()
	if n.closed {
		return
	}
	n.closed = true
	for name, ch := range n.subs {
		delete(n.subs, name)
		close(ch)
	}
}
