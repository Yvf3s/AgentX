package runbudget

import (
	"context"
	"errors"
	"fmt"
	"math"
	"strings"

	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgxpool"
)

// ErrGroupNotFound reports a group id that has neither a budget row nor a requested
// ceiling to create one with.
var ErrGroupNotFound = errors.New("runbudget: group budget not found")

// PostgresGroup is the DURABLE Run-Group budget (T6-03 P0-4).
//
// # Why this exists
//
// The in-memory Group kept the campaign ceiling in process memory. Restarting the server
// reset the spent total and the same $1.00 could be spent again. An authorization that
// disappears on restart is not an authorization, and a benchmark report claiming "never
// exceeded the ceiling" could not be reproduced from any durable record.
//
// # How the ceiling is enforced
//
// The invariant is spent + reserved + estimate <= ceiling, and it is enforced by a SINGLE
// conditional UPDATE:
//
//	UPDATE run_group_budgets SET reserved_usd = reserved_usd + $2
//	 WHERE group_id = $1 AND spent_usd + reserved_usd + $2 <= ceiling_usd
//
// An affected-row count of 0 means the reservation did not fit. PostgreSQL serializes the
// concurrent updates on the row, so two processes cannot both take the last dollar. No
// read-then-write appears anywhere in the reserve path.
//
// # Settlement
//
// Settlement is keyed by (group_id, call_id) with a PRIMARY KEY, so settling the same call
// twice updates zero rows the second time. The reservation row carries the estimate; the
// settle transaction moves estimate -> spent inside the same transaction that marks the
// row settled, so a crash between the two steps cannot double- or under-count.
type PostgresGroup struct {
	pool    *pgxpool.Pool
	groupID string
	ceiling float64
}

// NewPostgresGroup binds a group id to a pool and ensures the budget row exists.
//
// ceilingUSD is applied ONLY when the row is first created: an existing row keeps its
// stored ceiling, so a restart cannot silently raise (or lower) an authorized limit. To
// change a live ceiling, an operator must do it explicitly, not by restarting.
func NewPostgresGroup(ctx context.Context, pool *pgxpool.Pool, groupID string, ceilingUSD float64) (*PostgresGroup, error) {
	if pool == nil {
		return nil, fmt.Errorf("runbudget: postgres group needs a pool")
	}
	if groupID == "" {
		return nil, fmt.Errorf("runbudget: postgres group needs an id")
	}
	if ceilingUSD < 0 {
		ceilingUSD = 0
	}
	if ceilingUSD > HardMaxCostUSD*1000 {
		// Not a per-run cap: a campaign ceiling may legitimately exceed one run's hard
		// cap. The bound here only rejects nonsense values.
		return nil, fmt.Errorf("runbudget: group ceiling %.6f is implausible", ceilingUSD)
	}
	g := &PostgresGroup{pool: pool, groupID: groupID, ceiling: ceilingUSD}
	// Idempotent create: the first process to start defines the ceiling; a later one
	// finds the row and keeps its value.
	_, err := pool.Exec(ctx, `
		INSERT INTO run_group_budgets (group_id, ceiling_usd)
		VALUES ($1, $2)
		ON CONFLICT (group_id) DO NOTHING`, groupID, ceilingUSD)
	if err != nil {
		return nil, fmt.Errorf("runbudget: create group budget: %w", err)
	}
	return g, nil
}

// GroupID returns the durable group identity.
func (g *PostgresGroup) GroupID() string { return g.groupID }

// TryReserve atomically reserves estimateUSD against the durable ceiling.
func (g *PostgresGroup) TryReserve(ctx context.Context, callID string, estimateUSD float64) (bool, error) {
	if callID == "" {
		return false, fmt.Errorf("runbudget: reserve needs a call id")
	}
	if estimateUSD < 0 {
		estimateUSD = 0
	}
	// The reservation INSERT and the balance UPDATE happen in ONE transaction. If the
	// call was already reserved (a retry), the ON CONFLICT DO NOTHING makes the whole
	// operation a no-op instead of double-charging.
	tx, err := g.pool.BeginTx(ctx, pgx.TxOptions{})
	if err != nil {
		return false, fmt.Errorf("runbudget: begin reserve: %w", err)
	}
	defer func() { _ = tx.Rollback(context.Background()) }()

	// 1. Insert the reservation row. If it already exists, this call was already
	//    reserved: report success without touching the balance.
	// The call id is "<runID>:<seq>:<global>", so the run id is its prefix. Recording it makes
	// settlement able to mirror spend into that run's allocation row.
	runID := callID
	if i := strings.IndexByte(callID, ':'); i > 0 {
		runID = callID[:i]
	}
	tag, err := tx.Exec(ctx, `
		INSERT INTO run_group_reservations (group_id, call_id, estimate_usd, run_id)
		VALUES ($1, $2, $3, $4)
		ON CONFLICT (group_id, call_id) DO NOTHING`, g.groupID, callID, estimateUSD, runID)
	if err != nil {
		return false, fmt.Errorf("runbudget: record reservation: %w", err)
	}
	if tag.RowsAffected() == 0 {
		// Already reserved (or already settled). Settled means the money is booked in
		// spent already, so there is nothing further to reserve.
		if err := tx.Commit(ctx); err != nil {
			return false, fmt.Errorf("runbudget: commit reserve: %w", err)
		}
		return true, nil
	}

	// 2. Conditional balance update: the reservation only lands if it still fits.
	tag, err = tx.Exec(ctx, `
		UPDATE run_group_budgets
		   SET reserved_usd = reserved_usd + $2,
		       updated_at   = now()
		 WHERE group_id = $1
		   AND breached_at IS NULL
		   AND spent_usd + reserved_usd + $2 <= ceiling_usd`, g.groupID, estimateUSD)
	if err != nil {
		return false, fmt.Errorf("runbudget: reserve balance: %w", err)
	}
	if tag.RowsAffected() == 0 {
		// Does not fit: roll back so the reservation row disappears with it.
		return false, nil
	}
	if err := tx.Commit(ctx); err != nil {
		return false, fmt.Errorf("runbudget: commit reserve: %w", err)
	}
	return true, nil
}

// Settle replaces a reservation with the real cost, idempotently.
func (g *PostgresGroup) Settle(ctx context.Context, callID string, actualUSD float64) error {
	if actualUSD < 0 {
		actualUSD = 0
	}
	return g.settle(ctx, callID, actualUSD)
}

// SettleUnknown books a reservation at its ESTIMATE because the real cost is unknown.
func (g *PostgresGroup) SettleUnknown(ctx context.Context, callID string, estimateUSD float64) error {
	// Read the stored estimate so the charge matches the reservation exactly, not the
	// caller's recollection of it.
	var stored float64
	err := g.pool.QueryRow(ctx,
		`SELECT estimate_usd::float8 FROM run_group_reservations
		  WHERE group_id = $1 AND call_id = $2 AND settled_at IS NULL`,
		g.groupID, callID).Scan(&stored)
	if errors.Is(err, pgx.ErrNoRows) {
		// Either already settled (idempotent no-op) or never reserved here.
		return nil
	}
	if err != nil {
		return fmt.Errorf("runbudget: read reservation: %w", err)
	}
	if estimateUSD > stored {
		stored = estimateUSD
	}
	return g.settle(ctx, callID, stored)
}

// settle is the single settlement path: move one reservation's estimate into spent and
// mark it settled, atomically.
func (g *PostgresGroup) settle(ctx context.Context, callID string, actualUSD float64) error {
	tx, err := g.pool.BeginTx(ctx, pgx.TxOptions{})
	if err != nil {
		return fmt.Errorf("runbudget: begin settle: %w", err)
	}
	defer func() { _ = tx.Rollback(context.Background()) }()

	// Lock the reservation row: this is what makes a concurrent double-settle of the
	// SAME call safe.
	var estimate float64
	var runID string
	err = tx.QueryRow(ctx, `
		SELECT estimate_usd::float8, COALESCE(run_id,'') FROM run_group_reservations
		 WHERE group_id = $1 AND call_id = $2 AND settled_at IS NULL
		 FOR UPDATE`, g.groupID, callID).Scan(&estimate, &runID)
	if errors.Is(err, pgx.ErrNoRows) {
		// Idempotent: already settled, or never reserved. Nothing to book.
		return tx.Commit(ctx)
	}
	if err != nil {
		return fmt.Errorf("runbudget: lock reservation: %w", err)
	}

	tag, err := tx.Exec(ctx, `
		UPDATE run_group_reservations
		   SET actual_usd = $3, settled_at = now()
		 WHERE group_id = $1 AND call_id = $2 AND settled_at IS NULL`,
		g.groupID, callID, actualUSD)
	if err != nil {
		return fmt.Errorf("runbudget: settle reservation: %w", err)
	}
	if tag.RowsAffected() == 0 {
		return tx.Commit(ctx) // lost the race to another settler: already booked
	}

	// Book the REAL cost, truthfully.
	//
	// The reservation is meant to be the worst case, so actual <= estimate should hold. When it
	// does not, the previous implementation CLAMPED the booking to the remaining ceiling — which
	// made the database agree with the ceiling while the provider had charged more. That is a
	// report that understates spend, the one error a budget must never make.
	//
	// Now: the real amount is recorded; if it pushes spend past the ceiling the group is marked
	// BREACHED (with how far over) and the caller is told. A breached group refuses all further
	// reservations, so the ceiling still stops FUTURE spending — it just no longer rewrites the
	// past.
	var before, ceiling float64
	if err := tx.QueryRow(ctx, `
		SELECT spent_usd::float8, ceiling_usd::float8
		  FROM run_group_budgets WHERE group_id = $1 FOR UPDATE`, g.groupID).
		Scan(&before, &ceiling); err != nil {
		return fmt.Errorf("runbudget: read group before booking: %w", err)
	}
	overdraft := 0.0
	if actualUSD > estimate {
		overdraft = actualUSD - estimate
	}
	after := before + actualUSD
	breach := after > ceiling

	_, err = tx.Exec(ctx, `
		UPDATE run_group_budgets
		   SET spent_usd    = spent_usd + $2,
		       reserved_usd = GREATEST(reserved_usd - $3, 0),
		       breached_at  = CASE WHEN $4 THEN COALESCE(breached_at, now()) ELSE breached_at END,
		       breached_usd = CASE WHEN $4 THEN GREATEST(breached_usd, $5) ELSE breached_usd END,
		       updated_at   = now()
		 WHERE group_id = $1`, g.groupID, actualUSD, estimate, breach, after-ceiling)
	if err != nil {
		return fmt.Errorf("runbudget: book spend: %w", err)
	}
	if overdraft > 0 {
		if _, err := tx.Exec(ctx, `
			UPDATE run_group_reservations SET overdraft_usd = $3
			 WHERE group_id = $1 AND call_id = $2`, g.groupID, callID, overdraft); err != nil {
			return fmt.Errorf("runbudget: record overdraft: %w", err)
		}
	}
	// Mirror the real spend into the run's allocation row, so allocation math (top-up headroom,
	// released headroom) reflects what the run actually spent. Without this the per-run spent
	// stayed 0 and a top-up could over-grant.
	if runID != "" {
		if _, err := tx.Exec(ctx, `
			UPDATE run_allocations SET spent_usd = spent_usd + $3, updated_at = now()
			 WHERE group_id = $1 AND run_id = $2`, g.groupID, runID, actualUSD); err != nil {
			return fmt.Errorf("runbudget: mirror run spend: %w", err)
		}
	}
	if err := tx.Commit(ctx); err != nil {
		return fmt.Errorf("runbudget: commit settle: %w", err)
	}
	if breach {
		return fmt.Errorf("%w: call %s cost %.6f pushed group spend to %.6f over the %.6f ceiling "+
			"(recorded truthfully; further reservations are refused)",
			ErrBudgetBreached, callID, actualUSD, after, ceiling)
	}
	if overdraft > 0 {
		// Over its own reservation but still inside the ceiling: recorded, reported, no breach.
		return fmt.Errorf("%w: call %s cost %.6f exceeded its %.6f reservation by %.6f "+
			"(booked in full)", ErrReservationUnderestimated, callID, actualUSD, estimate, overdraft)
	}
	return nil
}

// ErrBudgetBreached reports that a settlement pushed recorded spend past the group ceiling.
//
// It is a hard stop for FUTURE work: the group refuses further reservations. It does NOT
// rewrite the past — the real cost is what is recorded.
var ErrBudgetBreached = errors.New("runbudget: group budget breached")

// ErrReservationUnderestimated reports a settlement whose real cost exceeded its reservation
// and was therefore clamped to keep the ceiling intact.
var ErrReservationUnderestimated = errors.New("runbudget: reservation underestimated the real cost")

// PostgresGroupState is a point-in-time view of the durable group.
type PostgresGroupState struct {
	GroupID      string  `json:"group_id"`
	CeilingUSD   float64 `json:"ceiling_usd"`
	SpentUSD     float64 `json:"spent_usd"`
	ReservedUSD  float64 `json:"reserved_usd"`
	RemainingUSD float64 `json:"remaining_usd"`
	OpenCalls    int     `json:"open_calls"`
	Exhausted    bool    `json:"exhausted"`
}

// State reads the durable balances. It is the recovery view a restarted process uses, and
// the evidence a report cites when it claims a ceiling was never exceeded.
func (g *PostgresGroup) State(ctx context.Context) (PostgresGroupState, error) {
	var out PostgresGroupState
	var reserved, spent float64
	err := g.pool.QueryRow(ctx, `
		SELECT ceiling_usd::float8, spent_usd::float8, reserved_usd::float8
		  FROM run_group_budgets WHERE group_id = $1`, g.groupID).
		Scan(&out.CeilingUSD, &spent, &reserved)
	if errors.Is(err, pgx.ErrNoRows) {
		return out, ErrGroupNotFound
	}
	if err != nil {
		return out, fmt.Errorf("runbudget: read group state: %w", err)
	}
	out.GroupID = g.groupID
	out.SpentUSD = money(spent)
	out.ReservedUSD = money(reserved)
	remaining := out.CeilingUSD - spent - reserved
	if remaining < 0 {
		remaining = 0
	}
	out.RemainingUSD = money(remaining)
	out.Exhausted = remaining <= 0

	var open int
	if err := g.pool.QueryRow(ctx, `
		SELECT count(*) FROM run_group_reservations
		 WHERE group_id = $1 AND settled_at IS NULL`, g.groupID).Scan(&open); err != nil {
		return out, fmt.Errorf("runbudget: count open reservations: %w", err)
	}
	out.OpenCalls = open
	return out, nil
}

// money rounds to the schema's numeric(12,6) resolution so a report and the database agree.
func money(v float64) float64 {
	return math.Round(v*1e6) / 1e6
}

// ---- Dynamic allocation (T6-04 P0-2) -------------------------------------

// JoinRun records a run's initial allocation, idempotently.
//
// The grant is only made if the group can still cover it: SUM(allocated - released) over all
// runs plus the new grant must not exceed the ceiling. That sum is the group's COMMITTED
// allocation; spend is bounded by it because a run cannot spend past its own allocation.
func (g *PostgresGroup) JoinRun(ctx context.Context, runID string, initialUSD float64) error {
	if runID == "" {
		return fmt.Errorf("runbudget: join needs a run id")
	}
	if initialUSD < 0 {
		initialUSD = 0
	}
	tx, err := g.pool.BeginTx(ctx, pgx.TxOptions{})
	if err != nil {
		return fmt.Errorf("runbudget: begin join: %w", err)
	}
	defer func() { _ = tx.Rollback(context.Background()) }()

	// Lock the group row: all allocation math serializes on it.
	var ceiling, spent, reserved float64
	var breached bool
	if err := tx.QueryRow(ctx, `
		SELECT ceiling_usd::float8, spent_usd::float8, reserved_usd::float8, breached_at IS NOT NULL
		  FROM run_group_budgets WHERE group_id = $1 FOR UPDATE`, g.groupID).
		Scan(&ceiling, &spent, &reserved, &breached); err != nil {
		if errors.Is(err, pgx.ErrNoRows) {
			return fmt.Errorf("%w: %s", ErrGroupNotFound, g.groupID)
		}
		return fmt.Errorf("runbudget: lock group for join: %w", err)
	}
	if breached {
		return fmt.Errorf("%w: group %s is breached", ErrBudgetBreached, g.groupID)
	}

	// Already joined? Then this is a no-op (idempotent).
	var existing float64
	err = tx.QueryRow(ctx, `
		SELECT allocated_usd::float8 FROM run_allocations
		 WHERE group_id = $1 AND run_id = $2`, g.groupID, runID).Scan(&existing)
	if err == nil {
		return tx.Commit(ctx) // already joined
	}
	if !errors.Is(err, pgx.ErrNoRows) {
		return fmt.Errorf("runbudget: read allocation: %w", err)
	}

	// Committed = the outstanding allocation of runs that are STILL RUNNING. A finished
	// run no longer reserves headroom: its real spend is already booked in
	// run_group_budgets.spent_usd, so counting its allocation again would double-reserve
	// and starve later runs (observed: a $0.30 group became unusable after two runs
	// because a finished run's unreleased allocation stayed in committed).
	var committed float64
	if err := tx.QueryRow(ctx, `
		SELECT COALESCE(SUM(allocated_usd - released_usd), 0)::float8
		  FROM run_allocations WHERE group_id = $1 AND finished_at IS NULL`, g.groupID).Scan(&committed); err != nil {
		return fmt.Errorf("runbudget: sum allocations: %w", err)
	}
	// The group can grant the initial allocation only if committed + it fits under the ceiling.
	// Spend already booked counts too, so a group that has spent money cannot over-allocate.
	if committed+initialUSD+spent > ceiling {
		return fmt.Errorf("%w: initial %.6f + committed %.6f + spent %.6f > ceiling %.6f",
			ErrNoHeadroom, initialUSD, committed, spent, ceiling)
	}

	if _, err := tx.Exec(ctx, `
		INSERT INTO run_allocations (group_id, run_id, allocated_usd)
		VALUES ($1, $2, $3)`, g.groupID, runID, initialUSD); err != nil {
		return fmt.Errorf("runbudget: record allocation: %w", err)
	}
	return tx.Commit(ctx)
}

// TopUp grants additionalUSD to a run, protecting siblings' completion reserves.
//
// The rule, all inside one transaction on the locked group row:
//
//	committed = SUM(allocated - released) over all runs
//	headroom  = ceiling - committed - spent
//	protect   = SUM over OTHER unfinished runs of max(0, minReserve - (allocated - spent))
//	grantable = headroom - protect
//	grant     = min(additional, grantable)
//
// A grant of 0 means the group cannot safely fund another call for this run right now; the
// caller treats that as "pause", not "fail".
func (g *PostgresGroup) TopUp(ctx context.Context, runID string, additionalUSD, minCompletionReserveUSD float64) (float64, error) {
	if runID == "" {
		return 0, fmt.Errorf("runbudget: top-up needs a run id")
	}
	if additionalUSD <= 0 {
		return 0, fmt.Errorf("runbudget: top-up must be positive")
	}
	if minCompletionReserveUSD < 0 {
		minCompletionReserveUSD = 0
	}
	tx, err := g.pool.BeginTx(ctx, pgx.TxOptions{})
	if err != nil {
		return 0, fmt.Errorf("runbudget: begin top-up: %w", err)
	}
	defer func() { _ = tx.Rollback(context.Background()) }()

	var ceiling, spent float64
	var breached bool
	if err := tx.QueryRow(ctx, `
		SELECT ceiling_usd::float8, spent_usd::float8, breached_at IS NOT NULL
		  FROM run_group_budgets WHERE group_id = $1 FOR UPDATE`, g.groupID).
		Scan(&ceiling, &spent, &breached); err != nil {
		if errors.Is(err, pgx.ErrNoRows) {
			return 0, fmt.Errorf("%w: %s", ErrGroupNotFound, g.groupID)
		}
		return 0, fmt.Errorf("runbudget: lock group for top-up: %w", err)
	}
	if breached {
		return 0, fmt.Errorf("%w: group %s is breached", ErrBudgetBreached, g.groupID)
	}

	// The run must already be in the group.
	var curAlloc, curSpent float64
	err = tx.QueryRow(ctx, `
		SELECT allocated_usd::float8, spent_usd::float8 FROM run_allocations
		 WHERE group_id = $1 AND run_id = $2 AND finished_at IS NULL`, g.groupID, runID).
		Scan(&curAlloc, &curSpent)
	if errors.Is(err, pgx.ErrNoRows) {
		return 0, fmt.Errorf("%w: %s", ErrRunNotJoined, runID)
	}
	if err != nil {
		return 0, fmt.Errorf("runbudget: read run allocation: %w", err)
	}

	// Only RUNNING runs reserve headroom; a finished run's spend is already in `spent`,
	// so its allocation must not be reserved a second time (see JoinGroup for the bug).
	var committed float64
	if err := tx.QueryRow(ctx, `
		SELECT COALESCE(SUM(allocated_usd - released_usd), 0)::float8
		  FROM run_allocations WHERE group_id = $1 AND finished_at IS NULL`, g.groupID).Scan(&committed); err != nil {
		return 0, fmt.Errorf("runbudget: sum allocations: %w", err)
	}
	headroom := ceiling - committed - spent

	// Protect every OTHER unfinished run's completion reserve.
	var protect float64
	if err := tx.QueryRow(ctx, `
		SELECT COALESCE(SUM(GREATEST($3::numeric - (allocated_usd - spent_usd), 0)), 0)::float8
		  FROM run_allocations
		 WHERE group_id = $1 AND run_id <> $2 AND finished_at IS NULL`,
		g.groupID, runID, minCompletionReserveUSD).Scan(&protect); err != nil {
		return 0, fmt.Errorf("runbudget: compute sibling reserve: %w", err)
	}

	grantable := headroom - protect
	if grantable <= 0 {
		return 0, fmt.Errorf("%w: headroom %.6f, sibling reserve %.6f", ErrNoHeadroom, headroom, protect)
	}
	grant := additionalUSD
	if grant > grantable {
		grant = grantable
	}

	if _, err := tx.Exec(ctx, `
		UPDATE run_allocations
		   SET allocated_usd = allocated_usd + $3, updated_at = now()
		 WHERE group_id = $1 AND run_id = $2`, g.groupID, runID, grant); err != nil {
		return 0, fmt.Errorf("runbudget: apply top-up: %w", err)
	}
	if err := tx.Commit(ctx); err != nil {
		return 0, fmt.Errorf("runbudget: commit top-up: %w", err)
	}
	return curAlloc + grant, nil
}

// FinishRun releases a run's unspent allocation, idempotently.
func (g *PostgresGroup) FinishRun(ctx context.Context, runID string) error {
	if runID == "" {
		return nil
	}
	// released = allocated - spent, set once. The CHECK constraint keeps released <= allocated.
	_, err := g.pool.Exec(ctx, `
		UPDATE run_allocations
		   SET released_usd = GREATEST(allocated_usd - spent_usd, 0),
		       finished_at  = COALESCE(finished_at, now()),
		       updated_at   = now()
		 WHERE group_id = $1 AND run_id = $2 AND finished_at IS NULL`, g.groupID, runID)
	if err != nil {
		return fmt.Errorf("runbudget: finish run: %w", err)
	}
	return nil
}

// AllocationOf reports a run's allocation and spend.
func (g *PostgresGroup) AllocationOf(ctx context.Context, runID string) (float64, float64, error) {
	var alloc, spent float64
	err := g.pool.QueryRow(ctx, `
		SELECT allocated_usd::float8, spent_usd::float8 FROM run_allocations
		 WHERE group_id = $1 AND run_id = $2`, g.groupID, runID).Scan(&alloc, &spent)
	if errors.Is(err, pgx.ErrNoRows) {
		return 0, 0, fmt.Errorf("%w: %s", ErrRunNotJoined, runID)
	}
	if err != nil {
		return 0, 0, fmt.Errorf("runbudget: read allocation: %w", err)
	}
	return alloc, spent, nil
}
