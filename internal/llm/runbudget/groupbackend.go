package runbudget

import (
	"context"
	"errors"
)

// GroupBackend is the Run-GROUP budget seam.
//
// Two implementations exist:
//
//   - Group: an in-memory counter. Correct for a single process, but its ceiling resets
//     on restart, so it is NOT sufficient for an operator-authorized campaign ceiling.
//   - PostgresGroup: a database-backed counter whose reserve is a single conditional
//     UPDATE. It survives restarts, is shared by every process pointing at the same
//     database, and cannot overshoot under concurrency.
//
// The interface exists so a Run does not know which one it holds: the per-call checks in
// TryBeginCall are identical either way, and only the durability changes.
//
// Every method takes a context because the durable implementation does I/O. The
// in-memory implementation ignores it.
type GroupBackend interface {
	// TryReserve atomically reserves estimateUSD of the group's capacity.
	// It returns false when the reservation would cross the ceiling. An error means the
	// question could not be answered (e.g. the database is unavailable), and a caller
	// MUST treat that as a refusal rather than as permission.
	TryReserve(ctx context.Context, callID string, estimateUSD float64) (bool, error)

	// Settle replaces a reservation with the real cost. It MUST be idempotent per
	// callID: settling the same call twice must not charge twice.
	Settle(ctx context.Context, callID string, actualUSD float64) error

	// SettleUnknown settles a call whose real cost is unknown (timeout, no usage). The
	// reservation is KEPT as spent at its estimate: the money may have been spent, so it
	// must not return to the budget.
	SettleUnknown(ctx context.Context, callID string, estimateUSD float64) error
}

// Allocator is the DYNAMIC allocation seam (T6-04 P0-2).
//
// A run's budget is an INITIAL GRANT, not a hard ceiling: when it runs out mid-task the run
// asks for a top-up, and the top-up comes from the group's unallocated balance. The group
// ceiling stays a hard financial bound; what changes is that hitting a run's grant is a
// scheduling event (ask for more), not a task failure.
//
// Every method is atomic in PostgreSQL and safe across processes. A backend that does not
// implement this (the in-memory Group) simply has no dynamic allocation: its runs keep a
// fixed ceiling, which is the pre-T6-04 behaviour and is fine for tests.
type Allocator interface {
	// JoinRun records a run's INITIAL allocation. Idempotent: joining twice does not grant
	// twice. It fails if the initial grant would exceed the group's unallocated balance.
	JoinRun(ctx context.Context, runID string, initialUSD float64) error

	// TopUp grants additionalUSD more to runID, atomically, from the group's unallocated
	// balance. It returns the run's new total allocation.
	//
	// It MUST leave every OTHER unfinished run at least minCompletionReserveUSD of headroom
	// (its own allocated - spent), so a greedy run cannot starve a sibling that is close to
	// finishing. When that protection makes the top-up impossible, it returns ErrNoHeadroom.
	TopUp(ctx context.Context, runID string, additionalUSD, minCompletionReserveUSD float64) (newAllocation float64, err error)

	// FinishRun marks a run finished and RELEASES its unspent allocation so siblings can use
	// it. Idempotent.
	FinishRun(ctx context.Context, runID string) error

	// AllocationOf reports a run's current allocation and spend.
	AllocationOf(ctx context.Context, runID string) (allocated, spent float64, err error)
}

// Errors returned by the allocation seam.
var (
	// ErrNoHeadroom reports that a top-up cannot be granted without starving a sibling run or
	// crossing the group ceiling.
	ErrNoHeadroom = errors.New("runbudget: no group headroom for allocation")
	// ErrRunNotJoined reports a top-up for a run that never joined the group.
	ErrRunNotJoined = errors.New("runbudget: run has not joined the group")
)
