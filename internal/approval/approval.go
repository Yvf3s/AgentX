// Package approval implements the human approval store approved in ADR-0007 (D2).
//
// # Rules this package enforces
//
//   - Only the operator CLI creates approvals. There is no code path from a model
//     or a tool to Create.
//   - An approval authorizes exactly one call: run + tool + argument digest. Any
//     of those differing makes it void.
//   - Consumption is atomic and at most once: a single conditional UPDATE. Two
//     concurrent consumers cannot both succeed.
//   - Revoked and expired approvals are never valid.
//   - An approval can never override Scope or a hard deny: the Guard only consults
//     it on the REQUIRE_APPROVAL branch, after scope and permission checks pass.
package approval

import (
	"context"
	"errors"
	"fmt"
	"time"

	"github.com/jackc/pgx/v5"

	"github.com/Yvf3s/agentx/internal/policy"
	"github.com/Yvf3s/agentx/internal/store"
	"github.com/Yvf3s/agentx/internal/tools"
)

// Errors returned by this package.
var (
	// ErrNotFound reports a missing approval.
	ErrNotFound = errors.New("approval: not found")
	// ErrAlreadyConsumed reports a second consumption attempt.
	ErrAlreadyConsumed = errors.New("approval: already consumed")
	// ErrRevoked reports a revoked approval.
	ErrRevoked = errors.New("approval: revoked")
	// ErrExpired reports an expired approval.
	ErrExpired = errors.New("approval: expired")
	// ErrInvalid reports an unusable approval request.
	ErrInvalid = errors.New("approval: invalid")
)

// Repository is the PostgreSQL approval store. It satisfies policy.ApprovalStore.
//
// Thread safety: safe for concurrent use; consumption is a single statement.
// Ownership: holds the injected store; owns no goroutines.
type Repository struct {
	store *store.Store
	now   func() time.Time
}

// NewRepository builds an approval repository.
func NewRepository(s *store.Store) *Repository {
	return &Repository{store: s, now: time.Now}
}

// Create records an operator-granted approval. It is called only from the CLI.
func (r *Repository) Create(ctx context.Context, a policy.Approval) (policy.Approval, error) {
	if r == nil || r.store == nil {
		return policy.Approval{}, store.ErrNoDatabase
	}
	if a.ID == "" || a.RunID == "" || a.ToolID == "" || a.ArgsDigest == "" || a.GrantedBy == "" {
		return policy.Approval{}, fmt.Errorf("%w: id, run, tool, args digest and granter required", ErrInvalid)
	}
	if a.ExpiresAt.IsZero() {
		return policy.Approval{}, fmt.Errorf("%w: expiry required", ErrInvalid)
	}

	var out policy.Approval
	var consumedAt, revokedAt *time.Time
	err := r.store.Pool().QueryRow(ctx, `
		insert into approvals (id, run_id, tool_id, args_digest, granted_by, expires_at)
		values ($1, $2, $3, $4, $5, $6)
		returning id, run_id, tool_id, args_digest, granted_by, granted_at, expires_at,
		          consumed_at, revoked_at`,
		a.ID, a.RunID, a.ToolID, a.ArgsDigest, a.GrantedBy, a.ExpiresAt,
	).Scan(&out.ID, &out.RunID, &out.ToolID, &out.ArgsDigest, &out.GrantedBy,
		new(time.Time), &out.ExpiresAt, &consumedAt, &revokedAt)
	if err != nil {
		return policy.Approval{}, fmt.Errorf("approval: create: %w", err)
	}
	if consumedAt != nil {
		out.ConsumedAt = *consumedAt
	}
	return out, nil
}

// Revoke marks an approval unusable before it is consumed.
func (r *Repository) Revoke(ctx context.Context, id, reason string) error {
	if r == nil || r.store == nil {
		return store.ErrNoDatabase
	}
	tag, err := r.store.Pool().Exec(ctx, `
		update approvals set revoked_at = now(), reason = $2
		 where id = $1 and consumed_at is null and revoked_at is null`, id, reason)
	if err != nil {
		return fmt.Errorf("approval: revoke: %w", err)
	}
	if tag.RowsAffected() == 0 {
		return fmt.Errorf("%w: %s (missing, consumed or already revoked)", ErrRevoked, id)
	}
	return nil
}

// Lookup implements policy.ApprovalStore. It returns the live approval bound to
// this exact call, WITHOUT consuming it: the Guard needs to know an approval
// exists before execution, and consumption happens at execution time.
func (r *Repository) Lookup(ctx context.Context, req tools.ToolRequest, desc tools.ToolDescriptor) (policy.Approval, bool, error) {
	if r == nil || r.store == nil {
		return policy.Approval{}, false, store.ErrNoDatabase
	}
	digest := tools.ArgsDigest(req.Args)

	var a policy.Approval
	var consumedAt, revokedAt *time.Time
	err := r.store.Pool().QueryRow(ctx, `
		select id, run_id, tool_id, args_digest, granted_by, expires_at, consumed_at, revoked_at
		  from approvals
		 where run_id = $1 and tool_id = $2 and args_digest = $3
		   and consumed_at is null and revoked_at is null
		 order by granted_at desc
		 limit 1`, req.RunID, desc.ID, digest,
	).Scan(&a.ID, &a.RunID, &a.ToolID, &a.ArgsDigest, &a.GrantedBy, &a.ExpiresAt, &consumedAt, &revokedAt)
	if errors.Is(err, pgx.ErrNoRows) {
		return policy.Approval{}, false, nil
	}
	if err != nil {
		return policy.Approval{}, false, fmt.Errorf("approval: lookup: %w", err)
	}
	return a, true, nil
}

// Consume atomically consumes the approval bound to this exact call. It returns
// ErrAlreadyConsumed / ErrExpired / ErrRevoked / ErrNotFound when the approval is
// not usable, so a caller can distinguish the failure.
//
// This is the only consumption path: it calls the database function that performs
// a single conditional UPDATE, so two concurrent consumers cannot both succeed.
func (r *Repository) Consume(ctx context.Context, req tools.ToolRequest, desc tools.ToolDescriptor) (policy.Approval, error) {
	if r == nil || r.store == nil {
		return policy.Approval{}, store.ErrNoDatabase
	}
	digest := tools.ArgsDigest(req.Args)

	var out policy.Approval
	var consumedAt, revokedAt *time.Time
	var expiresAt time.Time
	err := r.store.InTx(ctx, func(ctx context.Context, tx store.Tx) error {
		// Lock the candidate row, then consume it via the guarded function.
		// Select the LIVE approval only, mirroring Lookup's predicates, so an old
		// consumed row cannot shadow a live one for the same call.
		err := tx.QueryRow(ctx, `
			select id, run_id, tool_id, args_digest, granted_by, expires_at, consumed_at, revoked_at
			  from approvals
			 where run_id = $1 and tool_id = $2 and args_digest = $3
			   and consumed_at is null and revoked_at is null
			 order by granted_at desc
			 limit 1
			 for update`, req.RunID, desc.ID, digest,
		).Scan(&out.ID, &out.RunID, &out.ToolID, &out.ArgsDigest, &out.GrantedBy,
			&expiresAt, &consumedAt, &revokedAt)
		if errors.Is(err, pgx.ErrNoRows) {
			return fmt.Errorf("%w: no approval for this call", ErrNotFound)
		}
		if err != nil {
			return fmt.Errorf("approval: consume lock: %w", err)
		}
		out.ExpiresAt = expiresAt
		if revokedAt != nil {
			return fmt.Errorf("%w: %s", ErrRevoked, out.ID)
		}
		if consumedAt != nil {
			return fmt.Errorf("%w: %s", ErrAlreadyConsumed, out.ID)
		}
		if !expiresAt.After(r.now()) {
			return fmt.Errorf("%w: %s", ErrExpired, out.ID)
		}

		var ok bool
		if err := tx.QueryRow(ctx, `select consume_approval($1)`, out.ID).Scan(&ok); err != nil {
			return fmt.Errorf("approval: consume: %w", err)
		}
		if !ok {
			// Lost a race with another consumer.
			return fmt.Errorf("%w: %s", ErrAlreadyConsumed, out.ID)
		}
		out.ConsumedAt = r.now()
		return nil
	})
	if err != nil {
		return policy.Approval{}, err
	}
	return out, nil
}

// Get loads an approval by id, for the CLI and for audit.
func (r *Repository) Get(ctx context.Context, id string) (policy.Approval, error) {
	if r == nil || r.store == nil {
		return policy.Approval{}, store.ErrNoDatabase
	}
	var a policy.Approval
	var consumedAt, revokedAt *time.Time
	err := r.store.Pool().QueryRow(ctx, `
		select id, run_id, tool_id, args_digest, granted_by, expires_at, consumed_at, revoked_at
		  from approvals where id = $1`, id,
	).Scan(&a.ID, &a.RunID, &a.ToolID, &a.ArgsDigest, &a.GrantedBy, &a.ExpiresAt, &consumedAt, &revokedAt)
	if errors.Is(err, pgx.ErrNoRows) {
		return policy.Approval{}, fmt.Errorf("%w: %s", ErrNotFound, id)
	}
	if err != nil {
		return policy.Approval{}, fmt.Errorf("approval: get: %w", err)
	}
	if consumedAt != nil {
		a.ConsumedAt = *consumedAt
	}
	return a, nil
}

// ConsumeForCall implements tools.ApprovalConsumer: it consumes the approval bound
// to this exact call and returns only an error, so the Gateway can refuse
// execution when the approval is gone.
func (r *Repository) ConsumeForCall(ctx context.Context, req tools.ToolRequest, desc tools.ToolDescriptor) error {
	_, err := r.Consume(ctx, req, desc)
	return err
}

var (
	_ policy.ApprovalStore   = (*Repository)(nil)
	_ tools.ApprovalConsumer = (*Repository)(nil)
)
