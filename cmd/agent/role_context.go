package main

// Role context for the production lifecycle.
//
// internal/context requires a ProjectID because every query it runs is
// project-scoped. A run created without a project (`POST /api/v1/runs` without
// project_id, or the CLI) has no scope to query, and that is a legitimate state, not
// an error: the builder returns ErrScopeRequired.
//
// This helper keeps the builder as the only path that reads cross-run state and makes
// the no-project case explicit rather than accidental. It does not relax the
// builder's contract and does not add a second query path with different isolation.

import (
	"context"
	"errors"
	"fmt"

	ctxpkg "github.com/Yvf3s/agentx/internal/context"
	"github.com/Yvf3s/agentx/internal/graph"
	"github.com/Yvf3s/agentx/internal/store"
)

// buildRoleContext renders the context block for one role, or "" when the run has no
// project scope (nothing is known about it, so there is nothing to inject).
func buildRoleContext(ctx context.Context, s *store.Store, projectID, runID, role string) (string, error) {
	if projectID == "" {
		return "", nil
	}
	var r ctxpkg.Role
	switch role {
	case "main":
		r = ctxpkg.RoleMainAgent
	case "planner":
		r = ctxpkg.RolePlanner
	case "worker":
		r = ctxpkg.RoleWorker
	default:
		return "", fmt.Errorf("unknown context role %q", role)
	}

	builder, err := ctxpkg.New(s, graph.NewRepository(s), ctxpkg.Options{ProjectID: projectID, RunID: runID})
	if err != nil {
		if errors.Is(err, ctxpkg.ErrScopeRequired) {
			return "", nil
		}
		return "", err
	}
	block, err := builder.Build(ctx, r)
	if err != nil {
		return "", err
	}
	return block.Render(), nil
}
