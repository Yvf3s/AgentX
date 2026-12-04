// Package context builds per-role model context deterministically (ADR-0006 P2-8).
//
// # Approved constraints
//
//   - PostgreSQL deterministic retrieval only. No vector database, no embeddings,
//     no reranker, no extra RAG service.
//   - Context is built independently per role, with permission filtering,
//     relevance ordering, a token budget and source references.
//
// # Why deterministic
//
// A context builder that silently drops or reorders facts is impossible to audit.
// Every item that enters the context is selected by an explicit rule, ordered by
// an explicit key, and carries a reference back to its source row so a reviewer
// can verify what the model was shown.
//
// # Isolation
//
// The builder is constructed with a single scope (one project, optionally one
// run). It never queries outside that scope, so it cannot leak another project's
// assets or another run's exploration state. This is enforced by the queries
// themselves, not by filtering afterwards.
package context

import (
	"context"
	"errors"
	"fmt"
	"sort"
	"strings"
	"time"

	"github.com/jackc/pgx/v5"

	"github.com/Yvf3s/agentx/internal/graph"
	"github.com/Yvf3s/agentx/internal/store"
)

// Errors returned by this package.
var (
	// ErrScopeRequired reports a builder used without a project scope.
	ErrScopeRequired = errors.New("context: project scope required")
	// ErrBudgetTooSmall reports a token budget that cannot hold even the header.
	ErrBudgetTooSmall = errors.New("context: token budget too small")
)

// Role is the audience of a context block. The role decides what is included.
type Role string

const (
	// RoleMainAgent sees a task summary and approval state, not raw facts.
	RoleMainAgent Role = "main"
	// RolePlanner sees relevant facts and unfinished work.
	RolePlanner Role = "planner"
	// RoleWorker sees the current intent, necessary evidence and permitted tools.
	RoleWorker Role = "worker"
)

// Valid reports whether the role is known.
func (r Role) Valid() bool {
	switch r {
	case RoleMainAgent, RolePlanner, RoleWorker:
		return true
	default:
		return false
	}
}

// Item is one line of context with its provenance.
type Item struct {
	// Kind is a stable label ("asset", "exploration", "intent", "tool").
	Kind string
	// Ref is the source row id, so the model's context can be traced back.
	Ref string
	// Text is the rendered line.
	Text string
	// Tokens is the estimated token cost of Text.
	Tokens int
	// Score orders items: higher is more relevant. Ties break on Ref for
	// determinism.
	Score float64
}

// Block is the assembled context for one role.
type Block struct {
	Role Role
	// Header is the fixed preamble (role and scope), always included.
	Header string
	// Items are the selected items, ordered by score then ref.
	Items []Item
	// Truncated reports that the budget cut items.
	Truncated bool
	// ShowFooter reports whether the truncation footer is included in Render.
	// The footer is diagnostic and is omitted when it would exceed the budget.
	ShowFooter bool
	// Dropped counts items removed by the budget.
	Dropped int
	// TokensUsed is the estimated total.
	TokensUsed int
	// Budget is the token budget that was applied.
	Budget int
}

// Render flattens the block into the text handed to a model, with a provenance
// footer so every included ref is visible.
func (b Block) Render() string {
	var sb strings.Builder
	sb.WriteString(b.Header)
	sb.WriteString("\n")
	for _, it := range b.Items {
		fmt.Fprintf(&sb, "- [%s:%s] %s\n", it.Kind, it.Ref, it.Text)
	}
	if b.ShowFooter {
		fmt.Fprintf(&sb, "(context truncated: %d item(s) omitted to stay within %d tokens)\n", b.Dropped, b.Budget)
	}
	return sb.String()
}

// RefList returns the ordered source references, for audit and tests.
func (b Block) RefList() []string {
	out := make([]string, 0, len(b.Items))
	for _, it := range b.Items {
		out = append(out, it.Kind+":"+it.Ref)
	}
	return out
}

// Options configure a builder.
type Options struct {
	// ProjectID is the authorization scope. Required.
	ProjectID string
	// RunID narrows exploration state to one run. Empty means no exploration
	// state is included (a planner for a fresh run has none yet).
	RunID string
	// Budget is the token budget. Zero means DefaultBudget.
	Budget int
	// Now is injectable for deterministic tests.
	Now func() time.Time
}

// DefaultBudget is the token budget used when none is given.
const DefaultBudget = 2000

// Builder assembles role contexts inside one fixed scope.
//
// Thread safety: safe for concurrent use; holds no mutable state.
// Ownership: holds the injected repositories only.
type Builder struct {
	graph   *graph.Repository
	store   *store.Store
	project string
	runID   string
	budget  int
	now     func() time.Time
}

// New builds a context builder for one scope.
func New(s *store.Store, g *graph.Repository, opts Options) (*Builder, error) {
	if strings.TrimSpace(opts.ProjectID) == "" {
		return nil, ErrScopeRequired
	}
	budget := opts.Budget
	if budget <= 0 {
		budget = DefaultBudget
	}
	now := opts.Now
	if now == nil {
		now = time.Now
	}
	return &Builder{
		graph:   g,
		store:   s,
		project: opts.ProjectID,
		runID:   opts.RunID,
		budget:  budget,
		now:     now,
	}, nil
}

// Build assembles the context for a role.
func (b *Builder) Build(ctx context.Context, role Role) (Block, error) {
	if !role.Valid() {
		return Block{}, fmt.Errorf("context: unknown role %q", role)
	}

	block := Block{
		Role:   role,
		Header: b.header(role),
		Budget: b.budget,
	}
	// The header always counts against the budget.
	block.TokensUsed = estimateTokens(block.Header)
	if block.TokensUsed > b.budget {
		return Block{}, ErrBudgetTooSmall
	}

	items, err := b.collect(ctx, role)
	if err != nil {
		return Block{}, err
	}

	// Deterministic ordering: score descending, then ref ascending.
	sort.SliceStable(items, func(i, j int) bool {
		if items[i].Score != items[j].Score {
			return items[i].Score > items[j].Score
		}
		if items[i].Kind != items[j].Kind {
			return items[i].Kind < items[j].Kind
		}
		return items[i].Ref < items[j].Ref
	})

	// Fill within budget. The bound applies to the RENDERED text, because that is
	// what the model receives: the per-item wrapper "- [kind:ref] " costs tokens.
	// A single item that does not fit is skipped whole; a half fact is worse than
	// an omitted one.
	//
	// The truncation footer is diagnostic, not content. It is included only when
	// it fits in the remaining budget; otherwise it is omitted rather than turning
	// a truncation into a hard failure. ErrBudgetTooSmall is reserved for a budget
	// that cannot even hold the header.
	for _, it := range items {
		block.Items = append(block.Items, it)
		if estimateTokens(block.Render()) > b.budget {
			block.Items = block.Items[:len(block.Items)-1]
			block.Truncated = true
			block.Dropped++
			continue
		}
	}
	// Decide the footer WITHOUT rendering it: Render() includes the footer when
	// ShowFooter is set, so measuring Render() to decide ShowFooter would be
	// self-referential and always true. Compute the footer's cost directly and
	// include it only if the footer-free render plus the footer still fits.
	block.ShowFooter = false
	if block.Truncated {
		footer := fmt.Sprintf("(context truncated: %d item(s) omitted to stay within %d tokens)\n",
			block.Dropped, b.budget)
		if estimateTokens(block.Render())+estimateTokens(footer) <= b.budget {
			block.ShowFooter = true
		}
	}
	block.TokensUsed = estimateTokens(block.Render())
	return block, nil
}

// header is the fixed preamble for a role. It states the scope so the model
// cannot be confused about which project it is looking at.
func (b *Builder) header(role Role) string {
	scope := "project " + b.project
	if b.runID != "" {
		scope += ", run " + b.runID
	}
	switch role {
	case RoleMainAgent:
		return "You are the main agent for " + scope + ". You see a task summary and approval state."
	case RolePlanner:
		return "You are the planner for " + scope + ". You see relevant facts and unfinished work."
	case RoleWorker:
		return "You are a worker for " + scope + ". You see the current intent, evidence and permitted tools."
	}
	return "Scope: " + scope
}

// collect gathers candidate items for a role. Every query is scoped to the
// builder's project (and run), so nothing outside the scope can be returned.
func (b *Builder) collect(ctx context.Context, role Role) ([]Item, error) {
	switch role {
	case RoleMainAgent:
		return b.collectMain(ctx)
	case RolePlanner:
		return b.collectPlanner(ctx)
	case RoleWorker:
		return b.collectWorker(ctx)
	}
	return nil, nil
}

// collectMain: a task summary plus approval state. Deliberately no raw facts.
func (b *Builder) collectMain(ctx context.Context) ([]Item, error) {
	var items []Item

	if b.runID != "" {
		var status, reason string
		var rounds, tools int
		err := b.store.Pool().QueryRow(ctx, `
			select status, coalesce(terminal_reason, ''), round_count, tool_call_count
			  from runs where id = $1 and project_id = $2`, b.runID, b.project,
		).Scan(&status, &reason, &rounds, &tools)
		if err != nil && !isNoRows(err) {
			return nil, fmt.Errorf("context: main run summary: %w", err)
		}
		if err == nil {
			text := fmt.Sprintf("run %s is %s", b.runID, status)
			if reason != "" {
				text += " (" + reason + ")"
			}
			text += fmt.Sprintf("; %d rounds, %d tool calls", rounds, tools)
			items = append(items, Item{Kind: "run", Ref: b.runID, Text: text, Tokens: estimateTokens(text), Score: 100})
		}
	}

	// Open intents are the main agent's actionable summary.
	nodes, err := b.graph.ListExplorationNodes(ctx, b.runID, 50)
	if err != nil && b.runID != "" {
		return nil, err
	}
	for _, n := range nodes {
		if n.Kind != graph.ExplorationIntent && n.Kind != graph.ExplorationSummary {
			continue
		}
		if n.ProjectID != b.project {
			continue // defence in depth; the query is already run-scoped
		}
		text := fmt.Sprintf("%s %s", n.Kind, n.Label)
		items = append(items, Item{Kind: "exploration", Ref: n.ID, Text: text,
			Tokens: estimateTokens(text), Score: 50})
	}
	return items, nil
}

// collectPlanner: relevant facts and unfinished work, ranked by recency and
// whether the fact is still valid.
func (b *Builder) collectPlanner(ctx context.Context) ([]Item, error) {
	var items []Item

	// Unfinished intents of this run.
	if b.runID != "" {
		rows, err := b.store.Pool().Query(ctx, `
			select i.id, i.intent_key, i.goal, i.status
			  from intents i
			  join runs r on r.id = i.run_id
			 where i.run_id = $1 and r.project_id = $2
			   and i.status in ('PENDING', 'ACTIVE')
			 order by i.created_at limit 50`, b.runID, b.project)
		if err != nil {
			return nil, fmt.Errorf("context: planner intents: %w", err)
		}
		defer rows.Close()
		for rows.Next() {
			var id, key, goal, status string
			if err := rows.Scan(&id, &key, &goal, &status); err != nil {
				return nil, fmt.Errorf("context: scan intent: %w", err)
			}
			text := fmt.Sprintf("intent %s (%s): %s", key, status, goal)
			items = append(items, Item{Kind: "intent", Ref: id, Text: text,
				Tokens: estimateTokens(text), Score: 80})
		}
		if err := rows.Err(); err != nil {
			return nil, err
		}
	}

	// Asset facts of this project. A fact whose validity has lapsed scores lower:
	// an old observation is not a current truth.
	assets, err := b.graph.ListAssetNodes(ctx, b.project, 50)
	if err != nil {
		return nil, err
	}
	now := b.now()
	for _, a := range assets {
		score := 40.0
		if a.ValidUntil != nil && a.ValidUntil.Before(now) {
			score = 10.0 // stale: still shown, but ranked below fresh facts
		}
		text := fmt.Sprintf("%s %s (%s)", a.Kind, a.Key, a.ID)
		items = append(items, Item{Kind: "asset", Ref: a.ID, Text: text,
			Tokens: estimateTokens(text), Score: score})
	}
	return items, nil
}

// collectWorker: the current intent, its evidence and the permitted tools.
func (b *Builder) collectWorker(ctx context.Context) ([]Item, error) {
	var items []Item

	if b.runID != "" {
		rows, err := b.store.Pool().Query(ctx, `
			select i.id, i.intent_key, i.goal, i.status
			  from intents i
			  join runs r on r.id = i.run_id
			 where i.run_id = $1 and r.project_id = $2
			   and i.status = 'ACTIVE'
			 order by i.created_at limit 10`, b.runID, b.project)
		if err != nil {
			return nil, fmt.Errorf("context: worker intents: %w", err)
		}
		defer rows.Close()
		for rows.Next() {
			var id, key, goal, status string
			if err := rows.Scan(&id, &key, &goal, &status); err != nil {
				return nil, fmt.Errorf("context: scan intent: %w", err)
			}
			text := fmt.Sprintf("active intent %s: %s", key, goal)
			items = append(items, Item{Kind: "intent", Ref: id, Text: text,
				Tokens: estimateTokens(text), Score: 90})
		}
		if err := rows.Err(); err != nil {
			return nil, err
		}
	}

	// Evidence excerpt of this run only.
	if b.runID != "" {
		rows, err := b.store.Pool().Query(ctx, `
			select id, kind, excerpt from evidence
			 where run_id = $1 and (project_id is null or project_id = $2)
			 order by collected_at desc limit 20`, b.runID, b.project)
		if err != nil {
			return nil, fmt.Errorf("context: worker evidence: %w", err)
		}
		defer rows.Close()
		for rows.Next() {
			var id, kind, excerpt string
			if err := rows.Scan(&id, &kind, &excerpt); err != nil {
				return nil, fmt.Errorf("context: scan evidence: %w", err)
			}
			text := fmt.Sprintf("evidence %s: %s", kind, excerpt)
			items = append(items, Item{Kind: "evidence", Ref: id, Text: text,
				Tokens: estimateTokens(text), Score: 60})
		}
		if err := rows.Err(); err != nil {
			return nil, err
		}
	}
	return items, nil
}

// estimateTokens approximates the token cost of a string. It is deliberately
// conservative (roughly one token per four bytes) and deterministic: the budget
// must not depend on a provider's tokenizer.
func estimateTokens(s string) int {
	if s == "" {
		return 0
	}
	n := (len(s) + 3) / 4
	if n < 1 {
		n = 1
	}
	return n
}

func isNoRows(err error) bool {
	return errors.Is(err, pgx.ErrNoRows)
}
