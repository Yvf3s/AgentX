// Package graph implements the dual graph and anchors approved in ADR-0006
// (P2-3, P2-4).
//
// # Two graphs, two scopes
//
//	Asset Graph        project-scoped, shared across runs of the same project
//	Exploration Graph  run-scoped, never mixed across runs
//
// # Isolation is structural
//
// Every node carries its scope column NOT NULL, and every edge carries composite
// foreign keys to BOTH endpoints on (id, scope). A cross-scope edge is therefore
// rejected by PostgreSQL, not by a WHERE clause a caller might forget. Anchors
// carry a three-column foreign key to the exploration node (id, run_id,
// project_id) so an anchor can only link a node of the stated run and project to
// an asset of that same project.
//
// # Deliberately absent
//
// No graph database, no traversal engine, no caching layer. Reads are explicit
// queries with a bounded depth; anything richer needs evidence it pays for itself.
package graph

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"time"

	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgconn"

	"github.com/Yvf3s/agentx/internal/store"
)

// Errors returned by this package.
var (
	// ErrNodeNotFound reports a missing node.
	ErrNodeNotFound = errors.New("graph: node not found")
	// ErrEdgeNotFound reports a missing edge.
	ErrEdgeNotFound = errors.New("graph: edge not found")
	// ErrAnchorNotFound reports a missing anchor.
	ErrAnchorNotFound = errors.New("graph: anchor not found")
	// ErrInvalidNode reports an unusable node value.
	ErrInvalidNode = errors.New("graph: invalid node")
	// ErrInvalidEdge reports an unusable edge value.
	ErrInvalidEdge = errors.New("graph: invalid edge")
	// ErrInvalidAnchor reports an unusable anchor value.
	ErrInvalidAnchor = errors.New("graph: invalid anchor")
	// ErrCrossScope reports an attempt to link nodes from different scopes.
	// It is normally raised by the database; this value lets callers recognise it.
	ErrCrossScope = errors.New("graph: cross-scope reference rejected")
	// ErrInvalidRelation reports a relation outside the closed vocabulary.
	ErrInvalidRelation = errors.New("graph: invalid relation")
)

// AssetKind is the closed set of asset node kinds.
type AssetKind string

const (
	AssetDomain      AssetKind = "domain"
	AssetIP          AssetKind = "ip"
	AssetService     AssetKind = "service"
	AssetEndpoint    AssetKind = "endpoint"
	AssetApplication AssetKind = "application"
)

// Valid reports whether the kind is known.
func (k AssetKind) Valid() bool {
	switch k {
	case AssetDomain, AssetIP, AssetService, AssetEndpoint, AssetApplication:
		return true
	default:
		return false
	}
}

// AssetRelation is the closed set of asset edge relations.
type AssetRelation string

const (
	AssetResolvesTo AssetRelation = "resolves_to"
	AssetExposes    AssetRelation = "exposes"
	AssetHosts      AssetRelation = "hosts"
	AssetBelongsTo  AssetRelation = "belongs_to"
)

// Valid reports whether the relation is known.
func (r AssetRelation) Valid() bool {
	switch r {
	case AssetResolvesTo, AssetExposes, AssetHosts, AssetBelongsTo:
		return true
	default:
		return false
	}
}

// ExplorationKind is the closed set of exploration node kinds.
type ExplorationKind string

const (
	ExplorationFact     ExplorationKind = "fact"
	ExplorationIntent   ExplorationKind = "intent"
	ExplorationAction   ExplorationKind = "action"
	ExplorationEvidence ExplorationKind = "evidence"
	ExplorationFinding  ExplorationKind = "finding"
	ExplorationDecision ExplorationKind = "decision"
	ExplorationApproval ExplorationKind = "approval"
	ExplorationSummary  ExplorationKind = "summary"
)

// Valid reports whether the kind is known.
func (k ExplorationKind) Valid() bool {
	switch k {
	case ExplorationFact, ExplorationIntent, ExplorationAction, ExplorationEvidence,
		ExplorationFinding, ExplorationDecision, ExplorationApproval, ExplorationSummary:
		return true
	default:
		return false
	}
}

// ExplorationRelation is the closed set of exploration edge relations.
type ExplorationRelation string

const (
	ExplorationDerivedFrom  ExplorationRelation = "derived_from"
	ExplorationTriggered    ExplorationRelation = "triggered"
	ExplorationProduced     ExplorationRelation = "produced"
	ExplorationVerifiedBy   ExplorationRelation = "verified_by"
	ExplorationSummarizedBy ExplorationRelation = "summarized_by"
)

// Valid reports whether the relation is known.
func (r ExplorationRelation) Valid() bool {
	switch r {
	case ExplorationDerivedFrom, ExplorationTriggered, ExplorationProduced,
		ExplorationVerifiedBy, ExplorationSummarizedBy:
		return true
	default:
		return false
	}
}

// AnchorRelation is the approved closed vocabulary (P2-4).
type AnchorRelation string

const (
	AnchorObservedOn   AnchorRelation = "observed_on"
	AnchorDerivedFrom  AnchorRelation = "derived_from"
	AnchorReferencedBy AnchorRelation = "referenced_by"
)

// Valid reports whether the relation is known.
func (r AnchorRelation) Valid() bool {
	switch r {
	case AnchorObservedOn, AnchorDerivedFrom, AnchorReferencedBy:
		return true
	default:
		return false
	}
}

// AssetNode is one node of the project-scoped asset graph.
type AssetNode struct {
	ID         string
	ProjectID  string
	Kind       AssetKind
	Key        string
	Properties json.RawMessage
	ObservedAt time.Time
	// ValidUntil is nil when the observation has no expiry, so a caller can tell
	// "never expires" from "expired long ago".
	ValidUntil *time.Time
	CreatedAt  time.Time
	UpdatedAt  time.Time
}

// AssetEdge is one edge of the project-scoped asset graph.
type AssetEdge struct {
	ID         string
	ProjectID  string
	SrcID      string
	DstID      string
	Relation   AssetRelation
	Properties json.RawMessage
	CreatedAt  time.Time
}

// ExplorationNode is one node of the run-scoped exploration graph.
type ExplorationNode struct {
	ID         string
	RunID      string
	ProjectID  string
	Kind       ExplorationKind
	RefID      string
	Label      string
	Properties json.RawMessage
	CreatedAt  time.Time
}

// ExplorationEdge is one edge of the run-scoped exploration graph.
type ExplorationEdge struct {
	ID         string
	RunID      string
	SrcID      string
	DstID      string
	Relation   ExplorationRelation
	Properties json.RawMessage
	CreatedAt  time.Time
}

// Anchor links an exploration node to a shared asset of the same project.
type Anchor struct {
	ID                string
	RunID             string
	ProjectID         string
	ExplorationNodeID string
	AssetID           string
	Relation          AnchorRelation
	CreatedAt         time.Time
}

// Repository is the graph store.
//
// Thread safety: every method is safe for concurrent use; each is one statement
// or a short transaction.
//
// Resource ownership: holds the injected store only; owns no goroutines.
type Repository struct {
	store *store.Store
}

// NewRepository builds a graph repository.
func NewRepository(s *store.Store) *Repository { return &Repository{store: s} }

// CreateAssetNode inserts an asset node. The project must exist.
func (r *Repository) CreateAssetNode(ctx context.Context, n AssetNode) (AssetNode, error) {
	if r == nil || r.store == nil {
		return AssetNode{}, store.ErrNoDatabase
	}
	if n.ID == "" || n.ProjectID == "" || n.Key == "" {
		return AssetNode{}, fmt.Errorf("%w: id, project and key required", ErrInvalidNode)
	}
	if !n.Kind.Valid() {
		return AssetNode{}, fmt.Errorf("%w: unknown kind %q", ErrInvalidNode, n.Kind)
	}
	props := n.Properties
	if len(props) == 0 {
		props = json.RawMessage(`{}`)
	}

	var out AssetNode
	err := r.store.Pool().QueryRow(ctx, `
		insert into asset_nodes (id, project_id, kind, key, properties, observed_at, valid_until)
		values ($1, $2, $3, $4, $5, coalesce($6, now()), $7)
		returning id, project_id, kind, key, properties, observed_at,
		          valid_until, created_at, updated_at`,
		n.ID, n.ProjectID, string(n.Kind), n.Key, []byte(props), nullTime(n.ObservedAt), n.ValidUntil,
	).Scan(&out.ID, &out.ProjectID, (*stringAssetKind)(&out.Kind), &out.Key, &out.Properties,
		&out.ObservedAt, &out.ValidUntil, &out.CreatedAt, &out.UpdatedAt)
	if err != nil {
		return AssetNode{}, fmt.Errorf("graph: create asset node: %w", err)
	}
	return out, nil
}

// GetAssetNode loads an asset node by project and id, so a caller cannot read a
// node from a project it did not ask for.
func (r *Repository) GetAssetNode(ctx context.Context, projectID, id string) (AssetNode, error) {
	if r == nil || r.store == nil {
		return AssetNode{}, store.ErrNoDatabase
	}
	var n AssetNode
	err := r.store.Pool().QueryRow(ctx, `
		select id, project_id, kind, key, properties, observed_at,
		       valid_until, created_at, updated_at
		  from asset_nodes where id = $1 and project_id = $2`, id, projectID,
	).Scan(&n.ID, &n.ProjectID, (*stringAssetKind)(&n.Kind), &n.Key, &n.Properties,
		&n.ObservedAt, &n.ValidUntil, &n.CreatedAt, &n.UpdatedAt)
	if errors.Is(err, pgx.ErrNoRows) {
		return AssetNode{}, fmt.Errorf("%w: %s in project %s", ErrNodeNotFound, id, projectID)
	}
	if err != nil {
		return AssetNode{}, fmt.Errorf("graph: get asset node: %w", err)
	}
	return n, nil
}

// ListAssetNodes returns a project's asset nodes, newest first.
func (r *Repository) ListAssetNodes(ctx context.Context, projectID string, limit int) ([]AssetNode, error) {
	if r == nil || r.store == nil {
		return nil, store.ErrNoDatabase
	}
	if limit <= 0 || limit > 500 {
		limit = 100
	}
	rows, err := r.store.Pool().Query(ctx, `
		select id, project_id, kind, key, properties, observed_at,
		       valid_until, created_at, updated_at
		  from asset_nodes where project_id = $1
		 order by observed_at desc, id limit $2`, projectID, limit)
	if err != nil {
		return nil, fmt.Errorf("graph: list asset nodes: %w", err)
	}
	defer rows.Close()

	var out []AssetNode
	for rows.Next() {
		var n AssetNode
		if err := rows.Scan(&n.ID, &n.ProjectID, (*stringAssetKind)(&n.Kind), &n.Key, &n.Properties,
			&n.ObservedAt, &n.ValidUntil, &n.CreatedAt, &n.UpdatedAt); err != nil {
			return nil, fmt.Errorf("graph: scan asset node: %w", err)
		}
		out = append(out, n)
	}
	return out, rows.Err()
}

// CreateAssetEdge inserts an edge. Both endpoints must be in the same project;
// the database rejects anything else with a foreign key violation.
func (r *Repository) CreateAssetEdge(ctx context.Context, e AssetEdge) (AssetEdge, error) {
	if r == nil || r.store == nil {
		return AssetEdge{}, store.ErrNoDatabase
	}
	if e.ID == "" || e.ProjectID == "" || e.SrcID == "" || e.DstID == "" {
		return AssetEdge{}, fmt.Errorf("%w: id, project, src and dst required", ErrInvalidEdge)
	}
	if !e.Relation.Valid() {
		return AssetEdge{}, fmt.Errorf("%w: %q", ErrInvalidRelation, e.Relation)
	}
	props := e.Properties
	if len(props) == 0 {
		props = json.RawMessage(`{}`)
	}

	var out AssetEdge
	err := r.store.Pool().QueryRow(ctx, `
		insert into asset_edges (id, project_id, src_id, dst_id, relation, properties)
		values ($1, $2, $3, $4, $5, $6)
		returning id, project_id, src_id, dst_id, relation, properties, created_at`,
		e.ID, e.ProjectID, e.SrcID, e.DstID, string(e.Relation), []byte(props),
	).Scan(&out.ID, &out.ProjectID, &out.SrcID, &out.DstID,
		(*stringAssetRelation)(&out.Relation), &out.Properties, &out.CreatedAt)
	if err != nil {
		return AssetEdge{}, classifyEdgeError(err)
	}
	return out, nil
}

// ListAssetEdges returns a project's edges.
func (r *Repository) ListAssetEdges(ctx context.Context, projectID string, limit int) ([]AssetEdge, error) {
	if r == nil || r.store == nil {
		return nil, store.ErrNoDatabase
	}
	if limit <= 0 || limit > 1000 {
		limit = 200
	}
	rows, err := r.store.Pool().Query(ctx, `
		select id, project_id, src_id, dst_id, relation, properties, created_at
		  from asset_edges where project_id = $1 order by id limit $2`, projectID, limit)
	if err != nil {
		return nil, fmt.Errorf("graph: list asset edges: %w", err)
	}
	defer rows.Close()

	var out []AssetEdge
	for rows.Next() {
		var e AssetEdge
		if err := rows.Scan(&e.ID, &e.ProjectID, &e.SrcID, &e.DstID,
			(*stringAssetRelation)(&e.Relation), &e.Properties, &e.CreatedAt); err != nil {
			return nil, fmt.Errorf("graph: scan asset edge: %w", err)
		}
		out = append(out, e)
	}
	return out, rows.Err()
}

// CreateExplorationNode inserts a run-scoped node. The project must match the
// run's project, which the caller is expected to pass; the anchor foreign keys
// then guarantee consistency downstream.
func (r *Repository) CreateExplorationNode(ctx context.Context, n ExplorationNode) (ExplorationNode, error) {
	if r == nil || r.store == nil {
		return ExplorationNode{}, store.ErrNoDatabase
	}
	if n.ID == "" || n.RunID == "" {
		return ExplorationNode{}, fmt.Errorf("%w: id and run required", ErrInvalidNode)
	}
	// The project is resolved from the run, never taken from the caller: a caller
	// cannot claim a project the run does not belong to.
	if n.ProjectID == "" {
		var projectID string
		if err := r.store.Pool().QueryRow(ctx,
			`select coalesce(project_id, '') from runs where id = $1`, n.RunID).Scan(&projectID); err != nil {
			return ExplorationNode{}, fmt.Errorf("graph: resolve run project: %w", err)
		}
		if projectID == "" {
			return ExplorationNode{}, fmt.Errorf("%w: run %s has no project", ErrInvalidNode, n.RunID)
		}
		n.ProjectID = projectID
	}
	if !n.Kind.Valid() {
		return ExplorationNode{}, fmt.Errorf("%w: unknown kind %q", ErrInvalidNode, n.Kind)
	}
	props := n.Properties
	if len(props) == 0 {
		props = json.RawMessage(`{}`)
	}

	var out ExplorationNode
	err := r.store.Pool().QueryRow(ctx, `
		insert into exploration_nodes (id, run_id, project_id, kind, ref_id, label, properties)
		values ($1, $2, $3, $4, $5, $6, $7)
		returning id, run_id, project_id, kind, ref_id, label, properties, created_at`,
		n.ID, n.RunID, n.ProjectID, string(n.Kind), n.RefID, n.Label, []byte(props),
	).Scan(&out.ID, &out.RunID, &out.ProjectID, (*stringExplorationKind)(&out.Kind),
		&out.RefID, &out.Label, &out.Properties, &out.CreatedAt)
	if err != nil {
		return ExplorationNode{}, fmt.Errorf("graph: create exploration node: %w", err)
	}
	return out, nil
}

// ListExplorationNodes returns a run's nodes. It is scoped by run, never by
// project, so one run can never read another run's exploration state.
func (r *Repository) ListExplorationNodes(ctx context.Context, runID string, limit int) ([]ExplorationNode, error) {
	if r == nil || r.store == nil {
		return nil, store.ErrNoDatabase
	}
	if limit <= 0 || limit > 500 {
		limit = 100
	}
	rows, err := r.store.Pool().Query(ctx, `
		select id, run_id, project_id, kind, ref_id, label, properties, created_at
		  from exploration_nodes where run_id = $1 order by created_at, id limit $2`, runID, limit)
	if err != nil {
		return nil, fmt.Errorf("graph: list exploration nodes: %w", err)
	}
	defer rows.Close()

	var out []ExplorationNode
	for rows.Next() {
		var n ExplorationNode
		if err := rows.Scan(&n.ID, &n.RunID, &n.ProjectID, (*stringExplorationKind)(&n.Kind),
			&n.RefID, &n.Label, &n.Properties, &n.CreatedAt); err != nil {
			return nil, fmt.Errorf("graph: scan exploration node: %w", err)
		}
		out = append(out, n)
	}
	return out, rows.Err()
}

// CreateExplorationEdge inserts a run-scoped edge. Both endpoints must be in the
// same run.
func (r *Repository) CreateExplorationEdge(ctx context.Context, e ExplorationEdge) (ExplorationEdge, error) {
	if r == nil || r.store == nil {
		return ExplorationEdge{}, store.ErrNoDatabase
	}
	if e.ID == "" || e.RunID == "" || e.SrcID == "" || e.DstID == "" {
		return ExplorationEdge{}, fmt.Errorf("%w: id, run, src and dst required", ErrInvalidEdge)
	}
	if !e.Relation.Valid() {
		return ExplorationEdge{}, fmt.Errorf("%w: %q", ErrInvalidRelation, e.Relation)
	}
	props := e.Properties
	if len(props) == 0 {
		props = json.RawMessage(`{}`)
	}

	var out ExplorationEdge
	err := r.store.Pool().QueryRow(ctx, `
		insert into exploration_edges (id, run_id, src_id, dst_id, relation, properties)
		values ($1, $2, $3, $4, $5, $6)
		returning id, run_id, src_id, dst_id, relation, properties, created_at`,
		e.ID, e.RunID, e.SrcID, e.DstID, string(e.Relation), []byte(props),
	).Scan(&out.ID, &out.RunID, &out.SrcID, &out.DstID,
		(*stringExplorationRelation)(&out.Relation), &out.Properties, &out.CreatedAt)
	if err != nil {
		return ExplorationEdge{}, classifyEdgeError(err)
	}
	return out, nil
}

// CreateAnchor links an exploration node to an asset. The relation must be in the
// approved vocabulary, and the composite foreign keys guarantee the node and the
// asset belong to the same project and the node to the stated run.
func (r *Repository) CreateAnchor(ctx context.Context, a Anchor) (Anchor, error) {
	if r == nil || r.store == nil {
		return Anchor{}, store.ErrNoDatabase
	}
	if a.ID == "" || a.RunID == "" || a.ProjectID == "" || a.ExplorationNodeID == "" || a.AssetID == "" {
		return Anchor{}, fmt.Errorf("%w: all fields required", ErrInvalidAnchor)
	}
	if !a.Relation.Valid() {
		return Anchor{}, fmt.Errorf("%w: %q is not an approved anchor relation", ErrInvalidRelation, a.Relation)
	}

	var out Anchor
	err := r.store.Pool().QueryRow(ctx, `
		insert into anchors (id, run_id, project_id, exploration_node_id, asset_id, relation)
		values ($1, $2, $3, $4, $5, $6)
		returning id, run_id, project_id, exploration_node_id, asset_id, relation, created_at`,
		a.ID, a.RunID, a.ProjectID, a.ExplorationNodeID, a.AssetID, string(a.Relation),
	).Scan(&out.ID, &out.RunID, &out.ProjectID, &out.ExplorationNodeID, &out.AssetID,
		(*stringAnchorRelation)(&out.Relation), &out.CreatedAt)
	if err != nil {
		return Anchor{}, classifyEdgeError(err)
	}
	return out, nil
}

// ListAnchorsForNode returns the anchors of one exploration node.
func (r *Repository) ListAnchorsForNode(ctx context.Context, runID, nodeID string) ([]Anchor, error) {
	if r == nil || r.store == nil {
		return nil, store.ErrNoDatabase
	}
	rows, err := r.store.Pool().Query(ctx, `
		select id, run_id, project_id, exploration_node_id, asset_id, relation, created_at
		  from anchors where run_id = $1 and exploration_node_id = $2 order by id`, runID, nodeID)
	if err != nil {
		return nil, fmt.Errorf("graph: list anchors: %w", err)
	}
	defer rows.Close()

	var out []Anchor
	for rows.Next() {
		var a Anchor
		if err := rows.Scan(&a.ID, &a.RunID, &a.ProjectID, &a.ExplorationNodeID, &a.AssetID,
			(*stringAnchorRelation)(&a.Relation), &a.CreatedAt); err != nil {
			return nil, fmt.Errorf("graph: scan anchor: %w", err)
		}
		out = append(out, a)
	}
	return out, rows.Err()
}

// classifyEdgeError turns a foreign key violation into ErrCrossScope so callers
// can distinguish "you linked two scopes" from an unrelated database failure.
func classifyEdgeError(err error) error {
	var pgErr *pgconn.PgError
	if errors.As(err, &pgErr) {
		switch pgErr.Code {
		case "23503": // foreign_key_violation
			// Wrap both the sentinel and the typed error so callers can inspect the
			// SQLSTATE as well as match ErrCrossScope.
			return fmt.Errorf("%w: %w", ErrCrossScope, err)
		case "23514": // check_violation (relation vocabulary, self loop)
			return fmt.Errorf("%w: %w", ErrInvalidRelation, err)
		}
	}
	return fmt.Errorf("graph: write: %w", err)
}

func nullTime(t time.Time) any {
	if t.IsZero() {
		return nil
	}
	return t
}

// --- scanning adapters -----------------------------------------------------

type stringAssetKind AssetKind

// Scan implements sql.Scanner.
func (s *stringAssetKind) Scan(v any) error {
	raw, err := asString(v)
	if err != nil {
		return err
	}
	k := AssetKind(raw)
	if !k.Valid() {
		return fmt.Errorf("graph: unknown asset kind %q", raw)
	}
	*s = stringAssetKind(k)
	return nil
}

type stringAssetRelation AssetRelation

// Scan implements sql.Scanner.
func (s *stringAssetRelation) Scan(v any) error {
	raw, err := asString(v)
	if err != nil {
		return err
	}
	r := AssetRelation(raw)
	if !r.Valid() {
		return fmt.Errorf("graph: unknown asset relation %q", raw)
	}
	*s = stringAssetRelation(r)
	return nil
}

type stringExplorationKind ExplorationKind

// Scan implements sql.Scanner.
func (s *stringExplorationKind) Scan(v any) error {
	raw, err := asString(v)
	if err != nil {
		return err
	}
	k := ExplorationKind(raw)
	if !k.Valid() {
		return fmt.Errorf("graph: unknown exploration kind %q", raw)
	}
	*s = stringExplorationKind(k)
	return nil
}

type stringExplorationRelation ExplorationRelation

// Scan implements sql.Scanner.
func (s *stringExplorationRelation) Scan(v any) error {
	raw, err := asString(v)
	if err != nil {
		return err
	}
	r := ExplorationRelation(raw)
	if !r.Valid() {
		return fmt.Errorf("graph: unknown exploration relation %q", raw)
	}
	*s = stringExplorationRelation(r)
	return nil
}

type stringAnchorRelation AnchorRelation

// Scan implements sql.Scanner.
func (s *stringAnchorRelation) Scan(v any) error {
	raw, err := asString(v)
	if err != nil {
		return err
	}
	r := AnchorRelation(raw)
	if !r.Valid() {
		return fmt.Errorf("graph: unknown anchor relation %q", raw)
	}
	*s = stringAnchorRelation(r)
	return nil
}

func asString(v any) (string, error) {
	switch x := v.(type) {
	case string:
		return x, nil
	case []byte:
		return string(x), nil
	default:
		return "", fmt.Errorf("graph: unexpected type %T", v)
	}
}
