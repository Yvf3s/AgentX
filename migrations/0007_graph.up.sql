-- 0007_graph.up.sql — dual graph and anchors (ADR-0006 P2-3, P2-4 approved).
--
-- Two graphs, deliberately separate tables:
--   Asset Graph        project-scoped, reused across runs   (asset_nodes/edges)
--   Exploration Graph  run-scoped, never mixed across runs  (exploration_nodes/edges)
--
-- Isolation is enforced by the SCHEMA, not by application WHERE clauses:
--   - every node carries its scope column NOT NULL
--   - every edge carries the scope column AND composite foreign keys to both
--     endpoints, so an edge cannot join nodes from two different scopes
--
-- No graph database is introduced (approved constraint).

BEGIN;

-- ---------------------------------------------------------------------------
-- Asset Graph (project-scoped)
-- ---------------------------------------------------------------------------
CREATE TABLE asset_nodes (
    id          text PRIMARY KEY,
    project_id  text NOT NULL REFERENCES projects (id) ON DELETE RESTRICT,
    kind        text NOT NULL CHECK (kind IN ('domain', 'ip', 'service', 'endpoint', 'application')),
    -- Stable identity of the asset within a project, e.g. the hostname or address.
    key         text NOT NULL CHECK (length(key) > 0),
    properties  jsonb NOT NULL DEFAULT '{}'::jsonb,
    -- Observations age: an old observation must not be treated as permanently true.
    observed_at timestamptz NOT NULL DEFAULT now(),
    valid_until timestamptz,
    created_at  timestamptz NOT NULL DEFAULT now(),
    updated_at  timestamptz NOT NULL DEFAULT now(),

    CONSTRAINT asset_nodes_project_key_unique UNIQUE (project_id, key),
    -- Target for composite foreign keys from asset_edges.
    CONSTRAINT asset_nodes_id_project_unique UNIQUE (id, project_id)
);

CREATE INDEX asset_nodes_project_kind_idx ON asset_nodes (project_id, kind);

CREATE TABLE asset_edges (
    id           text PRIMARY KEY,
    project_id   text NOT NULL REFERENCES projects (id) ON DELETE RESTRICT,
    src_id       text NOT NULL,
    dst_id       text NOT NULL,
    relation     text NOT NULL CHECK (relation IN ('resolves_to', 'exposes', 'hosts', 'belongs_to')),
    properties   jsonb NOT NULL DEFAULT '{}'::jsonb,
    created_at   timestamptz NOT NULL DEFAULT now(),

    -- Both endpoints must live in the same project as the edge.
    CONSTRAINT asset_edges_src_fk FOREIGN KEY (src_id, project_id)
        REFERENCES asset_nodes (id, project_id) ON DELETE CASCADE,
    CONSTRAINT asset_edges_dst_fk FOREIGN KEY (dst_id, project_id)
        REFERENCES asset_nodes (id, project_id) ON DELETE CASCADE,
    CONSTRAINT asset_edges_no_self_loop CHECK (src_id <> dst_id),
    CONSTRAINT asset_edges_unique UNIQUE (project_id, src_id, dst_id, relation)
);

CREATE INDEX asset_edges_src_idx ON asset_edges (project_id, src_id);
CREATE INDEX asset_edges_dst_idx ON asset_edges (project_id, dst_id);

-- ---------------------------------------------------------------------------
-- Exploration Graph (run-scoped)
-- ---------------------------------------------------------------------------
CREATE TABLE exploration_nodes (
    id          text PRIMARY KEY,
    run_id      text NOT NULL REFERENCES runs (id) ON DELETE CASCADE,
    -- Denormalised project for anchor validation; must match the run's project.
    project_id  text NOT NULL REFERENCES projects (id) ON DELETE RESTRICT,
    kind        text NOT NULL CHECK (kind IN ('fact', 'intent', 'action', 'evidence',
                                             'finding', 'decision', 'approval', 'summary')),
    -- Reference to the underlying entity (intent id, evidence id, ...). Free text
    -- because the target table differs per kind; the kind says how to read it.
    ref_id      text NOT NULL DEFAULT '',
    label       text NOT NULL DEFAULT '',
    properties  jsonb NOT NULL DEFAULT '{}'::jsonb,
    created_at  timestamptz NOT NULL DEFAULT now(),

    -- Target for composite foreign keys from exploration_edges and anchors.
    CONSTRAINT exploration_nodes_id_run_unique UNIQUE (id, run_id),
    CONSTRAINT exploration_nodes_id_run_project_unique UNIQUE (id, run_id, project_id)
);

CREATE INDEX exploration_nodes_run_kind_idx ON exploration_nodes (run_id, kind);

CREATE TABLE exploration_edges (
    id         text PRIMARY KEY,
    run_id     text NOT NULL REFERENCES runs (id) ON DELETE CASCADE,
    src_id     text NOT NULL,
    dst_id     text NOT NULL,
    relation   text NOT NULL CHECK (relation IN ('derived_from', 'triggered', 'produced',
                                                'verified_by', 'summarized_by')),
    properties jsonb NOT NULL DEFAULT '{}'::jsonb,
    created_at timestamptz NOT NULL DEFAULT now(),

    -- Both endpoints must belong to the same run as the edge.
    CONSTRAINT exploration_edges_src_fk FOREIGN KEY (src_id, run_id)
        REFERENCES exploration_nodes (id, run_id) ON DELETE CASCADE,
    CONSTRAINT exploration_edges_dst_fk FOREIGN KEY (dst_id, run_id)
        REFERENCES exploration_nodes (id, run_id) ON DELETE CASCADE,
    CONSTRAINT exploration_edges_no_self_loop CHECK (src_id <> dst_id),
    CONSTRAINT exploration_edges_unique UNIQUE (run_id, src_id, dst_id, relation)
);

CREATE INDEX exploration_edges_src_idx ON exploration_edges (run_id, src_id);
CREATE INDEX exploration_edges_dst_idx ON exploration_edges (run_id, dst_id);

-- ---------------------------------------------------------------------------
-- Anchors (P2-4): link an exploration node to a shared asset.
--
-- Closed relation vocabulary, enforced by CHECK. An anchor is only valid when
-- the exploration node and the asset belong to the SAME project, and the
-- exploration node belongs to the stated run. Both are composite foreign keys.
-- ---------------------------------------------------------------------------
CREATE TABLE anchors (
    id              text PRIMARY KEY,
    run_id          text NOT NULL REFERENCES runs (id) ON DELETE CASCADE,
    project_id      text NOT NULL REFERENCES projects (id) ON DELETE RESTRICT,
    exploration_node_id text NOT NULL,
    asset_id        text NOT NULL,
    relation        text NOT NULL CHECK (relation IN ('observed_on', 'derived_from', 'referenced_by')),
    created_at      timestamptz NOT NULL DEFAULT now(),

    -- The exploration node must exist in this run AND this project.
    CONSTRAINT anchors_exploration_fk
        FOREIGN KEY (exploration_node_id, run_id, project_id)
        REFERENCES exploration_nodes (id, run_id, project_id) ON DELETE CASCADE,
    -- The asset must exist in this project.
    CONSTRAINT anchors_asset_fk
        FOREIGN KEY (asset_id, project_id)
        REFERENCES asset_nodes (id, project_id) ON DELETE RESTRICT,
    CONSTRAINT anchors_unique UNIQUE (exploration_node_id, asset_id, relation)
);

CREATE INDEX anchors_run_idx ON anchors (run_id);
CREATE INDEX anchors_asset_idx ON anchors (asset_id);

COMMIT;