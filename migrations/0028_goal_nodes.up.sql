BEGIN;

-- Goals must be addressable in the exploration graph for the proving edge to exist.
--
-- THE BUG THIS FIXES
-- ------------------
-- prove_goal writes exploration_edges(src = evidence node, dst = goal, rel = 'proves').
-- exploration_edges has a composite foreign key on (dst_id, run_id) -> exploration_nodes.
-- But goals live in the `goals` table and never had an exploration node, so EVERY proves
-- edge was rejected with
--   violates foreign key constraint "exploration_edges_dst_fk"
-- The writer deliberately does not fail the proof on an edge error (the verdict already
-- landed), so the error only surfaced in the tool result. Measured on the development
-- database: 12 VERIFIED goals, 0 rows in exploration_edges. The audit edge that the
-- whole design is built around had never once been written.
--
-- 'goal' is added to the node kinds so set_goals can create the node the edge points at.
-- Existing rows are untouched; no backfill is attempted here because a goal node needs the
-- goal row to derive its label, and doing that inside a schema migration would make the
-- migration depend on application logic.
ALTER TABLE exploration_nodes DROP CONSTRAINT IF EXISTS exploration_nodes_kind_check;
ALTER TABLE exploration_nodes
    ADD CONSTRAINT exploration_nodes_kind_check
    CHECK (kind = ANY (ARRAY[
        'fact'::text,
        'intent'::text,
        'action'::text,
        'evidence'::text,
        'finding'::text,
        'decision'::text,
        'approval'::text,
        'summary'::text,
        'goal'::text
    ]));

COMMIT;
