BEGIN;

-- Restore the pre-0028 kind set. Goal nodes must be removed first or the constraint
-- cannot be re-added; edges and anchors that reference them cascade from exploration_nodes.
DELETE FROM exploration_nodes WHERE kind = 'goal';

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
        'summary'::text
    ]));

COMMIT;
