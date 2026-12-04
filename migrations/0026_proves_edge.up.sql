BEGIN;

-- T9: allow the 'proves' relation on exploration_edges.
--
-- prove_goal used to only flip goals.status. That records the VERDICT but not the REASON: an
-- operator auditing a completed run could see "goal verified" and had no way to ask which
-- observation proved it. The reference design writes the link explicitly —
-- exploration_edges(src=evidence fact/finding, dst=goal, rel='proves') — so the graph itself
-- answers that question.
--
-- The original CHECK enumerated five relations; 'proves' is added to the set. Existing rows
-- are untouched.
ALTER TABLE exploration_edges DROP CONSTRAINT IF EXISTS exploration_edges_relation_check;
ALTER TABLE exploration_edges
    ADD CONSTRAINT exploration_edges_relation_check
    CHECK (relation = ANY (ARRAY[
        'derived_from'::text,
        'triggered'::text,
        'produced'::text,
        'verified_by'::text,
        'summarized_by'::text,
        'proves'::text
    ]));

COMMIT;
