BEGIN;

-- Reverting drops any 'proves' rows first, or the narrower constraint cannot be applied.
DELETE FROM exploration_edges WHERE relation = 'proves';
ALTER TABLE exploration_edges DROP CONSTRAINT IF EXISTS exploration_edges_relation_check;
ALTER TABLE exploration_edges
    ADD CONSTRAINT exploration_edges_relation_check
    CHECK (relation = ANY (ARRAY[
        'derived_from'::text,
        'triggered'::text,
        'produced'::text,
        'verified_by'::text,
        'summarized_by'::text
    ]));

COMMIT;
