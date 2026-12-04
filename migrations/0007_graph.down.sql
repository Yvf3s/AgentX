-- 0007_graph.down.sql — reverse of 0007_graph.up.sql.

BEGIN;

DROP TABLE IF EXISTS anchors;
DROP TABLE IF EXISTS exploration_edges;
DROP TABLE IF EXISTS exploration_nodes;
DROP TABLE IF EXISTS asset_edges;
DROP TABLE IF EXISTS asset_nodes;

COMMIT;
