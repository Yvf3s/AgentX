-- 0022_companies_hints_traffic.up.sql — T7-02 domain data model.
--
-- Adds the three tables the T7-02 tools need:
--
--   companies            — enterprise/organisation records, project-scoped. A company
--                          can be attached to a project (company scope) and referenced
--                          by a task (task scope). Cross-project reads/writes are
--                          prevented by the project_id column + query scoping.
--   task_hints           — strategic hints as their OWN rows (not exploration_nodes),
--                          so they can be queried, updated and lifecycle-managed
--                          independently of the exploration graph.
--   finding_traffic_links — links a finding to the traffic evidence (an evidence row
--                          of kind 'http_observation') that supports it. This is an
--                          AFTER-THE-FACT binding: a finding need not carry traffic at
--                          creation. finding_evidence already links finding↔evidence;
--                          this table adds the explicit "traffic" semantic and a
--                          traceable link row (who/when), without duplicating the FK.

BEGIN;

CREATE TABLE companies (
    id          text PRIMARY KEY,
    project_id  text NOT NULL REFERENCES projects (id) ON DELETE CASCADE,
    name        text NOT NULL CHECK (length(name) > 0),
    -- Free-form attributes (industry, domains, notes).
    properties  jsonb NOT NULL DEFAULT '{}'::jsonb,
    created_at  timestamptz NOT NULL DEFAULT now(),
    updated_at  timestamptz NOT NULL DEFAULT now(),

    CONSTRAINT companies_project_name_unique UNIQUE (project_id, name)
);

CREATE INDEX companies_project_idx ON companies (project_id);

-- Company scope: which companies a project has authorized as in-scope.
CREATE TABLE company_scopes (
    id          text PRIMARY KEY,
    project_id  text NOT NULL REFERENCES projects (id) ON DELETE CASCADE,
    company_id  text NOT NULL REFERENCES companies (id) ON DELETE CASCADE,
    reason      text NOT NULL DEFAULT '',
    created_at  timestamptz NOT NULL DEFAULT now(),

    CONSTRAINT company_scopes_unique UNIQUE (project_id, company_id)
);

CREATE INDEX company_scopes_project_idx ON company_scopes (project_id);

-- Task scope: which companies a specific task has authorized.
CREATE TABLE task_scopes (
    id          text PRIMARY KEY,
    run_id      text NOT NULL REFERENCES runs (id) ON DELETE CASCADE,
    task_key    text NOT NULL CHECK (length(task_key) > 0),
    company_id  text NOT NULL REFERENCES companies (id) ON DELETE CASCADE,
    reason      text NOT NULL DEFAULT '',
    created_at  timestamptz NOT NULL DEFAULT now(),

    CONSTRAINT task_scopes_unique UNIQUE (run_id, task_key, company_id)
);

CREATE INDEX task_scopes_run_idx ON task_scopes (run_id, task_key);

CREATE TABLE task_hints (
    id          text PRIMARY KEY,
    run_id      text NOT NULL REFERENCES runs (id) ON DELETE CASCADE,
    -- Optional plan-local task the hint applies to ('' = run-wide).
    task_key    text NOT NULL DEFAULT '',
    hint        text NOT NULL CHECK (length(hint) > 0),
    priority    integer NOT NULL DEFAULT 0,
    -- Lifecycle: a hint can be open, applied, or dismissed.
    status      text NOT NULL DEFAULT 'OPEN'
                CHECK (status IN ('OPEN','APPLIED','DISMISSED')),
    created_at  timestamptz NOT NULL DEFAULT now(),
    updated_at  timestamptz NOT NULL DEFAULT now()
);

CREATE INDEX task_hints_run_status_idx ON task_hints (run_id, status);

CREATE TABLE finding_traffic_links (
    id           text PRIMARY KEY,
    run_id       text NOT NULL REFERENCES runs (id) ON DELETE CASCADE,
    finding_id   text NOT NULL,
    evidence_id  text NOT NULL,
    -- Why this traffic supports the finding (short note).
    note         text NOT NULL DEFAULT '',
    created_at   timestamptz NOT NULL DEFAULT now(),

    -- The finding and the evidence must both belong to this run.
    CONSTRAINT finding_traffic_links_finding_fk FOREIGN KEY (run_id, finding_id)
        REFERENCES findings (run_id, id) ON DELETE CASCADE,
    CONSTRAINT finding_traffic_links_evidence_fk FOREIGN KEY (run_id, evidence_id)
        REFERENCES evidence (run_id, id) ON DELETE CASCADE,
    CONSTRAINT finding_traffic_links_unique UNIQUE (finding_id, evidence_id)
);

CREATE INDEX finding_traffic_links_finding_idx ON finding_traffic_links (finding_id);

COMMENT ON TABLE companies IS 'enterprise records, project-scoped (T7-02)';
COMMENT ON TABLE task_hints IS 'strategic hints as first-class rows (T7-02), independent of exploration_nodes';
COMMENT ON TABLE finding_traffic_links IS 'after-the-fact finding↔traffic-evidence links (T7-02)';

COMMIT;
