-- 0004_evidence.up.sql — evidence and findings (PROJECT_SPEC §3.3, §3.6).
--
-- Scope note: this migration intentionally does NOT create the graph tables or
-- anchors. The graph table layout is decision P2-3 and the Anchor relation
-- vocabulary is decision P2-4 in ADR-0006 §7; neither is approved yet, so
-- creating those objects now would implement an unapproved schema decision.
--
-- Evidence and findings are independent of that decision: they are records with
-- their own provenance and confidence semantics.

BEGIN;

-- ---------------------------------------------------------------------------
-- evidence: a citable raw observation. Content lives in the evidence volume for
-- large blobs; the row keeps the digest and metadata (PROJECT_SPEC §3.6).
-- ---------------------------------------------------------------------------
CREATE TABLE evidence (
    id           text PRIMARY KEY,
    -- A finding and its evidence must never cross a run boundary.
    run_id       text NOT NULL REFERENCES runs (id) ON DELETE RESTRICT,
    project_id   text REFERENCES projects (id) ON DELETE RESTRICT,
    -- What produced this evidence: a tool call id, a manual import, a fixture.
    source       text NOT NULL CHECK (length(source) > 0),
    -- Kind of evidence, kept open until the tool catalogue is frozen in Phase 3.
    kind         text NOT NULL CHECK (length(kind) > 0),
    -- Pointer to the stored artifact (volume path or object key). Never a raw
    -- secret; the digest below is what integrity checks use.
    uri          text NOT NULL DEFAULT '',
    -- Content digest for integrity: sha256:<hex>.
    digest       text NOT NULL CHECK (digest ~ '^sha256:[0-9a-f]{64}$'),
    size_bytes   bigint NOT NULL DEFAULT 0 CHECK (size_bytes >= 0),
    -- Truncated, redacted excerpt safe to show in a UI and to feed a model.
    excerpt      text NOT NULL DEFAULT '',
    -- Free-form metadata (headers, timing, tool version). Must not carry secrets.
    metadata     jsonb NOT NULL DEFAULT '{}'::jsonb,
    collected_at timestamptz NOT NULL DEFAULT now(),
    created_at   timestamptz NOT NULL DEFAULT now(),

    CONSTRAINT evidence_digest_unique UNIQUE (run_id, digest),
    -- Target for the composite foreign key in finding_evidence, so a citation can
    -- never cross a run boundary.
    CONSTRAINT evidence_run_id_unique UNIQUE (run_id, id)
);

CREATE INDEX evidence_run_idx ON evidence (run_id, collected_at DESC);
CREATE INDEX evidence_project_idx ON evidence (project_id, collected_at DESC);

-- ---------------------------------------------------------------------------
-- findings: a conclusion. A confirmed finding must cite effective evidence;
-- a hypothesis is explicitly marked as unconfirmed (PROJECT_SPEC §3.3).
-- ---------------------------------------------------------------------------
CREATE TABLE findings (
    id           text PRIMARY KEY,
    run_id       text NOT NULL REFERENCES runs (id) ON DELETE CASCADE,
    project_id   text REFERENCES projects (id) ON DELETE RESTRICT,
    title        text NOT NULL CHECK (length(title) > 0),
    detail       text NOT NULL DEFAULT '',
    -- Confidence vocabulary is closed so reports stay machine-readable.
    confidence   text NOT NULL DEFAULT 'hypothesis'
                 CHECK (confidence IN ('hypothesis', 'supported', 'confirmed')),
    severity     text NOT NULL DEFAULT 'info'
                 CHECK (severity IN ('info', 'low', 'medium', 'high', 'critical')),
    -- Judgement basis: why this is a finding (evidence ids, reasoning summary).
    basis        text NOT NULL DEFAULT '',
    created_at   timestamptz NOT NULL DEFAULT now(),
    updated_at   timestamptz NOT NULL DEFAULT now(),

    -- Target for the composite foreign key in finding_evidence.
    CONSTRAINT findings_run_id_unique UNIQUE (run_id, id)
);

CREATE INDEX findings_run_idx ON findings (run_id, created_at DESC);
CREATE INDEX findings_project_idx ON findings (project_id, created_at DESC);

-- ---------------------------------------------------------------------------
-- finding_evidence: many-to-many citation link.
--
-- The composite foreign keys below are the enforcement of "a confirmed finding
-- must cite evidence from its own run": both sides carry run_id, and the
-- constraints match on (run_id, id), so a cross-run citation is impossible even
-- if application code is wrong.
-- ---------------------------------------------------------------------------
CREATE TABLE finding_evidence (
    finding_id  text NOT NULL,
    evidence_id text NOT NULL,
    run_id      text NOT NULL,
    created_at  timestamptz NOT NULL DEFAULT now(),

    PRIMARY KEY (finding_id, evidence_id),

    CONSTRAINT finding_evidence_finding_fk
        FOREIGN KEY (run_id, finding_id) REFERENCES findings (run_id, id) ON DELETE CASCADE,
    CONSTRAINT finding_evidence_evidence_fk
        FOREIGN KEY (run_id, evidence_id) REFERENCES evidence (run_id, id) ON DELETE RESTRICT
);

CREATE INDEX finding_evidence_evidence_idx ON finding_evidence (evidence_id);

-- A confirmed finding with no evidence is a data-quality defect; the check is
-- enforced at write time by the trigger below rather than by the FK alone, since
-- the FK only guarantees that citations, when present, stay in-run.
CREATE OR REPLACE FUNCTION findings_require_evidence() RETURNS trigger AS $$
BEGIN
    IF NEW.confidence = 'confirmed' THEN
        IF NOT EXISTS (SELECT 1 FROM finding_evidence fe WHERE fe.finding_id = NEW.id) THEN
            RAISE EXCEPTION 'confirmed finding % has no evidence', NEW.id
                USING ERRCODE = 'check_violation';
        END IF;
    END IF;
    RETURN NEW;
END;
$$ LANGUAGE plpgsql;

-- The trigger runs on insert/update of the finding. Citations are added after
-- the finding row exists, so confirmation is checked when confidence changes or
-- when the row is first written as confirmed.
CREATE TRIGGER findings_require_evidence_trg
    BEFORE INSERT OR UPDATE OF confidence ON findings
    FOR EACH ROW EXECUTE FUNCTION findings_require_evidence();

COMMIT;