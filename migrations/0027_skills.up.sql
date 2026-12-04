BEGIN;

-- 0027_skills.up.sql — skill METADATA (the content stays a SKILL.md file).
--
-- WHY A TABLE WHEN THE CONTENT IS A FILE
-- --------------------------------------
-- A skill's body is a document an operator writes and reads: SKILL.md under the skills
-- root. The filesystem is the right home for that text, and the existing loader already
-- validates names, refuses symlinks and caps the body size.
--
-- What the filesystem cannot express is PLATFORM STATE: whether a skill is enabled, when it
-- was last changed, and what the body hashed to at that moment. Those are rows, not files.
--
-- WHY content_hash
-- ----------------
-- An operator can edit SKILL.md directly on disk, outside the cockpit. Storing the hash the
-- platform last wrote lets the UI say "this skill changed on disk" instead of silently
-- serving stale metadata. It is a DRIFT DETECTOR, not a signature: it proves nothing about
-- who wrote the file.

CREATE TABLE skills (
    id           text PRIMARY KEY,
    name         text NOT NULL UNIQUE,
    description  text NOT NULL DEFAULT '',
    enabled      boolean NOT NULL DEFAULT true,
    content_hash text NOT NULL DEFAULT '',
    created_at   timestamptz NOT NULL DEFAULT now(),
    updated_at   timestamptz NOT NULL DEFAULT now()
);

-- The name is what the loader resolves against the filesystem, so it carries the same
-- restriction the loader enforces: a directory name, no separators, no dots that could
-- form "..".
ALTER TABLE skills
    ADD CONSTRAINT skills_name_check
    CHECK (name ~ '^[A-Za-z0-9][A-Za-z0-9_-]{0,63}$');

COMMIT;
