-- A person's Claude Code profile (API 116, 2026-12-03). Additive only. One row per user: the .tar.gz the Mac
-- app uploaded (CLAUDE.md and other top-level *.md, skills/, agents/, commands/ only; never settings, hooks or
-- credentials), with its SHA-256. A runner downloads it by that hash and lays it into the config dir of each of
-- that user's Claude sessions.
CREATE TABLE core_claude_profiles (
    user_id    INTEGER PRIMARY KEY REFERENCES users(id),
    sha256     TEXT    NOT NULL,
    bundle     BLOB    NOT NULL,
    bytes      INTEGER NOT NULL,
    updated_at TEXT    NOT NULL
);
