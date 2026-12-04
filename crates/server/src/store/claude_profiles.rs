//! A person's Claude Code profile (API 116, migration `0072`): one `.tar.gz` per user, vetted before it is
//! stored, fetched by its SHA-256 by the runner of one of that user's sessions.

use std::io::Read;
use std::path::{Component, Path};

use flate2::read::GzDecoder;
use sha2::{Digest, Sha256};
use sqlx::sqlite::SqlitePool;
use tar::{Archive, EntryType};

/// The most bytes a profile may be, as uploaded (the Hub's frame is 8 MiB; the runner downloads it over HTTP).
pub const MAX_BYTES: usize = 8 * 1024 * 1024;
/// The most a profile may unpack to, and the most entries: a small gzip must not be a bomb.
const MAX_UNPACKED: u64 = 64 * 1024 * 1024;
const MAX_ENTRIES: usize = 5000;
/// The folders a profile may hold, besides top-level `*.md` files.
const FOLDERS: [&str; 3] = ["skills", "agents", "commands"];

/// What is stored about a profile, never its bytes.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Meta {
    pub sha256: String,
    pub bytes: i64,
    pub updated_at: String,
}

/// Refuses a bundle unless it is a gzip tar of regular files and folders, each a relative path with no `..`,
/// that is a top-level `*.md` file or sits under `skills/`, `agents/` or `commands/`.
pub fn vet(bundle: &[u8]) -> Result<(), String> {
    let bad = |why: &str| why.to_owned();
    // The cap on what the gzip inflates to is enforced by the reader itself.
    let mut archive = Archive::new(GzDecoder::new(bundle).take(MAX_UNPACKED));
    let entries = archive
        .entries()
        .map_err(|_| bad("the profile is not a gzip tarball"))?;
    let mut n = 0;
    for e in entries {
        let e = e.map_err(|_| bad("the profile is not a gzip tarball"))?;
        n += 1;
        if n > MAX_ENTRIES {
            return Err(bad("the profile has too many entries"));
        }
        let dir = match e.header().entry_type() {
            EntryType::Regular => false,
            EntryType::Directory => true,
            _ => {
                return Err(bad(
                    "the profile holds something that is not a file or folder",
                ));
            }
        };
        let path = e
            .path()
            .map_err(|_| bad("an entry has an unreadable path"))?;
        let mut parts = Vec::new();
        for c in path.components() {
            match c {
                Component::Normal(p) => parts.push(p.to_string_lossy().into_owned()),
                Component::CurDir => {}
                _ => return Err(bad("an entry's path is absolute or has `..`")),
            }
        }
        let ok = match parts.as_slice() {
            [] => true,
            [only] if !dir => Path::new(only).extension().is_some_and(|x| x == "md"),
            [first, ..] => FOLDERS.contains(&first.as_str()) && (parts.len() > 1 || dir),
        };
        if !ok {
            return Err(bad(
                "the profile holds a path outside CLAUDE.md, *.md, skills, agents and commands",
            ));
        }
    }
    Ok(())
}

pub fn sha256_hex(bytes: &[u8]) -> String {
    Sha256::digest(bytes)
        .iter()
        .map(|b| format!("{b:02x}"))
        .collect()
}

/// Stores `bundle` as `user`'s profile; the same bytes as already stored write nothing. Returns what is
/// stored now.
pub async fn put(
    pool: &SqlitePool,
    user: i64,
    bundle: &[u8],
    now: &str,
) -> Result<(Meta, bool), sqlx::Error> {
    let sha256 = sha256_hex(bundle);
    if let Some(m) = get_meta(pool, user).await?.filter(|m| m.sha256 == sha256) {
        return Ok((m, false));
    }
    let bytes = i64::try_from(bundle.len()).unwrap_or(i64::MAX);
    sqlx::query(
        "INSERT INTO core_claude_profiles (user_id, sha256, bundle, bytes, updated_at) \
         VALUES (?, ?, ?, ?, ?) ON CONFLICT (user_id) DO UPDATE SET sha256 = excluded.sha256, \
         bundle = excluded.bundle, bytes = excluded.bytes, updated_at = excluded.updated_at",
    )
    .bind(user)
    .bind(&sha256)
    .bind(bundle)
    .bind(bytes)
    .bind(now)
    .execute(pool)
    .await?;
    let meta = Meta {
        sha256,
        bytes,
        updated_at: now.to_owned(),
    };
    Ok((meta, true))
}

pub async fn get_meta(pool: &SqlitePool, user: i64) -> Result<Option<Meta>, sqlx::Error> {
    let row: Option<(String, i64, String)> = sqlx::query_as(
        "SELECT sha256, bytes, updated_at FROM core_claude_profiles WHERE user_id = ?",
    )
    .bind(user)
    .fetch_optional(pool)
    .await?;
    Ok(row.map(|(sha256, bytes, updated_at)| Meta {
        sha256,
        bytes,
        updated_at,
    }))
}

/// The bundle with `sha256`, if `runner` has a session of a user it is the profile of that is starting,
/// running or about to be resumed (an `interrupted` session is resumed by a start of its own): the only runner
/// that may download it. Two users may hold identical bytes, so the check is per row.
pub async fn bundle_for_runner(
    pool: &SqlitePool,
    sha256: &str,
    runner: &str,
) -> Result<Option<Vec<u8>>, sqlx::Error> {
    sqlx::query_scalar(
        "SELECT bundle FROM core_claude_profiles p WHERE sha256 = ? AND EXISTS (SELECT 1 FROM \
         core_agent_sessions s WHERE s.user_id = p.user_id AND s.runner = ? \
         AND s.state IN ('starting', 'running', 'interrupted')) LIMIT 1",
    )
    .bind(sha256)
    .bind(runner)
    .fetch_optional(pool)
    .await
}

/// The profile hash for the start of session `id`: its user's, when they have one.
pub async fn for_session(pool: &SqlitePool, id: &str) -> Result<Option<String>, sqlx::Error> {
    sqlx::query_scalar(
        "SELECT p.sha256 FROM core_claude_profiles p JOIN core_agent_sessions s ON s.user_id = p.user_id \
         WHERE s.id = ?",
    )
    .bind(id)
    .fetch_optional(pool)
    .await
}
