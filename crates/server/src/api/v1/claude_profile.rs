//! A person's Claude Code profile (API 116, 2026-12-03): the `.tar.gz` of their CLAUDE.md, skills, agents and
//! commands, uploaded by their device and downloaded by the runner of each Claude session they start, so a
//! session on the Core behaves like their local Claude Code. The Hub frame is 8 MiB, so the bundle never rides in
//! `agent.start`: it carries only the profile's SHA-256 (`AgentStart::profile`).

use axum::Json;
use axum::body::Bytes;
use axum::extract::{Extension, Path, State};
use axum::http::StatusCode;
use base64::Engine as _;
use serde::{Deserialize, Serialize};
use serde_json::json;
use utoipa::ToSchema;

use super::types::{Timestamp, ts};
use super::{ApiError, ApiResult, BY, Caller};
use crate::api::App;
use crate::store::claude_profiles as store;

/// The largest upload body: [`store::MAX_BYTES`] in base64 and its JSON.
pub const UPLOAD_BODY: usize = 14 * 1024 * 1024;

#[derive(Deserialize, ToSchema)]
pub struct PutClaudeProfile {
    /// The profile, standard base64 of a `.tar.gz`: at most 8 MiB once decoded.
    pub data: String,
}

#[derive(Serialize, ToSchema)]
pub struct ClaudeProfile {
    /// Hex SHA-256 of the `.tar.gz`.
    pub sha256: String,
    /// Its size in bytes.
    pub bytes: u64,
    pub updated_at: Timestamp,
}

#[derive(Serialize, ToSchema)]
pub struct ClaudeProfileData {
    /// The `.tar.gz`, standard base64.
    pub data: String,
}

fn view(m: store::Meta) -> ClaudeProfile {
    ClaudeProfile {
        sha256: m.sha256,
        bytes: u64::try_from(m.bytes).unwrap_or(0),
        updated_at: ts(&m.updated_at),
    }
}

#[utoipa::path(put, path = "/api/v1/claude-profile", operation_id = "putClaudeProfile",
    tag = "agents", request_body = PutClaudeProfile,
    responses((status = 200, description = "Kept as the caller's user's profile (audited as \
        `claude_profile.updated`, its hash and size only); the same bytes again write nothing. 400 \
        `bad_request` (not base64), `bad_profile` (not a gzip tarball of regular files and folders, or \
        an entry outside top-level `*.md`, `skills/`, `agents/`, `commands/`, or a path that is \
        absolute or has `..`); 413 `profile_too_large` (over 8 MiB decoded). Needs `agent`",
        body = ClaudeProfile)))]
pub async fn put(
    State(app): State<App>,
    Extension(me): Extension<Caller>,
    body: Bytes,
) -> ApiResult<ClaudeProfile> {
    let b: PutClaudeProfile = serde_json::from_slice(&body)
        .map_err(|_| ApiError::bad_request("the body is not a valid request for this route"))?;
    let too_large = || {
        ApiError::new(
            StatusCode::PAYLOAD_TOO_LARGE,
            "profile_too_large",
            "a profile is at most 8 MiB",
        )
    };
    // Refused before decoding: a long base64 is a large file.
    if b.data.len() > store::MAX_BYTES.div_ceil(3) * 4 {
        return Err(too_large());
    }
    let bundle = base64::engine::general_purpose::STANDARD
        .decode(&b.data)
        .map_err(|_| ApiError::bad_request("data is not standard base64"))?;
    if bundle.len() > store::MAX_BYTES {
        return Err(too_large());
    }
    store::vet(&bundle)
        .map_err(|why| ApiError::new(StatusCode::BAD_REQUEST, "bad_profile", why))?;
    let user = crate::store::chains::user_of(&app.pool, &me.device.id).await?;
    let (meta, wrote) = store::put(&app.pool, user, &bundle, &app.clock.now()).await?;
    if wrote {
        let event = ainkrad_core::audit::NewAuditEvent {
            actor: BY,
            action: "claude_profile.updated".to_owned(),
            entity: None,
            details: json!({"sha256": meta.sha256, "bytes": meta.bytes,
                            "by_device": me.device.id})
            .to_string(),
        };
        crate::store::audit::append_one(&app.pool, &event).await?;
    }
    Ok(Json(view(meta)))
}

#[utoipa::path(get, path = "/api/v1/claude-profile", operation_id = "getClaudeProfile",
    tag = "agents",
    responses((status = 200, description = "What is stored for the caller's user; 404 \
        `not_found` when none is. Needs `read`", body = ClaudeProfile)))]
pub async fn get(
    State(app): State<App>,
    Extension(me): Extension<Caller>,
) -> ApiResult<ClaudeProfile> {
    let user = crate::store::chains::user_of(&app.pool, &me.device.id).await?;
    match store::get_meta(&app.pool, user).await? {
        Some(m) => Ok(Json(view(m))),
        None => Err(ApiError::not_found("no Claude profile is stored")),
    }
}

#[utoipa::path(get, path = "/api/v1/runner/claude-profiles/{sha256}",
    operation_id = "getRunnerClaudeProfile", tag = "agents",
    params(("sha256" = String, Path, description = "The profile's hex SHA-256")),
    responses((status = 200, description = "A runner's download of a profile of a user it has a \
        starting, running or interrupted session of. 404 for any other runner or hash. Needs \
        `runner`", body = ClaudeProfileData)))]
pub async fn runner(
    State(app): State<App>,
    Extension(me): Extension<Caller>,
    Path(sha256): Path<String>,
) -> ApiResult<ClaudeProfileData> {
    let gone = || ApiError::not_found("no such profile");
    if me.device.kind != "runner" {
        return Err(gone());
    }
    let bundle = store::bundle_for_runner(&app.pool, &sha256, &me.device.id)
        .await?
        .ok_or_else(gone)?;
    Ok(Json(ClaudeProfileData {
        data: base64::engine::general_purpose::STANDARD.encode(bundle),
    }))
}
