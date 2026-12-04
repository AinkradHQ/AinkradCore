//! The signed-request gate (handshake spec §5.3), in the spec's order:
//!
//! 1. Host, Origin, Authorization, a canonical path, the query names (`api::refusal`), and the
//!    body size (413).
//! 2. The six `Ainkrad-*` headers in their exact formats (400 `bad_request`); with no
//!    `Ainkrad-Device` at all, the plain 401 `auth_failed` of an unsigned request.
//! 3. The address's lockout, and the (address, claimed device)'s (429).
//! 4. The clock: `|now − timestamp| ≤ 60 s`, else 401 `clock_skew` with `server_time`. No
//!    device is looked up yet, so this leaks nothing.
//! 5. The device. Unknown, revoked, pending or locked: a dummy verify against a key nobody
//!    holds, so every refusal costs the same, then fail.
//! 6. ES256 over the canonical bytes with the device's routine key.
//! 7. `(device, nonce)` into the replay cache, only after the signature verified, so a stranger
//!    cannot burn another device's nonces.
//! 8. The session: live and the device's, else 401 `session_expired` (only reached with a valid
//!    signature, so it leaks nothing).
//! 9. The route's declared scope (`scopes`, deny by default) → 403 `forbidden_scope`; then a
//!    destructive route without a live elevation (`auth::stepup`) → 403 `step_up_required`.
//! 10. The device's request bucket (429).
//!
//! Steps 5 to 7 fail with the identical 401 `auth_failed`, take at least `FAIL_FLOOR`, and
//! count against the address and the (address, claimed device) in the store (§11); nothing
//! says whether the device exists.
//! The log carries the real reason, never a signature, nonce or key.

use std::net::{IpAddr, SocketAddr};
use std::time::Instant;

use axum::body::{Body, Bytes, to_bytes};
use axum::extract::{ConnectInfo, Request, State};
use axum::http::StatusCode;
use axum::http::request::Parts;
use axum::middleware::Next;
use axum::response::{IntoResponse, Response};

use super::{ApiError, Caller, Client, query_ok, too_many};
use crate::api::{App, limit, refusal};
use crate::auth::signed::{self, Canonical};
use crate::auth::{Replay, SKEW, Session, crypto};
use crate::store::gov::{self, ADDRESS, ADDRESS_DEVICE, Device};

/// The largest body a signed request may carry (the gateway's own cap is the same).
pub const SIGNED_BODY: usize = 1024 * 1024;

/// The secrets routes take more: a 1 MiB file secret travels as about 1.4 MiB of base64.
pub const SECRET_BODY: usize = 2 * 1024 * 1024;

/// The least time a refusal at steps 5 to 7 takes (§14: timing equalised). Far above the
/// lookup and verify differences it hides, and it slows a guesser too.
// ponytail: a fixed floor; a store slower than this leaks its own jitter, never the reason.
pub const FAIL_FLOOR: std::time::Duration = std::time::Duration::from_millis(50);

/// A refusal, ready to send (boxed: a `Response` is large).
pub type Refusal = Box<Response>;

/// What the call carries: a session (every `/api/v1` route) or none (`/handshake/session`,
/// `/pair/status`).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Mode {
    Session,
    NoSession,
    /// `POST /pair/status`: session-less, and the only call a device that is not active yet
    /// (pending, rejected, expired) may make. A revoked or locked device still may not.
    Pairing,
}

/// The one answer for steps 5 to 7, whatever the reason.
pub fn auth_failed() -> ApiError {
    ApiError::new(
        StatusCode::UNAUTHORIZED,
        "auth_failed",
        "authentication failed",
    )
}

/// The limiter key of the request's address: `ip:<v4>`, `ip:<v6 /64>`, or `ip:local` on the
/// Unix socket. `X-Forwarded-For` counts only from a configured trusted proxy (none by default).
pub fn address(app: &App, req: &Parts) -> String {
    let Some(ConnectInfo(peer)) = req.extensions.get::<ConnectInfo<SocketAddr>>() else {
        return "ip:local".to_owned();
    };
    let xff = req.headers.get_all("x-forwarded-for").iter();
    let xff = xff.filter_map(|v| v.to_str().ok());
    match limit::client_ip(peer.ip(), xff, &app.trusted_proxies) {
        IpAddr::V4(ip) => format!("ip:{ip}"),
        IpAddr::V6(ip) => {
            let s = ip.segments();
            format!("ip:{:x}:{:x}:{:x}:{:x}::/64", s[0], s[1], s[2], s[3])
        }
    }
}

fn locked(until: i64, now: i64) -> Response {
    too_many(std::time::Duration::from_secs((until - now).max(1) as u64))
}

/// Steps 2 to 10 for a request whose shared checks passed and whose body was read: the device
/// and, in `Mode::Session`, its session.
/// The verified device and session, and the body, which is read only once steps 2 to 4
/// passed (at most `limit` bytes, else 413), so an unsigned, locked or skewed request never
/// makes the server buffer it.
pub struct Verified {
    pub device: Device,
    pub session: Option<Session>,
    pub body: Bytes,
    /// A bulk route's share of the in-flight byte budget, held until the request is answered.
    pub permit: Option<tokio::sync::OwnedSemaphorePermit>,
}

/// The most bytes bulk routes (`Module::body_limits`) may hold in memory at once, all requests
/// together: each takes its declared Content-Length before its body is read.
pub const BULK_BUDGET: usize = 64 * 1024 * 1024;
static BULK: std::sync::LazyLock<std::sync::Arc<tokio::sync::Semaphore>> =
    std::sync::LazyLock::new(|| std::sync::Arc::new(tokio::sync::Semaphore::new(BULK_BUDGET)));

pub async fn verify(
    app: &App,
    parts: &Parts,
    raw: Body,
    limit: usize,
    addr: &str,
    mode: Mode,
) -> Result<Verified, Refusal> {
    verify_in(app, parts, raw, limit, addr, mode, false).await
}

/// [`verify`]; `bulk` marks a route with a declared body limit: its (usable) device must send a
/// Content-Length (411), one past the limit is a 413, and the length is taken from [`BULK_BUDGET`]
/// (429 when it is not free). Only a request naming a usable device gets these answers; every other
/// one is the same drained 401 as on any route.
pub async fn verify_in(
    app: &App,
    parts: &Parts,
    raw: Body,
    limit: usize,
    addr: &str,
    mode: Mode,
    bulk: bool,
) -> Result<Verified, Refusal> {
    // Unsigned altogether: the plain 401 every unknown path also gets (spec §4), so routes
    // cannot be told apart. Not counted: it names no device and proves nothing.
    if !parts.headers.contains_key(signed::DEVICE) {
        tracing::debug!(addr, "unsigned request refused");
        return Err(auth_failed().into_response().into());
    }
    let h = signed::parse(&parts.headers, mode == Mode::Session)
        .map_err(|why| ApiError::bad_request(why).into_response())?;
    let now = app.clock.unix();
    let ipdev = format!("ipdev:{addr}:{}", h.device);
    if let Some(until) = gov::locked_until(&app.pool, &[addr, &ipdev], now)
        .await
        .map_err(|e| ApiError::from(e).into_response())?
    {
        tracing::warn!(
            addr,
            device = h.device,
            "signed request refused: locked out"
        );
        return Err(locked(until, now).into());
    }
    if (now - h.timestamp).abs() > SKEW {
        let mut e = ApiError::new(
            StatusCode::UNAUTHORIZED,
            "clock_skew",
            "the request's timestamp is too far from the server's clock",
        );
        e.server_time = Some(now);
        return Err(e.into_response().into());
    }
    let started = tokio::time::Instant::now();
    let device = gov::get_device(&app.pool, &h.device)
        .await
        .map_err(|e| ApiError::from(e).into_response())?;
    // Only a usable device's request may carry the full body; anything else is held to the
    // pre-auth 16 KiB before it is hashed (review L1).
    // `/pair/status` also answers a device that is not active yet (pending, rejected, expired).
    // A passkey device has no routine key to sign a session-less call with (§5.3 step 6).
    let may = |d: &Device| match mode {
        Mode::Pairing => d.kind != "passkey" && d.revoked_at.is_none() && d.status != "locked",
        Mode::NoSession => d.kind != "passkey" && d.usable(),
        Mode::Session => d.usable(),
    };
    let usable = device.as_ref().is_some_and(may);
    // Every device's body is held to the same `limit`, and one past it is the same refusal
    // whoever claims to send it (review N5). Only a usable device's body is kept; any other is
    // read and dropped as it arrives, so it costs no memory and answers no sooner (review L1).
    let mut permit = None;
    if bulk && usable {
        let declared = parts
            .headers
            .get(axum::http::header::CONTENT_LENGTH)
            .and_then(|v| v.to_str().ok()?.parse::<usize>().ok());
        match declared {
            None => {
                return Err(ApiError::new(
                    StatusCode::LENGTH_REQUIRED,
                    "length_required",
                    "the request needs a Content-Length",
                )
                .into_response()
                .into());
            }
            Some(n) if n > limit => return Err(crate::gateway::preauth::too_large().into()),
            Some(n) => match BULK.clone().try_acquire_many_owned(n.max(1) as u32) {
                Ok(p) => permit = Some(p),
                Err(_) => return Err(too_many(std::time::Duration::from_secs(1)).into()),
            },
        }
    }
    let (bytes, oversize) = if usable {
        match body(raw, limit).await {
            Ok(b) => (b, false),
            Err(_) => (Bytes::new(), true),
        }
    } else {
        drain(raw, limit).await;
        (Bytes::new(), false)
    };
    // The key the request must be signed with: the routine key, or for a passkey device its
    // web session's key (§9), never the credential's own key. A passkey request naming no live
    // session of its device is the same refusal as a bad signature: nothing is proven yet.
    let key = match &device {
        Some(d) if usable && d.kind == "passkey" => h
            .session
            .as_deref()
            .and_then(|s| app.auth.session(s, &d.id, now))
            .and_then(|s| s.key),
        Some(d) if usable => Some(d.routine_spki.clone()),
        _ => None,
    };
    let body: &[u8] = &bytes;
    let message = Canonical {
        core_fp: &app.auth.identity.fp,
        device: &h.device,
        session: h.session.as_deref(),
        method: parts.method.as_str(),
        path: parts.uri.path(),
        query: parts.uri.query().unwrap_or(""),
        timestamp: h.timestamp,
        nonce: &h.nonce,
        body,
    }
    .bytes();
    let refused = match &device {
        Some(_) if oversize => {
            crypto::dummy_verify(&message, &h.signature);
            Some("body too large")
        }
        Some(_) if key.is_none() && usable => {
            crypto::dummy_verify(&message, &h.signature);
            Some("no live web session")
        }
        Some(d) if usable => {
            if !crypto::verify(key.as_deref().unwrap_or_default(), &message, &h.signature) {
                Some("bad signature")
            } else {
                match app.auth.take_nonce(&d.id, &h.nonce, now) {
                    Ok(()) => None,
                    Err(Replay::Seen) => Some("replayed nonce"),
                    Err(Replay::Full) => {
                        tracing::warn!(device = d.id, "replay cache full");
                        return Err(too_many(std::time::Duration::from_secs(5)).into());
                    }
                }
            }
        }
        other => {
            crypto::dummy_verify(&message, &h.signature);
            Some(match other {
                None => "unknown device",
                Some(_) => "device not usable",
            })
        }
    };
    if let Some(why) = refused {
        let refusal = fail(app, addr, &ipdev, &h.device, why, now).await;
        // Every refusal at steps 5 to 7 takes at least `FAIL_FLOOR` from the lookup on, so its
        // time says nothing about whether the device exists or why it failed.
        tokio::time::sleep_until(started + FAIL_FLOOR).await;
        return Err(refusal.into());
    }
    let device = device.expect("verified above");
    let session = match (&h.session, mode) {
        (Some(id), Mode::Session) => match app.auth.session(id, &device.id, now) {
            Some(s) => Some(s),
            None => {
                return Err(ApiError::new(
                    StatusCode::UNAUTHORIZED,
                    "session_expired",
                    "the session is gone or expired; run the challenge again",
                )
                .into_response()
                .into());
            }
        },
        _ => None,
    };
    if let Err(wait) = app.limits.requests.take(&device.id, Instant::now()) {
        return Err(too_many(wait).into());
    }
    gov::mark_used(
        &app.pool,
        &device.id,
        device.last_used_at.as_deref(),
        &app.clock.now(),
    )
    .await
    .map_err(|e| ApiError::from(e).into_response())?;
    Ok(Verified {
        device,
        session,
        body: bytes,
        permit,
    })
}

/// An authentication failure: counted against the address and the (address, claimed device),
/// logged with its real reason, answered as the one `auth_failed`.
pub async fn fail(
    app: &App,
    addr: &str,
    ipdev: &str,
    device: &str,
    why: &'static str,
    now: i64,
) -> Response {
    tracing::warn!(addr, device, why, "signed request refused");
    // Counted in memory first, in one critical section: past the address's budget a refusal
    // is a cheap 429 that writes nothing, however many arrive at once (review M2).
    if !app.auth.failures.count(addr, now) {
        return too_many(std::time::Duration::from_secs(ADDRESS.lock as u64));
    }
    for (key, rule) in [(addr, ADDRESS), (ipdev, ADDRESS_DEVICE)] {
        if let Err(e) = gov::record_failure(&app.pool, key, rule, now).await {
            return ApiError::from(e).into_response();
        }
    }
    auth_failed().into_response()
}

/// Reads and drops a body up to `limit` bytes without keeping it.
async fn drain(mut raw: Body, limit: usize) {
    use axum::body::HttpBody;
    let mut seen = 0;
    while seen <= limit {
        let frame = std::future::poll_fn(|cx| std::pin::Pin::new(&mut raw).poll_frame(cx)).await;
        match frame {
            Some(Ok(f)) => seen += f.data_ref().map_or(0, |d| d.len()),
            _ => break,
        }
    }
}

/// Reads the whole body, up to `limit`; a larger one is a 413.
pub async fn body(body: Body, limit: usize) -> Result<Bytes, Refusal> {
    to_bytes(body, limit)
        .await
        .map_err(|_| Box::new(crate::gateway::preauth::too_large()))
}

/// A terminal signal the user can already type at the keyboard (Ctrl-C, Ctrl-Z, `fg`): INT, TSTP
/// and CONT on `POST /api/v1/terminals/{id}/signal` need the `terminal` scope but no step-up. Every
/// other signal (KILL, ...) keeps it. The route stays in `DESTRUCTIVE`; this is its one exception.
fn plain_signal(method: &axum::http::Method, path: &str, body: &[u8]) -> bool {
    let sig_route = method == axum::http::Method::POST
        && path
            .strip_prefix("/api/v1/terminals/")
            .and_then(|r| r.strip_suffix("/signal"))
            .is_some_and(|id| !id.is_empty() && !id.contains('/'));
    sig_route
        && serde_json::from_slice::<serde_json::Value>(body)
            .ok()
            .and_then(|v| v.get("signal")?.as_str().map(str::to_owned))
            .is_some_and(|s| matches!(s.as_str(), "INT" | "TSTP" | "CONT"))
}

/// The gate every route but the pre-auth ones passes. It runs before routing, as the outer
/// layer `gateway::preauth::gate`, so an unknown path without a valid signature is the same 401
/// as a known one.
pub(crate) async fn client_gate(State(app): State<App>, req: Request, next: Next) -> Response {
    // A module's own routes may take the extra query names it declares (`Module::query_names`).
    // A preview's query is the running app's own (signed like the rest).
    let query = |q: &str| {
        query_ok(q)
            || super::scopes::module_query_ok(&app.modules, req.uri().path(), q)
            || super::projects::preview::is_preview(req.uri().path())
    };
    if let Some((status, code, why)) = refusal(&app, req.uri(), req.headers(), query) {
        tracing::warn!(%status, why, "client request refused");
        return ApiError::new(status, code, why).into_response();
    }
    let (mut parts, raw) = req.into_parts();
    let addr = address(&app, &parts);
    // A browser's event socket brings a one-time ticket instead of a signature (§10).
    let v = match super::ticket::offered(&parts) {
        Some(t) => super::ticket::redeem(&app, &t, &addr).await,
        None => {
            // A file secret of 1 MiB is a third longer in base64 (decision G1).
            let path = parts.uri.path();
            let declared = super::scopes::module_body_limit(&app.modules, &parts.method, path);
            let cap = if let Some(n) = declared {
                n
            } else if path.starts_with("/api/v1/secrets") {
                SECRET_BODY
            } else if parts.method == axum::http::Method::PUT && path == "/api/v1/claude-profile" {
                // An 8 MiB profile in base64 (API 116).
                super::claude_profile::UPLOAD_BODY
            } else if path.starts_with("/api/v1/agent-sessions/") && path.ends_with("/attachments")
            {
                // A 10 MiB attachment in base64 (E4).
                super::agents::attach::UPLOAD_BODY
            } else {
                SIGNED_BODY
            };
            verify_in(
                &app,
                &parts,
                raw,
                cap,
                &addr,
                Mode::Session,
                declared.is_some(),
            )
            .await
        }
    };
    let mut v = match v {
        Ok(v) => v,
        Err(r) => return *r,
    };
    // A bulk route's byte budget stays taken until the response is built.
    let _permit = v.permit.take();
    // Deny by default: the route's declared scope, or nothing (`scopes`).
    let need = super::scopes::required(&parts.method, parts.uri.path(), &app.modules);
    if !need.is_some_and(|s| v.device.scopes.iter().any(|d| d == s)) {
        tracing::warn!(device = v.device.id, need, "scope refused");
        return ApiError::new(
            StatusCode::FORBIDDEN,
            "forbidden_scope",
            "this device's scopes do not allow that",
        )
        .into_response();
    }
    let session = v.session.expect("Mode::Session has one");
    if super::scopes::destructive(&parts.method, parts.uri.path(), &app.modules)
        && !plain_signal(&parts.method, parts.uri.path(), &v.body)
        && !session.elevated(app.clock.unix())
    {
        tracing::warn!(
            device = v.device.id,
            "destructive route refused: not elevated"
        );
        let e = super::stepup::required();
        // Counted per route in memory; the first per device per window is audited as
        // `api.refused` (so a burst of attempts leaves a trace but stays O(1); review S5).
        let now = app.clock.unix();
        // Keyed by the matched route template, never the raw path: one device varying ids must not
        // fill the map and evict other devices' keys (KAN-298).
        let route =
            super::scopes::destructive_template(&parts.method, parts.uri.path(), &app.modules)
                .unwrap_or_else(|| "unmatched".to_owned());
        app.auth
            .refusals
            .note(&format!("step_up_required {} {route}", parts.method), now);
        if app
            .auth
            .refusals
            .note(&format!("step_up_required:{}", v.device.id), now)
        {
            let event = ainkrad_core::audit::NewAuditEvent {
                actor: super::BY,
                action: "api.refused".to_owned(),
                entity: None,
                details: serde_json::json!({"error_id": e.error_id, "code": e.code,
                    "status": 403, "method": parts.method.as_str(),
                    "path": parts.uri.path(), "client": addr, "device": v.device.id})
                .to_string(),
            };
            if let Err(err) = crate::store::audit::append_one(&app.pool, &event).await {
                tracing::error!(error = %err, "auditing a step-up refusal failed");
            }
        }
        return e.into_response();
    }
    // The app unlock (E1-3): one Touch ID at open, held by heartbeat; never a per-action prompt.
    if super::scopes::needs_unlock(&parts.method, parts.uri.path(), &app.modules)
        && !plain_signal(&parts.method, parts.uri.path(), &v.body)
        && !app.auth.unlock_ok(
            &v.device.id,
            parts
                .headers
                .get(crate::auth::signed::UNLOCK)
                .and_then(|h| h.to_str().ok()),
            app.clock.unix(),
        )
    {
        tracing::warn!(device = v.device.id, "route refused: app not unlocked");
        // Counted, and the first per device per window audited, like a step-up refusal.
        let now = app.clock.unix();
        app.auth.refusals.note("unlock_required", now);
        if app
            .auth
            .refusals
            .note(&format!("unlock_required:{}", v.device.id), now)
        {
            let e = super::stepup::unlock_required();
            let event = ainkrad_core::audit::NewAuditEvent {
                actor: super::BY,
                action: "api.refused".to_owned(),
                entity: None,
                details: serde_json::json!({"error_id": e.error_id, "code": e.code,
                    "status": 403, "method": parts.method.as_str(),
                    "client": addr, "device": v.device.id})
                .to_string(),
            };
            if let Err(err) = crate::store::audit::append_one(&app.pool, &event).await {
                tracing::error!(error = %err, "auditing an unlock refusal failed");
            }
        }
        return super::stepup::unlock_required().into_response();
    }
    let session = session.id;
    // Everything this request writes to the diary starts with this device's person (E1).
    let origin = ainkrad_core::audit::AuditOrigin::new(
        ainkrad_core::audit::OriginKind::Person,
        Some(v.device.id.clone()),
    );
    parts.extensions.insert(Caller {
        device: v.device,
        session,
    });
    parts.extensions.insert(Client(addr));
    crate::store::audit::origin::scope(
        origin,
        next.run(Request::from_parts(parts, Body::from(v.body))),
    )
    .await
}
