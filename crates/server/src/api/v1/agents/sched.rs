//! A session's scheduling over the API (design `2026-11-06-core-account-scheduler` §4.5, §13, S7):
//! what a response shows of its chain, account and wait, and the create of a session that names a
//! chain or an agent. Both live apart from the routes so `agents.rs` stays as it is.
//!
//! - **Show.** Nothing here is a key, a secret's name or an upstream's text. A session answers
//!   only to the user who owns it (another user's is no such session), and the chain it walks,
//!   its snapshot, the agent and the account it holds are shown to `admin` devices only.
//! - **Create.** Naming `chain` or `agent` needs `admin` (attaching account secrets stays
//!   admin-only, KAN-433). With a chain the request names no harness and no model (the allocator's
//!   entry sets them) and no `acct.*` secret, and it passes the checks a plain create does for
//!   EVERY entry's harness (the shape, the secrets, the policy) and is placed by at least one entry
//!   (the runner online, with a slot), all before a row exists: what a plain create refuses, a chain
//!   create refuses, with no row, no pick and no hold.

use axum::Json;
use axum::http::StatusCode;
use serde::Serialize;
use utoipa::ToSchema;

use super::super::types::{Timestamp, ts};
use super::super::{ApiError, ApiResult, BY, Caller};
use super::{AgentSession, Session, one};
use crate::agents::{self, Invalid, Refusal};
use crate::api::App;
use crate::hardware::place::{self, Placed};
use crate::scheduler::iso_of_unix;
use crate::store::agents::{NewSession, SessionSecret};
use crate::store::chains as ch;
use crate::store::secrets::ACCOUNT_PREFIX;

/// Why a chain session has not started: it waits for an account to come back.
#[derive(Debug, Serialize, ToSchema)]
pub struct AgentWaiting {
    /// Its first wait; it waits `scheduler.wait_max_secs` in all.
    pub since: Option<Timestamp>,
    /// When the earliest account may be back.
    pub until: Timestamp,
    /// A fixed phrase: every account the chain can use is cooling, limited or at its cap.
    pub why: String,
}

/// Who is asking: their user, and whether they hold `admin`.
struct Viewer {
    user: i64,
    admin: bool,
}

async fn viewer(app: &App, me: &Caller) -> Result<Viewer, ApiError> {
    Ok(Viewer {
        user: ch::user_of(&app.pool, &me.device.id).await?,
        admin: me.device.scopes.iter().any(|s| s == "admin"),
    })
}

/// `s` with its chain, account and wait, for `v`; `None` when it is another user's.
async fn present(app: &App, v: &Viewer, s: Session) -> Result<Option<AgentSession>, ApiError> {
    let sched = ch::sched_of(&app.pool, &s.id).await?.unwrap_or_default();
    if sched.user != v.user {
        return Ok(None);
    }
    let can_stop = super::SUBAGENT_STOP_HARNESSES.contains(&s.harness.as_str())
        && agents::offers(app, &s.runner, ainkrad_proto::v2::OP_AGENT_SUBAGENT_STOP);
    let mut out = AgentSession::from(s);
    out.can_stop_subagents = Some(can_stop);
    out.can_set_effort = Some(
        super::EFFORT_HARNESSES.contains(&out.harness.as_str())
            && agents::offers(app, &out.runner, ainkrad_proto::v2::CAP_EFFORT),
    );
    if v.admin {
        out.agent = sched.agent;
        out.chain_id = sched.chain_id;
        out.chain = sched.chain.map(|c| c.into_iter().map(Into::into).collect());
        out.account = sched.account;
    }
    if v.admin {
        out.failover_class = sched.failover_class;
        out.skip_pools = Some(sched.skip_pools);
    }
    let placed: Option<(Option<String>, Option<String>)> = sqlx::query_as(
        "SELECT s.place_reason, d.name FROM core_agent_sessions s \
         LEFT JOIN core_devices d ON d.id = s.runner WHERE s.id = ?",
    )
    .bind(&out.id)
    .fetch_optional(&app.pool)
    .await?;
    if let Some((reason, name)) = placed {
        out.place_reason = reason;
        out.placed_on = name;
    }
    out.run = Some(sched.run);
    out.attempt = Some(sched.attempt);
    out.failover_of = sched.failover_of;
    out.failed_over_to = sched.failed_over_to;
    out.chain_pos = sched.chain_pos;
    out.waiting = sched.waiting.map(|w| AgentWaiting {
        since: w.since.map(|s| ts(&iso_of_unix(s))),
        until: ts(&w.until),
        why: w.why,
    });
    out.repicked = (sched.repicked > 0).then_some(sched.repicked);
    out.upstream_class = sched.upstream_class;
    Ok(Some(out))
}

/// `s` is the caller's user's, else no such session (the same answer as a missing one).
pub(super) async fn of_user(app: &App, me: &Caller, s: &Session) -> Result<(), ApiError> {
    let user = ch::user_of(&app.pool, &me.device.id).await?;
    match ch::sched_of(&app.pool, &s.id)
        .await?
        .is_some_and(|c| c.user == user)
    {
        true => Ok(()),
        false => Err(ApiError::not_found("no such agent session")),
    }
}

/// The session `id` as the API shows it to the caller.
pub(super) async fn shown(app: &App, me: &Caller, id: &str) -> ApiResult<AgentSession> {
    let v = viewer(app, me).await?;
    match present(app, &v, one(app, me, id).await?).await? {
        Some(s) => Ok(Json(s)),
        None => Err(ApiError::not_found("no such agent session")),
    }
}

/// A page of sessions, newest first: all of them, or only the attempts of `run`.
pub(super) async fn page(
    app: &App,
    before: Option<i64>,
    limit: u32,
    run: Option<&str>,
    project: Option<i64>,
) -> Result<Vec<Session>, ApiError> {
    let Some(run) = run else {
        return Ok(crate::store::agents::list(&app.pool, before, limit, project).await?);
    };
    let mut out = Vec::new();
    for id in ch::ids_of_run(&app.pool, run, before, limit).await? {
        out.extend(crate::store::agents::get(&app.pool, &id).await?);
    }
    out.retain(|s| project.is_none_or(|p| s.project_id == Some(p)));
    Ok(out)
}

/// The caller's own sessions among `all`, as shown.
pub(super) async fn listed(
    app: &App,
    me: &Caller,
    all: Vec<Session>,
) -> Result<Vec<AgentSession>, ApiError> {
    let v = viewer(app, me).await?;
    let mut out = Vec::with_capacity(all.len());
    for s in all {
        out.extend(present(app, &v, s).await?);
    }
    Ok(out)
}

fn forbidden(why: &'static str) -> ApiError {
    ApiError::new(StatusCode::FORBIDDEN, "forbidden_scope", why)
}

fn invalid(e: Invalid) -> ApiError {
    match e {
        Invalid::Bad(why) => ApiError::bad_request(why),
        Invalid::Workspace(why) => ApiError::bad_request(why),
        Invalid::Forbidden(why) => forbidden(why),
    }
}

/// Creates the session of a request that names a `chain` or an `agent` (design §4.5). A request
/// whose agent has no binding and no default chain is a plain one: its own harness is required.
pub(super) async fn create_named(
    app: &App,
    me: &Caller,
    new: &NewSession<'_>,
    admin: bool,
    chain: Option<i64>,
    agent: Option<&str>,
) -> Result<Session, ApiError> {
    if !admin {
        return Err(forbidden(
            "naming a chain or an agent requires the admin scope",
        ));
    }
    if agent.is_some_and(|a| !crate::store::pools::valid_agent(a)) {
        return Err(ApiError::bad_request(
            "an agent id is 1 to 64 of [A-Za-z0-9._:-]",
        ));
    }
    let user = ch::user_of(&app.pool, &me.device.id).await?;
    let entries = {
        let mut conn = app.pool.acquire().await?;
        match ch::resolve_for(&mut conn, user, chain, agent).await? {
            Some(id) => Some(ch::load(&mut conn, id).await?),
            None => None,
        }
    };
    match &entries {
        // No chain: a plain create, checked and placed as one.
        None => {
            agents::validate_new(new, admin).map_err(invalid)?;
            agents::admit_holding(app, new.runner, new.harness, new.policy, new.secrets).await?;
            if let Some(e) = no_account(new, own_login(app, new.runner, new.harness)) {
                return Err(e);
            }
        }
        Some(entries) => {
            // The store refuses these too and leaves no row; said here, they come first.
            if !new.harness.is_empty() || new.model.is_some() {
                return Err(ApiError::bad_request(
                    "a session with a chain names no harness or model",
                ));
            }
            if new
                .secrets
                .iter()
                .any(|s| s.name.starts_with(ACCOUNT_PREFIX))
            {
                return Err(ApiError::bad_request(
                    "a session with a chain names no account secret",
                ));
            }
            // Whichever entry the allocator picks sets the harness and adds its account's secret, so
            // the request must pass a plain create's checks as each entry would leave it: the
            // account secret beside the request's own (a proxy or base URL variable, the sandbox
            // the policy needs, the subscription rules).
            for e in entries {
                let def = crate::store::providers::get(&app.pool, &e.provider).await?;
                let mut secrets = new.secrets.to_vec();
                secrets.push(SessionSecret {
                    name: format!("{ACCOUNT_PREFIX}{}.1", e.provider),
                    var: def.auth_var,
                });
                let probe = NewSession {
                    harness: &e.harness,
                    secrets: &secrets,
                    ..*new
                };
                agents::validate_new(&probe, admin).map_err(invalid)?;
            }
            // And at least one entry has to be placeable on the runner now (online, a slot); the
            // allocator places each entry on the pick (`serves`) and skips the others.
            let mut first: Option<Refusal> = None;
            let mut placed = false;
            for e in entries {
                match agents::admit_holding(app, new.runner, &e.harness, new.policy, new.secrets)
                    .await
                {
                    Ok(()) => {
                        placed = true;
                        break;
                    }
                    Err(r) => {
                        first.get_or_insert(r);
                    }
                }
            }
            if let Some(r) = first.filter(|_| !placed) {
                return Err(r.into());
            }
        }
    }
    let req = ch::Request {
        user_id: user,
        chain,
        agent,
    };
    Ok(ch::create_session(&app.pool, new, None, None, req, BY, &app.clock.now()).await?)
}

impl From<Refusal> for ApiError {
    fn from(r: Refusal) -> Self {
        match r {
            Refusal::Runner(e) => super::super::runners::failed(&e),
            Refusal::Secrets(e) => e.into(),
            Refusal::Db(e) => e.into(),
        }
    }
}

/// N29: a plain session of a harness that signs in with an account, naming no account and no
/// secret that is the harness's own credential variable, would start and answer "Not logged in".
/// Whether `runner` reported a login of `harness`'s own in its hello: it serves a plain session
/// with no account, however little the Core can see of it.
pub(super) fn own_login(app: &App, runner: &str, harness: &str) -> bool {
    app.hub.facts().get(runner).is_some_and(|(f, _)| {
        f.as_ref()
            .is_some_and(|f| f.own_logins.iter().any(|h| h == harness))
    })
}

pub(in crate::api::v1) fn no_account(new: &NewSession<'_>, own_login: bool) -> Option<ApiError> {
    needs_account(new.harness, new.secrets, own_login).then(|| {
        ApiError::new(
            StatusCode::CONFLICT,
            "no_account",
            "No account can serve this agent. Add an account and make its pool the default.",
        )
    })
}

/// Whether a plain session of `harness` with `secrets` would have no account to sign in with.
fn needs_account(harness: &str, secrets: &[SessionSecret], own_login: bool) -> bool {
    const OWN: [&str; 6] = [
        "CLAUDE_CODE_OAUTH_TOKEN",
        "ANTHROPIC_API_KEY",
        "CODEX_API_KEY",
        "OPENAI_API_KEY",
        "GEMINI_API_KEY",
        "GOOGLE_API_KEY",
    ];
    let needs = matches!(harness, "claude" | "codex" | "agy");
    let holds = secrets
        .iter()
        .any(|s| s.name.starts_with(ACCOUNT_PREFIX) || OWN.contains(&s.var.as_str()));
    needs && !holds && !own_login
}

/// The default chain a request naming no chain and no agent gets (e2e round 1: a fresh Core's
/// first session): the default of `device`'s user, when the request names no harness or would be
/// refused `no_account` on `runner`. Only for an admin device (a chain session is admin-only) and
/// never beside an `acct.*` secret (a pinned account).
pub(in crate::api::v1) async fn default_chain(
    app: &App,
    device: &str,
    admin: bool,
    runner: &str,
    harness: &str,
    secrets: &[SessionSecret],
) -> Result<Option<i64>, ApiError> {
    let pinned = secrets.iter().any(|s| s.name.starts_with(ACCOUNT_PREFIX));
    let wants =
        harness.is_empty() || needs_account(harness, secrets, own_login(app, runner, harness));
    if !admin || pinned || !wants {
        return Ok(None);
    }
    let user = ch::user_of(&app.pool, device).await?;
    Ok(
        sqlx::query_scalar("SELECT id FROM core_chains WHERE user_id = ? AND is_default = 1")
            .bind(user)
            .fetch_optional(&app.pool)
            .await?,
    )
}

/// Harnesses whose login lives on one runner (codex-sub, Antigravity): a session of one stays there.
const RUNNER_BOUND: [&str; 2] = ["codex", "agy"];

/// Where a new session runs (E15 §3.3). The request's `runner` is deprecated and ignored, except
/// for a runner-bound login ([`RUNNER_BOUND`] using the login that runner reports, no account, no
/// chain), which stays pinned. Otherwise the Core places it on itself or, when full, an overflow
/// runner that can take it. With no Core to place on (no built-in runner online and no qualifying
/// runner) the named runner is used as before, else 409 `runner_offline`.
pub(super) async fn place_new(
    app: &App,
    named: Option<&str>,
    harness: &str,
    policy: Option<&serde_json::Value>,
    secrets: &[SessionSecret],
    draws_account: bool,
) -> Result<Placed, ApiError> {
    let views = crate::hardware::view::views(app).await?;
    // M9: a pinned session never goes to a paused or degraded runner. An offline one is pinned as
    // before: the request is checked first (a 400/403 is never hidden behind a 409), and the session
    // then waits `starting` while its runner is away, as `createAgentSession` documents.
    let pin = |r: &str| match place::pin_refusal(&views, r) {
        None | Some("offline") => Ok(place::pinned(r)),
        Some(why) => Err(ApiError::new(
            StatusCode::CONFLICT,
            "runner_paused",
            format!("that runner takes no new work now ({why})"),
        )),
    };
    if let Some(r) = named
        && !draws_account
        && RUNNER_BOUND.contains(&harness)
        && !agents::holds_account(secrets)
        && own_login(app, r, harness)
    {
        return pin(r);
    }
    let policy = agents::with_account_floor(
        policy.cloned().unwrap_or_else(|| {
            serde_json::to_value(ainkrad_proto::runner::Policy::default()).unwrap_or_default()
        }),
        draws_account || agents::holds_account(secrets),
    );
    // Which devices could take it now: the same checks a create makes on its runner. A session
    // that draws from a chain names no harness yet, so only the placement rules are asked.
    let mut fit = std::collections::HashSet::new();
    let live = app.hub.runners();
    for v in views.iter().filter(|v| v.online) {
        let ok = if harness.is_empty() {
            live.get(&v.device).is_some_and(|r| {
                r.drivers
                    .iter()
                    .any(|d| d.name == ainkrad_proto::v2::AGENT_DRIVER)
                    && agents::placement_refusal(r, secrets, &policy).is_none()
            })
        } else {
            agents::admit_holding(app, &v.device, harness, &policy, secrets)
                .await
                .is_ok()
        };
        if ok {
            fit.insert(v.device.clone());
        }
    }
    match place::place_session(&views, &|d| fit.contains(d)) {
        Ok(p) => Ok(p),
        Err(place::NoFit) => match named {
            Some(r) => pin(r),
            None => Err(ApiError::new(
                StatusCode::CONFLICT,
                "runner_offline",
                "no hardware is connected to run the session on",
            )),
        },
    }
}
