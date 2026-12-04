//! Agent sessions (E2-08, `crate::agents`): create, list, read, transcript, message, decide a
//! tool approval, cancel, kill and resume. Scope `agent` (a decision `approve`); everything that
//! runs code or hands out secrets (create, message, resume) and everything that stops one
//! (cancel, kill) needs a step-up (`scopes::DESTRUCTIVE`).
//!
//! No route returns a lease or a value: a session's secrets are listed by name. The prompt and
//! messages are the caller's own and go to the runner; audit rows name the session, never them.
//! Bodies are parsed here, like the secrets', so a refusal never quotes one.

use axum::Json;
use axum::body::Bytes;
use axum::extract::{Extension, Path, Query, State};
use axum::http::StatusCode;
use serde::Serialize;
use serde::de::DeserializeOwned;
use serde_json::{Value, json};
use utoipa::ToSchema;

use super::types::{Timestamp, ts};
use super::{ApiError, ApiResult, BY, Caller};
use crate::agents;
use crate::api::App;
use crate::auth::crypto::is_id;
use crate::store::agents::{self as store, Session, SessionSecret};
use ainkrad_proto::runner::PermissionMode;
use ainkrad_proto::v2::{AgentDecide, AgentMode, AgentStop, AgentSubagentStop, Command};

pub(super) mod access;
pub(in crate::api::v1) mod attach;
pub(in crate::api::v1) mod project;
pub(in crate::api::v1) mod sched;
mod types;
use sched::{AgentWaiting, create_named, listed, page, shown};
use types::*;
// Schemas only the spec lists (no route returns them whole).
pub(super) use types::{AgentEdit, AgentEditChange};
pub(in crate::api::v1) mod files;
pub(in crate::api::v1) mod rules;

const MAX_MESSAGE: usize = 16 * 1024;

/// The harnesses that can stop one sub-agent on its own (Claude Code's `stop_task`). Codex's
/// app-server and OpenCode have no such request, and agy has no sub-agents.
pub(super) const SUBAGENT_STOP_HARNESSES: &[&str] = &["claude"];

/// The harnesses that take an effort level: Claude's `--effort`, Codex's `model_reasoning_effort`.
/// OpenCode and agy have no such setting the runner can pass.
pub(super) const EFFORT_HARNESSES: &[&str] = &["claude", "codex"];

/// A level, checked against what the harness can take and the runner offers; the 400 or 409.
fn effort_ok(app: &App, runner: &str, harness: &str, level: &str) -> Result<(), ApiError> {
    if !ainkrad_proto::v2::EFFORTS.contains(&level) {
        return Err(ApiError::bad_request("effort is low, medium, high or max"));
    }
    if !harness.is_empty() && !EFFORT_HARNESSES.contains(&harness) {
        return Err(ApiError::new(
            StatusCode::BAD_REQUEST,
            "effort_unsupported",
            format!("the {harness} harness has no effort setting"),
        ));
    }
    if !agents::offers(app, runner, ainkrad_proto::v2::CAP_EFFORT) {
        return Err(ApiError::new(
            StatusCode::CONFLICT,
            "unsupported_command",
            "the runner is too old for an effort level",
        ));
    }
    Ok(())
}

/// The one harness with a plan mode (Claude Code's `--permission-mode plan`).
const PLAN_HARNESS: &str = "claude";

fn no_plan() -> ApiError {
    ApiError::new(
        StatusCode::BAD_REQUEST,
        "plan_unsupported",
        "only the claude harness has a plan mode",
    )
}

/// An agent session: a harness on a runner.
#[derive(Debug, Serialize, ToSchema)]
pub struct AgentSession {
    /// `as_…`.
    pub id: String,
    /// The runner's device id, `d_…`.
    pub runner: String,
    pub harness: String,
    pub model: Option<String>,
    /// `starting`, `running` (working), `waiting` (a live session finished its answer and waits
    /// for the user's next message; it still holds its runner slot), `interrupted` (its runner
    /// restarted; it is resumed), `ended`, `lost`.
    pub state: String,
    /// The harness's own session id, what a resume continues.
    pub harness_session: Option<String>,
    /// The newest transcript `seq` stored.
    pub last_seq: i64,
    /// Once over: `{"kind": "succeeded" | "failed" | "cancelled" | "token_cap" | "stalled" |
    /// "lost", "reason": …}`.
    #[schema(value_type = Option<Object>)]
    pub outcome: Option<Value>,
    pub usage: Option<AgentUsage>,
    /// How many times it was resumed.
    pub resumes: Option<i64>,
    /// The secrets it is leased at each start, by name.
    pub secrets: Option<Vec<String>>,
    /// Its row: page `listAgentSessions` with `before`.
    pub index: Option<i64>,
    pub created_by: String,
    pub created_at: Timestamp,
    pub updated_at: Timestamp,
    pub ended_at: Option<Timestamp>,
    /// The opaque agent id the create named (the key of its chain binding).
    pub agent: Option<String>,
    /// The chain the run draws its accounts from; absent for a session that names its account
    /// itself or uses the runner's own login.
    pub chain_id: Option<i64>,
    /// The chain as it was when the session began (an edit never moves a running run).
    pub chain: Option<Vec<super::chains::ChainEntry>>,
    /// The entry of `chain` the run sits on, from 0.
    pub chain_pos: Option<i64>,
    /// The account the session holds, whatever its delivery (an API key or a subscription).
    pub account: Option<i64>,
    /// Set while a chain session waits for an account: it stays `starting` until `until`, or
    /// until `scheduler.wait_max_secs` ends the run.
    pub waiting: Option<AgentWaiting>,
    /// How many accounts a launch refused after the pick before the one it holds (at most 2).
    pub repicked: Option<i64>,
    /// The last status class its own gateway reported: `ok`, `rate_limited`, `quota`,
    /// `server_error`, `auth_failed`, …
    pub upstream_class: Option<String>,
    /// The run it belongs to: its first attempt's id. A failover is a new session (an attempt) of
    /// the same run; filter `listAgentSessions` with `run`.
    pub run: Option<String>,
    /// Which attempt of its run it is, from 0.
    pub attempt: Option<i64>,
    /// The attempt this one replaced.
    pub failover_of: Option<String>,
    /// The attempt that replaced this one.
    pub failed_over_to: Option<String>,
    /// Why the run was moved off this attempt (`rate_limited`, `quota`, `auth`, `budget_pool`, …).
    /// An ended run's last attempt says in `outcome.failover` (`{result, why, reasons}`) why it
    /// could not move on. Admin only.
    pub failover_class: Option<String>,
    /// The pools a budget stop took out of the run's chain. Admin only.
    pub skip_pools: Option<Vec<i64>>,
    /// A live conversation (`createAgentSession`'s `live`): the state is `waiting` between answers.
    pub live: Option<bool>,
    /// While `waiting`: since when.
    pub idle_since: Option<Timestamp>,
    /// A short name: the first message's start, or the one `titleAgentSession` set.
    pub title: Option<String>,
    /// The repo and worktree it works in, as the create sent it (`{"repo", "base", "branch", …}`);
    /// absent for a scratch dir.
    #[schema(value_type = Option<Object>)]
    pub workspace: Option<Value>,
    /// Its permission mode now: `ask`, `accept_edits` or `sandboxed` (the create's `policy.mode`,
    /// or the latest `setAgentSessionMode`).
    pub policy: Option<String>,
    /// Plan mode: the harness reads and plans, edits nothing (Claude Code's `plan`).
    pub plan: Option<bool>,
    /// The absolute path of the folder its harness works in, on its runner (`runner`): its
    /// worktree under the runner's work root, or its scratch dir there. Absent until the runner
    /// reports it after the start. A worktree is moved away when its run ends, so an ended
    /// session's folder may no longer exist.
    pub folder: Option<String>,
    /// The project it was started for (`createAgentSession` with `project_id`): its workspace is
    /// that project's repos, cloned from the Core's copies. Absent for any other session.
    pub project_id: Option<i64>,
    /// While `running`: what the answer that runs now has cost so far, in micro-dollars, from the
    /// harness's mid-turn token reports (its `usage_so_far` entries) at the price book's rates for
    /// the session's model. 0 when its message has just started it; absent when no answer runs or
    /// the model has no price. It moves with the transcript: each change comes with an
    /// `agent.transcript` event.
    pub turn_cost_usd_micros: Option<u64>,
    /// `turn_cost_usd_micros` is a lower estimate: Claude Code reports an answer's output tokens as
    /// they were when it started, so the turn's own closing `usage` entry is the exact count.
    pub turn_cost_approximate: Option<bool>,
    /// Whether one sub-agent of it (a running `Task`/`Agent` tool call) can be stopped on its own
    /// with `stopAgentSubagent`: its harness can (Claude Code) and its runner relays it.
    pub can_stop_subagents: Option<bool>,
    /// Its effort level now (`low`, `medium`, `high`, `max`), from the create or the latest
    /// `setAgentSessionMode`; absent: the harness's own default.
    pub effort: Option<String>,
    /// Whether its effort can be set (`effort` on `createAgentSession` or `setAgentSessionMode`):
    /// its harness takes one (Claude, Codex) and its runner relays it.
    pub can_set_effort: Option<bool>,
    /// Why the Core placed it where it runs (E15): `core`, `overflow` (the Core was full) or
    /// `pinned` (a runner-bound login); absent for a session placed before E15.
    #[schema(required = false)]
    pub place_reason: Option<String>,
    /// The name of the machine it runs on (`runner` is its id), for "Ran on X".
    #[schema(required = false)]
    pub placed_on: Option<String>,
    /// The module that drives it (`brain` for a distillation), absent for a session a person or an
    /// agent started. A client keeps these out of its own lists: the person never started them.
    #[schema(required = false)]
    #[serde(skip_serializing_if = "Option::is_none")]
    pub owner_module: Option<String>,
}

impl From<Session> for AgentSession {
    fn from(s: Session) -> Self {
        let state = s.api_state().to_owned();
        let turn_cost = s
            .turn_cost_micros
            .filter(|_| state == "running")
            .and_then(|c| u64::try_from(c).ok());
        let mode = s.policy["mode"].as_str().unwrap_or("ask").to_owned();
        Self {
            policy: Some(mode),
            plan: Some(s.policy["plan"] == true),
            live: Some(s.conversation),
            idle_since: s
                .waiting_since
                .filter(|_| s.state == "running")
                .map(|t| ts(&crate::scheduler::iso_of_unix(t))),
            title: s.title,
            folder: s.folder,
            project_id: s.project_id,
            turn_cost_approximate: Some(turn_cost.is_some() && s.turn_cost_approx),
            turn_cost_usd_micros: turn_cost,
            can_stop_subagents: Some(false),
            effort: s.policy["effort"].as_str().map(str::to_owned),
            can_set_effort: Some(false),
            workspace: s.workspace,
            id: s.id,
            runner: s.runner,
            harness: s.harness,
            model: s.model,
            state,
            harness_session: s.harness_session,
            last_seq: s.last_seq,
            outcome: s.outcome,
            usage: Some(AgentUsage {
                input: s.usage.input,
                output: s.usage.output,
                cache_read: s.usage.cache_read,
                cache_write: s.usage.cache_write,
                cost_usd_micros: s.usage.cost_usd_micros,
            }),
            resumes: Some(s.resumes),
            secrets: Some(s.secrets.into_iter().map(|x| x.name).collect()),
            index: Some(s.n),
            created_by: s.created_by,
            created_at: ts(&s.created_at),
            updated_at: ts(&s.updated_at),
            ended_at: s.ended_at.as_deref().map(ts),
            agent: None,
            chain_id: None,
            chain: None,
            chain_pos: None,
            account: None,
            waiting: None,
            repicked: None,
            upstream_class: None,
            run: None,
            attempt: None,
            failover_of: None,
            failed_over_to: None,
            failover_class: None,
            skip_pools: None,
            place_reason: None,
            placed_on: None,
            owner_module: s.owner_module.clone(),
        }
    }
}

fn parse<T: DeserializeOwned>(body: &[u8]) -> Result<T, ApiError> {
    serde_json::from_slice(body)
        .map_err(|_| ApiError::bad_request("the body is not a valid request for this route"))
}

async fn one(app: &App, me: &Caller, id: &str) -> Result<Session, ApiError> {
    let found = match is_id(id, "as_") {
        true => store::get(&app.pool, id).await?,
        false => None,
    };
    let s = found.ok_or_else(|| ApiError::not_found("no such agent session"))?;
    // Another user's session is no such session, on every route (a read, a write, a stop).
    sched::of_user(app, me, &s).await?;
    Ok(s)
}

/// The folder a terminal for session `id` starts in (`createTerminal`'s `session`): the folder its
/// runner reported, never a path from the client. 403 `forbidden_scope` without the `agent` scope,
/// 404 for a session the caller cannot see, 409 `session_runner_mismatch` when it is on another
/// runner, `session_folder_gone` for an ended session whose worktree was moved away, and
/// `session_folder_unknown` before its runner has reported a folder.
pub(in crate::api::v1) async fn terminal_folder(
    app: &App,
    me: &Caller,
    runner: &str,
    id: &str,
) -> Result<String, ApiError> {
    if !me.device.scopes.iter().any(|s| s == "agent") {
        return Err(ApiError::new(
            StatusCode::FORBIDDEN,
            "forbidden_scope",
            "opening a terminal in a session's folder requires the agent scope",
        ));
    }
    let s = shown(app, me, id).await?.0;
    // A session holding secrets answers only to its creator or an admin: its folder is no exception.
    owns_secrets(&one(app, me, id).await?, me)?;
    if s.runner != runner {
        return Err(ApiError::new(
            StatusCode::CONFLICT,
            "session_runner_mismatch",
            "the session runs on another runner",
        ));
    }
    session_folder(s.workspace.is_some(), &s.state, s.folder.as_deref())
}

/// The folder session `s` works in, on its runner: what its runner reported, never a path from a
/// client. 409 `session_folder_gone` for an ended session whose worktree was moved away,
/// `session_folder_unknown` before its runner has reported one. Shared by terminals and the
/// session's files.
pub(in crate::api::v1) fn session_folder(
    has_workspace: bool,
    state: &str,
    folder: Option<&str>,
) -> Result<String, ApiError> {
    let conflict = |code: &'static str, why: &str| ApiError::new(StatusCode::CONFLICT, code, why);
    if has_workspace && matches!(state, "ended" | "lost") {
        return Err(conflict(
            "session_folder_gone",
            "the session's worktree was moved away when it ended",
        ));
    }
    folder.map(str::to_owned).ok_or_else(|| {
        conflict(
            "session_folder_unknown",
            "the session's runner has not reported its folder yet",
        )
    })
}

/// A session a module drives answers to that module's own routes (its audit, its approvals, its
/// run state): a client's write on it would bypass them, so it is refused.
fn not_a_modules(s: &Session) -> Result<(), ApiError> {
    match &s.owner_module {
        Some(m) => Err(ApiError::new(
            StatusCode::CONFLICT,
            "module_owned",
            format!("the session belongs to the {m} module: use its routes"),
        )),
        None => Ok(()),
    }
}

/// A session that holds leased secrets answers only to its creator or an `admin` device: any
/// other `agent` device could message it into printing the value (B-H1), read what it printed,
/// or resume it to lease the secrets again. The POST routes are step-up routes already.
fn owns_secrets(s: &Session, me: &Caller) -> Result<(), ApiError> {
    let admin = me.device.scopes.iter().any(|scope| scope == "admin");
    if s.secrets.is_empty() || s.created_by == me.device.id || admin {
        return Ok(());
    }
    Err(ApiError::new(
        StatusCode::FORBIDDEN,
        "forbidden_scope",
        "a session holding secrets answers only to its creator or an admin device",
    ))
}

#[utoipa::path(post, path = "/api/v1/agent-sessions", operation_id = "createAgentSession",
    tag = "agents",
    request_body = NewAgentSession,
    responses((status = 200, description = "Started on the runner (`running`), or `starting` \
        while the runner is away (audited as `agent.created`). 409 `runner_offline` or \
        `unsupported_command` (no agent driver), 503 `runner_busy` (its capacity or the \
        harness's slot is full), the secrets broker's refusals (`secrets_disabled`, \
        `limit_reached`, 400 when the runner is not in a secret's scope). With `chain` or \
        `agent` (admin only, else 403): the session starts with no account and the allocator \
        picks one from the chain (`waiting` while every account cools); 404 for no such chain, \
        400 for a harness, a model or an `acct.*` secret beside a chain. 409 `no_account` for a \
        plain create of claude, codex or agy that names no `acct.*` secret and no credential \
        variable of its own (it would answer \"Not logged in\"). A chain create \
        passes a plain create's checks for the harness of every entry, and the runner must be \
        online with room for at least one entry (else its refusal, 409 or 503), all before \
        any row; an entry the runner cannot serve is skipped at the pick", body = AgentSession)))]
pub async fn create(
    State(app): State<App>,
    Extension(me): Extension<Caller>,
    body: Bytes,
) -> ApiResult<AgentSession> {
    let mut b: NewAgentSession = parse(&body)?;
    let secrets: Vec<SessionSecret> = b
        .secrets
        .unwrap_or_default()
        .into_iter()
        .map(|s| SessionSecret {
            name: s.name,
            var: s.var,
        })
        .collect();
    // Project secrets reach runs only through the project run path (P4-04).
    for s in &secrets {
        let mut conn = app.pool.acquire().await?;
        if crate::store::project_secrets::is_member(&mut conn, &s.name).await? {
            return Err(ApiError::bad_request(
                "project secrets are used through the project's runs",
            ));
        }
    }
    let mut draws_account = b.chain.is_some() || b.agent.is_some();
    let mut placed = sched::place_new(
        &app,
        b.runner.as_deref(),
        &b.harness,
        b.policy.as_ref(),
        &secrets,
        draws_account,
    )
    .await?;
    // Naming no chain and no agent, with no account of its own: the default chain serves it.
    let admin = me.device.scopes.iter().any(|scope| scope == "admin");
    if !draws_account
        && let Some(id) = sched::default_chain(
            &app,
            &me.device.id,
            admin,
            &placed.device,
            &b.harness,
            &secrets,
        )
        .await?
    {
        (b.chain, b.harness, b.model, draws_account) = (Some(id), String::new(), None, true);
        placed = sched::place_new(
            &app,
            b.runner.as_deref(),
            &b.harness,
            b.policy.as_ref(),
            &secrets,
            draws_account,
        )
        .await?;
    }
    let runner = placed.device.clone();
    let mut policy = b.policy.unwrap_or_else(|| {
        serde_json::to_value(ainkrad_proto::runner::Policy::default()).expect("a policy serializes")
    });
    if b.plan == Some(true)
        && let Some(m) = policy.as_object_mut()
    {
        m.insert("plan".into(), true.into());
    }
    if let Some(level) = b.effort.as_deref() {
        effort_ok(&app, &runner, &b.harness, level)?;
        if let Some(m) = policy.as_object_mut() {
            m.insert("effort".into(), level.into());
        }
    }
    if policy["plan"] == true {
        if b.harness != PLAN_HARNESS {
            return Err(no_plan());
        }
        if !agents::offers(&app, &runner, ainkrad_proto::v2::OP_AGENT_MODE) {
            return Err(ApiError::new(
                StatusCode::CONFLICT,
                "unsupported_command",
                "the runner is too old for plan mode",
            ));
        }
    }
    // An account session (an `acct.*` secret, or a chain/agent the allocator draws one from) runs
    // sandboxed: the Core adds the floor instead of refusing a client that left it out.
    let policy =
        agents::with_account_floor(policy, draws_account || agents::holds_account(&secrets));
    // A project's session: the Core builds the workspace; a client may not name a mirror itself.
    // Its launch fetches the project's repos with the project's connection (the owner's token),
    // which `POST /projects/{id}/repos/{repo}/fetch` does under `admin`: so this needs `admin`
    // too, and the Brain's room claim (`brainClaimRoom`, `admin`) is then the caller's own right.
    // This route is DESTRUCTIVE, so the gate has already required a step-up for either.
    let built = match b.project_id {
        Some(_) if !admin => {
            return Err(ApiError::new(
                StatusCode::FORBIDDEN,
                "forbidden_scope",
                "a session of a project needs an admin device",
            ));
        }
        Some(_) if b.workspace.is_some() => {
            return Err(ApiError::bad_request(
                "project_id and workspace exclude each other",
            ));
        }
        Some(id) => project::workspace_for(&app, id, b.branch_name.as_deref()).await?,
        None => {
            project::no_mirror(b.workspace.as_ref())?;
            None
        }
    };
    let new = store::NewSession {
        runner: &runner,
        harness: &b.harness,
        model: b.model.as_deref(),
        // No first message (absent or empty): the session starts waiting for one.
        prompt: b.prompt.as_deref().filter(|p| !p.is_empty()),
        workspace: built.as_ref().or(b.workspace.as_ref()),
        policy: &policy,
        secrets: &secrets,
        created_by: &me.device.id,
    };
    let access = access::checked(&app, admin, b.connection_access.as_deref())?;
    let s = if b.chain.is_some() || b.agent.is_some() {
        create_named(&app, &me, &new, admin, b.chain, b.agent.as_deref()).await?
    } else {
        agents::validate_new(&new, admin).map_err(|e| match e {
            agents::Invalid::Bad(why) => ApiError::bad_request(why),
            agents::Invalid::Workspace(why) => ApiError::bad_request(why),
            agents::Invalid::Forbidden(why) => {
                ApiError::new(StatusCode::FORBIDDEN, "forbidden_scope", why)
            }
        })?;
        agents::admit_holding(&app, &runner, &b.harness, &policy, &secrets).await?;
        if let Some(e) = sched::no_account(&new, sched::own_login(&app, &runner, &b.harness)) {
            return Err(e);
        }
        store::create(&app.pool, &new, BY, &app.clock.now()).await?
    };
    let s = match b.project_id {
        Some(id) => {
            project::attach(&app, &me, &s, id).await?;
            Session {
                project_id: Some(id),
                ..s
            }
        }
        None => s,
    };
    store::set_place_reason(&app.pool, &s.id, &placed.reason.as_str()).await?;
    // A live conversation, where the runner offers it; titled by its first message.
    let live = b.live.unwrap_or(true) && agents::offers_live(&app, &s.runner);
    let title = s.prompt.as_deref().and_then(store::title_of);
    store::configure(&app.pool, &s.id, live, title.as_deref()).await?;
    let s = Session {
        conversation: live,
        title,
        ..s
    };
    access::apply(&app, &s.id, &access).await?;
    agents::authorize_create(&app, &me, &s.id);
    agents::start(&app, &s).await?;
    shown(&app, &me, &s.id).await
}

#[utoipa::path(get, path = "/api/v1/agent-sessions", operation_id = "listAgentSessions",
    tag = "agents", params(Before),
    responses((status = 200, description = "Sessions, newest first (at most `limit`, 50 by \
        default, 200 at most); with `project`, only that project's (API 110)",
        body = Vec<AgentSession>)))]
pub async fn list(
    State(app): State<App>,
    Extension(me): Extension<Caller>,
    Query(q): Query<Before>,
) -> ApiResult<Vec<AgentSession>> {
    let limit = q.limit.unwrap_or(50).clamp(1, 200);
    let all = page(&app, q.before, limit, q.run.as_deref(), q.project).await?;
    Ok(Json(listed(&app, &me, all).await?))
}

#[utoipa::path(get, path = "/api/v1/agent-sessions/{id}", operation_id = "getAgentSession",
    tag = "agents",
    params(("id" = String, Path, description = "The session's id, `as_…`")),
    responses((status = 200, description = "One session", body = AgentSession)))]
pub async fn get(
    State(app): State<App>,
    Extension(me): Extension<Caller>,
    Path(id): Path<String>,
) -> ApiResult<AgentSession> {
    shown(&app, &me, &id).await
}

#[utoipa::path(get, path = "/api/v1/agent-sessions/{id}/transcript",
    operation_id = "getAgentTranscript", tag = "agents",
    params(("id" = String, Path, description = "The session's id, `as_…`"), super::Paging),
    responses((status = 200, description = "Entries with `seq` above `after`, oldest first, at \
        most `limit` (500 by default, 1000 at most); the `agent.transcript` events say when \
        there are more", body = AgentTranscript)))]
pub async fn transcript(
    State(app): State<App>,
    Extension(me): Extension<Caller>,
    Path(id): Path<String>,
    Query(p): Query<super::Paging>,
) -> ApiResult<AgentTranscript> {
    let s = one(&app, &me, &id).await?;
    owns_secrets(&s, &me)?;
    // What a module's agent saw and did is the module's `admin` read, not an `agent` device's.
    if s.owner_module.is_some() && !me.device.scopes.iter().any(|scope| scope == "admin") {
        return Err(ApiError::new(
            StatusCode::FORBIDDEN,
            "forbidden_scope",
            "a module's session transcript requires the admin scope",
        ));
    }
    let limit = p.limit.unwrap_or(500).clamp(1, 1000);
    let entries = store::transcript(&app.pool, &s.id, p.after.unwrap_or(0), limit).await?;
    Ok(Json(AgentTranscript {
        state: s.api_state().to_owned(),
        session: s.id,
        last_seq: s.last_seq,
        entries: entries
            .into_iter()
            .map(|e| AgentTranscriptEntry {
                seq: e.seq,
                at_ms: e.at,
                body: e.body,
            })
            .collect(),
    }))
}

fn live_or_over(s: &Session) -> Result<(), ApiError> {
    match s.live() {
        true => Ok(()),
        false => Err(ApiError::new(
            StatusCode::CONFLICT,
            "session_over",
            "the session is over",
        )),
    }
}

/// Sends `command` about `s` to its runner (answer within the service's wait).
async fn tell(app: &App, s: &Session, command: Command, caller: &Caller) -> Result<(), ApiError> {
    not_a_modules(s)?;
    owns_secrets(s, caller)?;
    send(app, s, command, caller).await
}

async fn send(app: &App, s: &Session, command: Command, caller: &Caller) -> Result<(), ApiError> {
    live_or_over(s)?;
    let ev = agents::ask(
        app,
        &s.runner,
        command,
        app.agents.config.answer,
        Some(app.hub.agent_elevation(caller)),
    )
    .await
    .map_err(|e| super::runners::failed(&e))?;
    store::apply(&app.pool, &s.id, &ev, &app.clock.now()).await?;
    Ok(())
}

#[utoipa::path(post, path = "/api/v1/agent-sessions/{id}/messages",
    operation_id = "sendAgentMessage", tag = "agents",
    params(("id" = String, Path, description = "The session's id, `as_…`")),
    request_body = AgentMessage,
    responses((status = 200, description = "Given to the harness as its next turn (audited as \
        `agent.messaged`, its length only). A live session takes it in its running process: \
        `waiting` becomes `running`, and a message sent while an answer runs is queued behind \
        it. A live session whose process is gone (a runner restart, a lost runner, an idle end) \
        is started again with the harness's own resume in the same folder and gets it there, so \
        the conversation goes on. A first message gives an untitled session its `title`. \
        `attachments` (from `addAgentAttachment`) are written into the session's folder on its \
        runner first, and the message the harness gets ends with their paths, one a line \
        (`@<path>` for Claude Code); a message with attachments may have no text. 400 \
        `unknown_attachment` (not this session's, or swept). 409 `session_over`, \
        `session_starting` (not on its runner yet), `unsupported_command` (a runner too old for \
        attachments), 502 `runner_failed` when it is not running", body = AgentSession)))]
pub async fn message(
    State(app): State<App>,
    Extension(me): Extension<Caller>,
    Path(id): Path<String>,
    body: Bytes,
) -> ApiResult<AgentSession> {
    let s = one(&app, &me, &id).await?;
    let b: AgentMessage = parse(&body)?;
    let ids = attach::named(&app, &s.id, b.attachments).await?;
    if (b.text.is_empty() && ids.is_empty()) || b.text.len() > MAX_MESSAGE {
        return Err(ApiError::bad_request("a message is 1 byte to 16 KiB"));
    }
    let bytes = b.text.len();
    let text = b.text;
    store::title_from_first_message(&app.pool, &s.id, &text).await?;
    if s.conversation && s.state != "running" {
        restart_with(&app, &s, &me, &text, &ids).await?;
    } else {
        not_a_modules(&s)?;
        owns_secrets(&s, &me)?;
        live_or_over(&s)?;
        let proof = Some(app.hub.agent_elevation(&me));
        let ev = agents::attach::send_with(&app, &s, text, &ids, proof).await?;
        store::apply(&app.pool, &s.id, &ev, &app.clock.now()).await?;
    }
    let details = json!({"bytes": bytes, "attachments": ids.len()});
    store::action(
        &app.pool,
        &s,
        BY,
        "agent.messaged",
        Some("agent.message"),
        details,
        &me.device.id,
    )
    .await?;
    shown(&app, &me, &id).await
}

/// A message for a live session that is not on its runner: kept as `pending` and delivered by its
/// supervisor once the harness runs again (resumed by its own session id, in the session's folder).
async fn restart_with(
    app: &App,
    s: &Session,
    me: &Caller,
    text: &str,
    attachments: &[String],
) -> Result<(), ApiError> {
    not_a_modules(s)?;
    owns_secrets(s, me)?;
    let conflict =
        |code: &'static str, why: &'static str| Err(ApiError::new(StatusCode::CONFLICT, code, why));
    if s.state == "starting" {
        return conflict("session_starting", "the session is not on its runner yet");
    }
    let over = matches!(s.state.as_str(), "ended" | "lost");
    if over && agents::supervised(app).contains(&s.id) {
        return conflict("session_busy", "the session is still finishing: try again");
    }
    match store::wake_with(&app.pool, &s.id, Some(text), attachments, &app.clock.now()).await? {
        store::Woken::Reopened => {
            agents::authorize_message(app, me, &s.id);
            agents::supervise(app, &s.id);
            Ok(())
        }
        store::Woken::Busy => conflict(
            "account_full",
            "the session's account is full: send again when one of its sessions ends",
        ),
        store::Woken::Gone => conflict("session_over", "the session is over"),
    }
}

#[utoipa::path(post, path = "/api/v1/agent-sessions/{id}/interrupt",
    operation_id = "interruptAgentSession", tag = "agents",
    params(("id" = String, Path, description = "The session's id, `as_…`")),
    responses((status = 200, description = "Stops the running answer of a live session, like Esc \
        in the CLI (audited as `agent.interrupted`): a tool call waiting for approval is denied, \
        the session goes on and becomes `waiting` (a message queued behind the answer is taken \
        next). Nothing happens while it waits. 409 `not_live` for a session that is not a live \
        conversation, `session_over`; `cancel` ends the session", body = AgentSession)))]
pub async fn interrupt(
    State(app): State<App>,
    Extension(me): Extension<Caller>,
    Path(id): Path<String>,
) -> ApiResult<AgentSession> {
    let s = one(&app, &me, &id).await?;
    if !s.conversation {
        return Err(ApiError::new(
            StatusCode::CONFLICT,
            "not_live",
            "only a live session has an answer to stop: use cancel",
        ));
    }
    let stop = Command::AgentStop(AgentStop {
        session: s.id.clone(),
        kill: false,
        turn: true,
        discard: false,
    });
    tell(&app, &s, stop, &me).await?;
    let action = "agent.interrupted";
    store::action(&app.pool, &s, BY, action, None, json!({}), &me.device.id).await?;
    shown(&app, &me, &id).await
}

#[utoipa::path(post, path = "/api/v1/agent-sessions/{id}/subagents/{tool_use_id}/stop",
    operation_id = "stopAgentSubagent", tag = "agents",
    params(("id" = String, Path, description = "The session's id, `as_…`"),
        ("tool_use_id" = String, Path, description = "The `id` of the sub-agent's `tool_use` \
        entry (Claude Code's `Task` or `Agent`)")),
    responses((status = 200, description = "Stops that one sub-agent, not the answer (audited as \
        `agent.subagent_stopped`): its harness is told at once, and the tool call ends with its \
        `tool_result` while the answer goes on. `can_stop_subagents` says whether the session can. \
        404 `unknown_subagent` for an id that is not a sub-agent's call of this session with no \
        result yet. 409 `unsupported_command` for a harness that cannot stop one sub-agent (or a \
        runner too old to relay it), `session_over`, `module_owned`", body = AgentSession)))]
pub async fn stop_subagent(
    State(app): State<App>,
    Extension(me): Extension<Caller>,
    Path((id, tool_use_id)): Path<(String, String)>,
) -> ApiResult<AgentSession> {
    let s = one(&app, &me, &id).await?;
    if !SUBAGENT_STOP_HARNESSES.contains(&s.harness.as_str()) {
        return Err(ApiError::new(
            StatusCode::CONFLICT,
            "unsupported_command",
            format!("the {} harness cannot stop one sub-agent", s.harness),
        ));
    }
    if !request_ok(&tool_use_id)
        || s.state != "running"
        || !store::subagent_running(&app.pool, &s.id, &tool_use_id).await?
    {
        return Err(ApiError::new(
            StatusCode::NOT_FOUND,
            "unknown_subagent",
            "no sub-agent of this session runs with that id",
        ));
    }
    let stop = Command::AgentSubagentStop(AgentSubagentStop {
        session: s.id.clone(),
        tool_use_id: tool_use_id.clone(),
    });
    tell(&app, &s, stop, &me).await?;
    let details = json!({"tool_use_id": tool_use_id});
    let action = "agent.subagent_stopped";
    store::action(&app.pool, &s, BY, action, None, details, &me.device.id).await?;
    shown(&app, &me, &id).await
}

#[utoipa::path(patch, path = "/api/v1/agent-sessions/{id}",
    operation_id = "titleAgentSession", tag = "agents",
    params(("id" = String, Path, description = "The session's id, `as_…`")),
    request_body = AgentTitle,
    responses((status = 200, description = "Sets the session's short `title` (at most 60 \
        characters, trimmed; empty clears it; audited as `agent.renamed`)", body = AgentSession)))]
pub async fn title(
    State(app): State<App>,
    Extension(me): Extension<Caller>,
    Path(id): Path<String>,
    body: Bytes,
) -> ApiResult<AgentSession> {
    let s = one(&app, &me, &id).await?;
    let b: AgentTitle = parse(&body)?;
    if b.title.chars().count() > store::MAX_TITLE {
        return Err(ApiError::bad_request("a title is at most 60 characters"));
    }
    not_a_modules(&s)?;
    owns_secrets(&s, &me)?;
    store::set_title(&app.pool, &s.id, &b.title).await?;
    let details = json!({"chars": b.title.chars().count()});
    store::action(
        &app.pool,
        &s,
        BY,
        "agent.renamed",
        None,
        details,
        &me.device.id,
    )
    .await?;
    shown(&app, &me, &id).await
}

#[utoipa::path(post, path = "/api/v1/agent-sessions/{id}/mode",
    operation_id = "setAgentSessionMode", tag = "agents",
    params(("id" = String, Path, description = "The session's id, `as_…`")),
    request_body = AgentModeChange,
    responses((status = 200, description = "Sets the session's permission mode (`policy`), Plan \
        mode (`plan`), or both (audited as `agent.mode_changed` with the mode before and after). A \
        session on its runner (`running`, `waiting`) takes it at once: its next tool calls are \
        decided by it, Claude switches live, another harness at its next turn (resumed with the \
        new flags), and its transcript gets a `mode_changed` entry. A session off its runner \
        (`interrupted`, `lost`, `ended`) takes it at its next start. 400 for neither field or an \
        unknown `policy`, 403 `admin_required` for a switch into `full_access` (it allows every tool \
        call on the runner) from a device without `admin`, 400 `plan_unsupported` for `plan` on a harness other than claude, 409 \
        `mode_at_start` for a switch into `sandboxed` (it decides where a session runs), 409 \
        `session_starting`, `unsupported_command` (a runner too old to switch), `runner_offline`, \
        `module_owned`", body = AgentSession)))]
pub async fn mode(
    State(app): State<App>,
    Extension(me): Extension<Caller>,
    Path(id): Path<String>,
    body: Bytes,
) -> ApiResult<AgentSession> {
    let s = one(&app, &me, &id).await?;
    let b: AgentModeChange = parse(&body)?;
    not_a_modules(&s)?;
    owns_secrets(&s, &me)?;
    let was = s.policy["mode"].as_str().unwrap_or("ask").to_owned();
    let was_plan = s.policy["plan"] == true;
    let mode = match b.policy.as_deref() {
        None if b.plan.is_none() && b.effort.is_none() => {
            return Err(ApiError::bad_request("send policy, plan, effort or more"));
        }
        None => was.clone(),
        Some(m) => m
            .parse::<PermissionMode>()
            .map_err(|_| {
                ApiError::bad_request("policy is ask, accept_edits, sandboxed or full_access")
            })?
            .as_str()
            .to_owned(),
    };
    let plan = b.plan.unwrap_or(was_plan);
    if plan && s.harness != PLAN_HARNESS {
        return Err(no_plan());
    }
    if mode == PermissionMode::Sandboxed.as_str() && was != mode {
        return Err(ApiError::new(
            StatusCode::CONFLICT,
            "mode_at_start",
            "sandboxed is chosen at start: it decides where the session runs",
        ));
    }
    // Full access lets the harness run anything on its runner: an approval bypass, so admin only.
    if mode == PermissionMode::FullAccess.as_str()
        && was != mode
        && !me.device.scopes.iter().any(|scope| scope == "admin")
    {
        return Err(ApiError::new(
            StatusCode::FORBIDDEN,
            "admin_required",
            "full access needs an admin device",
        ));
    }
    if let Some(level) = b.effort.as_deref() {
        effort_ok(&app, &s.runner, &s.harness, level)?;
    }
    let mut policy = match &s.policy {
        Value::Object(m) => m.clone(),
        _ => serde_json::Map::new(),
    };
    if let Some(level) = b.effort.as_deref() {
        policy.insert("effort".into(), level.into());
    }
    policy.insert("mode".into(), mode.clone().into());
    // Absent when off: an older runner refuses a policy field it does not know.
    match plan {
        true => policy.insert("plan".into(), true.into()),
        false => policy.remove("plan"),
    };
    let policy = Value::Object(policy);
    let typed = serde_json::from_value(policy.clone())
        .map_err(|_| ApiError::bad_request("the session's policy does not have its shape"))?;
    match s.state.as_str() {
        "starting" => {
            return Err(ApiError::new(
                StatusCode::CONFLICT,
                "session_starting",
                "the session is not on its runner yet",
            ));
        }
        // On its runner: told first, kept only once it took it.
        "running" => {
            let cmd = Command::AgentMode(AgentMode {
                session: s.id.clone(),
                policy: typed,
            });
            tell(&app, &s, cmd, &me).await?;
        }
        // Off its runner: every later start carries the stored policy.
        _ => {}
    }
    store::set_policy(&app.pool, &s.id, &policy).await?;
    let details = json!({"from": {"policy": was, "plan": was_plan, "effort": s.policy["effort"]},
                         "to": {"policy": mode, "plan": plan, "effort": policy["effort"]}});
    let action = "agent.mode_changed";
    store::action(&app.pool, &s, BY, action, None, details, &me.device.id).await?;
    shown(&app, &me, &id).await
}

/// A tool request id as harnesses make them.
fn request_ok(r: &str) -> bool {
    (1..=128).contains(&r.len())
        && r.bytes()
            .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'_' | b'-' | b'.' | b':'))
}

#[utoipa::path(get, path = "/api/v1/agent-sessions/{id}/approvals",
    operation_id = "listAgentApprovals", tag = "agents",
    params(("id" = String, Path, description = "The session's id, `as_…`")),
    responses((status = 200, description = "The Code Mode writes of this session the Core holds \
        for a person's approval now (request ids `cm_…`, decided with `decideAgentApproval`). A \
        harness's own tool approvals are `approval_request` entries of the transcript instead. \
        Newest last", body = AgentApprovals)))]
pub async fn approvals(
    State(app): State<App>,
    Extension(me): Extension<Caller>,
    Path(id): Path<String>,
) -> ApiResult<AgentApprovals> {
    let s = one(&app, &me, &id).await?;
    owns_secrets(&s, &me)?;
    let held = crate::ops_catalog::pending(&app, &s.id).await?;
    let at = |secs: i64| ts(&crate::scheduler::iso_of_unix(secs));
    Ok(Json(AgentApprovals {
        approvals: held
            .into_iter()
            .map(|p| AgentApproval {
                input: json!({"summary": p.summary, "args": p.args, "reason": p.reason}),
                id: p.id,
                tool: p.tool,
                summary: p.summary,
                args: p.args,
                risk: "risky".to_owned(),
                reason: p.reason,
                requested_at: at(p.created_at),
                expires_at: at(p.expires_at),
            })
            .collect(),
    }))
}

#[utoipa::path(post, path = "/api/v1/agent-sessions/{id}/approvals/{request}",
    operation_id = "decideAgentApproval", tag = "agents",
    params(("id" = String, Path, description = "The session's id, `as_…`"),
        ("request" = String, Path, description = "The `id` of its `approval_request` entry")),
    request_body = AgentDecision,
    responses((status = 200, description = "The waiting tool call is allowed or denied, from any \
        device with `approve` (audited as `agent.decided`). 502 `runner_failed` when no such \
        request waits. A request id starting `cm_` is a Code Mode write the Core holds for \
        approval (see `listAgentApprovals`): 404 `not_found` when unknown, 409 `approval_closed` \
        when it was decided, timed out or ended", body = AgentSession)))]
pub async fn decide(
    State(app): State<App>,
    Extension(me): Extension<Caller>,
    Path((id, request)): Path<(String, String)>,
    body: Bytes,
) -> ApiResult<AgentSession> {
    let s = one(&app, &me, &id).await?;
    if !request_ok(&request) {
        return Err(ApiError::not_found("no such tool request"));
    }
    let b: AgentDecision = parse(&body)?;
    if request.starts_with(crate::ops_catalog::APPROVAL_PREFIX) {
        // A Code Mode call the Core itself holds (not a harness's tool call): resolved here, the
        // runner has nothing to answer. The gate already asked for `approve` and a live step-up.
        not_a_modules(&s)?;
        owns_secrets(&s, &me)?;
        let found =
            crate::ops_catalog::decide_approval(&app, &s.id, &request, b.approved, &me.device.id)
                .await?;
        match found {
            crate::ops_catalog::Decided::Done => {}
            crate::ops_catalog::Decided::Unknown => {
                return Err(ApiError::not_found("no such tool request"));
            }
            crate::ops_catalog::Decided::Closed => {
                return Err(ApiError::new(
                    StatusCode::CONFLICT,
                    "approval_closed",
                    "that approval was decided, expired or ended already",
                ));
            }
        }
        let details = json!({"request": request, "approved": b.approved});
        let kind = Some("agent.approval_decided");
        store::action(
            &app.pool,
            &s,
            BY,
            "agent.decided",
            kind,
            details,
            &me.device.id,
        )
        .await?;
        return shown(&app, &me, &id).await;
    }
    // "Always for this project": the rule is checked before anything is decided, stored after.
    let always = match b.approved && b.always == Some(true) {
        true => Some(rules::derived(&app, &s, &request).await?),
        false => None,
    };
    let cmd = Command::AgentDecide(AgentDecide {
        session: s.id.clone(),
        request: request.clone(),
        approved: b.approved,
        reply: b.reply,
    });
    tell(&app, &s, cmd, &me).await?;
    let mut details = json!({"request": request, "approved": b.approved});
    if let Some((project, tool, pattern)) = always {
        let now = app.clock.now();
        let by = &me.device.id;
        let rule = crate::store::approval_rules::add(&app.pool, project, &tool, &pattern, by, &now)
            .await?;
        details["always_rule"] = json!(rule.id);
    }
    let kind = Some("agent.approval_decided");
    store::action(
        &app.pool,
        &s,
        BY,
        "agent.decided",
        kind,
        details,
        &me.device.id,
    )
    .await?;
    shown(&app, &me, &id).await
}

/// `?discard=true` on a stop: end it even with unsaved work, which is deleted with its copies.
#[derive(Debug, Default, serde::Deserialize, utoipa::IntoParams)]
#[into_params(parameter_in = Query)]
pub struct StopQuery {
    /// Discard the session's unsaved work (changed or new files, commits no remote has). Without
    /// it, a session that holds any is not stopped: 409 `unsaved_work`.
    pub discard: Option<bool>,
}

async fn stop(
    app: App,
    me: Caller,
    id: String,
    kill: bool,
    discard: bool,
) -> ApiResult<AgentSession> {
    let mut s = one(&app, &me, &id).await?;
    let command = |s: &Session| {
        Command::AgentStop(AgentStop {
            session: s.id.clone(),
            kill,
            turn: false,
            discard,
        })
    };
    if s.owner_module.is_some() && kill {
        // Break-glass: a runaway harness of a module whose own routes cannot stop it (the module
        // is gone, its run row lost). Kill only, and only an admin.
        if !me.device.scopes.iter().any(|scope| scope == "admin") {
            return Err(ApiError::new(
                StatusCode::FORBIDDEN,
                "forbidden_scope",
                "killing a module's session requires the admin scope",
            ));
        }
        send(&app, &s, command(&s), &me).await?;
    } else {
        not_a_modules(&s)?;
        owns_secrets(&s, &me)?;
        // 2026-12-03: a session never ends holding work only its copy has, unless the person
        // discards it. One whose repos cannot be read is stopped (its runner keeps the copies).
        if !discard
            && s.live()
            && let Some(repos) = agents::ending::unsaved(&app, &s).await
            && !repos.is_empty()
        {
            return Err(ApiError::new(
                StatusCode::CONFLICT,
                "unsaved_work",
                format!(
                    "the session has unsaved work in {}: continue it, or stop with discard",
                    repos.join(", ")
                ),
            ));
        }
        // A person's stop ends the run, and the one to stop is its newest attempt (a failover may have
        // replaced the one the person knows): found without writing, checked, and only then is the
        // whole run settled so no attempt of it moves on.
        let newest = crate::store::failover::newest(&app.pool, &s.id).await?;
        if newest != s.id {
            s = one(&app, &me, &newest).await?;
            owns_secrets(&s, &me)?;
        }
        // Settled before the stop so no move slips in; opened again if the stop never reaches the
        // runner (it is offline): the run is then no more cancelled than it was.
        let cancelled = crate::store::failover::cancel_run(&app.pool, &s.id).await?;
        let moved = cancelled.newest != s.id;
        if moved {
            s = one(&app, &me, &cancelled.newest).await?;
        }
        let stopped = async {
            if moved {
                owns_secrets(&s, &me)?;
            }
            // An attempt that is over has nothing to stop: the cancel stands (the run is settled).
            if !s.live() {
                return Ok::<(), ApiError>(());
            }
            // A chain session that never reached its runner (waiting for an account, or picked and not
            // started) is ended here: the runner has nothing to stop.
            if !crate::store::alloc::end_unstarted(&app.pool, &s.id, &app.clock.now()).await? {
                send(&app, &s, command(&s), &me).await?;
            }
            Ok(())
        }
        .await;
        if let Err(e) = stopped {
            // Opened again only when a stop to a harness that is still live did not get through; one
            // that ended meanwhile is as cancelled as it was.
            let live = one(&app, &me, &s.id).await.map_or(true, |x| x.live());
            if live {
                let over =
                    crate::store::failover::restore_run(&app.pool, &cancelled.settled).await?;
                agents::drive_failover(&app, &over);
                return Err(e);
            }
        }
    }
    let action = if kill {
        "agent.killed"
    } else {
        "agent.cancelled"
    };
    store::action(&app.pool, &s, BY, action, None, json!({}), &me.device.id).await?;
    shown(&app, &me, &id).await
}

#[utoipa::path(post, path = "/api/v1/agent-sessions/{id}/cancel",
    operation_id = "cancelAgentSession", tag = "agents",
    params(("id" = String, Path, description = "The session's id, `as_…`"), StopQuery),
    responses((status = 200, description = "Its tool call in flight finishes, then it ends \
        (killed after the runner's grace; audited as `agent.cancelled`). A clean end deletes its \
        copies on the runner. 409 `unsaved_work` when its repos hold changed or new files or \
        commits no remote has, unless `discard`", body = AgentSession)))]
pub async fn cancel(
    State(app): State<App>,
    Extension(me): Extension<Caller>,
    Path(id): Path<String>,
    Query(q): Query<StopQuery>,
) -> ApiResult<AgentSession> {
    stop(app, me, id, false, q.discard.unwrap_or(false)).await
}

#[utoipa::path(post, path = "/api/v1/agent-sessions/{id}/kill",
    operation_id = "killAgentSession", tag = "agents",
    params(("id" = String, Path, description = "The session's id, `as_…`"), StopQuery),
    responses((status = 200, description = "Its harness is killed now and its delivered secrets \
        removed (audited as `agent.killed`). A module's session: `admin` only, the break-glass \
        stop when the module's own routes cannot. 409 `unsaved_work` as for a cancel",
        body = AgentSession)))]
pub async fn kill(
    State(app): State<App>,
    Extension(me): Extension<Caller>,
    Path(id): Path<String>,
    Query(q): Query<StopQuery>,
) -> ApiResult<AgentSession> {
    stop(app, me, id, true, q.discard.unwrap_or(false)).await
}

#[utoipa::path(post, path = "/api/v1/agent-sessions/{id}/resume",
    operation_id = "resumeAgentSession", tag = "agents",
    params(("id" = String, Path, description = "The session's id, `as_…`")),
    responses((status = 200, description = "A `lost` or `interrupted` session, or one that ended at its token cap or \
        failed, is started again \
        on its runner, continuing the harness's own session, with fresh leases (audited as \
        `agent.resumed`). 409 `not_resumable` otherwise", body = AgentSession)))]
pub async fn resume(
    State(app): State<App>,
    Extension(me): Extension<Caller>,
    Path(id): Path<String>,
) -> ApiResult<AgentSession> {
    let s = one(&app, &me, &id).await?;
    not_a_modules(&s)?;
    owns_secrets(&s, &me)?;
    if !store::reopen(&app.pool, &s.id, &app.clock.now()).await? {
        let full = crate::store::alloc::account_full(&app.pool, &s.id).await?;
        return Err(ApiError::new(
            StatusCode::CONFLICT,
            "not_resumable",
            if full {
                "the session's account is full: resume again when one of its sessions ends"
            } else {
                "only a lost or interrupted session is resumed"
            },
        ));
    }
    // The proof of this request carries the restart, as a create's does: an ended session's was
    // dropped with it, and Try Again failed with "agent elevation missing" (2026-12-03).
    crate::agents::authorize_create(&app, &me, &s.id);
    store::action(
        &app.pool,
        &s,
        BY,
        "agent.resumed",
        None,
        json!({}),
        &me.device.id,
    )
    .await?;
    agents::supervise(&app, &s.id);
    shown(&app, &me, &id).await
}

#[utoipa::path(post, path = "/api/v1/agent-sessions/{id}/wake",
    operation_id = "wakeAgentSession", tag = "agents",
    params(("id" = String, Path, description = "The session's id, `as_…`")),
    request_body = AgentWakeRequest,
    responses((status = 200, description = "Queued on the scheduler (audited as \
        `agent.wake_queued`): once the session is idle it is resumed on its runner, continuing \
        the harness's own session with `text` as its next turn (`agent.woken`). A session that \
        is still running is retried for a while, then the wake is dropped (a wake queued for an \
        attempt a failover replaced goes to its run's newest). 409 `failed_over` (the session was \
        replaced: the message names the attempt to wake), 409 `not_wakeable` (failed, cancelled, \
        a module's), 409 `limit_reached` (too many wakes waiting), 503 \
        `scheduler_unavailable`", body = AgentWake)))]
pub async fn wake(
    State(app): State<App>,
    Extension(me): Extension<Caller>,
    Path(id): Path<String>,
    body: Bytes,
) -> ApiResult<AgentWake> {
    let s = one(&app, &me, &id).await?;
    let b: AgentWakeRequest = parse(&body)?;
    let key = match b.key {
        Some(k) if request_ok(&k) => k,
        Some(_) => {
            return Err(ApiError::bad_request(
                "a wake key is 1 to 128 of A-Za-z0-9_.:-",
            ));
        }
        None => crate::auth::crypto::random_id("w_"),
    };
    let long = |t: &String| t.is_empty() || t.len() > crate::agents::wake::MAX_TEXT;
    if b.text.as_ref().is_some_and(long) {
        return Err(ApiError::bad_request("a wake text is 1 byte to 16 KiB"));
    }
    not_a_modules(&s)?;
    owns_secrets(&s, &me)?;
    // A wake queued earlier follows its run to the newest attempt; a new one names it instead.
    let newest = crate::store::failover::newest(&app.pool, &s.id).await?;
    if newest != s.id {
        return Err(ApiError::new(
            StatusCode::CONFLICT,
            "failed_over",
            format!("a failover replaced this session: wake {newest}"),
        ));
    }
    if !s.wakeable() {
        return Err(ApiError::new(
            StatusCode::CONFLICT,
            "not_wakeable",
            "only a session that is not over, was lost, or finished a turn can be woken",
        ));
    }
    let payload = json!({"session": s.id, "by": me.device.id, "text": b.text});
    let name = crate::agents::wake::JOB;
    let cap = crate::agents::wake::CAP;
    let queued = crate::jobs::wake_platform(&app.pool, &app.clock.now(), name, &key, &payload, cap)
        .await
        .map_err(|e| match e {
            sqlx::Error::InvalidArgument(_) => ApiError::new(
                StatusCode::SERVICE_UNAVAILABLE,
                "scheduler_unavailable",
                "the scheduler does not run the wake queue",
            ),
            e => e.into(),
        })?;
    if queued == crate::jobs::Queued::Full {
        return Err(ApiError::new(
            StatusCode::CONFLICT,
            "limit_reached",
            "too many wakes are waiting",
        ));
    }
    let details =
        json!({"queued": queued == crate::jobs::Queued::New, "bytes": b.text.map(|t| t.len())});
    let action = "agent.wake_queued";
    store::action(&app.pool, &s, BY, action, None, details, &me.device.id).await?;
    Ok(Json(AgentWake {
        session: s.id,
        key,
        queued: queued == crate::jobs::Queued::New,
    }))
}
