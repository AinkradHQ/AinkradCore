//! The client API (E10): everything under `/api/v1`, for the Ainkrad app. Every request
//! passes the gate (`gate`, handshake spec §5.3) before routing: the shared checks, the
//! signed-request headers, the address lockouts, the clock, the device and its signature, the
//! replay cache, the session, and the device's request bucket.
//!
//! Single admin (#18): whichever device calls, it acts as the admin user, and every write is
//! audited as that user through the same store calls the CLI uses.
//!
//! The contract (E10.1) is `api/openapi.json` at the repo root, generated from the
//! `#[utoipa::path]` annotations here by `spec` (`make contract`); `make test` fails when it
//! is stale. Its versioning rule is in `types`.

use ainkrad_core::audit::AuditActor;
use ainkrad_core::ids::UserId;
use ainkrad_core::settings::{Key, Scope};
use axum::Router;
use axum::extract::DefaultBodyLimit;
use axum::http::{HeaderValue, StatusCode, header};
use axum::middleware;
use axum::response::{IntoResponse, Response};
use axum::routing::{any, delete, get, post, put};
use serde::Deserialize;
use utoipa::IntoParams;

use super::App;
use super::limit::Limiter;

mod agents;
#[cfg(feature = "test-support")]
pub use agents::create as create_agent_for_tests;
mod accounts;
mod activity;
mod ai_order;
mod audit;
mod budgets;
mod chains;
mod claude_profile;
mod connections;
mod corehealth;
mod coreprefs;
mod costs;
mod deprecation;
mod devices;
pub mod events;
pub mod gate;
pub mod handshake;
mod hardware;
mod jobs;
mod lockouts;
mod me;
mod mirrors;
pub mod pair;
mod pairing;
pub mod passkey;
pub(crate) mod projects;
mod projects_github;
mod runner_control;
mod runners;
pub mod scopes;
mod secret_export;
mod secret_groups;
mod secrets;
pub mod session;
mod settings;
pub mod spec;
mod stepup;
/// The 403 a route that needs a step-up answers a session without one (a module's own check).
pub use stepup::required as step_up_required;
mod system;
mod system_backup;
mod terminals;
pub mod ticket;
mod trace;
pub use runner_control::ToolOps;
pub use terminals::{
    Ended, MAX_SMALL_FILE, MAX_UPLOAD, OutputTap, Rooms, SftpJob, Terminal, TerminalSize,
    check_ssh_open, open_ssh, reconcile as reconcile_terminals, sftp_job, sweep as sweep_terminals,
    sweep_loop as terminal_sweep_loop, type_into,
};
pub use trace::{ApiError, ApiResult, REFUSAL, error_id};
pub mod types;
pub mod websession;

/// The one admin user every device acts as (#18).
pub const ADMIN: UserId = UserId(1);
pub const BY: AuditActor = AuditActor::User(ADMIN);

/// Query parameter names any `/api/v1` route may take; nothing else is let through.
pub const QUERY: &[&str] = &[
    "lines",
    "after",
    "limit",
    "before",
    "kind",
    "target",
    "actor",
    "session",
    "account",
    "subject",
    "company",
    "run",
    "lines",
    "origin",
    "nobody_watching",
    "archived",
    "force",
    // GET /projects/github/repos (P2-01)
    "connection",
    "project",
    "q",
    "page",
    "per_page",
    "service",
    // GET /costs/series
    "days",
    // GET /jobs (E15)
    "state",
    // GET /agent-sessions/{id}/files, /ops/history, /audit/stats, /projects/{id}/run-configs/{c}/env-diff: missing
    // here, so every call was refused (2026-12-01); `every_query_parameter_of_the_contract_is_allowed` keeps it so.
    "dir",
    "hours",
    "tz_offset_mins",
    "a",
    "b",
];

/// A page of a list: the cursor to continue after (its meaning is per route) and how many.
#[derive(Debug, Default, Deserialize, IntoParams)]
#[into_params(parameter_in = Query)]
pub struct Paging {
    pub after: Option<i64>,
    pub limit: Option<u32>,
}

/// The device a request authenticated as, and its session, for the handlers.
#[derive(Debug, Clone)]
pub struct Caller {
    pub device: crate::store::gov::Device,
    pub session: String,
}

/// The address a request came from, past any trusted proxy (`limit::client_ip`), or `local`
/// on the Unix socket.
#[derive(Debug, Clone)]
pub struct Client(pub String);

/// The client API's rate limits.
pub struct Limits {
    /// Requests, by device (§5.3 step 10). Authentication failures are counted in the store
    /// (`store::gov::limits`).
    pub requests: Limiter,
}

impl Limits {
    /// A bucket of `burst` refilled at `per_min`.
    fn of([burst, per_min]: [i64; 2]) -> Self {
        Self {
            requests: Limiter::new(burst as u32, per_min as f64 / 60.0),
        }
    }

    const KEYS: [Key; 2] = [Key::ApiRequestBurst, Key::ApiRequestsPerMin];

    /// The limits from the `api.*` settings (E15.17), read once at start.
    pub async fn from_settings(pool: &sqlx::SqlitePool) -> Result<Self, sqlx::Error> {
        let mut v = [0; 2];
        for (v, key) in v.iter_mut().zip(Self::KEYS) {
            *v = crate::store::settings::value(pool, key, Scope::Server).await?;
        }
        Ok(Self::of(v))
    }
}

impl Default for Limits {
    /// The settings' defaults: 120 requests at once, then 20 a second.
    fn default() -> Self {
        Self::of(Self::KEYS.map(Key::default))
    }
}

pub(crate) fn too_many(wait: std::time::Duration) -> Response {
    let mut response = ApiError::new(
        StatusCode::TOO_MANY_REQUESTS,
        "rate_limited",
        "too many requests; retry later",
    )
    .into_response();
    // Rounded up: a Retry-After shorter than the wait only earns another 429.
    let secs = (wait.as_secs_f64().ceil() as u64).max(1).to_string();
    if let Ok(v) = HeaderValue::from_str(&secs) {
        response.headers_mut().insert(header::RETRY_AFTER, v);
    }
    response
}

/// Whether every query parameter name is one of [`QUERY`].
fn query_ok(query: &str) -> bool {
    query
        .split('&')
        .filter(|pair| !pair.is_empty())
        .all(|pair| QUERY.contains(&pair.split('=').next().unwrap_or(pair)))
}

pub fn router(app: App) -> Router {
    Router::new()
        .route("/api/v1/devices", get(devices::list))
        .route(
            "/api/v1/devices/{id}",
            get(devices::get)
                .patch(devices::rename)
                .delete(devices::revoke),
        )
        .route("/api/v1/devices/{id}/scopes", put(devices::set_scopes))
        .route("/api/v1/pairings", post(pairing::create))
        .route("/api/v1/pairings/invites", post(pairing::create_invite))
        .route(
            "/api/v1/runners/{id}/bundled",
            post(pairing::attest_bundled),
        )
        .route("/api/v1/pairings/{id}", get(pairing::get))
        .route("/api/v1/pairings/{id}/approve", post(pairing::approve))
        .route("/api/v1/pairings/{id}/reject", post(pairing::reject))
        .route(
            "/api/v1/push-token",
            put(devices::set_push).delete(devices::clear_push),
        )
        .route(
            "/api/v1/push-token/kinds",
            get(devices::get_push_kinds).put(devices::set_push_kinds),
        )
        .route("/api/v1/events", get(events::replay))
        .route("/api/v1/events/ws", get(events::ws))
        .route("/api/v1/events/latest", get(events::latest))
        .route("/api/v1/ws-ticket", post(ticket::issue))
        .route("/api/v1/audit", get(audit::list))
        .route("/api/v1/audit/stats", get(activity::audit_stats))
        .route("/api/v1/ops/history", get(activity::ops_history))
        .route("/api/v1/metrics", get(crate::health::metrics::get))
        .route("/api/v1/hardware", get(hardware::list))
        .route("/api/v1/hardware/pool", get(hardware::pool))
        .route("/api/v1/hardware/pause", put(hardware::pause_all))
        .route("/api/v1/hardware/{id}/pause", put(hardware::pause))
        .route("/api/v1/jobs", post(jobs::create).get(jobs::list))
        .route("/api/v1/jobs/{id}", get(jobs::get).delete(jobs::cancel))
        .route("/api/v1/jobs/{id}/stream", get(jobs::stream))
        .route("/api/v1/jobs/{id}/signal", post(jobs::signal))
        .route("/api/v1/runner/jobs", post(jobs::runner_create))
        .route("/api/v1/runner/jobs/report", post(jobs::runner_report))
        .route(
            "/api/v1/runner/jobs/{job}/signal",
            post(jobs::runner_signal),
        )
        .route(
            "/api/v1/runner/terminals/{id}/account",
            post(terminals::runner_account),
        )
        .route(
            "/api/v1/runner/sessions/{id}/credential",
            post(accounts::runner_credential),
        )
        .route("/api/v1/runners", get(runners::list))
        .route("/api/v1/runners/{id}", get(runners::get))
        .route("/api/v1/runners/{id}/noop", post(runners::noop))
        .route(
            "/api/v1/runners/{id}/policy",
            put(runner_control::set_policy),
        )
        .route(
            "/api/v1/runners/{id}/tools",
            post(runner_control::install_tool),
        )
        .route(
            "/api/v1/runners/{id}/update",
            post(runner_control::update_runner),
        )
        .route(
            "/api/v1/runners/{id}/tools/operations/{op}",
            get(runner_control::get_operation),
        )
        .route(
            "/api/v1/terminals",
            post(terminals::create).get(terminals::list),
        )
        .route(
            "/api/v1/terminals/{id}",
            get(terminals::get).delete(terminals::close),
        )
        .route("/api/v1/terminals/{id}/signal", post(terminals::signal))
        .route("/api/v1/terminals/{id}/tail", get(terminals::tail))
        .route("/api/v1/terminals/{id}/ws", get(terminals::attach))
        .route(
            "/api/v1/terminals/{id}/local",
            post(terminals::grant).delete(terminals::release),
        )
        .route("/api/v1/system/host", get(system::host))
        .route("/api/v1/core/health", get(corehealth::get))
        .route(
            "/api/v1/core/prefs",
            get(coreprefs::get).put(coreprefs::put),
        )
        .route(
            "/api/v1/claude-profile",
            put(claude_profile::put)
                .layer(DefaultBodyLimit::max(claude_profile::UPLOAD_BODY))
                .get(claude_profile::get),
        )
        .route(
            "/api/v1/runner/claude-profiles/{sha256}",
            get(claude_profile::runner),
        )
        .route("/api/v1/core/storage", get(coreprefs::storage))
        .route("/api/v1/core/update/check", post(coreprefs::check_update))
        .route("/api/v1/system/restart", post(system::restart))
        .route("/api/v1/system/backup", post(system_backup::start))
        .route("/api/v1/system/backups", get(system_backup::backups))
        .route(
            "/api/v1/system/backups/retention",
            get(system_backup::retention).put(system_backup::set_retention),
        )
        .route(
            "/api/v1/system/update",
            get(system::update_status).post(system::update_now),
        )
        .route("/api/v1/system/logs/core", get(system::logs_core))
        .route("/api/v1/system/logs/helper", get(system::logs_helper))
        .route("/api/v1/system/logs/runner", get(system::logs_runner))
        .route("/api/v1/system/logs/backup", get(system::logs_backup))
        .route("/api/v1/me", get(me::me))
        .route("/api/v1/auth/step-up/challenge", post(stepup::challenge))
        .route("/api/v1/auth/step-up", post(stepup::step_up))
        .route("/api/v1/auth/unlock/beat", post(stepup::beat))
        .route("/api/v1/auth/unlock/end", post(stepup::end))
        .route("/api/v1/auth/lockouts", get(lockouts::list))
        .route("/api/v1/auth/lockouts/clear", post(lockouts::clear))
        .route("/api/v1/settings", get(settings::list_server))
        .route("/api/v1/settings/{scope}", get(settings::list))
        .route(
            "/api/v1/settings/{scope}/{key}",
            get(settings::get)
                .put(settings::set)
                .delete(settings::reset),
        )
        .route(
            "/api/v1/settings/{scope}/{key}/history",
            get(settings::history),
        )
        .route(
            "/api/v1/accounts",
            get(accounts::list).post(accounts::create),
        )
        .route("/api/v1/accounts/usage", get(costs::accounts_usage))
        .route("/api/v1/costs", get(costs::list))
        .route("/api/v1/costs/series", get(costs::series))
        .route("/api/v1/budgets", get(budgets::list).put(budgets::set))
        .route("/api/v1/budgets/{id}", delete(budgets::delete))
        .route("/api/v1/budgets/{id}/raise", post(budgets::raise))
        .route(
            "/api/v1/prices",
            get(costs::list_prices).put(costs::set_price),
        )
        .route(
            "/api/v1/accounts/providers",
            get(accounts::list_providers).post(accounts::create_provider),
        )
        .route(
            "/api/v1/accounts/providers/{id}",
            put(accounts::replace_provider).delete(accounts::delete_provider),
        )
        .route("/api/v1/accounts/logins", post(accounts::start_login))
        .route(
            "/api/v1/accounts/logins/{id}",
            get(accounts::get_login).delete(accounts::cancel_login),
        )
        .route(
            "/api/v1/accounts/logins/{id}/code",
            post(accounts::send_login_code),
        )
        .route(
            "/api/v1/accounts/logins/{id}/input",
            post(accounts::send_login_input),
        )
        .route(
            "/api/v1/accounts/logins/{id}/screen",
            get(accounts::get_login_screen),
        )
        .route(
            "/api/v1/accounts/{id}/move-to-core",
            post(accounts::move_to_core),
        )
        .route(
            "/api/v1/accounts/{id}",
            get(accounts::get).delete(accounts::delete),
        )
        .route("/api/v1/accounts/{id}/restore", post(accounts::restore))
        .route(
            "/api/v1/accounts/{id}/secret",
            put(accounts::replace_secret),
        )
        .route("/api/v1/accounts/{id}/state", put(accounts::set_state))
        .route("/api/v1/accounts/{id}/cap", put(accounts::set_cap))
        .route("/api/v1/accounts/{id}/name", put(accounts::set_name))
        .route(
            "/api/v1/accounts/{id}/session-limits",
            put(accounts::set_session_limits),
        )
        .route("/api/v1/accounts/{id}/models", get(accounts::list_models))
        .route(
            "/api/v1/accounts/{id}/sessions",
            get(accounts::list_sessions),
        )
        .route(
            "/api/v1/accounts/{id}/models/{model}",
            put(accounts::set_model_allowed),
        )
        .route("/api/v1/accounts/{id}/test", post(accounts::test_account))
        .route("/api/v1/accounts/{id}/check", post(accounts::check_account))
        .route(
            "/api/v1/pools",
            get(accounts::list_pools).post(accounts::create_pool),
        )
        .route("/api/v1/pools/{id}", delete(accounts::delete_pool))
        .route(
            "/api/v1/pools/{id}/members/{account}",
            put(accounts::add_member).delete(accounts::remove_member),
        )
        .route("/api/v1/pools/{id}/default", put(accounts::set_default))
        .route(
            "/api/v1/bindings",
            get(accounts::list_bindings).put(accounts::bind),
        )
        .route(
            "/api/v1/bindings/{agent}/{provider}",
            delete(accounts::unbind),
        )
        .route("/api/v1/ai-order", get(ai_order::get).put(ai_order::set))
        .route(
            "/api/v1/ai-order/agents/{agent}",
            put(ai_order::set_agent).delete(ai_order::clear_agent),
        )
        .route("/api/v1/chains", get(chains::list).post(chains::create))
        .route("/api/v1/chains/bindings", get(chains::list_bindings))
        .route(
            "/api/v1/chains/bindings/{agent}",
            put(chains::bind).delete(chains::unbind),
        )
        .route(
            "/api/v1/chains/{id}",
            get(chains::get).put(chains::replace).delete(chains::delete),
        )
        .route("/api/v1/chains/{id}/default", put(chains::set_default))
        .route("/api/v1/connection-kinds", get(connections::list_kinds))
        .route(
            "/api/v1/connections",
            get(connections::list).post(connections::manage::create),
        )
        .route("/api/v1/connections/start", post(connections::flows::start))
        .route(
            "/api/v1/connections/flows/{id}",
            get(connections::flows::get).delete(connections::flows::cancel),
        )
        .route(
            "/api/v1/connections/flows/{id}/callback",
            post(connections::flows::callback),
        )
        .route(
            "/api/v1/connections/flows/{id}/choose",
            post(connections::flows::choose),
        )
        .route(
            "/api/v1/connections/{id}",
            get(connections::get)
                .patch(connections::update)
                .delete(connections::delete),
        )
        .route(
            "/api/v1/connections/{id}/credential",
            put(connections::manage::replace_credential),
        )
        .route(
            "/api/v1/connections/{id}/test",
            post(connections::manage::test),
        )
        .route(
            "/api/v1/connections/{id}/activity",
            get(connections::activity),
        )
        .route(
            "/api/v1/connections/{id}/resources",
            get(connections::resources::list),
        )
        .route(
            "/api/v1/connections/{id}/grants",
            get(connections::grants_api::list_grants).put(connections::grants_api::set_grant),
        )
        .route(
            "/api/v1/connections/{id}/grants/{grantee_kind}/{grantee}",
            delete(connections::grants_api::revoke_grant),
        )
        .route(
            "/api/v1/connection-defaults",
            get(connections::grants_api::list_defaults),
        )
        .route(
            "/api/v1/connection-defaults/{kind}",
            put(connections::grants_api::set_default)
                .delete(connections::grants_api::clear_default),
        )
        .route(
            "/api/v1/connection-apps/{kind}",
            get(connections::apps::get).put(connections::apps::set),
        )
        .route(
            "/api/v1/projects",
            get(projects::list).post(projects::create),
        )
        .route(
            "/api/v1/projects/{id}",
            get(projects::get)
                .patch(projects::update)
                .delete(projects::delete),
        )
        .route("/api/v1/projects/github/repos", get(projects_github::list))
        .route(
            "/api/v1/projects/from-github",
            post(projects_github::create),
        )
        .route("/api/v1/projects/{id}/archive", post(projects::archive))
        .route("/api/v1/projects/{id}/unarchive", post(projects::unarchive))
        .route(
            "/api/v1/projects/defaults",
            get(projects::defaults).put(projects::set_defaults),
        )
        .route("/api/v1/projects/{id}/repos", post(projects::add_repo))
        .route(
            "/api/v1/projects/{id}/repos/{repo}",
            delete(projects::remove_repo).patch(projects::update_repo),
        )
        .route(
            "/api/v1/projects/{id}/repos/{repo}/primary",
            post(projects::set_primary),
        )
        .route(
            "/api/v1/projects/{id}/spec",
            get(projects::run_spec::latest).put(projects::run_spec::save),
        )
        .route(
            "/api/v1/projects/{id}/spec/versions",
            get(projects::run_spec::versions),
        )
        .route(
            "/api/v1/projects/{id}/run/spec/draft",
            post(projects::run_spec::draft),
        )
        .route(
            "/api/v1/projects/{id}/preview/",
            any(projects::preview::preview),
        )
        .route(
            "/api/v1/projects/{id}/preview/{*path}",
            any(projects::preview::preview),
        )
        .route("/api/v1/projects/{id}/run", get(projects::runs::status))
        .route(
            "/api/v1/projects/{id}/run/start",
            post(projects::runs::start),
        )
        .route("/api/v1/projects/{id}/run/stop", post(projects::runs::stop))
        .route(
            "/api/v1/projects/{id}/run/restart",
            post(projects::runs::restart),
        )
        .route("/api/v1/projects/{id}/runs", get(projects::runs::history))
        .route(
            "/api/v1/projects/{id}/runs/{run}/stop",
            post(projects::runs::stop_run),
        )
        .route("/api/v1/projects/{id}/code", get(projects::insight::code))
        .route("/api/v1/projects/{id}/usage", get(projects::insight::usage))
        .route(
            "/api/v1/projects/{id}/changes",
            get(projects::insight::changes),
        )
        .route(
            "/api/v1/projects/{id}/run-configs",
            get(projects::run_configs::list).post(projects::run_configs::create),
        )
        .route(
            "/api/v1/projects/{id}/run-configs/{config}",
            get(projects::run_configs::get)
                .patch(projects::run_configs::update)
                .delete(projects::run_configs::delete),
        )
        .route(
            "/api/v1/projects/{id}/run-configs/{config}/duplicate",
            post(projects::run_configs::duplicate),
        )
        .route(
            "/api/v1/projects/{id}/run-configs/{config}/run",
            post(projects::run_configs::run),
        )
        .route(
            "/api/v1/projects/{id}/run-configs/{config}/env-diff",
            get(projects::run_configs::env_diff),
        )
        .route(
            "/api/v1/projects/{id}/run-configs/{config}/env/{env}",
            get(projects::run_configs::vars),
        )
        .route(
            "/api/v1/projects/{id}/run-configs/{config}/env/{env}/import",
            post(projects::run_configs::import),
        )
        .route(
            "/api/v1/projects/{id}/run-configs/{config}/env/{env}/{key}",
            put(projects::run_configs::set_var).delete(projects::run_configs::delete_var),
        )
        .route(
            "/api/v1/projects/{id}/run-configs/{config}/env/{env}/{key}/value",
            get(projects::run_configs::reveal),
        )
        .route(
            "/api/v1/projects/{id}/run-envs",
            get(projects::run_configs::envs).post(projects::run_configs::add_env),
        )
        .route(
            "/api/v1/projects/{id}/run-envs/{name}",
            delete(projects::run_configs::delete_env),
        )
        .route(
            "/api/v1/projects/{id}/run-envs/{name}/env",
            get(projects::run_env_vars::list),
        )
        .route(
            "/api/v1/projects/{id}/run-envs/{name}/env/{key}",
            put(projects::run_env_vars::set).delete(projects::run_env_vars::delete),
        )
        .route(
            "/api/v1/projects/{id}/run/activity",
            post(projects::runs::activity),
        )
        .route(
            "/api/v1/projects/{id}/run/services",
            get(projects::run_logs::services),
        )
        .route(
            "/api/v1/projects/{id}/run/metrics",
            get(projects::run_progress::metrics),
        )
        .route(
            "/api/v1/projects/{id}/run/logs",
            get(projects::run_logs::logs),
        )
        .route(
            "/api/v1/projects/{id}/run/logs/ws",
            get(projects::run_logs::logs_ws),
        )
        .route(
            "/api/v1/projects/{id}/spec/versions/{version}",
            get(projects::run_spec::version),
        )
        .route(
            "/api/v1/projects/{id}/secrets",
            get(projects::secrets::list),
        )
        .route(
            "/api/v1/projects/{id}/secrets/{name}",
            put(projects::secrets::set).delete(projects::secrets::delete),
        )
        .route(
            "/api/v1/projects/{id}/repos/{repo}/fetch",
            post(projects::fetch_now),
        )
        .route("/api/v1/mirrors/{repo}/info/refs", get(mirrors::info_refs))
        .route(
            "/api/v1/mirrors/{repo}/git-upload-pack",
            post(mirrors::upload_pack),
        )
        .route(
            "/api/v1/mirrors/{repo}/git-receive-pack",
            post(mirrors::receive_pack),
        )
        .route("/api/v1/secrets", get(secrets::list).post(secrets::create))
        .route(
            "/api/v1/secrets/{id}",
            put(secrets::rotate).delete(secrets::delete),
        )
        .route("/api/v1/secrets/{id}/leases", post(secrets::lease))
        .route("/api/v1/secrets/{id}/reveal", post(secrets::reveal))
        .route("/api/v1/secrets/export", post(secret_export::export))
        .route("/api/v1/secret-leases/redeem", post(secrets::redeem))
        .route(
            "/api/v1/secret-groups",
            get(secret_groups::list).post(secret_groups::create),
        )
        .route(
            "/api/v1/secret-groups/{id}",
            put(secret_groups::update).delete(secret_groups::delete),
        )
        .route(
            "/api/v1/secret-groups/{id}/leases",
            post(secret_groups::lease),
        )
        .route(
            "/api/v1/agent-sessions",
            get(agents::list).post(agents::create),
        )
        .route(
            "/api/v1/agent-sessions/{id}",
            get(agents::get).patch(agents::title),
        )
        .route(
            "/api/v1/agent-sessions/{id}/transcript",
            get(agents::transcript),
        )
        .route(
            "/api/v1/agent-sessions/{id}/messages",
            post(agents::message),
        )
        .route(
            "/api/v1/agent-sessions/{id}/attachments",
            post(agents::attach::add).layer(DefaultBodyLimit::max(agents::attach::UPLOAD_BODY)),
        )
        .route(
            "/api/v1/agent-sessions/{id}/approvals",
            get(agents::approvals),
        )
        .route(
            "/api/v1/agent-sessions/{id}/approvals/{request}",
            post(agents::decide),
        )
        .route(
            "/api/v1/agent-sessions/{id}/interrupt",
            post(agents::interrupt),
        )
        .route(
            "/api/v1/agent-sessions/{id}/subagents/{tool_use_id}/stop",
            post(agents::stop_subagent),
        )
        .route(
            "/api/v1/agent-sessions/{id}/files",
            get(agents::files::list),
        )
        .route("/api/v1/agent-sessions/{id}/git", get(agents::files::repos))
        .route(
            "/api/v1/agent-sessions/{id}/files/revert",
            post(agents::files::revert),
        )
        .route(
            "/api/v1/agent-sessions/{id}/files/write",
            post(agents::files::write),
        )
        .route(
            "/api/v1/projects/{id}/approval-rules",
            get(agents::rules::list),
        )
        .route(
            "/api/v1/projects/{id}/approval-rules/{rule}",
            axum::routing::delete(agents::rules::delete),
        )
        .route("/api/v1/agent-sessions/{id}/mode", post(agents::mode))
        .route("/api/v1/agent-sessions/{id}/cancel", post(agents::cancel))
        .route("/api/v1/agent-sessions/{id}/kill", post(agents::kill))
        .route("/api/v1/agent-sessions/{id}/resume", post(agents::resume))
        .route("/api/v1/agent-sessions/{id}/wake", post(agents::wake))
        // Modules sit inside the same gate: they never authenticate for themselves.
        .merge(crate::module::mount(&app.modules))
        // A body that does not fit its type (an unknown field, a wrong type) is axum's plain-text 422;
        // the API answers it as every other bad input: a JSON 400 `bad_request`.
        .route_layer(middleware::from_fn(json_body_refusal))
        // `Deprecation`/`Sunset` on deprecated routes (`deprecation`).
        .route_layer(middleware::from_fn(|r, n| {
            deprecation::headers(deprecation::DEPRECATED, r, n)
        }))
        // Refused writes, authenticated (`trace`).
        .route_layer(middleware::from_fn_with_state(
            app.clone(),
            trace::audit_refusals,
        ))
        .with_state(app)
}

/// Turns the extractor's plain-text 422 into a JSON 400 (a handler's own JSON 422, such as
/// `could_not_draft`, passes through).
async fn json_body_refusal(req: axum::extract::Request, next: middleware::Next) -> Response {
    let res = next.run(req).await;
    let plain = res
        .headers()
        .get(axum::http::header::CONTENT_TYPE)
        .is_some_and(|v| v.as_bytes().starts_with(b"text/plain"));
    if res.status() != StatusCode::UNPROCESSABLE_ENTITY || !plain {
        return res;
    }
    let why = axum::body::to_bytes(res.into_body(), 4096)
        .await
        .map(|b| String::from_utf8_lossy(&b).into_owned())
        .unwrap_or_default();
    ApiError::bad_request(why).into_response()
}

#[cfg(test)]
mod tests;
