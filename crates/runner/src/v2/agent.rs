//! The `agent` driver (E2-08): harness sessions owned by the runner, keyed by the Core's
//! session id (`ainkrad_proto::v2::agent`), outliving every connection.
//!
//! - **Harness.** Any [`Executor`](crate::Executor): `HarnessExecutor` drives the real
//!   harnesses (and gates their versions, meters their tokens, escalates their tool calls);
//!   `FakeExecutor` stands in. A session is one `Executor::run`.
//! - **Capacity** (E2-08.1): at most `capacity` sessions run at once, and at most a harness's
//!   `slots` of them; one more is `busy`. Reads and the other ops are commands, counted by the
//!   hub against `streams`, never against the sessions.
//! - **Transcript** (E2-08.3): every entry gets the session's next `seq` and is redacted before
//!   it is kept (in memory, and appended to `<dir>/<session>/transcript.jsonl`). An `agent.read`
//!   acknowledges what the Core holds; entries it acknowledged are dropped. Past `max_entries`
//!   unacknowledged, the oldest go and the next read starts with an explicit `gap` entry.
//! - **Secrets** (E2-07.2/.3, `secrets`): the runner redeems each lease of an `agent.start`
//!   itself, delivers the value to that session's harness only (env on its processes, a 0600
//!   file, or an askpass helper), and teaches the session's redactor the value before the
//!   harness starts. Delivered files go when the session ends, is killed, or (after a crash)
//!   when the next driver starts.
//! - **Restart** (E2-08.5): a new driver reloads every session from `dir`. One that was running
//!   went with the old process: it is `interrupted`, its transcript kept for the Core to read,
//!   and an `agent.start` naming it again resumes it (`resume`, the harness's own session).
//! - **Isolation** is E2-09: [`Sandbox`] is the seam; the default confines nothing.

use std::collections::{BTreeMap, HashMap, VecDeque};
use std::future::Future;
use std::io::Write;
use std::path::PathBuf;
use std::pin::Pin;
use std::sync::{Arc, Mutex};
use std::time::Duration;

use ainkrad_proto::redact::Redactor;
use ainkrad_proto::runner::{Isolation, Outcome, RunToken, TokenCaps, Tokens, Workspace};
use ainkrad_proto::v2::{
    AGENT_DRIVER, AGENT_OPS, AgentDecide, AgentEvents, AgentMode, AgentRead, AgentStart,
    AgentState, AgentStop, AgentSubagentStop, CAP_GATEWAY, CAP_LIVE, DriverInfo, ErrorCode,
    IsolationCaps, Kvm, StreamError, TranscriptEntry,
};
use serde::{Deserialize, Serialize};
use serde_json::{Value, json};
use tokio::sync::{Notify, mpsc};

use crate::{Answer, Control, Executor, Job, Report};

mod attach;
mod files;
mod git_state;
pub mod secrets;
use secrets::{Delivered, Redeem};
mod docs;
mod front;
mod gw;
mod history;
pub mod lent;
mod partial;
mod plan;
pub mod profile;
mod signals;
mod sub;
// Code Mode (`ainkrad_run`, the `ainkrad` CLI): the QuickJS engine, behind the `quickjs` feature.
pub mod hook;
#[cfg(feature = "quickjs")]
pub mod script;
pub mod tools;

/// The variable the Core delivers a run's token under (`Module::credentials` of Citadel).
pub const RUN_TOKEN_VAR: &str = ainkrad_proto::v2::RUN_TOKEN_VAR;

type Fut<'a, T> = Pin<Box<dyn Future<Output = T> + Send + 'a>>;

/// The longest an `agent.read` waits, whatever the Core asks.
pub const MAX_WAIT: Duration = Duration::from_secs(25);

/// Entries one `agent.read` answers with at most (the rest on the next).
/// The session id every project run's clone is made under (`as_run<run id>`, P5-05).
pub(super) const RUN_SESSION_PREFIX: &str = "as_run";
const READ_BATCH: usize = 256;
const MAX_ENTRY_BYTES: usize = 256 * 1024;
const MAX_BATCH_BYTES: usize = 1024 * 1024;
const MAX_TRANSCRIPT_BYTES: u64 = 16 * 1024 * 1024;

/// How the driver is set up.
#[derive(Debug, Clone)]
pub struct AgentConfig {
    /// Sessions' transcripts and state: `<dir>/<session>/`.
    pub dir: PathBuf,
    /// Delivered secrets, `<secrets_dir>/<session>/`, 0700. Emptied when the driver starts.
    pub secrets_dir: PathBuf,
    /// Sessions at once.
    pub capacity: u32,
    /// Per harness, sessions at once; a harness not listed is refused. Empty: any harness.
    pub slots: BTreeMap<String, u32>,
    /// Unacknowledged entries kept per session before the oldest go (a `gap`).
    pub max_entries: usize,
    /// After a cancel, how long the harness has before it is killed.
    pub stop_grace: Duration,
    /// Report the harness's plan limits (`AgentEvents::plan_limit`), and say so: the driver lists
    /// `CAP_PLAN_LIMIT`. Off, the field is never sent.
    pub plan_limit: bool,
    /// Answer `history.read` (E5-3) and say so: the driver lists `CAP_HISTORY_READ`. Off by
    /// default: the user switches it on per runner (`--share-history`).
    pub history_read: bool,
    /// Where the claude harness keeps its sessions (`~/.claude/projects`); the one folder
    /// `history.read` may read.
    pub history_root: Option<PathBuf>,
    /// `--workspace-root`: the Core host's built-in runner, whose sessions work in the folder the
    /// Core names (`AgentStart::folder`) beneath it.
    pub workspace_root: Option<PathBuf>,
}

/// `folder` (an `AgentStart::folder`) when it is `session`'s own place beneath `root`:
/// `<root>/u/<n>/s/<session>` or `<root>/p/<n>/s/<session>`, nothing else.
pub(crate) fn session_folder(
    root: &std::path::Path,
    folder: &str,
    session: &str,
) -> Result<PathBuf, String> {
    use std::path::Component;
    let bad = || {
        format!(
            "the session folder is not this session's place under {}",
            root.display()
        )
    };
    let path = std::path::Path::new(folder);
    let rest = path.strip_prefix(root).map_err(|_| bad())?;
    let parts: Vec<&str> = rest
        .components()
        .map(|c| match c {
            Component::Normal(s) => s.to_str(),
            _ => None,
        })
        .collect::<Option<_>>()
        .ok_or_else(bad)?;
    match parts.as_slice() {
        [kind, n, "s", id]
            if matches!(*kind, "u" | "p")
                && !n.is_empty()
                && n.bytes().all(|b| b.is_ascii_digit())
                && *id == session =>
        {
            Ok(path.to_path_buf())
        }
        _ => Err(bad()),
    }
}

/// `slots` for `harness`, cut to one where its runs share state. agy reads its MCP config
/// (which holds the run token) through one link in its home, so a second run would repoint it
/// and call with the first's token.
// ponytail: one agy at a time; a home per run would lose its login, so that is the upgrade
// only once agy takes its config by flag.
/// An AI session's caps: none (Ahmed, 2026-12-03). The 2M safety net is for unattended runs; a person
/// watches a session and can stop it, its account's budgets are the gateway's, and the stall check still
/// ends one that makes no progress. Counted as a run, a working Claude session re-read its context on
/// every tool call and was stopped in under three minutes with 6K tokens of its own.
fn session_caps() -> TokenCaps {
    TokenCaps {
        exact: None,
        run: u64::MAX,
        cache_weight_divisor: 1,
    }
}

fn one_at_a_time(harness: &str, slots: usize) -> usize {
    if harness == "agy" {
        slots.min(1)
    } else {
        slots
    }
}

impl AgentConfig {
    pub fn new(dir: PathBuf, secrets_dir: PathBuf) -> Self {
        Self {
            dir,
            secrets_dir,
            capacity: 2,
            slots: BTreeMap::new(),
            max_entries: 10_000,
            stop_grace: Duration::from_secs(30),
            plan_limit: true,
            history_read: false,
            history_root: None,
            workspace_root: None,
        }
    }
}

/// The isolation seam (E2-09): called with a session's start and the variables its harness
/// gets, before the harness starts; refusing fails the session. E2-09 brings Landlock and
/// Seatbelt here (and threads them to `ainkrad_harness::proc::command`).
pub trait Sandbox: Send + Sync {
    /// Shown in logs and the session's `started` entry.
    fn name(&self) -> &'static str;
    /// Removes what the sandbox kept for an ended session (its private tmp). Nothing by default.
    fn forget(&self, _session: &str) {}
    /// The isolation this sandbox provides. A session whose `min_isolation` it does not meet is
    /// refused before anything starts; the weakest tier is the default, so a sandbox that forgets
    /// to say is never trusted with more than nothing.
    fn tier(&self) -> Isolation {
        Isolation::None
    }
    /// `/dev/kvm` as far as this sandbox knows, for the capability a runner advertises.
    fn kvm(&self) -> Kvm {
        Kvm::NotApplicable
    }
    fn prepare(&self, start: &AgentStart, env: &mut Vec<(String, String)>) -> Result<(), String>;
    /// Capabilities the Core may rely on, advertised beside the driver's ops (`egress-filter`).
    fn capabilities(&self) -> &'static [&'static str] {
        &[]
    }
}

/// The default: the harness runs as the runner's user, unconfined (the E2 landmine E2-09 fixes).
pub struct Unconfined;

impl Sandbox for Unconfined {
    fn name(&self) -> &'static str {
        "none"
    }
    fn prepare(&self, start: &AgentStart, _: &mut Vec<(String, String)>) -> Result<(), String> {
        if start.policy.sandboxed
            || start.policy.mode == ainkrad_proto::runner::PermissionMode::Sandboxed
            || start.policy.asks_for_isolation()
        {
            return Err("isolation requested without an installed sandbox".into());
        }
        Ok(())
    }
}

/// The harnesses whose own config dir holds a login.
pub(crate) fn own_logins(found: Vec<ainkrad_proto::runner::Login>) -> Vec<String> {
    found
        .into_iter()
        .filter(|l| l.state == "logged_in")
        .filter_map(|l| l.harness)
        .collect()
}

/// [`Executor`] as an object, so the driver is one type whatever drives the harness.
trait Harness: Send + Sync {
    fn secrets(&self) -> Fut<'_, Vec<(String, String)>>;
    fn own_logins(&self) -> Vec<String>;
    fn start<'a>(&'a self, job: &'a Job) -> Fut<'a, Result<Option<String>, String>>;
    fn run<'a>(
        &'a self,
        job: &'a Job,
        token: RunToken,
        reports: mpsc::Sender<Report>,
    ) -> Fut<'a, Outcome>;
    fn run_secrets(&self, job: &Job) -> Vec<(String, String)>;
    fn control(&self, run: i64, control: Control);
    fn session_env(&self, run: i64, env: Option<Vec<(String, String)>>);
    fn prepare_agent_workspace<'a>(
        &'a self,
        session: &'a str,
        generation: i64,
        workspace: &'a Workspace,
        helper: Option<&'a std::path::Path>,
    ) -> Fut<'a, Result<PathBuf, String>>;
    fn cleanup_agent_workspace<'a>(&'a self, session: &'a str, generation: i64) -> Fut<'a, ()>;
    fn discard_agent_workspaces(&self, name: &str, prefix: bool, keep: &[String]);
    fn forget_agent_session(&self, session: &str);
    fn set_mirror_upstream(&self, up: crate::workspace::relay::Upstream);
    fn set_job_shims(&self, socks: Arc<super::jobsock::JobSocks>, bin: PathBuf);
    fn set_session_folder(&self, session: &str, folder: Option<PathBuf>);
    fn work_dir(&self, job: &Job) -> Option<PathBuf>;
}

impl<E: Executor> Harness for E {
    fn secrets(&self) -> Fut<'_, Vec<(String, String)>> {
        Box::pin(Executor::secrets(self))
    }
    fn own_logins(&self) -> Vec<String> {
        own_logins(Executor::logins(self))
    }
    fn start<'a>(&'a self, job: &'a Job) -> Fut<'a, Result<Option<String>, String>> {
        Box::pin(Executor::start(self, job))
    }
    fn run<'a>(
        &'a self,
        job: &'a Job,
        token: RunToken,
        reports: mpsc::Sender<Report>,
    ) -> Fut<'a, Outcome> {
        Box::pin(Executor::run(self, job, token, reports))
    }
    fn run_secrets(&self, job: &Job) -> Vec<(String, String)> {
        Executor::run_secrets(self, job)
    }
    fn control(&self, run: i64, control: Control) {
        Executor::control(self, run, control);
    }
    fn session_env(&self, run: i64, env: Option<Vec<(String, String)>>) {
        Executor::session_env(self, run, env);
    }
    fn prepare_agent_workspace<'a>(
        &'a self,
        session: &'a str,
        generation: i64,
        workspace: &'a Workspace,
        helper: Option<&'a std::path::Path>,
    ) -> Fut<'a, Result<PathBuf, String>> {
        Box::pin(Executor::prepare_agent_workspace(
            self, session, generation, workspace, helper,
        ))
    }
    fn cleanup_agent_workspace<'a>(&'a self, session: &'a str, generation: i64) -> Fut<'a, ()> {
        Box::pin(Executor::cleanup_agent_workspace(self, session, generation))
    }
    fn discard_agent_workspaces(&self, name: &str, prefix: bool, keep: &[String]) {
        Executor::discard_agent_workspaces(self, name, prefix, keep);
    }
    fn forget_agent_session(&self, session: &str) {
        Executor::forget_agent_session(self, session);
    }
    fn set_mirror_upstream(&self, up: crate::workspace::relay::Upstream) {
        Executor::set_mirror_upstream(self, up);
    }
    fn set_job_shims(&self, socks: Arc<super::jobsock::JobSocks>, bin: PathBuf) {
        Executor::set_job_shims(self, socks, bin);
    }
    fn set_session_folder(&self, session: &str, folder: Option<PathBuf>) {
        Executor::set_session_folder(self, session, folder);
    }
    fn work_dir(&self, job: &Job) -> Option<PathBuf> {
        Executor::work_dir(self, job)
    }
}

/// What survives the process, in `<dir>/<session>/meta.json`.
#[derive(Debug, Clone, Serialize, Deserialize)]
struct Meta {
    harness: String,
    state: AgentState,
    last_seq: u64,
    /// The newest `seq` the Core holds.
    acked: u64,
    #[serde(default)]
    harness_session: Option<String>,
    #[serde(default)]
    usage: Option<Tokens>,
    #[serde(default)]
    outcome: Option<Outcome>,
    /// The `epoch` of the start it runs under (`AgentStart::epoch`).
    #[serde(default)]
    epoch: u32,
    /// The newest gateway report the Core holds (`AgentRead::gw_after`).
    #[serde(default)]
    gw_acked: u64,
    /// The harness's latest plan-limit event, when the driver reports them.
    #[serde(default)]
    plan_limit: Option<ainkrad_proto::v2::PlanLimit>,
    /// The folder its harness works in (`AgentEvents::folder`), from its latest start.
    #[serde(default)]
    folder: Option<String>,
    /// A project session's branch, named in each of its repos only once that repo has work
    /// (`git_state::adopt_all`, lazy worktrees); `None` for any other session.
    #[serde(default)]
    work_branch: Option<String>,
}

struct Live {
    /// Its gateway's reports are still being taken in (`forward_gateway` has not ended): requests a
    /// stop aborted are charged after the gateway is dropped, and the Core must not be told the
    /// session is over before it has them.
    gw_forwarding: bool,
    /// Until when an ended session still reads as running for that: a gateway that never lets go
    /// does not keep a session open for ever.
    drain_until: Option<std::time::Instant>,
    meta: Meta,
    run: i64,
    /// Unacknowledged entries, oldest first.
    entries: VecDeque<TranscriptEntry>,
    /// The session's redactor: the harness's secrets, its account's, and its leased values.
    redactor: Redactor,
    /// Tool calls waiting on a decision, by request id.
    approvals: HashMap<String, crate::Reply>,
    /// The task working it, while it runs.
    task: Option<tokio::task::JoinHandle<()>>,
    /// The isolation its policy requires, so the watch can end it if the sandbox stops
    /// providing it (E8a-09).
    required: Option<Isolation>,
    /// The session's auth gateway (KAN-435), while it runs: closed first on a stop, and on the end.
    gateway: Option<crate::gateway::Gateway>,
    /// The socket that serves the session's connection tools to its sandbox (C4b): closed on a stop
    /// and on the end, which removes the socket file.
    front: Option<tools::sock::Front>,
    /// A stop arrived: nothing of this run may start after it (a gateway still being opened, a
    /// harness not yet started). Cleared by the next start.
    stopped: bool,
    /// The stop asked to discard unsaved work (`AgentStop::discard`).
    discard: bool,
    /// The run was started with a gateway grant, whether or not its gateway is open yet.
    granted: bool,
    /// An `agent.limit` that arrived before the gateway opened: applied when it is installed.
    pending_limit: Option<ainkrad_proto::v2::Ceiling>,
    /// What the gateway reported, on its own channel and numbering (never the transcript).
    reports: gw::Reports,
    /// The answer block being written (`AgentEvents::partial`), never the transcript.
    partial: partial::Partial,
}

pub struct AgentDriver {
    config: AgentConfig,
    harness: Arc<dyn Harness>,
    redeem: Option<Redeem>,
    /// Where a person's Claude profiles are cached (`<state>/claude-profiles`) and how one is downloaded.
    profiles: Option<(PathBuf, profile::Fetch)>,
    /// Where a Core-held plan's login lent for one session goes (`<config>/bound`), and how a
    /// rotated one goes back; without it a start with a `home_lease` fails.
    lend: Option<(PathBuf, lent::GiveBack)>,
    sandbox: Arc<dyn Sandbox>,
    sessions: Mutex<HashMap<String, Live>>,
    /// Connection tools of the sessions (C4): calls waiting on the Core, and its results.
    tools: Arc<tools::Tools>,
    /// Woken on every new entry or state change, for reads.
    changed: Notify,
    next_run: Mutex<i64>,
    /// Per session, the `.md` files its folder held when its harness started (size, mtime in ns), so
    /// `agent.docs` lists only what the session made or changed. Also saved in the session's dir
    /// (`docs-base.json`), so a runner restart keeps it.
    docs_base: Mutex<HashMap<String, DocsBase>>,
    /// Harness name to version, as probed at start; reported to the Core as `RunnerFacts.tools`.
    versions: BTreeMap<String, String>,
}

/// A session folder's .md files as (size, mtime ns), by path.
type DocsBase = HashMap<String, (u64, i64)>;
/// The one harness with a plan mode (Claude Code's `--permission-mode plan`).
const PLAN_HARNESS: &str = "claude";
const NO_PLAN: &str = "only claude has a plan mode";

fn refuse(code: ErrorCode, why: impl Into<String>) -> StreamError {
    StreamError::new(code, why)
}

use ainkrad_proto::v2::valid_session_id as valid_session;

fn now_ms() -> i64 {
    std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map_or(0, |d| i64::try_from(d.as_millis()).unwrap_or(i64::MAX))
}

impl AgentDriver {
    /// The driver over `config.dir`: delivered secrets a crashed process left are removed
    /// first, then every session is reloaded (running ones as `interrupted`).
    pub fn new<E: Executor>(config: AgentConfig, executor: E) -> std::io::Result<Self> {
        reap_orphans(&config.dir);
        secrets::sweep(&config.secrets_dir)?;
        secrets::private_dir(&config.dir)?;
        let sessions = reload(&config);
        let adopted: Vec<String> = sessions.keys().cloned().collect();
        executor.recover_agent_workspaces(&adopted);
        // A run's clone (P5-05) is deleted when its start ends; one a crash left is leftover.
        executor.discard_agent_workspaces(RUN_SESSION_PREFIX, true, &adopted);
        Ok(Self {
            config,
            harness: Arc::new(executor),
            redeem: None,
            profiles: None,
            lend: None,
            sandbox: Arc::new(Unconfined),
            sessions: Mutex::new(sessions),
            tools: Arc::new(tools::Tools::default()),
            changed: Notify::new(),
            // Unique across runner processes: a harness names its scratch dirs `run-<id>`, and a
            // run after a restart must never land in a dead session's.
            next_run: Mutex::new(now_ms()),
            docs_base: Mutex::new(HashMap::new()),
            versions: BTreeMap::new(),
        })
    }

    /// How leases are redeemed (`secrets::http_redeem`); without it a start with secrets fails.
    pub fn with_redeem(mut self, redeem: Redeem) -> Self {
        self.redeem = Some(redeem);
        self
    }

    /// Where a person's Claude profile is cached and how it is downloaded (`profile::http_fetch`); without
    /// it a start naming a profile runs without it.
    pub fn with_profiles(mut self, root: PathBuf, fetch: profile::Fetch) -> Self {
        self.profiles = Some((root, fetch));
        self
    }

    /// The cached tree of `req`'s profile, fetching it first. A profile that cannot be had is logged and the
    /// session starts without it: it is a convenience, never a reason to fail.
    async fn profile_tree(&self, req: &AgentStart) -> Option<PathBuf> {
        let sha = req.profile.as_deref()?;
        let got = match &self.profiles {
            Some((root, fetch)) => profile::ensure(root, sha, fetch).await,
            None => Err("this runner cannot download profiles".to_owned()),
        };
        got.map_err(|why| tracing::warn!(session = req.session, %why, "starting without the Claude profile"))
            .ok()
    }

    /// Whether this driver can take a lent login (`CAP_LENT_HOME` is listed only then).
    pub fn lends(&self) -> bool {
        self.lend.is_some() && self.redeem.is_some()
    }

    /// Where lent logins go (`<config root>/bound`) and how a rotated one goes back
    /// (`lent::http_give_back`). The `lent-*` homes a crash left are swept now.
    pub fn with_lending(mut self, homes: PathBuf, give_back: lent::GiveBack) -> Self {
        lent::sweep(&homes);
        self.lend = Some((homes, give_back));
        self
    }

    /// How a project repo's copy on the Core is read (`mirror::http_upstream`).
    pub fn with_mirror(self, up: crate::workspace::relay::Upstream) -> Self {
        self.harness.set_mirror_upstream(up);
        self
    }

    /// The Core's own runner: sessions get the heavy-job shims (`jobsock`).
    pub fn with_job_shims(self, socks: Arc<super::jobsock::JobSocks>, bin: PathBuf) -> Self {
        self.harness.set_job_shims(socks, bin);
        self
    }

    /// A project run's checkouts (P5-05): cloned from the Core's copies exactly as a session's are
    /// (leased by the Core to this runner, through the loopback relay), under a session id of the
    /// run's own. `Err` is why they could not be made.
    pub async fn run_workspace(
        &self,
        session: &str,
        workspace: &Workspace,
    ) -> Result<PathBuf, String> {
        self.harness
            .prepare_agent_workspace(session, 0, workspace, None)
            .await
    }

    /// Deletes what `run_workspace` made (or half made), saved work included: the run's helper
    /// holds its own copy by now, and a session's `session-wip` is never cleaned.
    pub fn discard_run_workspace(&self, session: &str) {
        self.harness.discard_agent_workspaces(session, false, &[]);
    }

    pub fn with_versions(mut self, versions: BTreeMap<String, String>) -> Self {
        self.versions = versions;
        self
    }

    /// Harnesses with a login of their own on this host, looked up now.
    pub fn own_logins(&self) -> Vec<String> {
        self.harness.own_logins()
    }

    pub fn versions(&self) -> &BTreeMap<String, String> {
        &self.versions
    }

    pub fn with_sandbox(mut self, sandbox: Arc<dyn Sandbox>) -> Self {
        self.sandbox = sandbox;
        self
    }

    pub fn info(&self) -> DriverInfo {
        DriverInfo {
            name: AGENT_DRIVER.to_owned(),
            commands: AGENT_OPS
                .iter()
                .chain(self.sandbox.capabilities())
                .chain([
                    &CAP_LIVE,
                    &ainkrad_proto::v2::OP_AGENT_MODE,
                    &ainkrad_proto::v2::OP_AGENT_ATTACH,
                    &ainkrad_proto::v2::OP_AGENT_DOCS,
                    &ainkrad_proto::v2::OP_AGENT_SUBAGENT_STOP,
                    &ainkrad_proto::v2::OP_AGENT_FILES,
                    &ainkrad_proto::v2::OP_AGENT_REVERT,
                    &ainkrad_proto::v2::OP_AGENT_WRITE,
                    &ainkrad_proto::v2::OP_AGENT_GIT,
                    &ainkrad_proto::v2::CAP_EFFORT,
                ])
                .chain(
                    self.config
                        .plan_limit
                        .then_some(&ainkrad_proto::v2::CAP_PLAN_LIMIT),
                )
                // E15-0: a runner that can serve the gateway also takes `gateway.call`.
                .chain(
                    self.sandbox
                        .capabilities()
                        .contains(&CAP_GATEWAY)
                        .then_some(&ainkrad_proto::v2::CAP_GATEWAY_CALL),
                )
                .chain(
                    (self.config.history_read && self.config.history_root.is_some())
                        .then_some(&ainkrad_proto::v2::CAP_HISTORY_READ),
                )
                .map(|o| (*o).to_owned())
                .collect(),
            capacity: self.config.capacity,
            slots: self.config.slots.clone(),
            // A read per session, and room for starts, messages, decisions and stops.
            // Also a tools poll per session (C4).
            streams: Some(self.config.capacity.saturating_mul(3).saturating_add(8)),
        }
    }

    /// The session's state and entries after `after`, waiting up to `wait_ms` for one.
    pub async fn read(&self, req: &AgentRead) -> Result<AgentEvents, StreamError> {
        let wait = Duration::from_millis(req.wait_ms.unwrap_or(0)).min(MAX_WAIT);
        let deadline = tokio::time::Instant::now() + wait;
        loop {
            let notified = self.changed.notified();
            let wake = {
                let mut all = self.sessions.lock().unwrap();
                let live = all.get_mut(&req.session).ok_or_else(no_session)?;
                ack(&self.config, &req.session, live, req.after);
                gw::ack(&self.config, &req.session, live, req.gw_after);
                let events = events(&req.session, live, req.after);
                // Reports the Core has not been shown yet end the wait too; ones it was shown and
                // has not acknowledged do not, or an unacknowledging Core would spin.
                let fresh = live.reports.fresh();
                if !events.entries.is_empty()
                    || !matches!(events.state, AgentState::Running | AgentState::Waiting)
                    || fresh
                {
                    live.reports.mark_shown();
                    if events.partial.is_some() {
                        live.partial.shown();
                    }
                    return Ok(events);
                }
                // A new partial ends it too, at most every `partial::EVERY` (the last piece at the
                // end of that gap), and only for a Core that listens (`partial_after`).
                let now = tokio::time::Instant::now();
                let due = live.partial.due(req.partial_after, now);
                if due.is_some_and(|at| at <= now) {
                    live.partial.shown();
                    return Ok(events);
                }
                if now >= deadline {
                    return Ok(events);
                }
                due.map_or(deadline, |at| at.min(deadline))
            };
            let _ = tokio::time::timeout_at(wake, notified).await;
        }
    }

    /// The harness-facing end of the connection tools (the MCP front calls through this).
    pub fn tools_port(&self) -> &tools::Tools {
        &self.tools
    }

    /// Starts `req`'s session, or answers with the one it already holds (a resent start).
    pub fn start(self: &Arc<Self>, req: AgentStart) -> Result<AgentEvents, StreamError> {
        if super::aitools::restart_pending() {
            return Err(refuse(
                ErrorCode::Busy,
                "this runner is about to restart to finish an update; try again in a moment",
            ));
        }
        if !valid_session(&req.session) {
            return Err(refuse(ErrorCode::InvalidArgs, "a session id is as_…"));
        }
        if req.session.starts_with(RUN_SESSION_PREFIX) {
            return Err(refuse(
                ErrorCode::InvalidArgs,
                "session ids starting as_run belong to project runs",
            ));
        }
        // A runner-bound account's home key names a dir of this runner: plain, never a path.
        if req
            .home
            .as_deref()
            .is_some_and(|h| !ainkrad_proto::v2::bound_key_ok(h))
        {
            return Err(refuse(ErrorCode::InvalidArgs, "a home key is a plain name"));
        }
        if req.home.is_some() && req.home_lease.is_some() {
            return Err(refuse(
                ErrorCode::InvalidArgs,
                "a session runs in a bound home or a lent one, never both",
            ));
        }
        if req.secrets.iter().any(|s| !secrets::valid_var(&s.var)) {
            return Err(refuse(
                ErrorCode::InvalidArgs,
                "a secret's var is [A-Z_][A-Z0-9_]*, and not one the runner sets itself",
            ));
        }
        // A grant is served only by a runner that has proven its gateway on this host.
        if req.gateway.is_some() && !self.sandbox.capabilities().contains(&CAP_GATEWAY) {
            return Err(refuse(
                ErrorCode::InvalidArgs,
                "this runner does not offer the auth gateway",
            ));
        }
        // The policy's isolation fields are checked here and again by the Core; a session that
        // needs more isolation than this runner's sandbox gives is refused, never run weaker.
        if let Some(why) = req.policy.problem() {
            return Err(refuse(ErrorCode::InvalidArgs, why));
        }
        if req.policy.plan && req.harness != PLAN_HARNESS {
            return Err(refuse(ErrorCode::InvalidArgs, NO_PLAN));
        }
        if let Some(min) = req.policy.required_tier()
            && !self.sandbox.tier().satisfies(min)
        {
            return Err(refuse(
                ErrorCode::InvalidArgs,
                format!(
                    "the session needs {} isolation and this runner offers {}",
                    min.as_str(),
                    self.sandbox.tier().as_str()
                ),
            ));
        }
        sub::early(&req, self.sandbox.as_ref())
            .map_err(|why| refuse(ErrorCode::InvalidArgs, why))?;
        let slots = &self.config.slots;
        if !slots.is_empty() && !slots.contains_key(&req.harness) {
            return Err(refuse(
                ErrorCode::InvalidArgs,
                "this runner offers no slot for that harness",
            ));
        }
        // The Core's built-in runner works in the session's place in the canonical workspace. A
        // runner with no workspace root keeps picking its own folder.
        let folder = match (&req.folder, &self.config.workspace_root) {
            (Some(f), Some(root)) => Some(
                session_folder(root, f, &req.session)
                    .map_err(|why| refuse(ErrorCode::InvalidArgs, why))?,
            ),
            _ => None,
        };
        let mut all = self.sessions.lock().unwrap();
        // A resent start is answered; an interrupted session is started again; one that ended is
        // started again only by a newer resume (a wake), so a resent resume never runs it twice.
        let woken = |l: &Live| {
            l.meta.state == AgentState::Ended && req.resume.is_some() && req.epoch > l.meta.epoch
        };
        if let Some(live) = all.get(&req.session)
            && live.meta.state != AgentState::Interrupted
            && !woken(live)
        {
            return Ok(events(&req.session, live, live.meta.last_seq));
        }
        let running: Vec<&Live> = all.values().filter(|l| holds_slot(l.meta.state)).collect();
        let of_harness = running
            .iter()
            .filter(|l| l.meta.harness == req.harness)
            .count();
        if running.len() >= self.config.capacity as usize
            || slots
                .get(&req.harness)
                .is_some_and(|n| of_harness >= one_at_a_time(&req.harness, *n as usize))
        {
            return Err(refuse(
                ErrorCode::Busy,
                "the agent driver is at its capacity",
            ));
        }
        let run = {
            let mut next = self.next_run.lock().unwrap();
            *next += 1;
            *next
        };
        let resumed = all.contains_key(&req.session);
        let live = all.entry(req.session.clone()).or_insert_with(|| Live {
            meta: Meta {
                harness: req.harness.clone(),
                state: AgentState::Running,
                last_seq: 0,
                acked: 0,
                harness_session: None,
                usage: None,
                outcome: None,
                epoch: 0,
                gw_acked: 0,
                plan_limit: None,
                folder: None,
                work_branch: None,
            },
            run,
            entries: VecDeque::new(),
            redactor: Redactor::new(),
            approvals: HashMap::new(),
            task: None,
            required: None,
            gateway: None,
            front: None,
            stopped: false,
            discard: false,
            granted: false,
            pending_limit: None,
            reports: gw::Reports::default(),
            gw_forwarding: false,
            drain_until: None,
            partial: partial::Partial::default(),
        });
        live.stopped = false;
        live.drain_until = None;
        live.granted = req.gateway.is_some();
        live.pending_limit = None;
        live.required = req.policy.required_tier();
        live.meta.state = AgentState::Running;
        live.meta.outcome = None;
        live.meta.plan_limit = None;
        live.meta.usage = None; // the last run's total is not this run's
        live.meta.epoch = req.epoch;
        live.run = run;
        save_meta(&self.config, &req.session, &live.meta);
        self.harness.set_session_folder(&req.session, folder);
        let me = Arc::clone(self);
        let session = req.session.clone();
        let task = tokio::spawn(async move { me.work(req, run, resumed).await });
        live.task = Some(task);
        let answer = events(&session, live, live.meta.last_seq);
        drop(all);
        self.changed.notify_waiters();
        Ok(answer)
    }

    /// Redeems and delivers the session's secrets, starts the harness and works it to its end.
    async fn work(self: Arc<Self>, req: AgentStart, run: i64, resumed: bool) {
        let session = req.session.clone();
        // A Core-held plan's login, lent for this session: held to the end of this task, its drop
        // (the end, a kill's abort, a failure) sends a rotation back and wipes the home.
        let mut lent_home = match self.lend_home(&req, run).await {
            Ok(h) => h,
            Err(why) => {
                if req.workspace.is_some() {
                    self.harness.cleanup_agent_workspace(&session, run).await;
                }
                return self.end(&session, failed(why, "account"));
            }
        };
        let home_key = req
            .home
            .clone()
            .or_else(|| lent_home.as_ref().map(|h| h.key().to_owned()));
        let job = Job {
            run,
            agent: 0,
            issue: None,
            harness: req.harness.clone(),
            model: req.model.clone().unwrap_or_default(),
            context_ref: session.clone(),
            workspace: req.workspace.clone(),
            token_cap: None,
            token_caps: Some(session_caps()),
            policy: req.policy.clone(),
            issue_key: None,
            instructions: req.instructions.clone(),
            account: home_key.as_deref().map(|h| ainkrad_proto::runner::Account {
                id: 0,
                label: "bound".to_owned(),
                config_dir: format!("{}/{h}", ainkrad_proto::v2::BOUND_HOME_DIR),
                credential_ref: None,
                credential_env: None,
            }),
            fallbacks: vec![],
            limits: None,
            resume_session: req.resume.clone(),
            prompt: req.prompt.clone(),
            repos: vec![],
            profile: self
                .profile_tree(&req)
                .await
                .filter(|_| req.harness == "claude"),
        };
        let workspace_prepared = req.workspace.is_some();
        let mut redactor = Redactor::new();
        for (name, value) in self.harness.secrets().await {
            redactor.known(&name, &value);
        }
        for value in lent_home.iter().flat_map(lent::LentHome::secrets) {
            redactor.known("lent login", &value);
        }
        // Held to the end of this task: dropping it (the end, a kill's abort) removes the files.
        let (mut delivered, run_token) = match self.deliver(&req, &mut redactor).await {
            Ok(d) => d,
            Err(why) => {
                if workspace_prepared {
                    self.harness.cleanup_agent_workspace(&session, run).await;
                }
                return self.end(&session, failed(why, "secrets"));
            }
        };
        self.with(&session, |live, _, _| live.redactor = redactor.clone());
        // The auth gateway: the key goes into its memory, the harness gets only the slot (a socket
        // and a forwarder). It is held by the session, so a stop or the end closes it.
        let mut gateway_env = Vec::new();
        if let Some(grant) = req.gateway.as_deref() {
            let dir = self.config.dir.join(&session);
            match crate::gateway::session::open(grant, self.redeem.as_ref(), &dir, &mut redactor)
                .await
            {
                Ok((gateway, env, events)) => {
                    gateway_env = env;
                    let meter = gateway.meter().clone();
                    let mut installed = false;
                    self.with(&session, |live, _, _| {
                        live.redactor = redactor.clone();
                        // A stop that arrived while the lease was redeemed wins: the gateway is
                        // dropped here, and the harness is never started.
                        if !live.stopped {
                            if let Some(limit) = live.pending_limit.take() {
                                gateway.meter().set_ceiling(limit);
                            }
                            // Reports a restart found still unacknowledged count from the start.
                            gateway.meter().set_unreported(live.reports.full());
                            live.gateway = Some(gateway);
                            installed = true;
                        }
                    });
                    self.forward_gateway(&session, events, meter, req.epoch);
                    if !installed {
                        return self
                            .stopped_before_start(&session, run, workspace_prepared)
                            .await;
                    }
                }
                Err(why) => {
                    if workspace_prepared {
                        self.harness.cleanup_agent_workspace(&session, run).await;
                    }
                    return self.end(&session, failed(redactor.text(&why), "gateway"));
                }
            }
        }
        let tools_env = self.start_front(&session);
        let hosts = std::env::var("CITADEL_GIT_HOSTS")
            .unwrap_or_default()
            .split(',')
            .map(str::to_owned)
            .collect::<Vec<_>>();
        let helper = match delivered.git_helper(&hosts) {
            Ok(h) => h,
            Err(_) => {
                return self.end(
                    &session,
                    failed("git credential setup failed".into(), "secrets"),
                );
            }
        };
        if let Some(workspace) = req.workspace.as_ref()
            && let Err(why) = self
                .harness
                .prepare_agent_workspace(&session, run, workspace, helper.as_deref())
                .await
        {
            self.harness.cleanup_agent_workspace(&session, run).await;
            return self.end(&session, failed(redactor.text(&why), "workspace"));
        }
        let mut env = delivered.env.clone();
        env.extend(gateway_env);
        env.extend(tools_env);
        // A session that holds an account (a leased key, or a gateway grant) is marked, so the
        // egress proxy drops forge hosts for it.
        if delivered.account || req.gateway.is_some() {
            env.push((crate::egress::ACCOUNT_SESSION.to_owned(), "1".to_owned()));
        }
        if let Err(why) = self.sandbox.prepare(&req, &mut env) {
            if workspace_prepared {
                self.harness.cleanup_agent_workspace(&session, run).await;
            }
            return self.end(&session, failed(why, "sandbox"));
        }
        if self.is_stopped(&session) {
            return self
                .stopped_before_start(&session, run, workspace_prepared)
                .await;
        }
        self.take_docs_baseline(&session, self.harness.work_dir(&job))
            .await;
        self.harness.session_env(run, Some(env));
        let started = match self.harness.start(&job).await {
            Ok(id) => id,
            Err(why) => {
                self.harness.session_env(run, None);
                if workspace_prepared {
                    self.harness.cleanup_agent_workspace(&session, run).await;
                }
                let why = redactor.text(&why);
                return self.end(&session, failed(why, "start"));
            }
        };
        for (name, value) in self.harness.run_secrets(&job) {
            redactor.known(&name, &value);
        }
        let entry = json!({"type": "started", "harness": req.harness, "resumed": resumed,
                           "sandbox": self.sandbox.name()});
        // A project's repos start on their base branch; this is the one their work moves to.
        let work_branch = (req.workspace.as_ref())
            .filter(|w| w.mirror.is_some())
            .map(|w| w.branch.clone());
        // A path that is not UTF-8 is not reported rather than reported mangled.
        let folder = (self.harness.work_dir(&job))
            .and_then(|p| p.to_str().map(str::to_owned))
            .filter(|p| p.starts_with('/'));
        self.with(&session, |live, cfg, s| {
            live.redactor = redactor;
            if started.is_some() {
                live.meta.harness_session = started;
            }
            if folder.is_some() {
                live.meta.folder = folder;
            }
            if work_branch.is_some() {
                live.meta.work_branch = work_branch;
            }
            push(cfg, s, live, entry);
        });
        if req.live {
            self.harness.control(run, Control::Live);
        }
        let (tx, mut rx) = mpsc::channel(64);
        let outcome = {
            let run = self.harness.run(&job, RunToken::new(run_token), tx);
            tokio::pin!(run);
            loop {
                tokio::select! {
                    Some(r) = rx.recv() => self.report(&session, r),
                    outcome = &mut run => break outcome,
                }
            }
        };
        while let Ok(r) = rx.try_recv() {
            self.report(&session, r);
        }
        self.harness.session_env(run, None);
        // The folder goes next: keep what the session wrote for a last import (`agent.docs` serves it).
        self.keep_final_docs(&session, self.harness.work_dir(&job))
            .await;
        let forget = self.may_forget(&session, &outcome).await;
        self.harness.cleanup_agent_workspace(&session, run).await;
        drop(delivered);
        // A refreshed lent login reaches the Core before the end does (review item 3): the
        // account's next session never starts on the token this one replaced.
        if let Some(home) = lent_home.take() {
            home.finish().await;
        }
        self.end(&session, outcome);
        if forget {
            self.forget_ended(&session);
        }
    }

    /// Whether the session's copies may go at its end (2026-12-03: "the session should not end
    /// while it holds uncommitted or unfinished work", and a clean end leaves nothing behind): a
    /// clean end (succeeded, or cancelled by a stop) whose repos hold no unsaved work, or whose stop
    /// discarded it. A failure or a token cap keeps everything for Try Again. Read before the
    /// cleanup, which moves the folder.
    async fn may_forget(&self, session: &str, outcome: &Outcome) -> bool {
        if !matches!(outcome, Outcome::Succeeded | Outcome::Cancelled { .. }) {
            return false;
        }
        let discard = self
            .sessions
            .lock()
            .unwrap()
            .get(session)
            .is_some_and(|l| l.discard);
        if discard {
            return true;
        }
        let Ok(root) = self.folder_of(session) else {
            return false; // no folder known: nothing is judged clean
        };
        tokio::task::spawn_blocking(move || git_state::unsaved_in(&root).is_empty())
            .await
            .unwrap_or(false)
    }

    /// Deletes everything the ended session left on this runner: its repo copies (saved ones too),
    /// its folder in the canonical workspace, its config and its private tmp.
    fn forget_ended(&self, session: &str) {
        self.harness.forget_agent_session(session);
        self.sandbox.forget(session);
        tracing::info!(session, "the ended session's files were removed");
    }

    /// Redeems `req`'s lent login (if any) and writes it into a home of this session alone. The
    /// bundle must be the harness's own credential files (`parse_bundle`); the reason never holds a value.
    async fn lend_home(
        &self,
        req: &AgentStart,
        run: i64,
    ) -> Result<Option<lent::LentHome>, String> {
        let Some(lease) = &req.home_lease else {
            return Ok(None);
        };
        let (Some(redeem), Some((homes, give))) = (self.redeem.as_ref(), self.lend.as_ref()) else {
            return Err("this runner cannot take a lent login".to_owned());
        };
        let leased = redeem(lease.clone()).await?;
        if !ainkrad_proto::v2::is_bound_secret(&leased.name) {
            return Err("the lent login is not a plan account's".to_owned());
        }
        let text = match leased.form {
            secrets::Form::File { .. } => {
                use base64::Engine;
                let bytes = base64::engine::general_purpose::STANDARD
                    .decode(leased.value.as_bytes())
                    .map_err(|_| "the lent login is not base64".to_owned())?;
                zeroize::Zeroizing::new(
                    String::from_utf8(bytes)
                        .map_err(|_| "the lent login is not text".to_owned())?,
                )
            }
            _ => leased.value,
        };
        let bundle = ainkrad_proto::v2::parse_bundle(&req.harness, &text).map_err(str::to_owned)?;
        lent::LentHome::make(
            homes,
            run,
            &req.harness,
            &req.session,
            bundle,
            Some(Arc::clone(give)),
        )
        .map(Some)
        .map_err(|e| format!("writing the lent login: {e}"))
    }

    /// Redeems each lease and delivers it to the session's private dir; the redactor learns
    /// every value first.
    async fn deliver(
        &self,
        req: &AgentStart,
        redactor: &mut Redactor,
    ) -> Result<(Delivered, String), String> {
        let mut leased = Vec::with_capacity(req.secrets.len());
        // The run's token for its MCP server (`RUN_TOKEN_VAR`): redacted like every leased
        // value, but kept out of the harness's environment; it goes to the harness's private 0600
        // MCP config only (`harness::files`).
        let mut run_token = String::new();
        // Each redeemed secret's name beside the variable it was granted under.
        let mut granted: Vec<(String, String)> = Vec::new();
        let mut modes: Vec<String> = Vec::new();
        if !req.secrets.is_empty() {
            let redeem = self
                .redeem
                .as_ref()
                .ok_or("this runner cannot redeem secrets")?;
            for grant in &req.secrets {
                let secret = redeem(grant.lease.clone()).await?;
                redactor.known(&secret.name, &secret.value);
                granted.push((secret.name.clone(), grant.var.clone()));
                modes.push(secret.delivery.clone());
                if grant.var == RUN_TOKEN_VAR {
                    run_token = secret.value.to_string();
                    continue;
                }
                leased.push((grant.var.clone(), secret));
            }
        }
        // The runner applies the broker's rule again, whatever the Core believed: an account
        // secret only in its harness's own variable, and no variable that redirects traffic.
        sub::problem(req, self.sandbox.as_ref(), &granted, &modes)?;
        if let Some(why) = ainkrad_proto::v2::account_var_problem(
            &req.harness,
            granted.iter().map(|(n, v)| (n.as_str(), v.as_str())),
        ) {
            return Err(why.to_owned());
        }
        if let Some(why) = gw::account_conflict(req.gateway.is_some(), &granted) {
            return Err(why.to_owned());
        }
        let delivered = secrets::deliver(&self.config.secrets_dir, &req.session, leased)
            .map_err(|e| format!("delivering the session's secrets: {e}"))?;
        Ok((delivered, run_token))
    }

    /// Runs `f` on the session, if it is still held.
    fn with(&self, session: &str, f: impl FnOnce(&mut Live, &AgentConfig, &str)) {
        if let Some(live) = self.sessions.lock().unwrap().get_mut(session) {
            f(live, &self.config, session);
        }
        self.changed.notify_waiters();
    }

    fn report(&self, session: &str, report: Report) {
        self.with(session, |live, cfg, s| {
            let body = match report {
                Report::Event(v) => {
                    // A live session's answer is over (`waiting`), or its next one began.
                    match (v["type"].as_str(), live.meta.state) {
                        (Some("waiting"), AgentState::Running) => {
                            live.meta.state = AgentState::Waiting;
                            save_meta(cfg, s, &live.meta);
                            // The turn is over: each repo it changed moves onto the session's branch.
                            git_state::adopt_later(&live.meta);
                        }
                        (Some("user_message"), AgentState::Waiting) => {
                            live.meta.state = AgentState::Running;
                            save_meta(cfg, s, &live.meta);
                        }
                        _ => {}
                    }
                    if v["type"] == "session_started"
                        && let Some(id) = v["id"].as_str()
                    {
                        live.meta.harness_session = Some(id.to_owned());
                    }
                    if cfg.plan_limit
                        && let Some(p) = signals::plan_limit(&v)
                    {
                        live.meta.plan_limit = Some(p);
                    }
                    v
                }
                Report::Usage(t) => {
                    live.meta.usage = Some(t);
                    return;
                }
                Report::Fallback {
                    harness,
                    model,
                    class,
                    reason,
                    ..
                } => json!({"type": "fallback", "harness": harness, "model": model,
                            "class": class, "reason": reason}),
                Report::Dropped { reason } => json!({"type": "dropped", "reason": reason}),
                Report::Progress { .. } => return,
                Report::Partial { thinking, text } => {
                    live.partial.add(thinking, &text, live.meta.last_seq + 1);
                    return;
                }
                Report::Approval {
                    id,
                    tool,
                    input,
                    timeout_secs,
                    reply,
                } => {
                    live.approvals.insert(id.clone(), reply);
                    json!({"type": "approval_request", "id": id, "tool": tool, "input": input,
                           "timeout_secs": timeout_secs})
                }
            };
            push(cfg, s, live, body);
        });
    }

    /// The session ended with `outcome`: its last entry, its state saved.
    fn end(&self, session: &str, outcome: Outcome) {
        self.with(session, |live, cfg, s| {
            let mut outcome = outcome;
            signals::stamp(&mut outcome, &live.meta.harness);
            if let Outcome::Failed { reason, .. } | Outcome::Cancelled { reason } = &mut outcome {
                *reason = live.redactor.text(reason);
            }
            live.task = None;
            live.gateway = None;
            live.front = None;
            // Calls waiting on the Core for this session end (C4).
            self.tools.forget(s);
            live.drain_until = live
                .gw_forwarding
                .then(|| std::time::Instant::now() + GW_DRAIN);
            live.approvals.clear();
            push(cfg, s, live, json!({"type": "ended", "outcome": outcome}));
            live.meta.state = AgentState::Ended;
            live.meta.outcome = Some(outcome);
            save_meta(cfg, s, &live.meta);
        });
    }

    pub fn send(&self, session: &str, text: String) -> Result<AgentEvents, StreamError> {
        self.running(session, |live, cfg| {
            let id = i64::try_from(live.meta.last_seq).unwrap_or(i64::MAX);
            let entry = json!({"type": "message", "text": text});
            self.harness
                .control(live.run, Control::Message { id, text });
            push(cfg, session, live, entry);
            if live.meta.state == AgentState::Waiting {
                live.meta.state = AgentState::Running;
                save_meta(cfg, session, &live.meta);
            }
            Ok(())
        })
    }

    pub fn decide(&self, req: AgentDecide) -> Result<AgentEvents, StreamError> {
        self.running(&req.session, |live, cfg| {
            let reply = live
                .approvals
                .remove(&req.request)
                .ok_or_else(|| refuse(ErrorCode::InvalidArgs, "no such tool request waiting"))?;
            reply.send(Answer {
                approved: req.approved,
                reply: req.reply.clone(),
            });
            let mut entry = json!({"type": "approval_decided", "id": req.request,
                               "approved": req.approved});
            // The Core approving by a project rule says which: kept as the entry's note.
            if req.approved
                && let Some(note) = &req.reply
            {
                entry["note"] = note.clone().into();
            }
            push(cfg, &req.session, live, entry);
            Ok(())
        })
    }

    /// The session's new permission policy (`agent.mode`, E3): its run's next tool calls are
    /// decided by it, and its harness takes the mode, live where it can (`Control::Policy`). A
    /// policy needing more isolation than the session started with is refused: that is another
    /// placement, not a mode.
    pub fn mode(&self, req: AgentMode) -> Result<AgentEvents, StreamError> {
        if let Some(why) = req.policy.problem() {
            return Err(refuse(ErrorCode::InvalidArgs, why));
        }
        self.running(&req.session, |live, cfg| {
            if req.policy.plan && live.meta.harness != PLAN_HARNESS {
                return Err(refuse(ErrorCode::InvalidArgs, NO_PLAN));
            }
            let held = |min| {
                live.required
                    .is_some_and(|have: Isolation| have.satisfies(min))
            };
            if req.policy.required_tier().is_some_and(|min| !held(min)) {
                return Err(refuse(
                    ErrorCode::InvalidArgs,
                    "the policy needs more isolation than the session started with",
                ));
            }
            let mut entry = json!({"type": "mode_changed", "mode": req.policy.mode.as_str(),
                               "plan": req.policy.plan});
            if let Some(effort) = &req.policy.effort {
                entry["effort"] = effort.clone().into();
            }
            self.harness
                .control(live.run, Control::Policy(req.policy.clone()));
            push(cfg, &req.session, live, entry);
            Ok(())
        })
    }

    /// Stops one sub-agent of the session (`agent.subagent_stop`): its run's harness is told
    /// (`Control::StopSubagent`), during a turn or between them; one that cannot ignores it.
    pub fn subagent_stop(&self, req: AgentSubagentStop) -> Result<AgentEvents, StreamError> {
        if !(1..=128).contains(&req.tool_use_id.len()) {
            return Err(refuse(
                ErrorCode::InvalidArgs,
                "a tool_use_id is 1 to 128 bytes",
            ));
        }
        self.running(&req.session, |live, _| {
            self.harness
                .control(live.run, Control::StopSubagent(req.tool_use_id.clone()));
            Ok(())
        })
    }

    /// Cancels the session (its tool call in flight finishes, then it ends; killed after
    /// `stop_grace`), or kills it now.
    pub fn stop(self: &Arc<Self>, req: AgentStop) -> Result<AgentEvents, StreamError> {
        let run = {
            let mut all = self.sessions.lock().unwrap();
            let live = all.get_mut(&req.session).ok_or_else(no_session)?;
            if !holds_slot(live.meta.state) {
                return Ok(events(&req.session, live, live.meta.last_seq));
            }
            // Esc: only the running answer stops; a tool call waiting on a reviewer is denied
            // so the harness is free to read the stop. A waiting session has none to stop.
            if req.turn {
                if live.meta.state == AgentState::Running {
                    for (_, reply) in live.approvals.drain() {
                        reply.send(Answer {
                            approved: false,
                            reply: Some("the turn was stopped".to_owned()),
                        });
                    }
                    self.harness.control(live.run, Control::Interrupt);
                }
                return Ok(events(&req.session, live, live.meta.last_seq));
            }
            // Closed before the harness is signalled: a stopped session can spend nothing more.
            // The marker keeps a start that is still redeeming its lease from going on after it.
            live.stopped = true;
            live.discard = req.discard;
            live.gateway = None;
            live.front = None;
            live.run
        };
        if req.kill {
            self.kill(&req.session, run);
        } else {
            self.harness.control(run, Control::Pause);
            let (me, session) = (Arc::clone(self), req.session.clone());
            tokio::spawn(async move {
                tokio::time::sleep(me.config.stop_grace).await;
                me.kill(&session, run);
            });
        }
        let all = self.sessions.lock().unwrap();
        let live = all.get(&req.session).ok_or_else(no_session)?;
        Ok(events(&req.session, live, live.meta.last_seq))
    }

    /// Aborts run `run` of the session (its harness is killed with it, and its secret files
    /// removed): ended as cancelled. A later run of the session is left alone.
    fn kill(self: &Arc<Self>, session: &str, run: i64) {
        let cancelled = Outcome::Cancelled {
            reason: "killed".to_owned(),
        };
        self.end_run(session, run, cancelled);
    }

    /// Aborts run `run` like `kill`, ending the session with `outcome`.
    fn end_run(self: &Arc<Self>, session: &str, run: i64, outcome: Outcome) {
        let task = {
            let mut all = self.sessions.lock().unwrap();
            match all.get_mut(session) {
                Some(l) if l.run == run && holds_slot(l.meta.state) => {
                    // The gateway goes before the harness is killed, as on a stop.
                    l.stopped = true;
                    l.gateway = None;
                    l.front = None;
                    l.task.take()
                }
                _ => return,
            }
        };
        let me = Arc::clone(self);
        let session = session.to_owned();
        tokio::spawn(async move {
            if let Some(task) = task {
                task.abort();
                let _ = task.await;
            }
            me.harness.session_env(run, None);
            let forget = me.may_forget(&session, &outcome).await;
            me.harness.cleanup_agent_workspace(&session, run).await;
            me.end(&session, outcome);
            if forget {
                me.forget_ended(&session);
            }
        });
    }

    /// The isolation this runner offers now, for its hello and heartbeats: what the sandbox
    /// provides this moment (a probe, not a setting), so a tier that goes away stops being offered.
    pub fn isolation(&self) -> IsolationCaps {
        IsolationCaps::of(self.sandbox.tier(), self.sandbox.kvm())
    }

    /// Ends, loudly, every running session whose policy requires more isolation than the
    /// sandbox gives now. It is never carried on at a weaker tier. Returns how many it ended.
    pub fn check_isolation(self: &Arc<Self>) -> usize {
        let offered = self.sandbox.tier();
        let lost: Vec<(String, i64, Isolation)> = {
            let all = self.sessions.lock().unwrap();
            all.iter()
                .filter(|(_, l)| holds_slot(l.meta.state))
                .filter_map(|(s, l)| Some((s.clone(), l.run, l.required?)))
                .filter(|(_, _, required)| !offered.satisfies(*required))
                .collect()
        };
        for (session, run, required) in &lost {
            tracing::error!(session, "the isolation tier went away; ending the session");
            let why = format!(
                "the {} isolation tier this session requires is no longer available on this runner (it offers {}); the session was ended, not continued at a weaker tier",
                required.as_str(),
                offered.as_str()
            );
            self.end_run(session, *run, failed(why, "isolation"));
        }
        lost.len()
    }

    /// Re-checks the sandbox every `every` for as long as the driver lives (E8a-09.3).
    pub fn watch_isolation(self: &Arc<Self>, every: Duration) -> tokio::task::JoinHandle<()> {
        let weak = Arc::downgrade(self);
        tokio::spawn(async move {
            loop {
                tokio::time::sleep(every).await;
                let Some(me) = weak.upgrade() else { return };
                me.check_isolation();
            }
        })
    }

    fn running(
        &self,
        session: &str,
        f: impl FnOnce(&mut Live, &AgentConfig) -> Result<(), StreamError>,
    ) -> Result<AgentEvents, StreamError> {
        let answer = {
            let mut all = self.sessions.lock().unwrap();
            let live = all.get_mut(session).ok_or_else(no_session)?;
            if !holds_slot(live.meta.state) {
                return Err(refuse(ErrorCode::InvalidArgs, "the session is not running"));
            }
            f(live, &self.config)?;
            events(session, live, live.meta.last_seq)
        };
        self.changed.notify_waiters();
        Ok(answer)
    }

    /// The sessions it holds and their state, for tests and logs.
    pub fn states(&self) -> BTreeMap<String, AgentState> {
        let all = self.sessions.lock().unwrap();
        all.iter().map(|(k, l)| (k.clone(), l.meta.state)).collect()
    }

    /// The sessions with work in flight, which a pending restart waits for: running, with a live
    /// task, and not parked on a tool approval. A session waiting for a person (its next message,
    /// or a decision on a tool call) is not work, nor is one whose task is gone without an end (a
    /// panic): neither ever goes idle by itself.
    pub fn busy(&self) -> Vec<String> {
        let all = self.sessions.lock().unwrap();
        all.iter()
            .filter(|(_, l)| {
                l.meta.state == AgentState::Running
                    && l.approvals.is_empty()
                    && l.task.as_ref().is_some_and(|t| !t.is_finished())
            })
            .map(|(k, _)| k.clone())
            .collect()
    }
}

/// A SIGKILLed runner cannot run `Proc::drop`; reap the process groups recorded by its
/// children before deleting their secret directories. Pgid files are removed by normal drops,
/// so a file here is evidence of an orphan from a dead runner.
fn reap_orphans(dir: &std::path::Path) {
    let Ok(sessions) = std::fs::read_dir(dir) else {
        return;
    };
    for session in sessions.flatten() {
        let path = session.path().join("pgid");
        let Ok(text) = std::fs::read_to_string(&path) else {
            continue;
        };
        ainkrad_harness::reap_group(&text);
        let _ = std::fs::remove_file(path);
    }
}

/// A session whose harness runs or waits for its user: it holds one of the driver's slots.
fn holds_slot(state: AgentState) -> bool {
    matches!(state, AgentState::Running | AgentState::Waiting)
}

fn no_session() -> StreamError {
    refuse(ErrorCode::InvalidArgs, ainkrad_proto::v2::NO_SESSION)
}

fn failed(reason: String, step: &str) -> Outcome {
    Outcome::Failed {
        reason,
        fingerprint: Some(step.to_owned()),
    }
}

/// Appends `body` (redacted) as the session's next entry, on disk too.
fn push(cfg: &AgentConfig, session: &str, live: &mut Live, mut body: Value) {
    live.redactor.stream_json(&mut body);
    if body.to_string().len() > MAX_ENTRY_BYTES {
        body = json!({"type": "truncated"});
    }
    live.partial.kept(body["type"].as_str());
    live.meta.last_seq += 1;
    let entry = TranscriptEntry {
        seq: live.meta.last_seq,
        at: now_ms(),
        body,
    };
    let path = cfg.dir.join(session).join("transcript.jsonl");
    let line = serde_json::to_string(&entry).expect("an entry serializes") + "\n";
    let written = std::fs::metadata(&path)
        .ok()
        .filter(|m| m.len() >= MAX_TRANSCRIPT_BYTES)
        .map_or_else(
            || secrets::private_file(&path, true).and_then(|mut f| f.write_all(line.as_bytes())),
            |_| Ok(()),
        );
    if let Err(e) = written {
        tracing::error!(session, error = %e, "appending to a transcript failed");
    }
    live.entries.push_back(entry);
    if live.entries.len() > cfg.max_entries {
        live.entries.pop_front();
    }
}

/// The Core holds up to `after`: what it holds is dropped here (and noted on disk).
fn ack(cfg: &AgentConfig, session: &str, live: &mut Live, after: u64) {
    let after = after.min(live.meta.last_seq);
    if after <= live.meta.acked {
        return;
    }
    while live.entries.front().is_some_and(|e| e.seq <= after) {
        live.entries.pop_front();
    }
    live.meta.acked = after;
    save_meta(cfg, session, &live.meta);
    // Everything delivered and nothing more to come: the transcript file goes, the state stays.
    if live.meta.state == AgentState::Ended && after == live.meta.last_seq {
        let _ = std::fs::remove_file(cfg.dir.join(session).join("transcript.jsonl"));
    }
}

/// The session's answer with its entries after `after`; a `gap` entry first when entries the
/// Core never read were dropped.
fn events(session: &str, live: &Live, after: u64) -> AgentEvents {
    let mut entries = Vec::new();
    let first = live
        .entries
        .front()
        .map_or(live.meta.last_seq + 1, |e| e.seq);
    if after + 1 < first && after < live.meta.last_seq {
        entries.push(TranscriptEntry {
            seq: first - 1,
            at: now_ms(),
            body: json!({"type": "gap", "from": after + 1, "to": first - 1}),
        });
    }
    let mut bytes: usize = 0;
    for entry in live
        .entries
        .iter()
        .filter(|e| e.seq > after)
        .take(READ_BATCH)
    {
        let size = serde_json::to_vec(entry).map_or(0, |v| v.len());
        if !entries.is_empty() && bytes.saturating_add(size) > MAX_BATCH_BYTES {
            break;
        }
        bytes = bytes.saturating_add(size);
        entries.push(entry.clone());
    }
    // An ended session whose gateway is still handing over its last reports is not over yet.
    let draining = live.meta.state == AgentState::Ended
        && live.gw_forwarding
        && live
            .drain_until
            .is_some_and(|t| std::time::Instant::now() < t);
    AgentEvents {
        session: session.to_owned(),
        state: if draining {
            AgentState::Running
        } else {
            live.meta.state
        },
        last_seq: live.meta.last_seq,
        entries,
        harness_session: live.meta.harness_session.clone(),
        usage: live.meta.usage,
        outcome: if draining {
            None
        } else {
            live.meta.outcome.clone()
        },
        gateway: live.reports.batch(),
        plan_limit: live.meta.plan_limit.clone(),
        folder: live.meta.folder.clone(),
        partial: live.partial.view(&live.redactor),
    }
}

/// How long an ended session reads as running while its gateway hands over its last reports.
const GW_DRAIN: Duration = Duration::from_secs(10);

fn save_meta(cfg: &AgentConfig, session: &str, meta: &Meta) {
    let dir = cfg.dir.join(session);
    let saved = secrets::private_dir(&dir).and_then(|()| {
        let tmp = dir.join("meta.json.tmp");
        let mut f = secrets::private_file(&tmp, false)?;
        f.write_all(&serde_json::to_vec(meta).expect("meta serializes"))?;
        f.sync_all()?;
        std::fs::rename(tmp, dir.join("meta.json"))
    });
    if let Err(e) = saved {
        tracing::error!(session, error = %e, "saving a session's state failed");
    }
}

/// Every session under `cfg.dir`, with its unacknowledged entries; one that was running is now
/// `interrupted` (its harness went with the process that ran it).
fn reload(cfg: &AgentConfig) -> HashMap<String, Live> {
    let mut out = HashMap::new();
    let Ok(dirs) = std::fs::read_dir(&cfg.dir) else {
        return out;
    };
    for d in dirs.flatten() {
        let session = d.file_name().to_string_lossy().into_owned();
        if !valid_session(&session) {
            continue;
        }
        let Some(mut meta) = std::fs::read(d.path().join("meta.json"))
            .ok()
            .and_then(|b| serde_json::from_slice::<Meta>(&b).ok())
        else {
            continue;
        };
        if !cfg.plan_limit {
            meta.plan_limit = None;
        }
        // A tools socket a crashed runner left is of no session now.
        let _ = std::fs::remove_file(tools::sock::socket_in(&d.path()));
        let text = std::fs::read_to_string(d.path().join("transcript.jsonl")).unwrap_or_default();
        let mut entries: VecDeque<TranscriptEntry> = text
            .lines()
            .filter_map(|l| serde_json::from_str::<TranscriptEntry>(l).ok())
            .filter(|e| e.seq > meta.acked)
            .collect();
        while entries.len() > cfg.max_entries {
            entries.pop_front();
        }
        if let Some(last) = entries.back() {
            meta.last_seq = meta.last_seq.max(last.seq);
        }
        let mut live = Live {
            meta,
            run: 0,
            entries,
            redactor: Redactor::new(),
            approvals: HashMap::new(),
            task: None,
            required: None,
            gateway: None,
            front: None,
            stopped: false,
            discard: false,
            granted: false,
            pending_limit: None,
            reports: gw::Reports::default(),
            gw_forwarding: false,
            drain_until: None,
            partial: partial::Partial::default(),
        };
        live.reports = gw::Reports::load(cfg, &session, &live.meta);
        // A socket a dead runner left is no gateway: nothing listens on it.
        let _ = std::fs::remove_file(crate::gateway::socket_in(&d.path()));
        if holds_slot(live.meta.state) {
            tracing::warn!(
                session,
                "a session's harness went with the last runner process"
            );
            live.meta.state = AgentState::Interrupted;
            push(
                cfg,
                &session,
                &mut live,
                json!({"type": "interrupted", "reason": "the runner restarted"}),
            );
            save_meta(cfg, &session, &live.meta);
        }
        out.insert(session, live);
    }
    out
}

#[cfg(test)]
mod live_tests;
#[cfg(test)]
mod tests;
