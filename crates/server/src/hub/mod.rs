//! The runner hub (E1-11.2, E1-11.4, E1-11.6): where paired runners connect (`connect`,
//! protocol v2 over a WebSocket at `/runner/v2/connect`) and how the Core's modules send them
//! commands.
//!
//! - **Connections.** One live connection per runner device: a newer one replaces the older,
//!   which is closed with `close_code::REPLACED` (4009). Revocation closes with 4001, a
//!   stopping Core with 1012, a runner silent past three heartbeats with 1001.
//! - **Capabilities.** A runner's `hello` lists its drivers and the ops each takes. The hub
//!   sends only an advertised op; any other is refused here with `unsupported_command` and
//!   never reaches the runner.
//! - **Routing.** [`Hub::dispatch`] opens a command stream (odd ids, never reused while the
//!   Core runs) and hands back its frames as a [`Dispatched`] stream: `output` frames, then one
//!   `result` or `error`. [`Hub::noop`] is the no-op command end to end.
//! - **Backpressure.** At most `min(sum of the runner's driver capacities, max_inflight)`
//!   commands in flight per runner (`busy` past it); a driver that declares its own `streams`
//!   (`agent`, E2-08.1: its sessions outlive its commands) is counted apart, against that, a bounded send queue per connection
//!   (`busy` when full; a send stuck past `send_timeout` closes with 1013), and per-stream
//!   credit for `output`: a runner may send `STREAM_WINDOW` bytes, and more only as the
//!   dispatcher reads them (`credit`). Output past its credit fails the stream.
//! - **Resume by `seq`.** A command stream outlives its connection. The hub keeps every frame
//!   it sent on a stream in flight and counts the runner's. When the same runner process
//!   (`hello.boot`) reconnects within `resume`, the hub resends what the runner says it did not
//!   receive and lists what it received itself (`welcome.streams`); the runner resends the
//!   rest. A runner frame seen before (its `seq` is below the count) is dropped, so an answer
//!   arrives once. After the last frame the hub sends `close`: the runner may forget the stream.
//! - **Loss.** A command is reported `lost` to its dispatcher, exactly once, when its runner
//!   does not come back within `resume`, or comes back as another process (another `boot`).
//!   Nothing follows a `lost`.
//! - **Health** ([`Hub::runners`]): online, degraded (silent past two heartbeats), last seen,
//!   drivers, capacity and load, for the API (`api::v1::runners`) and the `runner.*` events.

use std::collections::{HashMap, HashSet, VecDeque};
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::sync::{Arc, Mutex};
use std::time::Duration;

use ainkrad_proto::v2::{
    Body, CAP_GATEWAY, CAP_LOGIN, Capacity, Close, Command, Control, Credit, DriverInfo, ErrorCode,
    FEATURE_PTY_SSH, Frame, Heartbeat, HostLoad, IsolationCaps, OP_AGENT_LIMIT, OP_AGENT_READ,
    OP_GATEWAY_TEST, OP_LOGIN_CANCEL, OP_LOGIN_CODE, OP_LOGIN_START, OP_PTY_ATTACH, OP_PTY_OPEN,
    OP_SYNC_DROP, OP_SYNC_MANIFEST, OP_SYNC_PULL, OP_SYNC_PUSH, OP_SYNC_WATCH, RunnerHello,
    STREAM_WINDOW, StreamError, StreamState, SyncEvent,
};
use tokio::sync::{Notify, mpsc};

mod conn;
pub mod connect;

/// Proof that a command's caller stepped up for it (handshake spec §8): what
/// [`Hub::dispatch_elevated`] takes. Nothing outside the crate can make one, so no module can
/// send anything but `noop` (`exec.run`, `pty.*`) without the gate (security review RH5). No
/// route sends those yet; the one that does mints this after its destructive check.
#[derive(Debug, Clone, Copy)]
pub struct Elevated(());

/// The only commands [`Hub::dispatch_run_housekeeping`] sends.
#[derive(Debug)]
pub enum RunHousekeeping {
    Stop(ainkrad_proto::v2::RunStop),
    Status(ainkrad_proto::v2::RunStatusReq),
    /// Read-only: service metrics and log lines (P5-04).
    Observe(ainkrad_proto::v2::RunObserveReq),
}

impl Elevated {
    /// For tests that drive the hub directly.
    #[cfg(any(test, feature = "test-support"))]
    pub fn for_tests() -> Self {
        Self(())
    }
}

/// How the hub paces and bounds connections.
#[derive(Debug, Clone)]
pub struct HubConfig {
    /// Between heartbeats each way; silent for three is dead. Under the gateway's idle cut.
    pub heartbeat: Duration,
    /// From the upgrade to the runner's proof.
    pub handshake: Duration,
    /// A send to the runner blocked this long closes the connection (1013).
    pub send_timeout: Duration,
    /// Commands in flight per runner, whatever its drivers claim.
    pub max_inflight: usize,
    /// How long a disconnected runner's commands wait for it to come back.
    pub resume: Duration,
    /// Plain HTTP from a loopback TCP peer (`serve --allow-plain-runner`), whose proof then has
    /// no channel binding. Off by default (security review RH2): another process on the host
    /// that sits between a runner and the Core could pass both proofs through. A Unix-socket
    /// peer of the Core's own user is always allowed.
    pub allow_plain_loopback: bool,
    /// One-minute load per CPU past which a runner's host is refused new commands (`busy`,
    /// E2-15.2): saturated, so the work it already has is not starved.
    pub max_host_load: f64,
}

impl Default for HubConfig {
    fn default() -> Self {
        Self {
            heartbeat: Duration::from_secs(15),
            handshake: Duration::from_secs(10),
            send_timeout: Duration::from_secs(10),
            max_inflight: 64,
            resume: Duration::from_secs(60),
            allow_plain_loopback: false,
            max_host_load: 4.0,
        }
    }
}

/// Credit grants a stream remembers for a resume. Past it the two oldest merge into one that
/// spans both `seq`s. A resume that falls inside a merged span cannot tell how much of it the
/// runner got, so it resends the whole span and tolerates that much output past the credit
/// (`Pending::slack`): memory stays bounded and the stream neither fails nor stalls.
const CREDIT_KEEP: usize = 64;

/// Frames queued per connection before `dispatch` answers `busy`.
const OUT_QUEUE: usize = 256;

/// The live connection of a runner.
struct Conn {
    generation: u64,
    out: mpsc::Sender<Frame>,
    /// Told when a newer connection replaces this one.
    replaced: Arc<Notify>,
}

/// A command in flight: where its frames go, every frame the Core sent on it (for resume),
/// how many runner frames arrived, and the runner's output credit left.
struct Pending {
    to: mpsc::UnboundedSender<Body>,
    /// Core frames kept for a resend, each with its `seq`: the command (a terminal's is dropped
    /// once `opened` shows the runner has it) and the closing `close`. Terminal input and credit
    /// are never kept here.
    sent: Vec<Frame>,
    /// Credit grants not yet known to be received, `(first seq, last seq, bytes)`: sent once,
    /// resent on a resume as one frame (see [`CREDIT_KEEP`]).
    credits: Vec<(u64, u64, u64)>,
    /// Output the runner may send past `credit`: what a resume over-granted at most.
    slack: u64,
    next_sent: u64,
    received: u64,
    credit: u64,
    /// A `pty.open`/`pty.attach` stream: it may carry one `opened` and credited `snapshot`s.
    terminal: bool,
    /// A `port.open` stream (P6-01) or a `sync.push` (E15-2): the runner's `credit` for the Core's bytes
    /// reaches the dispatcher.
    port: bool,
    /// A `sync.watch` stream (E15-2): the runner's `sync_event` controls, metered like output.
    watch: bool,
    opened: bool,
    /// The driver, when it declares its own `streams` (counted apart).
    own: Option<String>,
}

impl Pending {
    /// The next Core frame on this stream, kept for a resend.
    fn frame(&mut self, stream: u64, body: Body) -> Frame {
        let f = Frame::new(stream, self.next_sent, body);
        self.next_sent = self.next_sent.saturating_add(1);
        self.sent.push(f.clone());
        f
    }

    /// A frame that is not kept for a resend: typed input and credit.
    fn ephemeral(&mut self, stream: u64, body: Body) -> Frame {
        let f = Frame::new(stream, self.next_sent, body);
        self.next_sent = self.next_sent.saturating_add(1);
        f
    }
}

struct Runner {
    name: String,
    hello: RunnerHello,
    conn: Option<Conn>,
    /// Bumped by every connection: a resume timer of an older one does nothing.
    epoch: u64,
    inflight: HashMap<u64, Pending>,
    /// Unix seconds of the last frame.
    last_seen: i64,
    degraded: bool,
    /// The host's load as last reported (hello or heartbeat); `None` until one.
    load: Option<HostLoad>,
    /// Unix seconds of the latest connection.
    since: i64,
    /// What it last reported (hello or heartbeat); `None` from a runner before protocol 2.1.
    capacity: Option<Capacity>,
    /// (unix seconds, cpu %, free RAM %) of its last [`SAMPLES`] capacity reports.
    samples: VecDeque<(i64, u8, u8)>,
}

/// Capacity reports kept per runner.
const SAMPLES: usize = 8;
/// The span `sustained_full` looks at, and the fewest reports that make a span.
const FULL_WINDOW: i64 = 60;
const FULL_MIN_SAMPLES: usize = 3;

/// `capacity` as a sample at `now`: (cpu %, free RAM %).
fn sample_of(c: &Capacity) -> (u8, u8) {
    let free = match c
        .mem_free_mb
        .saturating_mul(100)
        .checked_div(c.mem_total_mb)
    {
        None => 100,
        Some(p) => u8::try_from(p.min(100)).unwrap_or(100),
    };
    (c.cpu_pct, free)
}

/// Whether every sample of the last 60 s shows cpu above 85 or free RAM below 15%, over at least
/// three samples (one spike is not a full host).
pub(crate) fn sustained_full(samples: &VecDeque<(i64, u8, u8)>, now: i64) -> bool {
    let recent: Vec<_> = samples
        .iter()
        .filter(|s| now - s.0 <= FULL_WINDOW)
        .collect();
    recent.len() >= FULL_MIN_SAMPLES && recent.iter().all(|s| s.1 > 85 || s.2 < 15)
}

/// A runner as hardware sees it (`Hub::hardware`). Sessions and jobs live in the Core's tables;
/// `hardware::view` adds them.
#[derive(Debug, Clone, PartialEq)]
pub struct HwState {
    pub device: String,
    pub name: String,
    pub online: bool,
    pub degraded: bool,
    pub os: Option<String>,
    pub arch: Option<String>,
    pub capacity: Option<Capacity>,
    pub sustained_full: bool,
}

/// Whether a driver's command `listed` offers `op`: itself, or (KAN-435) the `gateway` capability
/// for the two ops that capability brings, `agent.limit` and `gateway.test`, `gateway-call` for
/// `gateway.call` (E15-0), or (KAN-441) the
/// `login` capability for the three `login.*` ops. A runner lists a capability beside the agent
/// driver's five ops and never its ops by name, so matching the op's name alone would refuse them
/// against every real runner.
fn offers(listed: &str, op: &str) -> bool {
    listed == op
        || (listed == CAP_GATEWAY && matches!(op, OP_AGENT_LIMIT | OP_GATEWAY_TEST))
        || (listed == ainkrad_proto::v2::CAP_GATEWAY_CALL
            && op == ainkrad_proto::v2::OP_GATEWAY_CALL)
        || (listed == ainkrad_proto::v2::CAP_TOOLS && op == ainkrad_proto::v2::OP_AGENT_TOOLS)
        || (listed == ainkrad_proto::v2::CAP_PLAN_CHECK && op == ainkrad_proto::v2::OP_PLAN_CHECK)
        || (listed == ainkrad_proto::v2::CAP_HISTORY_READ
            && op == ainkrad_proto::v2::OP_HISTORY_READ)
        || (listed == CAP_LOGIN && matches!(op, OP_LOGIN_START | OP_LOGIN_CODE | OP_LOGIN_CANCEL))
        // A runner-bound sign-in (E7-4): `login-bound:<harness>` brings the start, wait and cancel ops.
        || (listed.starts_with(ainkrad_proto::v2::CAP_LOGIN_BOUND)
            && matches!(
                op,
                OP_LOGIN_START
                    | OP_LOGIN_CANCEL
                    | ainkrad_proto::v2::OP_LOGIN_WAIT
                    | ainkrad_proto::v2::OP_LOGIN_INPUT
                    | ainkrad_proto::v2::OP_LOGIN_SCREEN
            ))
        || (listed == CAP_LOGIN && op == ainkrad_proto::v2::OP_LOGIN_WAIT)
        || (listed == ainkrad_proto::v2::CAP_LOGIN_WIPE && op == ainkrad_proto::v2::OP_LOGIN_WIPE)
        || (listed == ainkrad_proto::v2::CAP_LOGIN_EXPORT
            && op == ainkrad_proto::v2::OP_LOGIN_EXPORT)
        || (listed == ainkrad_proto::v2::CAP_SYNC
            && matches!(
                op,
                OP_SYNC_MANIFEST | OP_SYNC_PUSH | OP_SYNC_PULL | OP_SYNC_WATCH | OP_SYNC_DROP
            ))
}

/// What a `sync_event` costs against its stream's credit: its paths and inline bytes, and a fixed
/// 256 per entry. The same count grants it back when the dispatcher takes it.
fn event_cost(e: &SyncEvent) -> u64 {
    let paths = e.put.iter().map(|p| p.path.len() + 256).sum::<usize>()
        + e.delete.iter().map(|p| p.len() + 64).sum::<usize>()
        + e.inline
            .iter()
            .map(|i| i.path.len() + i.data.len())
            .sum::<usize>();
    paths as u64 + 64
}

impl Runner {
    fn advertises(&self, op: &str) -> bool {
        self.hello
            .drivers
            .iter()
            .any(|d| d.commands.iter().any(|c| offers(c, op)))
    }

    fn capacity(&self, max: usize) -> usize {
        let sum: u64 = self
            .hello
            .drivers
            .iter()
            .map(|d| u64::from(d.streams.unwrap_or(d.capacity)))
            .sum();
        usize::try_from(sum).unwrap_or(usize::MAX).min(max)
    }

    /// Whether one more `op` is over a cap: its driver's own `streams` (E2-08.1), or else the
    /// capacity the drivers without their own share; and `max` in all.
    fn full(&self, op: &str, max: usize) -> (bool, Option<String>) {
        let d = self
            .hello
            .drivers
            .iter()
            .find(|d| d.commands.iter().any(|c| offers(c, op)));
        let own = d.and_then(|d| d.streams.map(|s| (d.name.clone(), s)));
        let count = |name: Option<&str>| {
            self.inflight
                .values()
                .filter(|p| p.own.as_deref() == name)
                .count()
        };
        let full = self.inflight.len() >= max
            || match &own {
                Some((name, streams)) => count(Some(name)) >= *streams as usize,
                None => {
                    let shared: u64 = self
                        .hello
                        .drivers
                        .iter()
                        .filter(|d| d.streams.is_none())
                        .map(|d| u64::from(d.capacity))
                        .sum();
                    count(None) as u64 >= shared
                }
            };
        (full, own.map(|o| o.0))
    }

    /// Every command in flight is reported `lost`, once.
    fn lose_all(&mut self) {
        for (_, p) in self.inflight.drain() {
            let _ = p.to.send(Body::Error(StreamError::new(
                ErrorCode::Lost,
                "the runner went while the command was in flight; it may or may not have run",
            )));
        }
    }
}

/// The AI tools a runner may report an install of.
const REPORTED_TOOLS: [&str; 4] = ["claude", "codex", "opencode", "agy"];

/// Control characters, and the bidi marks and isolates that reorder text on screen.
fn plain(s: &str, max: usize) -> String {
    s.chars()
        .filter(|c| {
            !c.is_control()
                && !matches!(c, '\u{061c}' | '\u{200e}' | '\u{200f}' | '\u{202a}'..='\u{202e}' | '\u{2066}'..='\u{2069}')
        })
        .take(max)
        .collect()
}

/// A runner's report as the Core keeps it: a known tool only, text cut and cleaned, secrets masked, percent at most 100.
pub(crate) fn sanitize_report(
    mut rep: ainkrad_proto::v2::RunnerReport,
) -> ainkrad_proto::v2::RunnerReport {
    let redactor = ainkrad_proto::redact::Redactor::new();
    let words = |s: &str, max: usize| plain(&redactor.text(&plain(s, max)), max);
    rep.install = rep.install.and_then(|mut i| {
        REPORTED_TOOLS.contains(&i.tool.as_str()).then(|| {
            i.percent = i.percent.min(100);
            i.step = words(&i.step, 200);
            i.reason = i.reason.map(|r| words(&r, 600));
            i
        })
    });
    rep.home = rep.home.map(|h| plain(&h, 512)).filter(|h| !h.is_empty());
    rep.last_error = rep
        .last_error
        .map(|e| words(&e, 500))
        .filter(|e| !e.is_empty());
    rep
}

/// A runner as the hub sees it (`Hub::runners`).
#[derive(Debug, Clone, PartialEq)]
pub struct RunnerState {
    pub online: bool,
    pub degraded: bool,
    /// Unix seconds.
    pub last_seen: i64,
    pub version: String,
    pub drivers: Vec<DriverInfo>,
    pub capacity: usize,
    /// Commands in flight.
    pub load: usize,
    /// The host's load as last reported; `None` until a hello or heartbeat carries one
    /// (E2-15.2).
    pub host_load: Option<HostLoad>,
    /// The isolation the runner offers now (E8a-09): its hello's, then its latest heartbeat's.
    /// `None` for a runner that never reported any, which offers no guarantee.
    pub isolation: Option<IsolationCaps>,
    /// The CPU architecture it said in its hello (`aarch64`, `x86_64`).
    pub arch: Option<String>,
    /// The OS it said in its hello (`linux`, `macos`); `None` if it never said.
    pub os: Option<String>,
}

pub struct Hub {
    pub config: HubConfig,
    /// This Core process's random id (`welcome.boot`).
    pub boot: String,
    runners: Mutex<HashMap<String, Runner>>,
    generations: AtomicU64,
    /// The next command stream id: odd, and never reused while the Core runs.
    streams: AtomicU64,
    /// Runner connection tasks alive (handshake included); `drained` waits for zero.
    live: tokio::sync::watch::Sender<usize>,
    /// The one [`SshAgentLine`] was handed out.
    ssh_agent_taken: AtomicBool,
    /// Workspace sync (E15-2): the leases and the live session watches.
    pub sync: crate::workspace::sync::Registry,
    /// Devices whose hardware view changed since the last flush (`hardware::changed_loop`).
    hw_dirty: Mutex<HashSet<String>>,
    hw_notify: Notify,
}

/// The only way to send `ssh.agent.load` / `ssh.agent.drop` (Leyline Mac-direct). It has no public
/// constructor: [`Hub::take_ssh_agent_line`] hands out ONE per hub, to the first caller, and every
/// later call gets `None`. Leyline's `direct.rs` takes it on first use and keeps it in a private
/// static, behind entry points that take the gate's `Authorized`; any other code that takes it
/// first makes Mac-direct fail closed. A test (`modules/leyline/module/tests/ssh_agent_callers.rs`)
/// also fails if any file of the workspace but `direct.rs` calls `take_ssh_agent_line`.
pub struct SshAgentLine {
    hub: std::sync::Weak<Hub>,
}

impl SshAgentLine {
    /// This line was taken from `hub`.
    pub fn serves(&self, hub: &Arc<Hub>) -> bool {
        std::ptr::eq(self.hub.as_ptr(), Arc::as_ptr(hub))
    }

    /// The hub is gone (only a test drops one).
    pub fn is_dead(&self) -> bool {
        self.hub.strong_count() == 0
    }

    /// Sends one agent op. Neither carries a key (the runner redeems leases), and only these two
    /// commands can be sent here.
    pub fn dispatch(
        &self,
        runner: &str,
        command: ainkrad_proto::v2::SshAgentCommand,
    ) -> Result<Dispatched, StreamError> {
        let hub = self
            .hub
            .upgrade()
            .ok_or_else(|| err(ErrorCode::Offline, "the runner is not connected"))?;
        hub.send_command(runner, command.into())
    }
}

/// A dispatched command's frames: `output` (and a terminal's `control`), then one `result` or
/// `error` (`lost` included).
pub struct Dispatched {
    pub stream: u64,
    runner: String,
    hub: Arc<Hub>,
    rx: mpsc::UnboundedReceiver<Body>,
}

impl Dispatched {
    /// The next frame; `None` after the last. Reading `output` grants the runner as much credit.
    pub async fn next(&mut self) -> Option<Body> {
        let body = self.rx.recv().await?;
        let read = match &body {
            Body::Output(o) => Some(&o.data),
            Body::Control(Control::Snapshot(s)) => Some(&s.data),
            _ => None,
        };
        if let Some(data) = read {
            self.hub
                .grant(&self.runner, self.stream, b64_len(data).unwrap_or(0));
        }
        if let Body::Control(Control::SyncEvent(e)) = &body {
            self.hub.grant(&self.runner, self.stream, event_cost(e));
        }
        Some(body)
    }

    /// The next frame without granting credit for it: a port stream (the Host router) grants
    /// with [`Dispatched::grant_read`] only once its public client has taken the bytes.
    pub(crate) async fn next_ungranted(&mut self) -> Option<Body> {
        self.rx.recv().await
    }

    /// The dispatcher passed `bytes` of output on: the runner may send as many more.
    pub(crate) fn grant_read(&self, bytes: u64) {
        self.hub.grant(&self.runner, self.stream, bytes);
    }

    /// A non-retained frame to the runner on this stream (port bytes, a `close`).
    pub(crate) fn send(&self, body: Body) -> Result<(), StreamError> {
        self.hub.send_terminal(&self.runner, self.stream, body)
    }

    /// The command's last frame, skipping its output.
    pub async fn outcome(mut self) -> Result<Body, StreamError> {
        while let Some(body) = self.next().await {
            match body {
                Body::Output(_) | Body::Control(_) => continue,
                Body::Error(e) => return Err(e),
                last => return Ok(last),
            }
        }
        Err(StreamError::new(
            ErrorCode::Lost,
            "the hub dropped the stream",
        ))
    }
}

/// The decoded length of standard base64 text; `None` when it is not whole quanta.
fn b64_len(text: &str) -> Option<u64> {
    if !text.len().is_multiple_of(4) {
        return None;
    }
    let pad = text.bytes().rev().take_while(|b| *b == b'=').count();
    (text.len() as u64 / 4 * 3).checked_sub(pad as u64)
}

fn err(code: ErrorCode, why: &str) -> StreamError {
    StreamError::new(code, why)
}

/// See [`Hub::track`].
pub(crate) struct Tracked(Arc<Hub>);

impl Drop for Tracked {
    fn drop(&mut self) {
        self.0.live.send_modify(|n| *n -= 1);
    }
}

impl Hub {
    pub fn new(config: HubConfig) -> Self {
        Self {
            config,
            boot: crate::auth::crypto::random_id("b_"),
            runners: Mutex::default(),
            generations: AtomicU64::new(1),
            streams: AtomicU64::new(1),
            live: tokio::sync::watch::Sender::new(0),
            ssh_agent_taken: AtomicBool::new(false),
            sync: Default::default(),
            hw_dirty: Mutex::default(),
            hw_notify: Notify::new(),
        }
    }

    /// Marks `device`'s hardware view changed.
    pub(crate) fn hw_touch(&self, device: &str) {
        self.hw_dirty.lock().unwrap().insert(device.to_owned());
        self.hw_notify.notify_one();
    }

    /// Waits for a hardware change.
    pub async fn hw_changed(&self) {
        self.hw_notify.notified().await;
    }

    /// The devices changed since the last call.
    pub fn hw_take(&self) -> Vec<String> {
        let mut d: Vec<_> = self.hw_dirty.lock().unwrap().drain().collect();
        d.sort();
        d
    }

    /// Every runner that connected since the Core started, as hardware.
    pub fn hardware(&self) -> Vec<HwState> {
        let now = unix_now();
        let all = self.runners.lock().unwrap();
        let mut out: Vec<_> = all
            .iter()
            .map(|(id, r)| HwState {
                device: id.clone(),
                name: r.name.clone(),
                online: r.conn.is_some(),
                degraded: r.conn.is_some() && r.degraded,
                os: r.hello.os.clone(),
                arch: r.hello.arch.clone(),
                capacity: r.capacity.clone(),
                sustained_full: r.conn.is_some() && sustained_full(&r.samples, now),
            })
            .collect();
        out.sort_by(|a, b| a.device.cmp(&b.device));
        out
    }

    /// Held by a runner connection task for its whole life.
    pub(crate) fn track(self: &Arc<Self>) -> Tracked {
        self.live.send_modify(|n| *n += 1);
        Tracked(Arc::clone(self))
    }

    /// Waits, up to `limit`, until every runner connection has closed and written its final
    /// events: shutdown calls it before the pool closes.
    pub async fn drained(&self, limit: Duration) {
        let mut live = self.live.subscribe();
        let _ = tokio::time::timeout(limit, live.wait_for(|n| *n == 0)).await;
    }

    /// Mint the agent capability after the API gate has verified both route scope and step-up.
    /// Keeping this constructor here prevents callers from manufacturing an elevated token.
    pub(crate) fn agent_elevation(&self, caller: &crate::api::v1::Caller) -> Elevated {
        debug_assert!(caller.device.scopes.iter().any(|s| s == "agent"));
        Elevated(())
    }

    /// Mint the capability of a runner-control route (`PUT /runners/{id}/policy`, `POST
    /// /runners/{id}/tools`: `DESTRUCTIVE`, so the gate verified `admin` and a step-up).
    pub(crate) fn admin_elevation(&self, caller: &crate::api::v1::Caller) -> Elevated {
        debug_assert!(caller.device.scopes.iter().any(|s| s == "admin"));
        Elevated(())
    }

    /// The step-up proof for restarting a crashed run of a configuration a person started
    /// (`runs::restart`): it starts only that configuration again, in its environment.
    pub(crate) fn continue_run_elevation(&self) -> Elevated {
        Elevated(())
    }

    /// Mint the terminal capability after the API gate has verified route scope and step-up
    /// (`POST /terminals`, its `ws`, `signal` and `DELETE`, all `DESTRUCTIVE`).
    pub(crate) fn terminal_elevation(&self, caller: &crate::api::v1::Caller) -> Elevated {
        debug_assert!(caller.device.scopes.iter().any(|s| s == "terminal"));
        Elevated(())
    }

    /// The capability of a terminal's read-only screen preview (`pty.tail`): the caller owns the
    /// terminal and holds the `terminal` scope; it attaches nothing and sends no input, so it needs
    /// no step-up. It reaches only `pty.tail`.
    pub(crate) fn tail_elevation(&self) -> Elevated {
        Elevated(())
    }

    /// Re-open a monitor stream for a terminal the Core already persisted (after a restart).
    /// It is called only from handlers that passed the terminal gate and only for a row that
    /// exists; it cannot start a new shell (`pty.attach` reaches a running host only).
    pub(crate) fn continue_terminal_elevation(&self) -> Elevated {
        Elevated(())
    }

    /// The capability of a module that drives the sessions it created (`agents::create_for_module`,
    /// `agents::instruct_module`): no client is in hand when a run starts, retries or is cut at its
    /// cap. Callers check the session names their module; the module's operator enabled it.
    pub(crate) fn module_elevation(&self) -> Elevated {
        Elevated(())
    }

    /// The project run orchestrator's own housekeeping (`runs`): `run.stop` and `run.status` for
    /// the idle stop, reconciliation and cleanup of a failed start. The type admits nothing else,
    /// so no elevation leaves here: a `run.start` only goes out through
    /// [`Hub::dispatch_elevated`] with the proof of the admin route that asked.
    pub(crate) fn dispatch_run_housekeeping(
        self: &Arc<Self>,
        runner: &str,
        op: RunHousekeeping,
    ) -> Result<Dispatched, StreamError> {
        let command = match op {
            RunHousekeeping::Stop(s) => Command::RunStop(s),
            RunHousekeeping::Status(s) => Command::RunStatus(s),
            RunHousekeeping::Observe(s) => Command::RunObserve(s),
        };
        self.send_command(runner, command)
    }

    /// `runner.update` (E12-4): the Core's own idle-runner updater and `POST /runners/{id}/update`. The type admits nothing
    /// else, and the runner only drops a request file: the root-side updater installs nothing the pinned key did not sign.
    pub(crate) fn dispatch_runner_update(
        self: &Arc<Self>,
        runner: &str,
        version: &str,
    ) -> Result<Dispatched, StreamError> {
        self.send_command(
            runner,
            Command::RunnerUpdate(ainkrad_proto::v2::RunnerUpdate {
                version: version.to_owned(),
            }),
        )
    }

    /// `port.open` (P6-01): the Host router's one command. The type admits nothing else; no elevation
    /// leaves here, because the public router has no caller to step up. The runner serves only an
    /// `expose: true` port of a live run (see `ainkrad_proto::v2::PortOpen`), and the router checks
    /// the project's expose toggle before it asks.
    pub(crate) fn dispatch_port(
        self: &Arc<Self>,
        runner: &str,
        open: ainkrad_proto::v2::PortOpen,
    ) -> Result<Dispatched, StreamError> {
        self.send_command(runner, Command::PortOpen(open))
    }

    /// The capability of the wake queue's job (`agents::wake`): the route that queued the wake
    /// passed the gate and a live step-up, and the job re-checks that the requesting device is
    /// still usable and holds `agent` before it uses this. Not a route entry point.
    pub(crate) fn wake_elevation(&self) -> Elevated {
        Elevated(())
    }

    /// Continue the elevated create for a live, persisted session after a Core restart. The
    /// session row is written only after the gated create route succeeds; this is not a route
    /// entry point and cannot elevate a new caller.
    pub(crate) fn continue_agent_elevation(&self) -> Elevated {
        Elevated(())
    }

    /// Sends `command` to `runner`: `offline`, `unsupported_command` (not advertised) and
    /// `busy` (in-flight cap or a full send queue) are answered here, before anything is sent.
    /// Deny by default (security review RH5, re-review M1): only `noop` goes through here. Every
    /// other op (`exec.run`, `pty.open`, `pty.attach`, and whatever comes next) runs or drives
    /// code on the runner, so it goes only through [`Hub::dispatch_elevated`]; here it is
    /// refused (`invalid_args`) and never sent.
    pub fn dispatch(
        self: &Arc<Self>,
        runner: &str,
        command: Command,
    ) -> Result<Dispatched, StreamError> {
        if !matches!(command, Command::Noop) {
            return Err(err(
                ErrorCode::InvalidArgs,
                "only noop is dispatched without a step-up (Hub::dispatch_elevated)",
            ));
        }
        self.send_command(runner, command)
    }

    /// [`Hub::dispatch`] for any command, given proof that the caller stepped up for it.
    pub fn dispatch_elevated(
        self: &Arc<Self>,
        runner: &str,
        command: Command,
        _proof: Elevated,
    ) -> Result<Dispatched, StreamError> {
        // `ssh.exec` has its own entry for a module that holds the gate's proof; a step-up alone
        // never reaches a host through here. The agent ops have theirs too.
        if matches!(
            command,
            Command::SshExec(_) | Command::SshAgentLoad(_) | Command::SshAgentDrop(_)
        ) {
            return Err(err(
                ErrorCode::InvalidArgs,
                "ssh.exec and ssh.agent.* are not sent through dispatch_elevated",
            ));
        }
        self.send_command(runner, command)
    }

    /// The one [`SshAgentLine`] of this hub: `Some` to the first caller only.
    pub fn take_ssh_agent_line(self: &Arc<Self>) -> Option<SshAgentLine> {
        (!self.ssh_agent_taken.swap(true, Ordering::SeqCst)).then(|| SshAgentLine {
            hub: Arc::downgrade(self),
        })
    }

    /// The non-code agent reads: transcript reads, a session's folder listing (`agent.files`:
    /// names and sizes inside the session's own folder, read like the transcript) and its repos'
    /// branches and change counts (`agent.git`). They need no
    /// elevation, but are still restricted to these ops and cannot be smuggled through plain dispatch.
    pub fn dispatch_agent_read(
        self: &Arc<Self>,
        runner: &str,
        command: Command,
    ) -> Result<Dispatched, StreamError> {
        if !matches!(
            command.op(),
            OP_AGENT_READ
                | ainkrad_proto::v2::OP_AGENT_TOOLS
                | ainkrad_proto::v2::OP_AGENT_FILES
                | ainkrad_proto::v2::OP_AGENT_GIT
        ) {
            return Err(err(
                ErrorCode::InvalidArgs,
                "only agent.read, agent.tools, agent.files and agent.git use the read path",
            ));
        }
        self.send_command(runner, command)
    }

    /// `ssh.exec` for a module that runs its own gate first. This takes NO proof: the Hub cannot see
    /// a module's gate, so nothing here checks one. The only caller allowed is Leyline's
    /// `modules/leyline/module/src/exec.rs`, whose `run` takes the gate's `Authorized`; a test
    /// (`modules/leyline/module/tests/ssh_exec_callers.rs`) fails if any other file calls it. It
    /// carries no key (the runner redeems leases), and a host key the Core has not pinned ends it
    /// before any login. Anything else a module could send still needs [`Hub::dispatch_elevated`].
    pub fn dispatch_ssh_exec(
        self: &Arc<Self>,
        runner: &str,
        exec: ainkrad_proto::v2::SshExec,
    ) -> Result<Dispatched, StreamError> {
        self.send_command(runner, Command::SshExec(exec))
    }

    /// The reading SFTP ops (`ssh.sftp.list`, `stat`, `read`) for a module holding its gate's proof,
    /// as [`Hub::dispatch_ssh_exec`]: they carry no key, only one-use leases. Anything else is
    /// refused (`invalid_args`) and never sent; writes are not a module's to send yet.
    pub fn dispatch_ssh_sftp_read(
        self: &Arc<Self>,
        runner: &str,
        command: Command,
    ) -> Result<Dispatched, StreamError> {
        if !matches!(
            command,
            Command::SshSftpList(_) | Command::SshSftpStat(_) | Command::SshSftpRead(_)
        ) {
            return Err(err(
                ErrorCode::InvalidArgs,
                "only the reading sftp ops use this path",
            ));
        }
        self.send_command(runner, command)
    }

    /// `agent.docs` (E10-2): list, read and write the `.md` files of a session's own folder. The runner
    /// scopes every path to the folder it recorded for the session, refuses symlinks and instruction
    /// files, and runs nothing, so Lore may send it without a step-up. Only that op passes.
    pub fn dispatch_agent_docs(
        self: &Arc<Self>,
        runner: &str,
        command: Command,
    ) -> Result<Dispatched, StreamError> {
        if !matches!(command, Command::AgentDocs(_)) {
            return Err(err(
                ErrorCode::InvalidArgs,
                "only agent.docs uses the docs path",
            ));
        }
        self.send_command(runner, command)
    }

    /// The `sync.*` ops (E15-2): a runner is only ever sent a project's own files, under a lease the
    /// caller holds (`workspace::sync`); no program runs. Only these ops pass.
    pub(crate) fn dispatch_sync(
        self: &Arc<Self>,
        runner: &str,
        command: Command,
    ) -> Result<Dispatched, StreamError> {
        let sync = matches!(
            command,
            Command::SyncManifest(_)
                | Command::SyncPush(_)
                | Command::SyncPull(_)
                | Command::SyncWatch(_)
                | Command::SyncDrop(_)
        );
        if !sync {
            return Err(err(
                ErrorCode::InvalidArgs,
                "only sync.* ops use the sync path",
            ));
        }
        self.send_command(runner, command)
    }

    /// `job.run` (E15-3): the Core runs a heavy job on a runner, in a cache the sync ops filled (or,
    /// on the Core's own runner, in the workspace). Only that op passes.
    pub(crate) fn dispatch_job(
        self: &Arc<Self>,
        runner: &str,
        command: Command,
    ) -> Result<Dispatched, StreamError> {
        if !matches!(command, Command::JobRun(_)) {
            return Err(err(
                ErrorCode::InvalidArgs,
                "only job.run uses the job path",
            ));
        }
        self.send_command(runner, command)
    }

    /// Design helper ops (V6-01): the runner runs its own fixed `ainkrad-design` helper, or headless
    /// Chromium, in a sandbox with no network, on data the Core sends; no program or path the caller
    /// chooses runs. So a module may send them without a step-up. Only the design commands pass.
    pub fn dispatch_design(
        self: &Arc<Self>,
        runner: &str,
        command: Command,
    ) -> Result<Dispatched, StreamError> {
        let design = matches!(
            command,
            Command::DesignRender(_)
                | Command::DesignMeasure(_)
                | Command::DesignReview(_)
                | Command::DesignCheck(_)
                | Command::DesignShot(_)
                | Command::DesignExport(_)
                | Command::DesignFidelity(_)
        );
        if !design {
            return Err(err(
                ErrorCode::InvalidArgs,
                "only design.* ops use the design path",
            ));
        }
        self.send_command(runner, command)
    }

    /// A runner with no socket, for tests that play it: the Core's frames to it come out of the
    /// receiver, and [`Hub::answer_for_tests`] hands its frames to the hub.
    #[cfg(any(test, feature = "test-support"))]
    pub fn connect_for_tests(&self, device: &str, hello: RunnerHello) -> mpsc::Receiver<Frame> {
        let (tx, rx) = mpsc::channel(64);
        self.register(device, device, hello, tx, Arc::new(Notify::new()), 0);
        rx
    }

    /// A frame from a runner connected by [`Hub::connect_for_tests`].
    #[cfg(any(test, feature = "test-support"))]
    pub fn answer_for_tests(&self, device: &str, frame: Frame) {
        self.received(device, frame);
    }

    fn send_command(
        self: &Arc<Self>,
        runner: &str,
        command: Command,
    ) -> Result<Dispatched, StreamError> {
        let mut all = self.runners.lock().unwrap();
        let r = all
            .get_mut(runner)
            .filter(|r| r.conn.is_some())
            .ok_or_else(|| err(ErrorCode::Offline, "the runner is not connected"))?;
        if !r.advertises(command.op()) {
            return Err(err(
                ErrorCode::UnsupportedCommand,
                "the runner did not advertise that command",
            ));
        }
        // An older runner ignores `PtyOpen.ssh` and would open a LOCAL shell: an ssh terminal goes
        // only to a runner that lists the feature, whoever asks (Leyline Y3-01).
        if let Command::PtyOpen(p) = &command
            && p.ssh.is_some()
            && !r
                .hello
                .drivers
                .iter()
                .any(|d| d.commands.iter().any(|c| c == FEATURE_PTY_SSH))
        {
            return Err(err(
                ErrorCode::UnsupportedCommand,
                "the runner cannot open ssh terminals",
            ));
        }
        if r.load
            .is_some_and(|l| l.avg1 > f64::from(l.cores) * self.config.max_host_load)
        {
            return Err(err(ErrorCode::Busy, "the runner's host is under load"));
        }
        let (full, own) = r.full(command.op(), self.config.max_inflight);
        if full {
            return Err(err(ErrorCode::Busy, "the runner is at its capacity"));
        }
        let stream = self.streams.fetch_add(2, Ordering::Relaxed);
        let (to, rx) = mpsc::unbounded_channel();
        let terminal = matches!(command.op(), OP_PTY_OPEN | OP_PTY_ATTACH);
        let mut p = Pending {
            to,
            sent: Vec::new(),
            credits: Vec::new(),
            slack: 0,
            next_sent: 0,
            received: 0,
            credit: if matches!(
                command.op(),
                OP_SYNC_MANIFEST | OP_SYNC_PUSH | OP_SYNC_PULL | OP_SYNC_WATCH | OP_SYNC_DROP
            ) {
                ainkrad_proto::v2::SYNC_STREAM_WINDOW
            } else {
                STREAM_WINDOW
            },
            terminal,
            port: matches!(command.op(), ainkrad_proto::v2::OP_PORT_OPEN | OP_SYNC_PUSH),
            watch: command.op() == OP_SYNC_WATCH,
            opened: false,
            own,
        };
        let frame = p.frame(stream, Body::Command(command));
        let conn = r.conn.as_ref().expect("filtered above");
        if conn.out.try_send(frame).is_err() {
            return Err(err(ErrorCode::Busy, "the runner's connection is backed up"));
        }
        r.inflight.insert(stream, p);
        Ok(Dispatched {
            stream,
            runner: runner.to_owned(),
            hub: Arc::clone(self),
            rx,
        })
    }

    /// The no-op command on `runner`, to its answer.
    pub async fn noop(self: &Arc<Self>, runner: &str) -> Result<(), StreamError> {
        match self.dispatch(runner, Command::Noop)?.outcome().await? {
            Body::Result(_) => Ok(()),
            other => Err(err(
                ErrorCode::BadFrame,
                &format!("unexpected answer {other:?}"),
            )),
        }
    }

    /// Whether `runner` has a live connection.
    pub fn online(&self, runner: &str) -> bool {
        let all = self.runners.lock().unwrap();
        all.get(runner).is_some_and(|r| r.conn.is_some())
    }

    /// Sends a bounded, non-retained terminal input/control frame. Terminal input is deliberately
    /// not part of the resume buffer: typed passwords must live only long enough to reach the
    /// runner. The initial command and protocol control frames remain resumable.
    pub fn send_terminal(&self, runner: &str, stream: u64, body: Body) -> Result<(), StreamError> {
        let mut all = self.runners.lock().unwrap();
        let r = all
            .get_mut(runner)
            .filter(|r| r.conn.is_some())
            .ok_or_else(|| err(ErrorCode::Offline, "the runner is not connected"))?;
        let p = r
            .inflight
            .get_mut(&stream)
            .ok_or_else(|| err(ErrorCode::Lost, "the terminal stream is gone"))?;
        let frame = p.ephemeral(stream, body);
        r.conn
            .as_ref()
            .expect("filtered above")
            .out
            .try_send(frame)
            .map_err(|_| err(ErrorCode::Busy, "the runner's connection is backed up"))
    }

    /// A runner that is "connected" without a socket, for tests that drive the hub from the
    /// outside: what the Core sends it arrives on the returned channel, and `fake_reply` answers.
    #[cfg(any(test, feature = "test-support"))]
    pub fn fake_runner(&self, device: &str, hello: RunnerHello) -> mpsc::Receiver<Frame> {
        let (out, rx) = mpsc::channel(OUT_QUEUE);
        let now = 0;
        self.register(device, device, hello, out, Arc::new(Notify::new()), now);
        rx
    }

    /// A frame from a runner made by `fake_runner`, as if it came over its socket.
    #[cfg(any(test, feature = "test-support"))]
    pub fn fake_reply(&self, device: &str, frame: Frame) {
        self.received(device, frame);
    }

    /// Every runner that connected since the Core started, by device id.
    pub fn runners(&self) -> HashMap<String, RunnerState> {
        let all = self.runners.lock().unwrap();
        all.iter()
            .map(|(id, r)| {
                let state = RunnerState {
                    online: r.conn.is_some(),
                    degraded: r.conn.is_some() && r.degraded,
                    last_seen: r.last_seen,
                    version: r.hello.runner_version.clone(),
                    drivers: r.hello.drivers.clone(),
                    capacity: r.capacity(self.config.max_inflight),
                    load: r.inflight.len(),
                    host_load: r.load,
                    isolation: r.hello.isolation.clone(),
                    arch: r.hello.arch.clone(),
                    os: r.hello.os.clone(),
                };
                (id.clone(), state)
            })
            .collect()
    }

    /// What each runner said about its host in its hello, and when its connection began (unix
    /// seconds), by device id. Display only; `runners` is what placement reads.
    pub fn facts(&self) -> HashMap<String, (Option<ainkrad_proto::v2::RunnerFacts>, i64)> {
        let all = self.runners.lock().unwrap();
        all.iter()
            .map(|(id, r)| (id.clone(), (r.hello.facts.as_deref().cloned(), r.since)))
            .collect()
    }

    /// Merges freshly probed `tools` into what `runner` reported about its host, so the API shows
    /// an install at once; the runner's next hello replaces it with its own probe.
    pub fn merge_tools(&self, runner: &str, tools: &std::collections::BTreeMap<String, String>) {
        let mut all = self.runners.lock().unwrap();
        if let Some(r) = all.get_mut(runner) {
            let facts = r.hello.facts.get_or_insert_with(Default::default);
            facts.tools.extend(tools.clone());
        }
    }

    /// Makes `out` the live connection of `device` (named `name`); an older one is told to
    /// close (4009). The same runner process resumes its streams: the Core frames it did not
    /// receive are queued on `out`. Another process's streams are lost. Returns this
    /// connection's generation and the streams to list in the welcome.
    fn register(
        &self,
        device: &str,
        name: &str,
        hello: RunnerHello,
        out: mpsc::Sender<Frame>,
        replaced: Arc<Notify>,
        now: i64,
    ) -> (u64, Vec<StreamState>) {
        let generation = self.generations.fetch_add(1, Ordering::Relaxed);
        let mut all = self.runners.lock().unwrap();
        let r = all.entry(device.to_owned()).or_insert_with(|| Runner {
            name: name.to_owned(),
            hello: RunnerHello::default(),
            conn: None,
            epoch: 0,
            inflight: HashMap::new(),
            last_seen: now,
            degraded: false,
            load: None,
            since: now,
            capacity: None,
            samples: VecDeque::new(),
        });
        if let Some(old) = r.conn.take() {
            old.replaced.notify_one();
        }
        if hello.boot.is_none() || hello.boot != r.hello.boot {
            r.lose_all();
        }
        let mut streams = Vec::with_capacity(r.inflight.len());
        for (id, p) in &mut r.inflight {
            let got = hello
                .streams
                .iter()
                .find(|s| s.stream_id == *id)
                .map_or(0, |s| s.received);
            // The runner's hello is an acknowledgement of the Core frames it received.
            // Drop that prefix before resending: terminal input can include passwords and must
            // not remain in Core memory for the lifetime of a stream.
            // `got` is the runner's count of Core frames: the next `seq` it expects. Frames
            // below it were received; ephemeral ones (input) skip `sent`, so go by `seq`.
            p.sent.retain(|f| f.seq >= got);
            p.credits.retain(|c| c.1 >= got);
            // A span that began before `got` and ends at or after it may be partly received.
            p.slack += p
                .credits
                .iter()
                .filter(|c| c.0 < got)
                .map(|c| c.2)
                .sum::<u64>();
            let mut resend = p.sent.clone();
            if let Some(last) = p.credits.last().map(|c| c.1) {
                let bytes = p.credits.iter().map(|c| c.2).sum();
                // Resent as one frame, so it is one `seq` from here on.
                p.credits = vec![(last, last, bytes)];
                resend.push(Frame::new(*id, last, Body::Credit(Credit { bytes })));
            }
            resend.sort_by_key(|f| f.seq);
            for f in resend {
                // ponytail: a resend past the queue is dropped; the runner would then wait
                // for the command until the Core loses it. Fine below OUT_QUEUE in flight.
                let _ = out.try_send(f);
            }
            streams.push(StreamState {
                stream_id: *id,
                received: p.received,
            });
        }
        streams.sort_by_key(|s| s.stream_id);
        r.name = name.to_owned();
        r.load = hello.load;
        r.capacity = hello.capacity.as_deref().cloned();
        r.samples.clear();
        if let Some(c) = &r.capacity {
            let (cpu, free) = sample_of(c);
            r.samples.push_back((now, cpu, free));
        }
        r.hello = hello;
        r.epoch += 1;
        r.last_seen = now;
        r.since = now;
        r.degraded = false;
        self.hw_touch(device);
        r.conn = Some(Conn {
            generation,
            out,
            replaced,
        });
        (generation, streams)
    }

    /// The connection `generation` of `device` ended (a newer one is left alone). Its
    /// commands wait `resume` for the runner, then are lost.
    /// `revoked`: the runner can never reconnect to resume, so what it had in flight is lost at
    /// once instead of after the resume window (KAN-417).
    fn unregister(self: &Arc<Self>, device: &str, generation: u64, now: i64, revoked: bool) {
        let mut all = self.runners.lock().unwrap();
        let Some(r) = all.get_mut(device) else { return };
        if !r.conn.as_ref().is_some_and(|c| c.generation == generation) {
            return;
        }
        r.conn = None;
        r.last_seen = now;
        self.hw_touch(device);
        if revoked {
            r.lose_all();
        }
        if r.inflight.is_empty() {
            return;
        }
        let (hub, device, epoch) = (Arc::clone(self), device.to_owned(), r.epoch);
        tokio::spawn(async move {
            tokio::time::sleep(hub.config.resume).await;
            let mut all = hub.runners.lock().unwrap();
            if let Some(r) = all.get_mut(&device)
                && r.epoch == epoch
                && r.conn.is_none()
            {
                r.lose_all();
            }
        });
    }

    /// Marks `device` seen at `now`, and whether it is silent enough to be degraded; `true`
    /// when that just turned on.
    fn seen(&self, device: &str, now: i64, degraded: bool) -> bool {
        let mut all = self.runners.lock().unwrap();
        let Some(r) = all.get_mut(device) else {
            return false;
        };
        r.last_seen = r.last_seen.max(now);
        let turned = degraded && !r.degraded;
        let flipped = degraded != r.degraded;
        r.degraded = degraded;
        if flipped {
            self.hw_touch(device);
        }
        turned
    }

    /// Updates `device`'s host load from a heartbeat (E2-15.2).
    fn load(&self, device: &str, heartbeat: Heartbeat) {
        let mut all = self.runners.lock().unwrap();
        let Some(r) = all.get_mut(device) else { return };
        if let Some(load) = heartbeat.load {
            r.load = Some(load);
        }
        if let Some(c) = heartbeat.capacity {
            let (cpu, free) = sample_of(&c);
            r.samples.push_back((unix_now(), cpu, free));
            while r.samples.len() > SAMPLES {
                r.samples.pop_front();
            }
            r.capacity = Some(c);
            self.hw_touch(device);
        }
        // The runner's latest word on what it offers replaces its hello's: a tier that went away
        // is gone from the next placement (E8a-09).
        if let Some(isolation) = heartbeat.isolation {
            r.hello.isolation = Some(isolation);
        }
        // Its install, home and last error: what the runner says now replaces the earlier word. A runner is
        // not trusted with display text: it is cut, stripped of control and bidi characters and redacted first.
        if let Some(rep) = heartbeat.report.map(sanitize_report) {
            let facts = r.hello.facts.get_or_insert_with(Default::default);
            facts.tool_install = rep.install;
            facts.last_error = rep.last_error;
            if rep.home.is_some() {
                facts.home = rep.home;
            }
        }
    }

    /// A frame from the runner on a command stream. A frame seen before is dropped.
    fn received(&self, device: &str, frame: Frame) {
        let stream = frame.stream_id;
        let mut all = self.runners.lock().unwrap();
        let Some(r) = all.get_mut(device) else { return };
        let Some(p) = r.inflight.get_mut(&stream) else {
            tracing::debug!(device, stream, kind = ?frame.kind, "frame for no stream in flight");
            return;
        };
        if frame.seq < p.received {
            tracing::debug!(
                device,
                stream,
                seq = frame.seq,
                "a resent frame seen before"
            );
            return;
        }
        // A `seq` at its maximum has no successor: the stream fails as `bad_frame`, and the
        // hub carries on for every other stream and runner (security review RH1).
        let body = match frame.seq.checked_add(1) {
            Some(next) => {
                p.received = next;
                match frame.body() {
                    Ok(Some(b)) => b,
                    Ok(None) => return,
                    Err(e) => Body::Error(e),
                }
            }
            None => {
                tracing::warn!(device, stream, "a seq with no successor: the stream fails");
                Body::Error(err(ErrorCode::BadFrame, "the runner's seq overflowed"))
            }
        };
        let last = match body {
            Body::Output(o) => match b64_len(&o.data) {
                Some(n) if n <= p.credit.saturating_add(p.slack) => {
                    let from_credit = n.min(p.credit);
                    p.credit -= from_credit;
                    p.slack -= n - from_credit;
                    let _ = p.to.send(Body::Output(o));
                    return;
                }
                _ => {
                    tracing::warn!(device, stream, "output past its credit");
                    Body::Error(err(
                        ErrorCode::BadFrame,
                        "the runner sent output past its credit",
                    ))
                }
            },
            // A terminal stream's one `opened`, and its `snapshot`s under credit (E2-01, review
            // M2: a snapshot costs credit like output, and may overdraw it once to zero). Any
            // other control on a command stream fails it, so nothing reaches the dispatcher
            // unmetered.
            Body::Control(Control::Opened(o)) if p.terminal && !p.opened => {
                p.opened = true;
                // The runner has the command (and with it a create's `env`): no resend needs it.
                p.sent.retain(|f| f.seq != 0);
                let _ = p.to.send(Body::Control(Control::Opened(o)));
                return;
            }
            Body::Control(Control::Snapshot(s)) if p.terminal && p.credit > 0 => {
                match b64_len(&s.data) {
                    Some(n) => {
                        p.credit = p.credit.saturating_sub(n);
                        let _ = p.to.send(Body::Control(Control::Snapshot(s)));
                        return;
                    }
                    None => Body::Error(err(ErrorCode::BadFrame, "a snapshot that is not base64")),
                }
            }
            Body::Control(Control::SyncEvent(e)) if p.watch && event_cost(&e) <= p.credit => {
                p.credit -= event_cost(&e);
                let _ = p.to.send(Body::Control(Control::SyncEvent(e)));
                return;
            }
            Body::Control(_) => {
                tracing::warn!(device, stream, "a control frame this stream does not take");
                Body::Error(err(
                    ErrorCode::BadFrame,
                    "the runner sent a control frame this stream does not take",
                ))
            }
            last @ (Body::Result(_) | Body::Error(_)) => last,
            Body::Credit(c) if p.port => {
                let _ = p.to.send(Body::Credit(c));
                return;
            }
            // Credit and heartbeats on a stream: nothing to do for a command.
            _ => return,
        };
        let mut p = r.inflight.remove(&stream).expect("present");
        let _ = p.to.send(last);
        // The stream is over for the Core: the runner may forget it.
        if let Some(c) = &r.conn {
            let _ = c
                .out
                .try_send(p.frame(stream, Body::Close(Close::default())));
        }
    }

    /// The dispatcher read `bytes` of output on `stream`: the runner may send as many more.
    fn grant(&self, device: &str, stream: u64, bytes: u64) {
        let mut all = self.runners.lock().unwrap();
        let Some(r) = all.get_mut(device) else { return };
        let Some(p) = r.inflight.get_mut(&stream) else {
            return;
        };
        p.credit += bytes;
        let frame = p.ephemeral(stream, Body::Credit(Credit { bytes }));
        p.credits.push((frame.seq, frame.seq, bytes));
        if p.credits.len() > CREDIT_KEEP {
            let (lo, _, b) = p.credits.remove(0);
            p.credits[0].0 = lo;
            p.credits[0].2 += b;
        }
        if let Some(c) = &r.conn {
            // Remembered in `credits` either way: a resume delivers it.
            let _ = c.out.try_send(frame);
        }
    }
}

#[cfg(test)]
mod tests {
    use super::b64_len;

    #[test]
    fn base64_lengths() {
        assert_eq!(b64_len(""), Some(0));
        assert_eq!(b64_len("aGkK"), Some(3));
        assert_eq!(b64_len("aGk="), Some(2));
        assert_eq!(b64_len("aA=="), Some(1));
        assert_eq!(b64_len("aGk"), None);
    }
}

#[cfg(test)]
mod report_tests {
    use super::*;
    use ainkrad_proto::v2::{RunnerReport, ToolInstallReport, ToolOpState};

    fn report(tool: &str, reason: &str) -> RunnerReport {
        RunnerReport {
            install: Some(ToolInstallReport {
                tool: tool.to_owned(),
                state: ToolOpState::Failed,
                percent: 250,
                step: "s".repeat(500),
                reason: Some(reason.to_owned()),
            }),
            home: Some(format!("/home/\u{202e}x{}", "h".repeat(900))),
            last_error: Some(format!("bad\u{7}{}", "e".repeat(900))),
        }
    }

    #[test]
    fn a_runners_report_is_cut_cleaned_and_limited_to_known_tools() {
        let r = sanitize_report(report("claude", "ok\u{1b}[31m \u{2066}reason"));
        let i = r.install.unwrap();
        assert_eq!(i.percent, 100);
        assert_eq!(i.step.chars().count(), 200);
        let why = i.reason.unwrap();
        assert!(
            !why.chars().any(|c| c.is_control() || c == '\u{2066}'),
            "{why:?}"
        );
        assert!(r.home.unwrap().chars().count() <= 512);
        let e = r.last_error.unwrap();
        assert!(e.chars().count() <= 500 && !e.contains('\u{7}'));
        // An install of anything but the four tools is dropped; the rest of the report stays.
        let r = sanitize_report(report("rm -rf", "x"));
        assert!(r.install.is_none() && r.home.is_some());
    }

    #[test]
    fn a_secret_in_a_reason_is_masked() {
        let r = sanitize_report(report(
            "codex",
            "failed with key sk-ant-api03-ABCDEFGHIJKLMNOPQRSTUVWXYZ0123456789abcdef",
        ));
        assert!(
            !r.install
                .unwrap()
                .reason
                .unwrap()
                .contains("ABCDEFGHIJKLMNOPQRSTUVWXYZ0123456789")
        );
    }
}

fn unix_now() -> i64 {
    std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map_or(0, |d| i64::try_from(d.as_secs()).unwrap_or(0))
}

#[cfg(test)]
mod hardware_tests {
    use super::*;

    fn q(v: &[(i64, u8, u8)]) -> VecDeque<(i64, u8, u8)> {
        v.iter().copied().collect()
    }

    #[test]
    fn sustained_full_needs_every_recent_sample_full() {
        let full = q(&[(100, 90, 50), (115, 95, 50), (130, 40, 10), (145, 99, 99)]);
        assert!(sustained_full(&full, 150));
        // One calm sample inside the minute breaks it.
        let calm = q(&[(100, 90, 50), (115, 30, 50), (130, 90, 50), (145, 99, 99)]);
        assert!(!sustained_full(&calm, 150));
        // Samples older than a minute are ignored.
        let old = q(&[(10, 5, 90), (100, 90, 50), (115, 95, 50), (130, 40, 10)]);
        assert!(sustained_full(&old, 150));
        // Too few samples: one spike is not a full host.
        assert!(!sustained_full(&q(&[(145, 99, 5)]), 150));
        assert!(!sustained_full(&q(&[]), 150));
        // 85 and 15 are the edges: not above, not below.
        assert!(!sustained_full(
            &q(&[(100, 85, 15), (115, 85, 15), (130, 85, 15)]),
            150
        ));
    }

    #[test]
    fn a_sample_is_cpu_and_free_ram_percent() {
        let c = Capacity {
            cpu_pct: 70,
            mem_total_mb: 1000,
            mem_free_mb: 125,
            ..Capacity::default()
        };
        assert_eq!(sample_of(&c), (70, 12));
        assert_eq!(sample_of(&Capacity::default()), (0, 100));
    }

    #[test]
    fn hardware_lists_a_runner_with_its_capacity_and_marks_it_changed() {
        let hub = Hub::new(HubConfig::default());
        let hello = RunnerHello {
            capacity: Some(Box::new(Capacity {
                cores: 8,
                cpu_pct: 10,
                job_slots: 2,
                ..Capacity::default()
            })),
            os: Some("linux".into()),
            ..RunnerHello::default()
        };
        let _rx = hub.fake_runner("d_a", hello);
        let hw = hub.hardware();
        assert_eq!(hw.len(), 1);
        assert!(hw[0].online && !hw[0].sustained_full);
        assert_eq!(hw[0].capacity.as_ref().map(|c| c.cores), Some(8));
        assert_eq!(
            hub.hw_take(),
            vec!["d_a".to_owned()],
            "a connection is a change"
        );
        hub.load(
            "d_a",
            Heartbeat {
                capacity: Some(Capacity {
                    cores: 8,
                    cpu_pct: 50,
                    ..Capacity::default()
                }),
                ..Heartbeat::default()
            },
        );
        assert_eq!(hub.hw_take(), vec!["d_a".to_owned()]);
        assert!(hub.hw_take().is_empty());
    }
}
