//! What a runner keeps across connections (E1-11.4): its process `boot` id, the Core's, and
//! every command stream it holds. A stream holds how many Core frames arrived on it, every
//! frame the runner sent on it, and, while the command runs, its cancel.
//!
//! - A Core frame whose `seq` is below the stream's count was seen before and is skipped, so a
//!   command resent after a reconnect runs once.
//! - A command finishing while disconnected is kept, and sent when the next connection is up.
//! - `welcome.streams` says what the Core received on each stream it still has in flight; the
//!   runner resends the rest. A held stream the Core does not list is over for it (answered,
//!   or reported lost): a running one is cancelled, and both are forgotten. Another Core `boot`
//!   (a restarted Core) forgets every stream the same way.
//! - The Core's `close` after a stream's last frame means it has it: the stream is forgotten.
//!   A `close` while the command runs cancels it.
//! - A terminal stream (`pty.open`, `pty.attach`) is long: the Core's `output`, `control` and
//!   `credit` on it go to its bridge (`pty`), and its frames come back as they are made. Its
//!   sent frames are kept only until the Core's credit shows it read them, so a terminal's
//!   history is never held here (the host holds it, by byte `seq`).
//! - An `agent.*` command is a request about a session the agent driver owns (`agent`), not
//!   the session itself: forgetting its stream (a Core restart) leaves the harness running.
//! - Heartbeats go out at the Core's pace (`welcome.heartbeat_ms`); a Core silent for three is
//!   a dead connection, ended so the daemon redials.

use std::collections::{HashMap, VecDeque};
use std::sync::Arc;
use std::time::{Duration, SystemTime};

use ainkrad_proto::v2::{
    Body, CONTROL_STREAM, Command, Control, ErrorCode, Frame, FrameKind, Heartbeat, HostLoad,
    Reply, RunnerHello, StreamError, StreamState,
};
use futures_util::StreamExt;
use tokio::io::{AsyncRead, AsyncWrite};
use tokio::sync::{mpsc, oneshot};
use tokio::time::Instant;
use tokio_tungstenite::WebSocketStream;
use tokio_tungstenite::tungstenite::Message;

use super::agent::AgentDriver;
use super::pty::{Op, PtyDriver};
use super::ssh::SshDriver;
use super::{ExecDriver, Link, handshake, key, lost, rotate, send};
use crate::load::host_load;

/// The wall clock; a test swaps it to fake a sleep (E2-15.3).
pub(super) type Clock = Arc<dyn Fn() -> SystemTime + Send + Sync>;

/// The pace when the Core names none.
const HEARTBEAT: Duration = Duration::from_secs(15);

/// Command streams held at once: the Core's own in-flight cap (`HubConfig::max_inflight`). A
/// Core that opens more without closing them gets `busy`, so a hostile one cannot grow the
/// runner's memory without bound (security review RH9). Each holds at most one `exec` result
/// (2 MiB of output) plus its frames.
pub(super) const MAX_HELD: usize = 64;

#[derive(Default)]
struct Held {
    /// Core frames received: the next `seq` expected.
    received: u64,
    /// Runner frames sent and not known to be received, from `seq` `base` on.
    sent: VecDeque<Frame>,
    /// `seq` of `sent`'s first frame (the next `seq` when it is empty).
    base: u64,
    /// The next `seq` to number a frame with.
    next: u64,
    /// Output bytes the Core's credit acknowledged and not yet matched to a dropped frame.
    acked: u64,
    /// While the command runs.
    cancel: Option<oneshot::Sender<()>>,
    /// A terminal stream's bridge: where the Core's frames on it go.
    inbox: Option<mpsc::UnboundedSender<Body>>,
}

/// The credit a frame used: an `output`'s bytes, or a `snapshot`'s (review M2); `None` for a
/// frame credit does not count.
fn credited(f: &Frame) -> Option<u64> {
    let counted = match f.kind {
        FrameKind::Output => true,
        FrameKind::Control => f.payload.get("type").and_then(|t| t.as_str()) == Some("snapshot"),
        _ => false,
    };
    let data = f.payload.get("data")?.as_str().filter(|_| counted)?;
    Some(super::pty::b64_len(data))
}

impl Held {
    fn frame(&mut self, stream: u64, body: Body) -> Frame {
        let f = Frame::new(stream, self.next, body);
        self.next += 1;
        // Trailing credit frames are kept as one: a long upload with no reply must not grow `sent`.
        // ponytail: a link drop between the two merged frames re-grants the first one's bytes; the
        // Core then sends past its window and the stream is cut off (fails closed).
        let n = |f: &Frame| f.payload.get("bytes").and_then(|b| b.as_u64()).unwrap_or(0);
        let mut merged = false;
        if f.kind == FrameKind::Credit
            && let Some(last) = self.sent.back_mut().filter(|l| l.kind == FrameKind::Credit)
        {
            let sum = n(&*last).saturating_add(n(&f));
            *last = Frame::new(
                stream,
                f.seq,
                Body::Credit(ainkrad_proto::v2::Credit { bytes: sum }),
            );
            merged = true;
        }
        if !merged {
            self.sent.push_back(f.clone());
        }
        self.base = self.sent.front().map_or(self.next, |f| f.seq);
        f
    }

    /// The Core granted `bytes` of credit: it read that much output (snapshots included), so
    /// every frame up to the last credited frame those bytes cover was received and need not
    /// be kept for a resend.
    fn ack(&mut self, bytes: u64) {
        self.acked = self.acked.saturating_add(bytes);
        let (mut budget, mut cut, mut spent) = (self.acked, 0, 0);
        for (i, f) in self.sent.iter().enumerate() {
            let Some(n) = credited(f) else {
                continue;
            };
            if n > budget {
                break;
            }
            budget -= n;
            spent += n;
            cut = i + 1;
        }
        self.sent.drain(..cut);
        self.base = self.sent.front().map_or(self.next, |f| f.seq);
        self.acked -= spent;
    }
}

pub struct Session {
    exec: Arc<ExecDriver>,
    pty: Option<Arc<PtyDriver>>,
    /// `ssh.exec` (Leyline), offered where `exec.run` is.
    ssh: Option<Arc<SshDriver>>,
    /// Project runs (P5-02), where the run helper is installed.
    run: Option<Arc<super::RunDriver>>,
    /// Agent sessions (`--enable-agents`), if offered.
    agent: Option<Arc<AgentDriver>>,
    /// The sandboxed design helper and Chromium (V6-01), where the host has them.
    design: Option<Arc<super::design::DesignDriver>>,
    pub(super) login: Option<Arc<super::login::LoginDriver>>, // KAN-441 L2, set with `agent`
    /// The runner policy and tool installs, when this runner serves them.
    control: Option<Arc<super::control::Control>>,
    /// Heavy jobs and workspace sync (E15-4), where the sandbox works and the runner offers them.
    job: Option<Arc<super::job::JobDriver>>,
    sync: Option<Arc<super::sync::SyncDriver>>,
    /// Where wall time comes from: a monotonic clock stands still while the machine sleeps.
    clock: Clock,
    boot: String,
    core_boot: Option<String>,
    streams: HashMap<u64, Held>,
    done_tx: mpsc::UnboundedSender<(u64, Body)>,
    done_rx: mpsc::UnboundedReceiver<(u64, Body)>,
}

impl Session {
    pub fn new(exec: Arc<ExecDriver>) -> Self {
        let (done_tx, done_rx) = mpsc::unbounded_channel();
        Self {
            exec,
            pty: None,
            ssh: None,
            run: None,
            agent: None,
            design: None,
            login: None,
            control: None,
            job: None,
            sync: None,
            clock: Arc::new(SystemTime::now),
            boot: format!("b_{}", key::b64(&key::random::<16>())),
            core_boot: None,
            streams: HashMap::new(),
            done_tx,
            done_rx,
        }
    }

    /// Reads wall time from `clock` (tests fake a sleep with it).
    #[cfg(test)]
    pub(super) fn with_clock(mut self, clock: Clock) -> Self {
        self.clock = clock;
        self
    }

    /// Offers the `pty` driver too (when its config enables it).
    pub fn with_pty(mut self, pty: Arc<PtyDriver>) -> Self {
        self.pty = Some(pty);
        self
    }

    /// Offers the `ssh` driver too.
    pub fn with_ssh(mut self, ssh: Arc<SshDriver>) -> Self {
        self.ssh = Some(ssh);
        self
    }

    /// Offers the `design` driver too.
    pub fn with_design(mut self, design: Arc<super::design::DesignDriver>) -> Self {
        self.design = Some(design);
        self
    }

    /// Offers the `run` driver too.
    pub fn with_run(mut self, run: Arc<super::RunDriver>) -> Self {
        self.run = Some(run);
        self
    }

    /// Offers the `control` driver too (the runner policy and tool installs).
    pub fn with_control(mut self, control: Arc<super::control::Control>) -> Self {
        self.control = Some(control);
        self
    }

    /// Offers the `job` driver too (E15-4).
    pub fn with_job(mut self, job: Arc<super::job::JobDriver>) -> Self {
        self.job = Some(job);
        self
    }

    /// Offers the `sync` driver too (E15-4).
    pub fn with_sync(mut self, sync: Arc<super::sync::SyncDriver>) -> Self {
        self.sync = Some(sync);
        self
    }

    /// Offers the `agent` driver too.
    pub fn with_agents(mut self, agent: Arc<AgentDriver>) -> Self {
        self.agent = Some(agent);
        self
    }

    /// Forgets `stream`, cancelling its command if it still runs (dropping the sender does).
    fn forget(&mut self, stream: u64) {
        self.streams.remove(&stream);
    }

    /// Serves one connection: the proof, the resume, then commands until it ends. `Ok` with
    /// the Core's close code; `Err` when it failed or the Core refused.
    pub async fn serve<S>(
        &mut self,
        ws: WebSocketStream<S>,
        link: &Link,
    ) -> Result<Option<u16>, StreamError>
    where
        S: AsyncRead + AsyncWrite + Unpin,
    {
        let (mut sink, mut source) = ws.split();
        let mut held: Vec<StreamState> = self
            .streams
            .iter()
            .map(|(id, h)| StreamState {
                stream_id: *id,
                received: h.received,
            })
            .collect();
        held.sort_by_key(|s| s.stream_id);
        let (pty_info, terminals) = match &self.pty {
            Some(p) => (p.info(), p.terminals().await),
            None => (None, Vec::new()),
        };
        let agent_info = super::login::advertise(self.agent.as_ref(), self.login.as_ref()).await;
        let versions = self
            .agent
            .as_ref()
            .map(|a| a.versions().clone())
            .unwrap_or_default();
        let own = self
            .agent
            .as_ref()
            .map(|a| a.own_logins())
            .unwrap_or_default();
        let active = self.control.as_ref().map(|c| c.active);
        // The shell a terminal opens here (N20): the app shows it, so a login-shell fallback is not silent.
        let shell = self
            .pty
            .as_ref()
            .filter(|p| p.info().is_some())
            .map(|p| p.shell_status());
        // Probing the host's tools runs a few short programs: off the async threads.
        let mut facts =
            tokio::task::spawn_blocking(move || super::facts::gather(&versions, active, own))
                .await
                .unwrap_or_default();
        let can_clone = self.agent.is_some();
        if let Some(caps) = facts.run_caps.as_mut() {
            caps.can_clone = can_clone;
        }
        if let Some(s) = shell {
            facts.tools.insert("terminal shell".to_owned(), s);
        }
        facts
            .tools
            .extend(self.design.iter().flat_map(|d| d.facts()));
        let hello = RunnerHello {
            drivers: std::iter::once(self.exec.info())
                .chain(pty_info)
                .chain(self.ssh.as_ref().and_then(|s| s.info()))
                .chain(self.run.as_ref().and_then(|r| r.info()))
                .chain(self.run.as_ref().and_then(|r| r.port_info()))
                .chain(agent_info)
                .chain(self.job.as_ref().and_then(|j| j.info()))
                .chain(self.sync.as_ref().map(|s| s.info()))
                .chain(self.design.as_ref().map(|d| d.info()))
                .chain(
                    self.control
                        .as_ref()
                        .map(|_| super::control::Control::info()),
                )
                .collect(),
            boot: Some(self.boot.clone()),
            isolation: self.agent.as_ref().map(|a| a.isolation()),
            facts: Some(Box::new(facts)),
            streams: held,
            terminals,
            load: host_load().map(|l| HostLoad {
                avg1: l.avg1,
                cores: l.cores,
            }),
            capacity: tokio::task::spawn_blocking(super::capacity::capacity)
                .await
                .ok()
                .map(Box::new),
            ..RunnerHello::default()
        };
        let (welcome, core_spki) = handshake(&mut sink, &mut source, link, hello).await?;
        // The Core is proven: hosts may trust grants it signs (the local terminal path).
        if let Some(pty) = &self.pty {
            let runner = link.enrolment.lock().unwrap().device_id.clone();
            pty.trust(&core_spki, &runner);
        }
        if welcome.boot.is_none() || welcome.boot != self.core_boot {
            if self.core_boot.is_some() {
                tracing::info!("the Core restarted: every held stream is gone");
            }
            self.streams.clear();
            self.core_boot = welcome.boot.clone();
        }
        let listed: HashMap<u64, u64> = welcome
            .streams
            .iter()
            .map(|s| (s.stream_id, s.received))
            .collect();
        let gone: Vec<u64> = self
            .streams
            .keys()
            .filter(|id| !listed.contains_key(id))
            .copied()
            .collect();
        for id in gone {
            self.forget(id);
        }
        for (id, h) in &self.streams {
            for f in h.sent.iter().filter(|f| f.seq >= listed[id]) {
                send(&mut sink, f.clone()).await?;
            }
        }
        let heartbeat = welcome
            .heartbeat_ms
            .map_or(HEARTBEAT, Duration::from_millis);
        let mut beat = tokio::time::interval(heartbeat);
        beat.reset();
        let mut heard = Instant::now();
        let mut control = 2;
        let mut ticked = (self.clock)();
        loop {
            let frame = tokio::select! {
                Some((stream, body)) = self.done_rx.recv() => {
                    // A stream forgotten meanwhile (the Core lost or cancelled it) is dropped.
                    if let Some(h) = self.streams.get_mut(&stream) {
                        if matches!(body, Body::Result(_) | Body::Error(_)) {
                            h.cancel = None;
                            h.inbox = None;
                        }
                        let f = h.frame(stream, body);
                        send(&mut sink, f).await?;
                    }
                    continue;
                }
                _ = beat.tick() => {
                    // A wall-clock gap of over two beats means the machine slept (E2-15.3): the
                    // link is dead or the Core has dropped it, so end it now; the daemon redials
                    // at once and the streams resume by `seq`, rather than waiting out the
                    // silence check below.
                    let now = (self.clock)();
                    let gap = now.duration_since(ticked).unwrap_or_default();
                    ticked = now;
                    if gap > heartbeat * 2 {
                        tracing::info!(?gap, "woke from sleep; reconnecting");
                        return Ok(None);
                    }
                    if heard.elapsed() > heartbeat * 3 {
                        return Err(lost("the Core went silent"));
                    }
                    send(
                        &mut sink,
                        Frame::new(
                            CONTROL_STREAM,
                            control,
                            Body::Heartbeat(Heartbeat {
                                load: host_load().map(|l| HostLoad {
                                    avg1: l.avg1,
                                    cores: l.cores,
                                }),
                                isolation: self.agent.as_ref().map(|a| a.isolation()),
                                report: super::aitools::report(),
                                capacity: tokio::task::spawn_blocking(super::capacity::capacity)
                                    .await
                                    .ok(),
                            }),
                        ),
                    )
                    .await?;
                    control += 1;
                    continue;
                }
                msg = source.next() => match msg {
                    Some(Ok(Message::Text(text))) => {
                        heard = Instant::now();
                        match serde_json::from_str::<Frame>(&text) {
                            Ok(frame) => frame,
                            Err(e) => {
                                let e = StreamError::new(ErrorCode::BadFrame, format!("not a frame: {e}"));
                                send(&mut sink, Frame::new(CONTROL_STREAM, control, Body::Error(e))).await?;
                                control += 1;
                                continue;
                            }
                        }
                    }
                    Some(Ok(Message::Close(c))) => return Ok(c.map(|c| c.code.into())),
                    None => return Ok(None),
                    Some(Ok(_)) => {
                        heard = Instant::now();
                        continue;
                    }
                    Some(Err(e)) => return Err(lost(e)),
                },
            };
            if let Some(f) = self.handle(frame, link, &core_spki) {
                send(&mut sink, f).await?;
            }
        }
    }

    /// One Core frame; the frame to answer with, if any.
    fn handle(&mut self, frame: Frame, link: &Link, core_spki: &[u8]) -> Option<Frame> {
        let stream = frame.stream_id;
        if stream == CONTROL_STREAM {
            if let Ok(Some(Body::Control(Control::Rotation(r)))) = frame.body() {
                rotate(link, &r, core_spki);
            }
            return None;
        }
        let refuse = |code, why: String| Body::Error(StreamError::new(code, why));
        // A `seq` at its maximum has no successor: the stream is refused as `bad_frame` and
        // forgotten (its command cancelled), and the session carries on (security review RH1).
        let Some(next) = frame.seq.checked_add(1) else {
            self.forget(stream);
            let why = format!("stream {stream}: the seq overflowed");
            return Some(Frame::new(stream, 0, refuse(ErrorCode::BadFrame, why)));
        };
        if let Some(h) = self.streams.get_mut(&stream) {
            if frame.seq < h.received {
                return None;
            }
            h.received = next;
        }
        match frame.body() {
            Ok(Some(Body::Command(command))) if stream % 2 == 1 => {
                if self.streams.contains_key(&stream) {
                    let why = format!("stream {stream} has a command already");
                    return Some(Frame::new(stream, 0, refuse(ErrorCode::BadFrame, why)));
                }
                if self.streams.len() >= MAX_HELD {
                    let why = format!("{MAX_HELD} streams held; close some first");
                    return Some(Frame::new(stream, 0, refuse(ErrorCode::Busy, why)));
                }
                let mut h = Held {
                    received: next,
                    ..Held::default()
                };
                let answer = self.start(stream, command, &mut h);
                let reply = answer.map(|b| h.frame(stream, b));
                self.streams.insert(stream, h);
                reply
            }
            Ok(Some(Body::Command(_))) => {
                let why = format!("stream {stream} cannot open a command");
                Some(Frame::new(stream, 0, refuse(ErrorCode::BadFrame, why)))
            }
            Ok(Some(Body::Close(_))) => {
                match self.streams.get_mut(&stream) {
                    Some(h) if h.cancel.is_some() => drop(h.cancel.take().map(|c| c.send(()))),
                    Some(_) => self.forget(stream),
                    None => {}
                }
                None
            }
            // A terminal's input, resize, signal and credit go to its bridge.
            Ok(Some(b @ (Body::Output(_) | Body::Control(_) | Body::Credit(_)))) => {
                if let Some(h) = self.streams.get_mut(&stream) {
                    if let Body::Credit(c) = &b {
                        h.ack(c.bytes);
                    }
                    if let Some(inbox) = &h.inbox {
                        let _ = inbox.send(b);
                    }
                }
                None
            }
            // Heartbeats and unknown kinds.
            Ok(_) => None,
            // On a stream it holds, numbered in it; on any other, answered once and not held,
            // so malformed frames on fresh ids grow nothing (RH9).
            Err(e) => match self.streams.get_mut(&stream) {
                Some(h) => Some(h.frame(stream, Body::Error(e))),
                None => Some(Frame::new(stream, 0, Body::Error(e))),
            },
        }
    }

    /// Starts `command`: an immediate answer, or `None` when a task answers later.
    fn start(&self, stream: u64, command: Command, h: &mut Held) -> Option<Body> {
        match command {
            Command::Noop => Some(Body::Result(Reply::Noop)),
            Command::ExecRun(req) => {
                let slot = match self.exec.slot() {
                    Ok(slot) => slot,
                    Err(e) => return Some(Body::Error(e)),
                };
                let (cancel_tx, cancel_rx) = oneshot::channel();
                h.cancel = Some(cancel_tx);
                let (exec, done) = (Arc::clone(&self.exec), self.done_tx.clone());
                tokio::spawn(async move {
                    let body = match exec.run(&req, cancel_rx).await {
                        Ok(result) => Body::Result(Reply::ExecRun(result)),
                        Err(e) => Body::Error(e),
                    };
                    drop(slot);
                    let _ = done.send((stream, body));
                });
                None
            }
            Command::SshExec(req) => {
                let Some(ssh) = self.ssh.as_ref().filter(|s| s.info().is_some()) else {
                    return Some(Body::Error(StreamError::new(
                        ErrorCode::UnsupportedCommand,
                        "ssh is off on this runner (it follows exec.run: --enable-exec)",
                    )));
                };
                let slot = match ssh.slot() {
                    Ok(slot) => slot,
                    Err(e) => return Some(Body::Error(e)),
                };
                if super::aitools::restart_pending() {
                    return Some(Body::Error(StreamError::new(
                        ErrorCode::Busy,
                        "this runner is about to restart to finish an update; try again in a moment",
                    )));
                }
                let working = super::aitools::working();
                let (cancel_tx, cancel_rx) = oneshot::channel();
                h.cancel = Some(cancel_tx);
                let (ssh, done) = (Arc::clone(ssh), self.done_tx.clone());
                tokio::spawn(async move {
                    let _working = working;
                    let body = match ssh.run(&req, cancel_rx).await {
                        Ok(result) => Body::Result(Reply::SshExec(result)),
                        Err(e) => Body::Error(e),
                    };
                    drop(slot);
                    let _ = done.send((stream, body));
                });
                None
            }
            Command::SshSftpList(_)
            | Command::SshSftpStat(_)
            | Command::SshSftpRead(_)
            | Command::SshSftpWrite(_)
            | Command::SshSftpMkdir(_)
            | Command::SshSftpRename(_)
            | Command::SshSftpRemove(_) => self.start_sftp(stream, command, h),
            Command::SshAgentLoad(_) | Command::SshAgentDrop(_) => {
                self.start_ssh_agent(stream, command)
            }
            Command::PtyOpen(_) | Command::PtyAttach(_) | Command::PtyClose(_) | Command::PtyTail(_) => {
                self.start_pty(stream, command, h)
            }
            Command::DesignRender(_)
            | Command::DesignMeasure(_)
            | Command::DesignReview(_)
            | Command::DesignCheck(_)
            | Command::DesignShot(_)
            | Command::DesignExport(_)
            | Command::DesignFidelity(_) => self.start_design(stream, command, h),
            Command::AgentStart(_)
            | Command::AgentRead(_)
            | Command::AgentSend(_)
            | Command::AgentDecide(_)
            | Command::AgentStop(_)
            // The gateway ops (KAN-435): the driver answers `unsupported_command` unless its
            // runner has proven the gateway and lists it.
            | Command::AgentLimit(_)
            | Command::AgentTools(_)
            | Command::PlanCheck(_)
            | Command::HistoryRead(_)
            | Command::AgentMode(_)
            | Command::AgentAttach(_)
            | Command::AgentDocs(_)
            | Command::AgentSubagentStop(_)
            | Command::AgentFiles(_)
            | Command::AgentRevert(_)
            | Command::AgentWrite(_)
            | Command::AgentGit(_)
            | Command::GatewayTest(_)
            | Command::GatewayCall(_) => self.start_agent(stream, command),
            Command::RunStart(_)
            | Command::RunStop(_)
            | Command::RunStatus(_)
            | Command::RunObserve(_) => {
                let Some(run) = self.run.as_ref().filter(|r| r.info().is_some()) else {
                    return Some(Body::Error(StreamError::new(
                        ErrorCode::UnsupportedCommand,
                        "project runs are not set up on this runner (install it with --with-run)",
                    )));
                };
                let (run, done) = (Arc::clone(run), self.done_tx.clone());
                tokio::spawn(async move {
                    let body = match run.handle(command).await {
                        Ok(reply) => Body::Result(reply),
                        Err(e) => Body::Error(e),
                    };
                    let _ = done.send((stream, body));
                });
                None
            }
            Command::PortOpen(req) => {
                let Some(run) = self.run.as_ref().filter(|r| r.info().is_some()) else {
                    return Some(Body::Error(StreamError::new(
                        ErrorCode::UnsupportedCommand,
                        "project runs are not set up on this runner (install it with --with-run)",
                    )));
                };
                let (run, done) = (Arc::clone(run), self.done_tx.clone());
                let (cancel_tx, cancel) = oneshot::channel();
                let (inbox_tx, inbox) = mpsc::unbounded_channel();
                h.cancel = Some(cancel_tx);
                h.inbox = Some(inbox_tx);
                tokio::spawn(async move {
                    let last = run.port(req, stream, inbox, cancel, done.clone()).await;
                    let _ = done.send((stream, last));
                });
                None
            }
            Command::RunnerPolicy(_)
            | Command::ToolsInstall(_)
            | Command::ToolsStatus(_)
            | Command::RunnerUpdate(_) => {
                self.start_control(stream, command)
            }
            // E15 (protocol 2.1): the `job` and `sync` drivers (E15-4). `gateway-call` is the agent's.
            Command::JobRun(_)
            | Command::SyncManifest(_)
            | Command::SyncPush(_)
            | Command::SyncPull(_)
            | Command::SyncWatch(_)
            | Command::SyncDrop(_) => self.start_e15(stream, command, h),
            // The sign-in driver's, or (an op of a newer Core) `unsupported_command`.
            Command::LoginStart(_)
            | Command::LoginCode(_)
            | Command::LoginCancel(_)
            | Command::LoginWait(_)
            | Command::LoginInput(_)
            | Command::LoginScreen(_)
            | Command::LoginWipe(_)
            | Command::LoginExport(_)
            | Command::Unknown => {
                super::login::dispatch(self.login.as_ref(), stream, command, &self.done_tx)
            }
        }
    }
}

impl Session {
    /// Starts a `job.run` or `sync.*` command (E15-4): a long command with a credited stream of its own.
    fn start_e15(&self, stream: u64, command: Command, h: &mut Held) -> Option<Body> {
        let off = |what: &str| {
            Some(Body::Error(StreamError::new(
                ErrorCode::UnsupportedCommand,
                format!("{what} is not offered by this runner"),
            )))
        };
        let (cancel_tx, cancel_rx) = oneshot::channel();
        let (inbox_tx, inbox) = mpsc::unbounded_channel();
        let done = self.done_tx.clone();
        let window = match command {
            Command::JobRun(_) => ainkrad_proto::v2::STREAM_WINDOW,
            _ => ainkrad_proto::v2::SYNC_STREAM_WINDOW,
        };
        let flow = super::flow::Flow::new(stream, done.clone(), inbox, cancel_rx, window);
        let req = match command {
            Command::JobRun(req) => req,
            other => {
                let Some(sync) = self.sync.as_ref() else {
                    return off(other.op());
                };
                let sync = Arc::clone(sync);
                (h.cancel, h.inbox) = (Some(cancel_tx), Some(inbox_tx));
                tokio::spawn(async move {
                    let body = match sync.handle(other, flow).await {
                        Ok(reply) => Body::Result(reply),
                        Err(e) => Body::Error(e),
                    };
                    let _ = done.send((stream, body));
                });
                return None;
            }
        };
        let Some(job) = self.job.as_ref().filter(|j| j.info().is_some()) else {
            return off("job.run");
        };
        let job = Arc::clone(job);
        (h.cancel, h.inbox) = (Some(cancel_tx), Some(inbox_tx));
        tokio::spawn(async move {
            let body = match job.run(req, flow).await {
                Ok(finished) => Body::Result(Reply::JobRun(finished)),
                Err(e) => Body::Error(e),
            };
            let _ = done.send((stream, body));
        });
        None
    }

    /// Starts a `pty.*` command; `None` when a task answers later.
    fn start_pty(&self, stream: u64, command: Command, h: &mut Held) -> Option<Body> {
        let Some(pty) = self.pty.as_ref().filter(|p| p.info().is_some()) else {
            return Some(Body::Error(StreamError::new(
                ErrorCode::UnsupportedCommand,
                "pty is off on this runner (ainkrad-runner connect --enable-pty)",
            )));
        };
        let (pty, done) = (Arc::clone(pty), self.done_tx.clone());
        let ssh = self.ssh.clone();
        let (cancel_tx, cancel_rx) = oneshot::channel();
        h.cancel = Some(cancel_tx);
        if let Command::PtyTail(req) = command {
            tokio::spawn(async move {
                let body = match pty.tail(&req.terminal, req.lines).await {
                    Ok(t) => Body::Result(Reply::PtyTail(t)),
                    Err(e) => Body::Error(e),
                };
                drop(cancel_rx);
                let _ = done.send((stream, body));
            });
            return None;
        }
        if let Command::PtyClose(req) = command {
            tokio::spawn(async move {
                let body = match pty.close(&req.terminal).await {
                    Ok(exit) => Body::Result(Reply::PtyClose(exit)),
                    Err(e) => Body::Error(e),
                };
                drop(cancel_rx);
                let _ = done.send((stream, body));
            });
            return None;
        }
        let (inbox_tx, inbox) = mpsc::unbounded_channel();
        h.inbox = Some(inbox_tx);
        tokio::spawn(async move {
            let (op, terminal, seq, watch) = match command {
                Command::PtyOpen(req) => match open(&pty, ssh.as_deref(), &req).await {
                    Ok(id) => (Op::Open, id, 0, req.watch),
                    Err(e) => {
                        tracing::warn!(code = ?e.code, "a terminal did not open: {}", e.message);
                        let _ = done.send((stream, Body::Error(e)));
                        return;
                    }
                },
                Command::PtyAttach(req) => (Op::Attach, req.terminal, req.seq, req.watch),
                _ => return,
            };
            let last = pty
                .bridge(
                    op,
                    watch,
                    terminal,
                    seq,
                    stream,
                    inbox,
                    cancel_rx,
                    done.clone(),
                )
                .await;
            let _ = done.send((stream, last));
        });
        None
    }
}

/// `pty.open`; for an ssh terminal (`PtyOpen::ssh`) the keys are redeemed first, so a lease that
/// cannot be redeemed ends the open before any terminal exists.
async fn open(
    pty: &super::pty::PtyDriver,
    ssh: Option<&SshDriver>,
    req: &ainkrad_proto::v2::PtyOpen,
) -> Result<String, StreamError> {
    let Some(target) = &req.ssh else {
        return pty.open(req).await;
    };
    let ssh = ssh.filter(|s| s.info().is_some()).ok_or_else(|| {
        StreamError::new(
            ErrorCode::UnsupportedCommand,
            "ssh is off on this runner (it follows exec.run: --enable-exec)",
        )
    })?;
    let slot = pty.check_ssh(req).await?;
    let launch = ssh.terminal_launch(target).await?;
    pty.open_with(req, Some(launch), Some(slot)).await
}

impl Session {
    /// A `design.*` command: one sandboxed helper run (`design`), within the driver's capacity.
    fn start_design(&self, stream: u64, command: Command, h: &mut Held) -> Option<Body> {
        let Some(design) = self.design.as_ref() else {
            return Some(Body::Error(StreamError::new(
                ErrorCode::UnsupportedCommand,
                "design is off on this runner (no ainkrad-design helper or no sandbox)",
            )));
        };
        let slot = match design.slot() {
            Ok(slot) => slot,
            Err(e) => return Some(Body::Error(e)),
        };
        let (cancel_tx, cancel) = oneshot::channel();
        h.cancel = Some(cancel_tx);
        let (design, done) = (Arc::clone(design), self.done_tx.clone());
        tokio::spawn(async move {
            let body = design
                .run(&command, cancel)
                .await
                .map_or_else(Body::Error, Body::Result);
            drop(slot);
            let _ = done.send((stream, body));
        });
        None
    }

    /// An `ssh.sftp.*` command: one task; a read or write also gets the stream's inbox (credit,
    /// the Core's bytes and `eof`) and sends its frames as they are made.
    fn start_sftp(&self, stream: u64, command: Command, h: &mut Held) -> Option<Body> {
        let Some(ssh) = self.ssh.as_ref().filter(|s| s.info().is_some()) else {
            return Some(Body::Error(StreamError::new(
                ErrorCode::UnsupportedCommand,
                "ssh is off on this runner (it follows exec.run: --enable-exec)",
            )));
        };
        let slot = match ssh.slot() {
            Ok(slot) => slot,
            Err(e) => return Some(Body::Error(e)),
        };
        let (cancel_tx, cancel) = oneshot::channel();
        h.cancel = Some(cancel_tx);
        let (ssh, done) = (Arc::clone(ssh), self.done_tx.clone());
        let (inbox_tx, inbox) = mpsc::unbounded_channel();
        let frames = done.clone();
        let send = move |b: Body| drop(frames.send((stream, b)));
        if matches!(command, Command::SshSftpRead(_) | Command::SshSftpWrite(_)) {
            h.inbox = Some(inbox_tx);
        }
        tokio::spawn(async move {
            let answer = match &command {
                Command::SshSftpRead(r) => {
                    (ssh.sftp_read(r, send, inbox, cancel).await).map(Reply::SshSftpRead)
                }
                Command::SshSftpWrite(r) => {
                    (ssh.sftp_write(r, send, inbox, cancel).await).map(Reply::SshSftpWrite)
                }
                _ => ssh.sftp_unary(&command, cancel).await,
            };
            drop(slot);
            let body = answer.map_or_else(Body::Error, Body::Result);
            let _ = done.send((stream, body));
        });
        None
    }
}

impl Session {
    /// `ssh.agent.load` (its leases are redeemed first, so it answers later) and `ssh.agent.drop`
    /// (at once).
    fn start_ssh_agent(&self, stream: u64, command: Command) -> Option<Body> {
        let Some(ssh) = self.ssh.as_ref().filter(|s| s.info().is_some()) else {
            return Some(Body::Error(StreamError::new(
                ErrorCode::UnsupportedCommand,
                "ssh is off on this runner (it follows exec.run: --enable-exec)",
            )));
        };
        match command {
            Command::SshAgentDrop(req) => {
                Some(Body::Result(Reply::SshAgentDrop(ssh.agent_drop(&req))))
            }
            Command::SshAgentLoad(req) => {
                let (ssh, done) = (Arc::clone(ssh), self.done_tx.clone());
                tokio::spawn(async move {
                    let body = match ssh.agent_load(&req).await {
                        Ok(loaded) => Body::Result(Reply::SshAgentLoad(loaded)),
                        Err(e) => Body::Error(e),
                    };
                    let _ = done.send((stream, body));
                });
                None
            }
            _ => None,
        }
    }
}

impl Session {
    /// A `runner.policy`, `tools.install` or `tools.status` command.
    fn start_control(&self, stream: u64, command: Command) -> Option<Body> {
        let Some(control) = self.control.as_ref() else {
            return Some(Body::Error(StreamError::new(
                ErrorCode::UnsupportedCommand,
                "this runner does not serve runner control",
            )));
        };
        let (control, done) = (Arc::clone(control), self.done_tx.clone());
        tokio::spawn(async move {
            let answer = match command {
                Command::RunnerPolicy(p) => control.set_policy(p).await.map(Reply::RunnerPolicy),
                Command::ToolsInstall(r) => control.install_tool(r).map(Reply::ToolsStatus),
                Command::ToolsStatus(r) => {
                    control.tools.status(&r.operation).map(Reply::ToolsStatus)
                }
                Command::RunnerUpdate(r) => control.update(&r).map(Reply::RunnerUpdate),
                _ => return,
            };
            let body = match answer {
                Ok(reply) => Body::Result(reply),
                Err(e) => Body::Error(e),
            };
            let _ = done.send((stream, body));
        });
        None
    }
}

impl Session {
    /// An `agent.*` command, answered by a task: the session it names lives in the driver.
    fn start_agent(&self, stream: u64, command: Command) -> Option<Body> {
        let Some(agent) = self.agent.as_ref() else {
            return Some(Body::Error(StreamError::new(
                ErrorCode::UnsupportedCommand,
                "agents are off on this runner (ainkrad-runner connect --enable-agents)",
            )));
        };
        let (agent, done) = (Arc::clone(agent), self.done_tx.clone());
        tokio::spawn(async move {
            let answer = match command {
                Command::AgentStart(req) => agent.start(req).map(Reply::AgentStart),
                Command::AgentRead(req) => agent.read(&req).await.map(Reply::AgentRead),
                Command::AgentSend(req) => agent.send(&req.session, req.text).map(Reply::AgentSend),
                Command::AgentDecide(req) => agent.decide(req).map(Reply::AgentDecide),
                Command::AgentStop(req) => agent.stop(req).map(Reply::AgentStop),
                Command::AgentMode(req) => agent.mode(req).map(Reply::AgentMode),
                Command::AgentAttach(req) => agent.attach(req).map(Reply::AgentAttach),
                Command::AgentDocs(req) => agent.docs(req).await.map(Reply::AgentDocs),
                Command::AgentSubagentStop(req) => {
                    agent.subagent_stop(req).map(Reply::AgentSubagentStop)
                }
                Command::AgentFiles(req) => agent.files(req).map(Reply::AgentFiles),
                Command::AgentRevert(req) => agent.revert(req).map(Reply::AgentRevert),
                Command::AgentWrite(req) => agent.write(req).map(Reply::AgentWrite),
                Command::AgentGit(req) => agent.git_state(req).await.map(Reply::AgentGit),
                Command::AgentLimit(req) => agent.limit(req).map(Reply::AgentLimit),
                Command::AgentTools(req) => agent.tools(&req).await.map(Reply::AgentTools),
                Command::GatewayTest(req) => agent.gateway_test(req).await.map(Reply::GatewayTest),
                Command::GatewayCall(req) => agent.gateway_call(req).await.map(Reply::GatewayCall),
                Command::PlanCheck(req) => agent.plan_check(req).await.map(Reply::PlanCheck),
                Command::HistoryRead(req) => agent.history_read(req).await.map(Reply::HistoryRead),
                _ => return,
            };
            let body = match answer {
                Ok(reply) => Body::Result(reply),
                Err(e) => Body::Error(e),
            };
            let _ = done.send((stream, body));
        });
        None
    }
}

#[cfg(test)]
mod review_tests;

#[cfg(test)]
mod tests {
    use ainkrad_proto::v2::{Control, Output, Size, TerminalInfo, TerminalState};

    use super::*;

    /// A terminal stream keeps only what the Core's credit does not yet cover, and numbering
    /// continues across what was dropped.
    #[test]
    fn credit_drops_the_frames_the_core_read() {
        let mut h = Held::default();
        let out = |n: usize| {
            Body::Output(Output {
                data: base64::Engine::encode(
                    &base64::engine::general_purpose::STANDARD,
                    vec![0; n],
                ),
            })
        };
        let opened = Body::Control(Control::Opened(TerminalInfo {
            terminal: "t_a".to_owned(),
            state: TerminalState::Running,
            size: Size { rows: 1, cols: 1 },
            seq: 0,
            pid: None,
            exit: None,
        }));
        h.frame(7, opened);
        for n in [10, 20, 30] {
            h.frame(7, out(n));
        }
        h.ack(15);
        assert_eq!(
            (h.base, h.sent.len()),
            (2, 2),
            "opened and the first output went"
        );
        h.ack(15);
        assert_eq!((h.base, h.sent.len()), (3, 1));
        assert_eq!(h.frame(7, out(1)).seq, 4);
        h.ack(31);
        assert!(h.sent.is_empty());
        assert_eq!(h.acked, 0);
        // A snapshot is credited like output (review M2): acked, it goes.
        h.frame(
            7,
            Body::Control(Control::Snapshot(ainkrad_proto::v2::Snapshot {
                seq: 9,
                data: "AAAAAAAAAAAA".to_owned(),
            })),
        );
        h.ack(8);
        assert_eq!(h.sent.len(), 1);
        h.ack(1);
        assert!(h.sent.is_empty());
    }
}
