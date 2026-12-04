//! Process isolation for agent harnesses (E2-09).

use std::path::PathBuf;
use std::process::Command;
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, AtomicU32, AtomicU64, Ordering};
use std::time::{Duration, Instant};

use ainkrad_proto::runner::{Isolation, Policy, WorkspaceMode};
use ainkrad_proto::v2::AgentStart;

use super::agent::Sandbox;

const DEFAULT_PROCESSES: u32 = 64;

/// The Full access home under the runner's state: kept between sessions, writable in the sandbox.
const FULL_ACCESS_HOME: &str = "full-access-home";
/// Set (to the home) in a Full access session's sandbox environment: the run then gets the open
/// egress proxy and its home bound writable.
pub const FULL_ACCESS_VAR: &str = "AINKRAD_SANDBOX_HOME";

/// The network policy of one session (`AINKRAD_SANDBOX_NETWORK`). A session that holds leased
/// secrets (`holds`) defaults to `deny`: an agent that can read a secret can send it anywhere
/// the sandbox reaches. Explicit `allow` for such a session is refused on Linux, where
/// bubblewrap would share the host network (cloud metadata, LAN, loopback) with no filter;
/// macOS Seatbelt limits egress to TCP 443, DNS and loopback. Without secrets the default (unset)
/// is `filtered` on every platform when the egress filter is proven, else `deny`: never `allow`,
/// which on macOS left loopback open (E15 follow-up to #473). `allow` is an admin's explicit
/// choice for a stage-1 host.
///
/// `filtered` (E8a-01; Linux, and macOS since N16) is the enforceable middle: the sandbox has no network interface and
/// reaches only the destinations the runner's egress policy lists, through a proxy outside it.
/// It is offered only by a runner whose start-up self-test passed (`ready`), never maps to
/// `allow`, and is refused (not downgraded) anywhere else.
fn network_for(
    requested: Option<&str>,
    holds: bool,
    linux: bool,
    ready: bool,
) -> Result<&'static str, String> {
    match (requested, holds) {
        (Some("filtered"), _) if ready => Ok("filtered"),
        (Some("filtered"), _) => Err("AINKRAD_AGENT_NETWORK=filtered needs a runner whose \
            egress filter passed its start-up check"
            .into()),
        (None, true) | (Some("deny"), _) => Ok("deny"),
        // Unset: the filter where it is proven, else no network; never the host network. Even a
        // run holding only its MCP token is covered (the MCP route is bridged in, `mcp_bridge`).
        (None, false) if ready => Ok("filtered"),
        (None, false) => Ok("deny"),
        (Some("allow"), false) => Ok("allow"),
        (Some("allow"), true) if !linux => Ok("allow"),
        (Some("allow"), true) => Err("this host cannot filter egress for an agent network: a \
            session that holds secrets runs with AINKRAD_AGENT_NETWORK=deny or filtered"
            .into()),
        _ => Err("AINKRAD_AGENT_NETWORK must be allow, deny or filtered".into()),
    }
}

pub struct ProcessSandbox {
    state: PathBuf,
    secrets: PathBuf,
    /// The egress filter passed its start-up self-test (`egress::selftest`).
    egress_ready: bool,
    /// The auth gateway passed its start-up self-test (`gateway::selftest`): the `gateway`
    /// capability is advertised, so the Core may place a session with a grant here.
    gateway_ready: bool,
    /// The connection tools socket passed its start-up self-test (`agent::tools::selftest`): a
    /// real sandbox reached its own session's socket and could see no other. The
    /// `connection-tools` capability is advertised only then (Linux only: the slot is bubblewrap's,
    /// and Seatbelt denies unix sockets wholesale, so macOS offers nothing).
    tools_ready: bool,
    /// `AINKRAD_AGENT_NETWORK`, read once when the driver started: a later change of the
    /// process environment does not change what a session gets.
    requested: Option<String>,
    /// Whether the sandbox program works, from a probe thread; read by `tier`.
    probe: Arc<Probe>,
}

/// Seconds between probes of the sandbox program.
const PROBE_EVERY: Duration = Duration::from_secs(2);

/// What the probes saw. The probe forks a program, so it runs on a thread of its own, never on
/// the async runtime, and one failure (a transient fork error under load) is not "the tier is
/// gone": two in a row are. Starting a session still probes afresh (`prepare`), failing closed.
///
/// An answer is only as good as it is fresh: a probe that hangs, or a thread that died, leaves
/// the last "ok" in place, so the tier counts as gone once no probe has succeeded for three
/// intervals (`up_at`). The probe program itself is bounded by `PROBE_LIMIT`.
struct Probe {
    up: AtomicBool,
    fails: AtomicU32,
    /// Milliseconds since `born` of the last successful probe.
    last_ok_ms: AtomicU64,
    born: Instant,
}

impl Probe {
    fn new(first: bool) -> Self {
        Self {
            up: AtomicBool::new(first),
            fails: AtomicU32::new(if first { 0 } else { 2 }),
            last_ok_ms: AtomicU64::new(0),
            born: Instant::now(),
        }
    }

    fn now_ms(&self) -> u64 {
        u64::try_from(self.born.elapsed().as_millis()).unwrap_or(u64::MAX)
    }

    fn record(&self, ok: bool) {
        if ok {
            self.fails.store(0, Ordering::SeqCst);
            self.last_ok_ms.store(self.now_ms(), Ordering::SeqCst);
            self.up.store(true, Ordering::SeqCst);
        } else if self.fails.fetch_add(1, Ordering::SeqCst) + 1 >= 2 {
            self.up.store(false, Ordering::SeqCst);
        }
    }

    /// Whether the tier is up at `now_ms`: the last probes said so, and one succeeded recently.
    fn up_at(&self, now_ms: u64) -> bool {
        let stale = u64::try_from(PROBE_EVERY.as_millis() * 3).unwrap_or(u64::MAX);
        self.up.load(Ordering::SeqCst)
            && now_ms.saturating_sub(self.last_ok_ms.load(Ordering::SeqCst)) <= stale
    }
}

/// The longest one probe may take; past it the program is killed and the probe failed.
const PROBE_LIMIT: Duration = Duration::from_secs(5);

/// Runs `command` to the end, killing it past `limit`: whether it succeeded in time.
fn succeeds_within(command: &mut Command, limit: Duration) -> bool {
    use std::process::Stdio;
    let Ok(mut child) = command
        .stdin(Stdio::null())
        .stdout(Stdio::null())
        .stderr(Stdio::null())
        .spawn()
    else {
        return false;
    };
    let until = Instant::now() + limit;
    loop {
        match child.try_wait() {
            Ok(Some(status)) => return status.success(),
            Ok(None) if Instant::now() < until => std::thread::sleep(Duration::from_millis(20)),
            _ => {
                let _ = child.kill();
                let _ = child.wait();
                return false;
            }
        }
    }
}

impl ProcessSandbox {
    pub fn new(state: PathBuf, secrets: PathBuf) -> Self {
        let first = Self::available();
        let probe = Arc::new(Probe::new(first));
        let weak = Arc::downgrade(&probe);
        let spawned = std::thread::Builder::new()
            .name("sandbox-probe".to_owned())
            .spawn(move || {
                loop {
                    std::thread::sleep(PROBE_EVERY);
                    let Some(probe) = weak.upgrade() else { return };
                    probe.record(Self::available());
                }
            });
        if spawned.is_err() {
            // Nothing would ever notice the tier going away: do not offer it.
            probe.up.store(false, Ordering::SeqCst);
        }
        Self {
            state,
            secrets,
            egress_ready: false,
            gateway_ready: false,
            tools_ready: false,
            requested: None,
            probe,
        }
    }

    /// The runner's `AINKRAD_AGENT_NETWORK` (`allow`, `deny`, `filtered`); `None` is the default.
    pub fn with_network(mut self, requested: Option<String>) -> Self {
        self.requested = requested;
        self
    }

    /// Marks the egress filter as proven on this host: `filtered` sessions are accepted and the
    /// `egress-filter` capability is advertised.
    pub fn with_egress_ready(mut self) -> Self {
        self.egress_ready = true;
        self
    }

    /// Marks the auth gateway as proven on this host (its self-test passed: bubblewrap's slot on
    /// Linux, Seatbelt's on macOS).
    pub fn with_gateway_ready(mut self) -> Self {
        self.gateway_ready = true;
        self
    }

    /// Marks the connection tools socket as proven on this host (Linux only).
    pub fn with_tools_ready(mut self) -> Self {
        self.tools_ready = cfg!(target_os = "linux");
        self
    }

    /// Whether the process sandbox can run on this host now (a probe, as the driver's own).
    pub fn available_here() -> bool {
        Self::available()
    }

    fn available() -> bool {
        if cfg!(target_os = "macos") {
            return succeeds_within(
                Command::new("/usr/bin/sandbox-exec").args([
                    "-p",
                    "(version 1)(allow default)",
                    "/usr/bin/true",
                ]),
                PROBE_LIMIT,
            );
        }
        succeeds_within(Command::new("/usr/bin/bwrap").arg("--version"), PROBE_LIMIT)
    }

    fn add(env: &mut Vec<(String, String)>, name: &str, value: impl Into<String>) {
        env.push((name.to_owned(), value.into()));
    }
}

/// Applies the session policy's isolation fields to the process sandbox's environment, after the
/// runner's own limits are in `env`: a cap can only lower the runner's, the wall-clock cap is
/// the host's, and every field a process sandbox cannot honour refuses the session (it is never
/// ignored, which would be a weaker sandbox than the policy asked for).
///
/// `memory_mb` and `disk_mb` ride the same sampled watchdog as the runner's own caps (a 100 ms
/// aggregate-RSS and disk walk that kills the tree): a process-level budget, not a quota.
fn apply_policy(policy: &Policy, env: &mut Vec<(String, String)>) -> Result<(), String> {
    for (field, set) in [
        ("image", policy.image.is_some()),
        ("vcpus", policy.vcpus.is_some()),
        (
            "workspace copy",
            policy.workspace == Some(WorkspaceMode::Copy),
        ),
        // The session's rules would narrow the runner's allowlist; until that intersection is
        // wired, accepting them would be a policy the sandbox does not enforce.
        ("egress", policy.egress.is_some()),
    ] {
        if set {
            return Err(format!(
                "the policy sets {field}, which the process sandbox cannot enforce; refusing the session"
            ));
        }
    }
    for (var, mb) in [
        ("AINKRAD_SANDBOX_MEMORY", policy.memory_mb),
        ("AINKRAD_SANDBOX_DISK", policy.disk_mb),
    ] {
        let Some(mb) = mb else { continue };
        let cap = u64::from(mb) * 1024;
        let entry = env
            .iter_mut()
            .find(|(n, _)| n == var)
            .ok_or_else(|| format!("{var} is missing"))?;
        let runner = entry
            .1
            .parse::<u64>()
            .map_err(|_| format!("invalid {var}"))?;
        entry.1 = runner.min(cap).to_string();
    }
    if let Some(secs) = policy.wall_secs {
        env.push(("AINKRAD_SANDBOX_WALL".to_owned(), secs.to_string()));
    }
    Ok(())
}

impl Sandbox for ProcessSandbox {
    fn forget(&self, session: &str) {
        if ainkrad_proto::v2::valid_session_id(session) {
            let _ = std::fs::remove_dir_all(self.state.join("private-tmp").join(session));
        }
    }

    fn name(&self) -> &'static str {
        if cfg!(target_os = "macos") {
            "seatbelt"
        } else {
            "bubblewrap"
        }
    }

    /// Process isolation while the sandbox program works, as the probe thread last saw it; none
    /// after two failed probes in a row.
    fn tier(&self) -> Isolation {
        if self.probe.up_at(self.probe.now_ms()) {
            Isolation::Process
        } else {
            Isolation::None
        }
    }

    fn capabilities(&self) -> &'static [&'static str] {
        use ainkrad_proto::v2::{CAP_GATEWAY as G, CAP_TOOLS as T};
        match (self.egress_ready, self.gateway_ready, self.tools_ready) {
            (false, false, false) => &[],
            (true, false, false) => &["egress-filter"],
            (false, true, false) => &[G],
            (true, true, false) => &["egress-filter", G],
            (false, false, true) => &[T],
            (true, false, true) => &["egress-filter", T],
            (false, true, true) => &[G, T],
            (true, true, true) => &["egress-filter", G, T],
        }
    }

    fn prepare(&self, start: &AgentStart, env: &mut Vec<(String, String)>) -> Result<(), String> {
        if !Self::available() {
            return Err(format!(
                "{} is unavailable; refusing an isolated agent",
                self.name()
            ));
        }
        let session = &start.session;
        let secret_dir = self.secrets.join(session);
        // The run token goes to the harness's private MCP config, not to the secrets dir: a session
        // whose only grant is the token has no dir, and that is not a failure.
        let delivered = start
            .secrets
            .iter()
            .any(|s| s.var != super::agent::RUN_TOKEN_VAR);
        if !secret_dir.exists() && delivered {
            return Err("the session secret directory was not created privately".to_owned());
        }
        let tmp = self.state.join("private-tmp").join(session);
        super::agent::secrets::private_dir(&tmp)
            .map_err(|e| format!("private sandbox tmp: {e}"))?;
        Self::add(env, "AINKRAD_SANDBOX", "1");
        Self::add(
            env,
            "AINKRAD_SANDBOX_STATE",
            self.state.display().to_string(),
        );
        Self::add(
            env,
            "AINKRAD_SANDBOX_SECRETS",
            secret_dir.display().to_string(),
        );
        Self::add(env, "AINKRAD_SANDBOX_TMP", tmp.display().to_string());
        // The runner's own temporary directory holds its Mac-direct agent sockets
        // (`ssh/agent.rs`, `ainkrad-ssh.*`): the Seatbelt profile denies them by name.
        let own_tmp = std::env::temp_dir();
        let own_tmp = own_tmp.canonicalize().unwrap_or(own_tmp);
        Self::add(
            env,
            "AINKRAD_SANDBOX_HIDE_TMP",
            own_tmp.display().to_string(),
        );
        Self::add(env, "TMPDIR", tmp.display().to_string());
        // Harness adapters otherwise inherit the runner's HOME through their allow-list.
        // The process sandbox still owns the filesystem boundary; this makes HOME harmless
        // even on systems whose Seatbelt profile cannot hide a pre-existing home directory.
        // Full access (2026-12-03): a home of its own, kept between sessions, where the AI
        // installs the tools it needs (rustup, npm, pip, go) without root.
        let full = start.policy.mode == ainkrad_proto::runner::PermissionMode::FullAccess;
        if full {
            let home = self.state.join(FULL_ACCESS_HOME);
            super::agent::secrets::private_dir(&home)
                .map_err(|e| format!("the full access home: {e}"))?;
            let h = home.display().to_string();
            Self::add(env, "HOME", h.clone());
            Self::add(env, FULL_ACCESS_VAR, h.clone());
            Self::add(env, "CARGO_HOME", format!("{h}/.cargo"));
            Self::add(env, "RUSTUP_HOME", format!("{h}/.rustup"));
            let rest =
                std::env::var("PATH").unwrap_or_else(|_| "/usr/local/bin:/usr/bin:/bin".into());
            Self::add(
                env,
                "PATH",
                format!("{h}/.cargo/bin:{h}/.local/bin:{h}/go/bin:{h}/.npm-global/bin:{rest}"),
            );
            Self::add(env, "NPM_CONFIG_PREFIX", format!("{h}/.npm-global"));
        } else {
            Self::add(env, "HOME", "/nonexistent");
        }
        // A gateway grant is a secret held for the session (the key is in the runner, and the
        // network the harness has decides what else it could reach with the gateway's help):
        // `AINKRAD_AGENT_NETWORK=allow` never gives such a session the host network.
        let holds = start.gateway.is_some()
            || start
                .secrets
                .iter()
                .any(|g| g.var != super::agent::RUN_TOKEN_VAR);
        let requested = self.requested.clone();
        let network = network_for(
            requested.as_deref(),
            holds,
            cfg!(target_os = "linux"),
            self.egress_ready,
        )?;
        if network == "allow" && start.gateway.is_some() {
            return Err("a gateway session cannot have the host network".to_owned());
        }
        if network == "allow" && requested.is_some() {
            tracing::warn!(session = %session, holds, "AINKRAD_AGENT_NETWORK=allow: this agent session has the host network");
        }
        Self::add(env, "AINKRAD_SANDBOX_NETWORK", network);
        Self::add(
            env,
            "AINKRAD_SANDBOX_PGID_FILE",
            self.state
                .join("agents")
                .join(session)
                .join("pgid")
                .display()
                .to_string(),
        );
        // Full access builds and installs toolchains: rustc and the linkers need far more than an
        // edit session's caps (the host's own load is the Core's to watch, `builds_here`).
        let limits: [(&str, u64); 5] = if full {
            [
                ("PROCESSES", 1024),
                ("CPU", 6 * 3600),
                ("MEMORY", 32 * 1024 * 1024),
                ("FILE", 16 * 1024 * 1024),
                ("DISK", 16 * 1024 * 1024),
            ]
        } else {
            [
                ("PROCESSES", u64::from(DEFAULT_PROCESSES)),
                ("CPU", 900_u64),
                ("MEMORY", 4194304),
                ("FILE", 1048576),
                ("DISK", 1048576),
            ]
        };
        for (key, default) in limits {
            let value = std::env::var(format!("AINKRAD_AGENT_{key}"))
                .unwrap_or_else(|_| default.to_string());
            if !value.parse::<u64>().is_ok_and(|n| n > 0) {
                return Err(format!("invalid {key} limit"));
            }
            Self::add(env, &format!("AINKRAD_SANDBOX_{key}"), value);
        }
        apply_policy(&start.policy, env)
    }
}

#[cfg(test)]
mod tests {
    use super::{Probe, ProcessSandbox, apply_policy, network_for};
    use crate::v2::agent::Sandbox;
    use ainkrad_proto::runner::{Egress, Policy, WorkspaceMode};

    #[test]
    fn secrets_default_to_deny_and_linux_refuses_unfiltered_allow() {
        assert_eq!(network_for(None, true, true, false), Ok("deny"));
        assert_eq!(network_for(None, true, false, false), Ok("deny"));
        assert_eq!(network_for(Some("deny"), true, true, false), Ok("deny"));
        assert!(network_for(Some("allow"), true, true, false).is_err());
        assert_eq!(network_for(Some("allow"), true, false, false), Ok("allow"));
        assert_eq!(network_for(None, false, true, false), Ok("deny"));
        // Unset never means the host network, on macOS either (loopback was open).
        assert_eq!(network_for(None, false, false, false), Ok("deny"));
        assert_eq!(network_for(Some("allow"), false, true, false), Ok("allow"));
        assert!(network_for(Some("lan"), false, false, false).is_err());
    }

    #[test]
    fn filtered_is_offered_only_on_a_proven_runner_and_never_becomes_allow() {
        for holds in [true, false] {
            assert_eq!(
                network_for(Some("filtered"), holds, true, true),
                Ok("filtered")
            );
            // Offered on macOS too once proven (Seatbelt rules, see the harness's profile).
            assert_eq!(
                network_for(Some("filtered"), holds, false, true),
                Ok("filtered")
            );
            // Not proven: refused, never downgraded to deny or allow.
            assert!(network_for(Some("filtered"), holds, true, false).is_err());
            assert!(network_for(Some("filtered"), holds, false, false).is_err());
        }
        // Unset on a proven runner: `filtered` on every platform; a session holding secrets
        // stays `deny`.
        assert_eq!(network_for(None, true, true, true), Ok("deny"));
        assert_eq!(network_for(None, true, false, true), Ok("deny"));
        assert_eq!(network_for(None, false, true, true), Ok("filtered"));
        assert_eq!(network_for(None, false, false, true), Ok("filtered"));
    }

    /// The 0.10 decision: every runner the installers set up runs agent sessions `filtered` (no
    /// host loopback, see the harness's profile tests); `allow` stays a by-hand stage-1 choice.
    #[test]
    fn the_installed_runners_default_agent_sessions_to_filtered() {
        let plist = include_str!("../../../../deploy/launchd/io.ainkrad.runner.plist");
        assert!(
            plist.contains("<key>AINKRAD_AGENT_NETWORK</key>\n\t\t<string>filtered</string>"),
            "the macOS runner plist"
        );
        let linux = include_str!("../../../../deploy/install-linux.sh");
        assert!(linux.contains("printf 'AINKRAD_AGENT_NETWORK=filtered\\n"));
        assert!(!plist.contains("<string>allow</string>") && !linux.contains("NETWORK=allow"));
    }

    #[test]
    fn the_capability_is_advertised_only_when_proven() {
        let sandbox = ProcessSandbox::new("/state".into(), "/secrets".into());
        assert!(sandbox.capabilities().is_empty());
        assert_eq!(
            sandbox.with_egress_ready().capabilities(),
            ["egress-filter"]
        );
        // The gateway capability follows its own proof (any host that passed it), alone or with
        // the egress one.
        let sandbox = ProcessSandbox::new("/state".into(), "/secrets".into());
        assert_eq!(sandbox.with_gateway_ready().capabilities(), ["gateway"]);
        let both = ProcessSandbox::new("/state".into(), "/secrets".into())
            .with_egress_ready()
            .with_gateway_ready();
        assert!(both.capabilities().contains(&"egress-filter"));
        assert!(both.capabilities().contains(&"gateway"));
    }

    fn runner_env() -> Vec<(String, String)> {
        [
            ("AINKRAD_SANDBOX_MEMORY", "4194304"),
            ("AINKRAD_SANDBOX_DISK", "1048576"),
        ]
        .map(|(n, v)| (n.to_owned(), v.to_owned()))
        .to_vec()
    }

    fn value(env: &[(String, String)], name: &str) -> Option<String> {
        env.iter().find(|(n, _)| n == name).map(|(_, v)| v.clone())
    }

    #[test]
    fn a_policy_cap_lowers_the_runners_never_raises_it() {
        let mut env = runner_env();
        let policy = Policy {
            memory_mb: Some(512),
            disk_mb: Some(100_000),
            wall_secs: Some(90),
            ..Policy::default()
        };
        apply_policy(&policy, &mut env).unwrap();
        assert_eq!(
            value(&env, "AINKRAD_SANDBOX_MEMORY").as_deref(),
            Some("524288")
        );
        // 100000 MiB is above the runner's 1 GiB disk cap: the runner's stays.
        assert_eq!(
            value(&env, "AINKRAD_SANDBOX_DISK").as_deref(),
            Some("1048576")
        );
        assert_eq!(value(&env, "AINKRAD_SANDBOX_WALL").as_deref(), Some("90"));
    }

    #[test]
    fn a_policy_with_no_isolation_fields_changes_nothing() {
        let mut env = runner_env();
        apply_policy(&Policy::default(), &mut env).unwrap();
        assert_eq!(env, runner_env());
        assert_eq!(value(&env, "AINKRAD_SANDBOX_WALL"), None);
    }

    #[test]
    fn a_field_the_process_sandbox_cannot_enforce_refuses_the_session() {
        for (field, policy) in [
            (
                "image",
                Policy {
                    image: Some(format!("sha256:{}", "ab".repeat(32))),
                    ..Policy::default()
                },
            ),
            (
                "vcpus",
                Policy {
                    vcpus: Some(2),
                    ..Policy::default()
                },
            ),
            (
                "workspace copy",
                Policy {
                    workspace: Some(WorkspaceMode::Copy),
                    ..Policy::default()
                },
            ),
            (
                "egress",
                Policy {
                    egress: Some(Egress::default()),
                    ..Policy::default()
                },
            ),
        ] {
            let mut env = runner_env();
            let why = apply_policy(&policy, &mut env).unwrap_err();
            assert!(why.contains(field), "{field}: {why}");
            assert_eq!(env, runner_env(), "{field}: a refusal leaves the env alone");
        }
        // The workspace mode the process tier does have is accepted.
        let bind = Policy {
            workspace: Some(WorkspaceMode::Bind),
            ..Policy::default()
        };
        assert!(apply_policy(&bind, &mut runner_env()).is_ok());
    }

    #[test]
    fn one_failed_probe_is_not_a_lost_tier_but_two_in_a_row_are() {
        use std::sync::atomic::Ordering;
        let probe = Probe::new(true);
        probe.record(false);
        assert!(probe.up.load(Ordering::SeqCst), "a transient failure");
        probe.record(true);
        probe.record(false);
        assert!(
            probe.up.load(Ordering::SeqCst),
            "the success reset the count"
        );
        probe.record(false);
        assert!(!probe.up.load(Ordering::SeqCst), "two in a row");
        probe.record(true);
        assert!(
            probe.up.load(Ordering::SeqCst),
            "it recovers on a good probe"
        );
    }

    #[test]
    fn a_probe_that_hangs_or_a_dead_thread_stops_the_tier_being_offered() {
        let probe = Probe::new(true);
        probe.record(true);
        let ok_at = probe.last_ok_ms.load(std::sync::atomic::Ordering::SeqCst);
        // Fresh, then three intervals on with no success (a stalled probe or a dead thread).
        assert!(probe.up_at(ok_at + 1_000));
        assert!(probe.up_at(ok_at + 6_000));
        assert!(!probe.up_at(ok_at + 6_001));
        // A later success revives it.
        probe
            .last_ok_ms
            .store(ok_at + 10_000, std::sync::atomic::Ordering::SeqCst);
        assert!(probe.up_at(ok_at + 11_000));
    }

    #[test]
    fn the_probe_program_is_killed_past_its_limit() {
        use super::succeeds_within;
        use std::time::{Duration, Instant};
        let started = Instant::now();
        let hung = succeeds_within(
            std::process::Command::new("sleep").arg("30"),
            Duration::from_millis(300),
        );
        assert!(!hung);
        assert!(started.elapsed() < Duration::from_secs(5));
        assert!(succeeds_within(
            &mut std::process::Command::new("true"),
            Duration::from_secs(5)
        ));
        assert!(!succeeds_within(
            &mut std::process::Command::new("false"),
            Duration::from_secs(5)
        ));
    }
}

#[cfg(test)]
mod tools_tests;
