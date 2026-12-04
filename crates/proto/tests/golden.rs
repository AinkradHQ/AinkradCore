//! Golden frames (E1-11.1): v1 and v2 messages pinned byte for byte in `tests/golden/`.
//! Each value must encode to its file exactly, and the file must decode to the value and
//! re-encode to the same bytes. Any change to the wire fails here; a deliberate, additive one
//! is re-pinned with `UPDATE_GOLDEN=1 cargo test -p ainkrad-proto --test golden`.

use std::collections::BTreeMap;
use std::path::PathBuf;

use ainkrad_proto::runner::{self, Outcome, Policy, RunToken, RunnerMessage, ServerMessage};
use ainkrad_proto::v2::*;
use serde::Serialize;
use serde::de::DeserializeOwned;
use serde_json::json;

fn check<T: Serialize + DeserializeOwned + PartialEq + std::fmt::Debug>(
    dir: &str,
    name: &str,
    value: T,
) {
    let path =
        PathBuf::from(env!("CARGO_MANIFEST_DIR")).join(format!("tests/golden/{dir}/{name}.json"));
    let encoded = serde_json::to_string(&value).unwrap() + "\n";
    if std::env::var_os("UPDATE_GOLDEN").is_some() {
        std::fs::create_dir_all(path.parent().unwrap()).unwrap();
        std::fs::write(&path, &encoded).unwrap();
    }
    let pinned = std::fs::read_to_string(&path).unwrap_or_else(|e| panic!("{path:?}: {e}"));
    assert_eq!(encoded, pinned, "{dir}/{name} encodes differently");
    let decoded: T = serde_json::from_str(&pinned).unwrap();
    assert_eq!(decoded, value, "{dir}/{name} decodes differently");
    assert_eq!(serde_json::to_string(&decoded).unwrap() + "\n", pinned);
}

#[test]
fn v1_messages_are_pinned() {
    let v1 = |name, msg| check("v1", name, msg);
    v1(
        "hello",
        RunnerMessage::Hello {
            protocol: runner::PROTOCOL_VERSION.to_owned(),
            runner_version: "0.1.0".to_owned(),
            tags: vec!["linux".to_owned()],
            harnesses: BTreeMap::from([("claude".to_owned(), "2.1.306".to_owned())]),
            runs: vec![7],
            disk: None,
            info: None,
            os: Some("linux".to_owned()),
            arch: Some("aarch64".to_owned()),
        },
    );
    v1(
        "ready",
        RunnerMessage::Ready {
            workspaces: vec![3],
        },
    );
    v1("heartbeat", RunnerMessage::Heartbeat { run: 7, load: None });
    v1(
        "run_event",
        RunnerMessage::RunEvent {
            run: 7,
            seq: 1,
            payload: json!({"type": "assistant_text", "text": "hi"}),
        },
    );
    v1(
        "run_ended",
        RunnerMessage::RunEnded {
            run: 7,
            outcome: Outcome::Failed {
                reason: "build broke".to_owned(),
                fingerprint: None,
            },
        },
    );
    let v1s = |name, msg| check::<ServerMessage>("v1", name, msg);
    v1s(
        "welcome",
        ServerMessage::Welcome {
            runner: 1,
            lease_ttl_secs: 60,
            limits: None,
            power_nap: None,
        },
    );
    v1s(
        "assign",
        ServerMessage::Assign {
            run: 7,
            agent: 2,
            issue: Some(9),
            harness: "claude".to_owned(),
            model: "opus".to_owned(),
            context_ref: "ctx".to_owned(),
            workspace: None,
            token_cap: Some(1000),
            token_caps: None,
            policy: Policy::default(),
            issue_key: None,
            instructions: None,
            account: None,
            fallbacks: vec![],
            limits: None,
            resume_session: None,
            prompt: None,
        },
    );
    v1s(
        "token",
        ServerMessage::Token {
            run: 7,
            token: RunToken::new("cit_run_x".to_owned()),
        },
    );
    v1s(
        "cancel",
        ServerMessage::Cancel {
            run: 7,
            reason: "stop".to_owned(),
        },
    );
}

/// v1 has no catch-all: an unknown `type` is a decode error, and an unknown field is ignored.
#[test]
fn v1_unknown_type_is_refused_and_unknown_fields_ignored() {
    assert!(serde_json::from_str::<ServerMessage>(r#"{"type":"from_the_future"}"#).is_err());
    let msg: ServerMessage =
        serde_json::from_str(r#"{"type":"ack","run":7,"from_the_future":true}"#).unwrap();
    assert_eq!(msg, ServerMessage::Ack { run: 7 });
}

#[test]
fn v2_frames_are_pinned() {
    let v2 = |name, stream, seq, body| check("v2", name, Frame::new(stream, seq, body));
    v2(
        "hello",
        CONTROL_STREAM,
        0,
        Body::Control(Control::Hello(RunnerHello {
            protocol: PROTOCOL_VERSION.to_owned(),
            runner_version: "0.1.0".to_owned(),
            drivers: vec![DriverInfo {
                name: "exec".to_owned(),
                commands: vec![OP_NOOP.to_owned(), OP_EXEC_RUN.to_owned()],
                capacity: 4,
                ..Default::default()
            }],
            os: Some("linux".to_owned()),
            arch: Some("aarch64".to_owned()),
            ..Default::default()
        })),
    );
    v2(
        "hello_load",
        CONTROL_STREAM,
        0,
        Body::Control(Control::Hello(RunnerHello {
            protocol: PROTOCOL_VERSION.to_owned(),
            runner_version: "0.1.0".to_owned(),
            drivers: vec![DriverInfo {
                name: "exec".to_owned(),
                commands: vec![OP_NOOP.to_owned(), OP_EXEC_RUN.to_owned()],
                capacity: 4,
                ..Default::default()
            }],
            os: Some("linux".to_owned()),
            arch: Some("aarch64".to_owned()),
            load: Some(HostLoad {
                avg1: 0.5,
                cores: 4,
            }),
            ..Default::default()
        })),
    );
    v2(
        "hello_auth",
        CONTROL_STREAM,
        0,
        Body::Control(Control::Hello(RunnerHello {
            protocol: PROTOCOL_VERSION.to_owned(),
            runner_version: "0.1.0".to_owned(),
            drivers: vec![],
            os: None,
            arch: None,
            device_id: Some("d_5v0v4qa7a8h2tb3219mtz5znvv".to_owned()),
            nonce: Some("AAECAwQFBgcICQoLDA0ODxAREhMUFRYXGBkaGxwdHh8".to_owned()),
            ..Default::default()
        })),
    );
    v2(
        "auth",
        CONTROL_STREAM,
        1,
        Body::Control(Control::Auth(CoreAuth {
            core_spki: "MFkw…".to_owned(),
            nonce: "nonce_c".to_owned(),
            sig: "sig_core".to_owned(),
        })),
    );
    v2(
        "proof",
        CONTROL_STREAM,
        1,
        Body::Control(Control::Proof(RunnerProof {
            sig: "sig_runner".to_owned(),
        })),
    );
    v2(
        "rotation",
        CONTROL_STREAM,
        3,
        Body::Control(Control::Rotation(Rotation {
            old_fp: "old".to_owned(),
            new_fp: "new".to_owned(),
            not_before: 1761730000,
            seq: 1,
            sig: "sig_old".to_owned(),
        })),
    );
    v2(
        "welcome",
        CONTROL_STREAM,
        0,
        Body::Control(Control::Welcome(CoreWelcome {
            protocol: PROTOCOL_VERSION.to_owned(),
            ..Default::default()
        })),
    );
    v2(
        "hello_resume",
        CONTROL_STREAM,
        0,
        Body::Control(Control::Hello(RunnerHello {
            protocol: PROTOCOL_VERSION.to_owned(),
            runner_version: "0.1.0".to_owned(),
            boot: Some("b_runner".to_owned()),
            streams: vec![StreamState {
                stream_id: 3,
                received: 1,
            }],
            ..Default::default()
        })),
    );
    v2(
        "welcome_resume",
        CONTROL_STREAM,
        1,
        Body::Control(Control::Welcome(CoreWelcome {
            protocol: PROTOCOL_VERSION.to_owned(),
            boot: Some("b_core".to_owned()),
            heartbeat_ms: Some(15000),
            streams: vec![StreamState {
                stream_id: 3,
                received: 0,
            }],
        })),
    );
    v2(
        "heartbeat",
        CONTROL_STREAM,
        1,
        Body::Heartbeat(Heartbeat::default()),
    );
    v2(
        "heartbeat_load",
        CONTROL_STREAM,
        1,
        Body::Heartbeat(Heartbeat {
            load: Some(HostLoad {
                avg1: 1.5,
                cores: 8,
            }),
            ..Default::default()
        }),
    );
    // The isolation a runner offers now (E8a-09), in its heartbeat and in its hello.
    v2(
        "heartbeat_isolation",
        CONTROL_STREAM,
        1,
        Body::Heartbeat(Heartbeat {
            isolation: Some(IsolationCaps::of(runner::Isolation::Process, Kvm::Absent)),
            ..Default::default()
        }),
    );
    v2(
        "hello_isolation",
        CONTROL_STREAM,
        0,
        Body::Control(Control::Hello(RunnerHello {
            protocol: PROTOCOL_VERSION.to_owned(),
            runner_version: "0.1.0".to_owned(),
            drivers: vec![DriverInfo {
                name: "agent".to_owned(),
                commands: vec!["agent.start".to_owned()],
                capacity: 2,
                ..Default::default()
            }],
            os: Some("linux".to_owned()),
            arch: Some("x86_64".to_owned()),
            isolation: Some(IsolationCaps {
                tiers: vec!["process".to_owned(), "microvm".to_owned()],
                kvm: Kvm::Usable,
            }),
            ..Default::default()
        })),
    );
    v2("command_noop", 1, 0, Body::Command(Command::Noop));
    v2("result_noop", 1, 0, Body::Result(Reply::Noop));
    v2(
        "command_exec",
        3,
        0,
        Body::Command(Command::ExecRun(ExecRun {
            program: "/bin/echo".to_owned(),
            args: vec!["hi".to_owned()],
            cwd: Some("/tmp".to_owned()),
            env: BTreeMap::from([("LANG".to_owned(), "C".to_owned())]),
            env_pass: vec!["PATH".to_owned()],
            limits: ExecLimits {
                timeout_ms: Some(5000),
                max_output_bytes: Some(65536),
            },
        })),
    );
    v2(
        "result_exec",
        3,
        0,
        Body::Result(Reply::ExecRun(ExecResult {
            exit_code: Some(0),
            timed_out: false,
            duration_ms: 12,
            stdout: Captured {
                text: "hi\n".to_owned(),
                bytes: 3,
                truncated: false,
            },
            stderr: Captured::default(),
        })),
    );
    v2(
        "output",
        5,
        2,
        Body::Output(Output {
            data: "aGkK".to_owned(),
        }),
    );
    v2("credit", 5, 1, Body::Credit(Credit { bytes: 65536 }));
    v2("close", 3, 1, Body::Close(Close::default()));
    v2(
        "error",
        3,
        1,
        Body::Error(StreamError::new(ErrorCode::Busy, "exec is at capacity (4)")),
    );
}

/// E2-01: a terminal's frames (`out`, `in`, `resize`, `snapshot`, `exit`, `credit`), its ops, and
/// a hello re-announcing terminals.
#[test]
fn v2_terminal_frames_are_pinned() {
    let t = |name, stream, seq, body| check("v2", name, Frame::new(stream, seq, body));
    let size = Size { rows: 24, cols: 80 };
    t(
        "pty_open",
        7,
        0,
        Body::Command(Command::PtyOpen(PtyOpen {
            program: None,
            args: vec![],
            cwd: Some("/home/example".to_owned()),
            session: None,
            env: BTreeMap::from([("LANG".to_owned(), "en_US.UTF-8".to_owned())]),
            env_pass: vec!["PATH".to_owned()],
            size,
            watch: false,
            scrollback_bytes: None,
            scrollback_budget: None,
            ssh: None,
            sandbox: None,
            sandbox_user: None,
            purpose: None,
        })),
    );
    t(
        "pty_attach",
        9,
        0,
        Body::Command(Command::PtyAttach(PtyAttach {
            terminal: "t_AAECAwQFBgcICQoL".to_owned(),
            seq: 4096,
            watch: false,
        })),
    );
    t(
        "pty_close",
        11,
        0,
        Body::Command(Command::PtyClose(PtyClose {
            terminal: "t_AAECAwQFBgcICQoL".to_owned(),
        })),
    );
    let info = TerminalInfo {
        terminal: "t_AAECAwQFBgcICQoL".to_owned(),
        state: TerminalState::Running,
        size,
        seq: 0,
        pid: Some(4242),
        exit: None,
    };
    t(
        "pty_opened",
        7,
        0,
        Body::Control(Control::Opened(info.clone())),
    );
    t(
        "pty_out",
        7,
        1,
        Body::Output(Output {
            data: "JCAK".to_owned(),
        }),
    );
    t(
        "pty_in",
        7,
        1,
        Body::Output(Output {
            data: "bHMK".to_owned(),
        }),
    );
    t(
        "pty_resize",
        7,
        2,
        Body::Control(Control::Resize(Size {
            rows: 50,
            cols: 132,
        })),
    );
    t(
        "pty_signal",
        7,
        3,
        Body::Control(Control::Signal(SignalReq {
            signal: "INT".to_owned(),
        })),
    );
    t(
        "pty_snapshot",
        7,
        2,
        Body::Control(Control::Snapshot(Snapshot {
            seq: 8192,
            data: "G1tIG1sySg==".to_owned(),
        })),
    );
    t("pty_credit", 7, 4, Body::Credit(Credit { bytes: 32768 }));
    t(
        "pty_exit",
        7,
        3,
        Body::Result(Reply::PtyOpen(TerminalExit {
            terminal: "t_AAECAwQFBgcICQoL".to_owned(),
            exit_code: Some(0),
            signal: None,
            host_key: None,
        })),
    );
    t(
        "hello_terminals",
        CONTROL_STREAM,
        0,
        Body::Control(Control::Hello(RunnerHello {
            protocol: PROTOCOL_VERSION.to_owned(),
            runner_version: "0.1.0".to_owned(),
            drivers: vec![DriverInfo {
                name: DRIVER_PTY.to_owned(),
                commands: vec![
                    OP_PTY_OPEN.to_owned(),
                    OP_PTY_ATTACH.to_owned(),
                    OP_PTY_CLOSE.to_owned(),
                ],
                capacity: 32,
                ..Default::default()
            }],
            boot: Some("b_runner".to_owned()),
            terminals: vec![TerminalInfo {
                state: TerminalState::Exited,
                seq: 1234,
                exit: Some(TerminalExit {
                    terminal: "t_AAECAwQFBgcICQoL".to_owned(),
                    exit_code: None,
                    signal: Some("Hangup".to_owned()),
                    host_key: None,
                }),
                ..info
            }],
            ..Default::default()
        })),
    );
}

/// The two-stage decode in every case a newer peer can produce.
#[test]
fn v2_reads_what_a_newer_peer_sends() {
    let frame = |s: &str| serde_json::from_str::<Frame>(s).unwrap();
    // An unknown kind decodes and is skipped.
    let f = frame(r#"{"stream_id":7,"kind":"zoom","seq":0,"payload":{"cols":80}}"#);
    assert_eq!(f.kind, FrameKind::Unknown);
    assert_eq!(f.body(), Ok(None));
    // Unknown fields, in the frame and in a payload, are ignored.
    let f = frame(
        r#"{"stream_id":1,"kind":"command","seq":0,"lane":"x","payload":{"op":"noop","nice":5}}"#,
    );
    assert_eq!(f.body(), Ok(Some(Body::Command(Command::Noop))));
    // An unknown op, control type and error code each have a catch-all.
    let f =
        frame(r#"{"stream_id":1,"kind":"command","seq":0,"payload":{"op":"vm.boot","cols":80}}"#);
    assert_eq!(f.body(), Ok(Some(Body::Command(Command::Unknown))));
    let f =
        frame(r#"{"stream_id":5,"kind":"control","seq":3,"payload":{"type":"zoom","cols":80}}"#);
    assert_eq!(f.body(), Ok(Some(Body::Control(Control::Unknown))));
    let f =
        frame(r#"{"stream_id":1,"kind":"error","seq":0,"payload":{"code":"quota","message":"m"}}"#);
    let Ok(Some(Body::Error(e))) = f.body() else {
        panic!("{f:?}")
    };
    assert_eq!(e.code, ErrorCode::Unknown);
    // A payload that does not fit its kind is `bad_frame`, not a dead connection.
    let f = frame(r#"{"stream_id":1,"kind":"credit","seq":0,"payload":{"bytes":"many"}}"#);
    assert_eq!(f.body().unwrap_err().code, ErrorCode::BadFrame);
    // A close may come without a payload.
    let f = frame(r#"{"stream_id":1,"kind":"close","seq":1}"#);
    assert_eq!(f.body(), Ok(Some(Body::Close(Close::default()))));
}

/// Agent sessions (E2-08): the `agent` driver's ops, and a driver with slots and streams.
#[test]
fn v2_agent_frames_are_pinned() {
    let v2 = |name, stream, seq, body| check("v2", name, Frame::new(stream, seq, body));
    v2(
        "hello_agent",
        CONTROL_STREAM,
        0,
        Body::Control(Control::Hello(RunnerHello {
            protocol: PROTOCOL_VERSION.to_owned(),
            runner_version: "0.1.0".to_owned(),
            drivers: vec![DriverInfo {
                name: AGENT_DRIVER.to_owned(),
                commands: AGENT_OPS.iter().map(|o| (*o).to_owned()).collect(),
                capacity: 2,
                slots: BTreeMap::from([("claude".to_owned(), 2), ("codex".to_owned(), 1)]),
                streams: Some(12),
            }],
            ..Default::default()
        })),
    );
    v2(
        "agent_start",
        5,
        0,
        Body::Command(Command::AgentStart(AgentStart {
            instructions: None,
            session: "as_a".to_owned(),
            harness: "claude".to_owned(),
            model: Some("haiku".to_owned()),
            prompt: Some("fix the bug".to_owned()),
            workspace: None,
            policy: Policy::default(),
            resume: Some("h-1".to_owned()),
            secrets: vec![SecretGrant {
                lease: "l_lease".to_owned(),
                var: "GH_TOKEN".to_owned(),
            }],
            gateway: None,
            epoch: 0,
            live: false,
            folder: None,
            home: None,
            home_lease: None,
            profile: None,
        })),
    );
    // A policy with every isolation field set (E8a-08); the frame above pins the unchanged shape.
    v2(
        "agent_start_isolated",
        5,
        0,
        Body::Command(Command::AgentStart(AgentStart {
            instructions: None,
            session: "as_a".to_owned(),
            harness: "claude".to_owned(),
            model: None,
            prompt: None,
            workspace: None,
            policy: Policy {
                min_isolation: Some(runner::Isolation::Microvm),
                image: Some(format!("sha256:{}", "ab".repeat(32))),
                vcpus: Some(2),
                memory_mb: Some(2048),
                disk_mb: Some(4096),
                wall_secs: Some(3600),
                egress: Some(runner::Egress {
                    allow: vec!["10.0.0.0/8".to_owned(), "2001:db8::1".to_owned()],
                    deny: vec!["10.9.0.0/16".to_owned()],
                }),
                workspace: Some(runner::WorkspaceMode::Copy),
                ..Policy::default()
            },
            resume: None,
            secrets: vec![],
            gateway: None,
            epoch: 0,
            live: false,
            folder: None,
            home: None,
            home_lease: None,
            profile: None,
        })),
    );
    v2(
        "agent_read",
        7,
        0,
        Body::Command(Command::AgentRead(AgentRead {
            gw_after: 0,
            session: "as_a".to_owned(),
            after: 3,
            wait_ms: Some(20000),
            partial_after: None,
        })),
    );
    v2(
        "agent_events",
        7,
        0,
        Body::Result(Reply::AgentRead(AgentEvents {
            gateway: vec![],
            plan_limit: None,
            folder: None,
            partial: None,
            session: "as_a".to_owned(),
            state: AgentState::Ended,
            last_seq: 4,
            entries: vec![TranscriptEntry {
                seq: 4,
                at: 1761730000000,
                body: json!({"type": "ended", "outcome": {"kind": "succeeded"}}),
            }],
            harness_session: Some("h-1".to_owned()),
            usage: Some(runner::Tokens {
                input: 10,
                output: 20,
                ..Default::default()
            }),
            outcome: Some(Outcome::Succeeded),
        })),
    );
    // KAN-435 G4: the gateway's reports travel in a field of their own, acknowledged by `gw_after`.
    v2(
        "agent_read_gw",
        7,
        0,
        Body::Command(Command::AgentRead(AgentRead {
            gw_after: 5,
            session: "as_a".to_owned(),
            after: 3,
            wait_ms: None,
            partial_after: None,
        })),
    );
    // C4: connection tools, one op both ways (`agent.tools`).
    v2(
        "agent_tools_poll",
        7,
        0,
        Body::Command(Command::AgentTools(ToolsPoll {
            session: "as_a".to_owned(),
            after: 2,
            wait_ms: Some(20000),
            results: vec![
                ToolResult {
                    approval: None,
                    id: "c-1".to_owned(),
                    ok: true,
                    result: Some(json!({"number": 7})),
                    code: None,
                    message: None,
                },
                ToolResult {
                    approval: None,
                    id: "c-2".to_owned(),
                    ok: false,
                    result: None,
                    code: Some("not_granted".to_owned()),
                    message: Some("no connection of the kind is granted".to_owned()),
                },
            ],
            tools: Some(vec![ConnTool {
                name: "github.get_issue".to_owned(),
                description: "Read an issue".to_owned(),
                write: false,
                input_schema: None,
            }]),
        })),
    );
    // A list that carries the tools' argument schemas (additive: an older Core sends none).
    v2(
        "agent_tools_poll_schema",
        7,
        0,
        Body::Command(Command::AgentTools(ToolsPoll {
            session: "as_a".to_owned(),
            after: 0,
            wait_ms: None,
            results: vec![],
            tools: Some(vec![ConnTool {
                name: "github.get_issue".to_owned(),
                description: "Read an issue".to_owned(),
                write: false,
                input_schema: Some(
                    json!({"type": "object", "properties": {"repo": {"type": "string"}},
                    "required": ["repo"], "additionalProperties": false}),
                ),
            }]),
        })),
    );
    v2(
        "agent_tools_batch",
        7,
        0,
        Body::Result(Reply::AgentTools(ToolBatch {
            session: "as_a".to_owned(),
            calls: vec![ToolCall {
                tc_seq: 3,
                id: "c-3".to_owned(),
                tool: "github.get_issue".to_owned(),
                args: json!({"repo": "o/r", "number": 7}),
            }],
        })),
    );
    let report = |gw_seq, kind, status| GatewayReport {
        gw_seq,
        epoch: 0,
        kind,
        model: None,
        input: 0,
        output: 0,
        cache_read: 0,
        cache_write: 0,
        status,
        approximate: false,
        reported_usd_micros: None,
        retry_after: None,
        reset_at: None,
    };
    v2(
        "agent_events_gateway",
        7,
        0,
        Body::Result(Reply::AgentRead(AgentEvents {
            gateway: vec![
                GatewayReport {
                    epoch: 2,
                    model: Some("m-1".to_owned()),
                    input: 11,
                    output: 5,
                    cache_read: 3,
                    cache_write: 2,
                    approximate: true,
                    ..report(6, GatewayReportKind::Usage, UpstreamStatus::Ok)
                },
                GatewayReport {
                    retry_after: Some(30),
                    reset_at: Some("2026-11-04T10:00:00Z".to_owned()),
                    ..report(7, GatewayReportKind::Upstream, UpstreamStatus::RateLimited)
                },
            ],
            session: "as_a".to_owned(),
            state: AgentState::Running,
            last_seq: 4,
            entries: vec![],
            harness_session: None,
            usage: None,
            outcome: None,
            plan_limit: Some(PlanLimit {
                status: "allowed_warning".to_owned(),
                windows: vec![PlanWindow {
                    name: "five_hour".to_owned(),
                    utilization: 0.96,
                    resets_at: Some(1792608000),
                }],
            }),
            folder: None,
            partial: None,
        })),
    );
    v2(
        "agent_decide",
        9,
        0,
        Body::Command(Command::AgentDecide(AgentDecide {
            session: "as_a".to_owned(),
            request: "t1".to_owned(),
            approved: false,
            reply: Some("not on main".to_owned()),
        })),
    );
    v2(
        "agent_stop",
        11,
        0,
        Body::Command(Command::AgentStop(AgentStop {
            session: "as_a".to_owned(),
            kill: true,
            turn: false,
            discard: false,
        })),
    );
    let upstream = Upstream {
        host: "api.anthropic.com".to_owned(),
        base_path: String::new(),
        wire: Wire::AnthropicMessages,
        auth: GatewayAuth::XApiKey,
    };
    v2(
        "agent_start_gateway",
        13,
        0,
        Body::Command(Command::AgentStart(AgentStart {
            instructions: None,
            session: "as_a".to_owned(),
            harness: "claude".to_owned(),
            model: None,
            prompt: None,
            workspace: None,
            policy: Policy::default(),
            resume: None,
            secrets: vec![],
            gateway: Some(Box::new(GatewayGrant {
                lease: "l_lease".to_owned(),
                account: 7,
                provider: "openrouter".to_owned(),
                user_key: Some(UserKeyDef {
                    prefix: "sk-or-v1-".to_owned(),
                    host: "openrouter.example".to_owned(),
                }),
                upstream: upstream.clone(),
                models: vec!["claude-x".to_owned()],
                prices: vec![ModelPrice {
                    model: "claude-x".to_owned(),
                    input: 3_000_000,
                    output: 15_000_000,
                    cache_read: 300_000,
                    cache_write: 3_750_000,
                }],
                ceiling: Ceiling {
                    tokens: 1000,
                    usd_micros: 5_000_000,
                },
                rate: Rate {
                    per_minute: 60,
                    concurrent: 2,
                },
            })),
            epoch: 0,
            live: false,
            folder: None,
            home: None,
            home_lease: None,
            profile: None,
        })),
    );
    v2(
        "agent_limit",
        15,
        0,
        Body::Command(Command::AgentLimit(AgentLimit {
            session: "as_a".to_owned(),
            ceiling: Ceiling {
                tokens: 0,
                usd_micros: 0,
            },
        })),
    );
    v2(
        "gateway_test",
        17,
        0,
        Body::Command(Command::GatewayTest(GatewayTest {
            lease: "l_lease".to_owned(),
            provider: "anthropic".to_owned(),
            user_key: None,
            upstream,
            test_path: None,
            want_models: false,
        })),
    );
    v2(
        "login_start",
        18,
        0,
        Body::Command(Command::LoginStart(LoginStart {
            login_id: "lg_test".to_owned(),
            harness: "claude".to_owned(),
            home: None,
        })),
    );
    v2(
        "login_url",
        18,
        1,
        Body::Result(Reply::LoginUrl(LoginUrl {
            login_id: "lg_test".to_owned(),
            url: "https://claude.ai/oauth/authorize?state=TESTONLY".to_owned(),
            code: None,
        })),
    );
    v2(
        "login_code",
        19,
        0,
        Body::Command(Command::LoginCode(LoginCode {
            login_id: "lg_test".to_owned(),
            code: "TESTONLY-code".to_owned(),
        })),
    );
    v2(
        "login_result",
        19,
        1,
        Body::Result(Reply::LoginResult(LoginResult {
            login_id: "lg_test".to_owned(),
            token: Some("sk-ant-oat01-TESTONLY".to_owned()),
            error: None,
            done: false,
        })),
    );
    v2(
        "login_cancel",
        20,
        0,
        Body::Command(Command::LoginCancel(LoginCancel {
            login_id: "lg_test".to_owned(),
        })),
    );
}
