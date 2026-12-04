//! The contract's shared shapes (E10.1): timestamps, pages, errors and the enums. Each enum
//! mirrors a core enum variant for variant (a new core variant fails to
//! compile here) and is on the wire as the core's snake_case text.
//!
//! Versioning (E0.4): adding an enum value, a union variant or an optional field is allowed
//! within `/api/v1`; clients must tolerate values they do not know. The spec marks every
//! enum open (`spec::normalise`), so generated clients keep an unknown value as a string
//! instead of failing the whole response. Removing or renaming anything is a new `/api/v2`.
//!
//! [`API_MINOR`] counts those additions: every change to `api/openapi.json` within `/api/v1`
//! bumps it by one (the contract's `info.version` is `1.<minor>.0`). A client reads it from
//! `GET /api/v1/me` and knows a server below the minor it was built for lacks something.

/// The `/api/v1` minor version: bumped by one on every additive change to the contract.
/// 0: the platform contract (E1-02): devices and pairing, push tokens, the event stream, the
/// audit log and settings. Citadel's contract, which reached minor 20, is parked with it in
/// `modules/citadel/api/openapi.json`.
/// 1: `GET /handshake` (E1-05.5).
/// 2: the event bus and audit hardening (E1-04, E1-10): `LatestEvent.floor`, the 410
/// `PastRetention` of `listEvents`, the socket's 4410 close, and the registered event kinds and
/// audit actions as `x-event-kinds` and `x-audit-actions`.
/// 3: signed requests and device identity (E1-07): `POST /handshake/challenge` and
///    `/handshake/session`, `identity_fingerprint` filled, devices by `d_…` id with kind,
///    scopes and fingerprint, `ErrorBody.server_time`. Bearer device keys, `createDevice` and
///    the six-character pairing are gone (a deliberate break before any client shipped; see
///    `api/compat-allow.txt`).
/// 4: pairing (E1-07.4, .7): `createPairing`, `getPairing`, `approvePairing`, `rejectPairing`,
///    and the pre-auth `claimPairing` and `pairStatus`.
/// 5: step-up, device management and lockouts (E1-09.3–.6): `createStepUpChallenge`, `stepUp`,
///    `getDevice`, `renameDevice`, `setDeviceScopes`, `listLockouts`, `clearLockout`,
///    `Device.stepup`, `x-ainkrad-destructive` and 403 `step_up_required`, and the socket's
///    4003 close on a scope change.
/// 6: scoped event streams (E1-04.3): `Event.seq` counts the device's own view, and
///    `x-event-scopes` lists each kind's scope.
/// 7: the runner hub (E1-11.2/.3): the `runner.refused` audit action.
/// 8: runner health (E1-11.4/.6): `listRunners`, `getRunner`, `runNoop`, the
///    `runner.connected`/`.disconnected`/`.degraded` event kinds (scope `read`), the
///    `runner.command` audit action.
/// 9: passkeys and the web client (E1-08): `passkeyRegistrationOptions`,
///    `claimPasskeyPairing`, `webSignInOptions`, `webSignIn`, `createWsTicket`; the pairing kind
///    `passkey`; `StepUpRequest.assertion` (and `stepup_sig` optional), `Challenge.options`; the
///    `passkey.locked` audit action.
/// 10: handshake hardening (KAN-251/252): `proveHandshake` (`POST /handshake {nonce}` with
///    `core_spki` and `core_sig`), `AuditEntry.entity_ref` (a device's `d_…` id; its
///    `entity_id` is now absent), `target=device:d_…`, and `entity_ref` in `audit` events.
/// 11: handshake review (L3, L4, M1): `proveHandshake` answers its own `HandshakeProof`, with
///    `core_spki` and `core_sig` required, and is under the challenge rate (429); a challenge is
///    stateless (still 32 bytes, 43 characters).
/// 12: scheduler and notifications (E2-11/12): the `job.ran`, `job.failed`, `job.missed` and
///    `notify.token_pruned` audit actions, the `notify.delivery` event kind (scope `admin`).
/// 13: the secrets broker (E2-07): `listSecrets`, `createSecret`, `rotateSecret`, `deleteSecret`,
///    `leaseSecret`, `redeemSecretLease` (scope `runner`), the `secret.*` audit actions.
/// 14: terminals (E2-01): `createTerminal`, `listTerminals`, `getTerminal`, `closeTerminal`,
///    `signalTerminal`, `attachTerminal` (501 until the terminal service, E2-05), the scope
///    `terminal` with step-up on create and attach, and the `terminal.*` event kinds.
/// 15: agent sessions (E2-08): `createAgentSession`, `listAgentSessions`, `getAgentSession`,
///    `getAgentTranscript`, `sendAgentMessage`, `decideAgentApproval` (scope `approve`),
///    `cancelAgentSession`, `killAgentSession`, `resumeAgentSession`; the `agent.*` event kinds
///    (scope `agent`, approvals `approve`) and audit actions; `RunnerDriver.slots`.
/// 16: runner host load in the API (E2-15.2): `Runner.host_load` carries `avg1` and `cores`.
/// 17: terminal service (E2-05/06): live attach/detach, resize, signal and close behavior.
/// 18: `killAgentSession` also stops a module's session, for an `admin` device (break-glass).
/// 19: terminal lifecycle (E2-05/06): `Terminal.orphaned`, a terminal whose runner host died ends
///    `exited` (`terminal.exited` with reason `host_lost`), idle terminals are closed
///    (`terminal.closed`, reason `idle`), and the settings `terminal.idle_secs`,
///    `terminal.max_per_device` and `terminal.max_per_runner`.
/// 20: the `secret.used` audit action (additive enum value).
/// 21: the `secret.master_rotated` audit action (master-key rotation, E2-07.1).
/// 22: health (E1-13.4, E1-19.3, E1-11.8): `getMetrics` (`GET /api/v1/metrics`, Prometheus text,
///    scope `admin`), the `alarm.raised` and `alarm.cleared` event kinds and audit actions (scope
///    `admin`), the `identity.rotation.started`, `.announced` and `.switched` audit actions, and
///    the `alarm.*` settings.
/// 23: terminal storage (E2-04.3, E2-06): the `terminal.reap_warning` event, the settings
///    `terminal.reap_grace_secs`, `terminal.orphan_grace_secs`, `terminal.scrollback_bytes` and
///    `terminal.scrollback_budget_bytes`, and `watch` and the scrollback limits on the runner's
///    `pty.open` and `pty.attach`.
/// 24: the setting `audit.anchor_interval_secs` (E1-10.4, off-box anchors of the audit chain head).
/// 25: the policy isolation fields (E8a-08): `min_isolation`, `image`, `vcpus`, `memory_mb`, `disk_mb`,
///    `wall_secs`, `egress` and `workspace` on the runner policy (`runner.schema.json`), all optional.
/// 26: runner isolation capability (E8a-09): `Runner.arch` and `Runner.isolation` (tiers offered now
///    and the `/dev/kvm` state) in the API; `isolation` on the runner's hello and heartbeat; a
///    session whose policy needs a tier is refused placement where it is not offered.
/// 27: push opt-in (E2-12): `getPushKinds` and `setPushKinds` (`/api/v1/push-token/kinds`, scope
///    `read`); registering a push token another device holds is now refused (400).
/// 28: the agent wake queue (E2-11.3): `wakeAgentSession` (`POST /agent-sessions/{id}/wake`) and
///    `AgentWake`/`AgentWakeRequest`; `AgentStart.epoch` in the runner schema (optional, 0 when absent).
/// 29: the Citadel module's `applySeed` (`POST /modules/citadel/v1/admin/seed`, `admin`, step-up) seeds a
///    live server (KAN-275); the Core's own paths are unchanged.
/// 30: Core-owned provider accounts (KAN-428): the `account.created`, `.secret_replaced`, `.state_set`,
///    `.cap_set` and `.deleted` audit actions. The routes follow (KAN-432).
/// 31: provider definitions (KAN-429): the `provider.created`, `.updated` and `.deleted` audit actions.
/// 32: account pools and bindings (KAN-431): the `pool.*` audit actions.
/// 33: provider accounts over the API (KAN-432): `listAccounts`, `getAccount` (scope `read`; no key, secret
///    name or runner scope), `createAccount`, `replaceAccountSecret`, `setAccountState`, `setAccountCap`,
///    `deleteAccount`, `listProviders`, `createProvider`, `replaceProvider`, `deleteProvider`, `listPools`,
///    `createPool`, `deletePool`, `addPoolMember`, `removePoolMember`, `setDefaultPool`, `listBindings`,
///    `bindAgent`, `unbindAgent` (every write `admin` and destructive).
/// 34: the cost ledger, prices and account usage (KAN-449): `listCosts`, `listPrices`, `accountsUsage` (scope
///    `read`), `setPrice`, `setAccountLimit`, `clearAccountLimit` (`admin` and destructive); the `price.set`,
///    `account.limit_set` and `account.limit_cleared` audit actions. No route writes the ledger.
/// 35: the budget engine (KAN-448): `listBudgets` (scope `read`; filter by `kind`, `subject`, `company`),
///    `setBudget`, `deleteBudget`, `raiseBudget` (`admin` and destructive); the `budget.*` audit actions.
/// 36: Citadel's budgets and costs live in the Core (KAN-450): the Citadel module's `citadel.ledger.migrated`
///    audit action; no operation changes.
/// 37: the auth gateway's runner ops and grant (KAN-435 G1): `GatewayGrant`, `AgentLimit`, `GatewayTest` and
///    `GatewayTested` in the runner schema; no operation changes.
/// 38: the auth gateway's usage reports (KAN-435 G4): `GatewayReport` in `AgentEvents` and `gw_after` in
///    `AgentRead`, in the runner schema; no operation changes.
/// 39: the auth gateway's account signals (KAN-435 G5): the `account.auth_failed` and `account.auth_inconclusive`
///    audit actions; no operation changes.
/// 40: the auth gateway's account API (KAN-435 G7): `testAccount` (`admin`, one free request through a runner's
///    gateway) and `setAccountSessionLimits` (`admin` and destructive); `session_limits` and `last_test` on
///    `ProviderAccount`; `wire` and `key_prefix` on `Provider`; the `account.session_limits_set` and
///    `account.tested` audit actions.
/// 41: the Claude subscription sign-in (KAN-441 L1): `startAccountLogin` (`admin` and destructive),
///    `getAccountLogin`, `sendAccountLoginCode` and `cancelAccountLogin` (`admin`); `AccountLogin`; the
///    `account.login.started|url|done|failed` events and the `account.login_started|failed|cancelled`
///    audit actions; the `login.*` ops in the runner schema.
/// 42: the harness's plan-limit signal (KAN-436 S2): `PlanLimit` and `PlanWindow` in the runner schema,
///    `AgentEvents.plan_limit` (optional, sent only by a runner that lists the `plan-limit` command); no
///    operation changes.
/// 43: chain audit actions (`chain.created`, `chain.updated`, `chain.deleted`, `chain.default_set`,
///    `chain.bound`, `chain.unbound`) in `x-audit-actions` (S5); no operation changes.
/// 44: the scheduler's API (S7): `listChains`, `getChain`, `createChain`, `replaceChain`, `deleteChain`,
///    `setDefaultChain`, `listChainBindings`, `bindAgentChain` and `unbindAgentChain` (`admin`; every write
///    destructive); `createAgentSession` takes `chain` and `agent` (`admin`) and `harness` is optional with a
///    chain; `AgentSession` gains `agent`, `chain_id`, `chain`, `chain_pos`, `account`, `waiting`, `repicked`
///    and `upstream_class`; `ProviderAccount` gains `live` and `health`; the `account.limited` and
///    `account.health` events; the payloads of `agent.state` (`waiting`, `repicked`) documented in the events
///    schema; the `scheduler.*` settings; the pool-binding routes (`/api/v1/bindings`) deprecated.
/// 45: the connection broker (C4): the `agent.tools` op in the runner schema (`ToolsPoll`, `ToolBatch`,
///    `ToolCall`, `ToolResult`, `ConnTool`); the `connection.*` audit actions in `x-audit-actions`
///    (`connection.used` is written by the broker); no operation changes.
/// 46: the connections API (C5): `listConnectionKinds`, `listConnections`, `getConnection` (`read`),
///    `createConnection`, `updateConnection`, `deleteConnection`, `replaceConnectionCredential`,
///    `testConnection`, `listConnectionActivity`, `startConnectionFlow`, `getConnectionFlow`,
///    `cancelConnectionFlow`, `connectionFlowCallback`, `chooseConnectionSite`, `listConnectionGrants`,
///    `setConnectionGrant`, `revokeConnectionGrant`, `listConnectionDefaults`, `setConnectionDefault`,
///    `clearConnectionDefault`, `getConnectionApp`, `setConnectionApp` (`admin`, every write destructive);
///    `createAgentSession` takes `connection_access` (`admin`); the `connection.health` event; the
///    `connection.app_set` audit action.
/// 47: connection tools in a sandbox (C4b): `ConnTool.input_schema` (optional, the JSON Schema of a tool's
///    arguments) in the runner schema; no operation changes.
/// 48: invite pairings: `createInvite` (`POST /pairings/invites`, `admin`, destructive). A device claims an
///    invite at `/pair/claim` over the network by the QR secret alone and is active at once.
/// 49: the Core machine (host-helper slice 1): `getHostStatus`, `restartHostService`, `getCoreLogs`,
///    `getHelperLogs`, `getRunnerLogs` and `getBackupLogs` (`GET/POST /api/v1/system/...`, all `admin`; the
///    restart and the runner and backup logs destructive); the `host.*` audit actions; the query name `lines`.
/// 51: the App's runner, Home and Add-device screens (N17-N19, N9, N14): `Runner` gains `os`, `os_pretty`,
///    `runs_as`, `sandbox`, `connected_since`, `update_available`, `accounts`, `slots`, `tools` and `built_in`;
///    `getCoreHealth` (`GET /core/health`, `read`); `createInvite` takes `kind` (`runner`: 15 minutes, scope
///    `runner`) and answers `kind`, `expires_at` and `token`; `ProviderAccount` gains `month_spend_usd_micros`
///    and `month_limit_usd_micros`.
/// 52: runner control from the App: `setRunnerPolicy` (`PUT /runners/{id}/policy`, `admin`, destructive),
///    `installRunnerTool` (`POST /runners/{id}/tools`, `admin`, destructive) and `getRunnerToolOperation`
///    (`GET /runners/{id}/tools/operations/{op}`); `Runner` gains `policy`, and `tools` now lists the
///    host's tools (git, node, python, go, rust, docker, codex) beside the harnesses; the events
///    `runner.policy` and `runner.tool_install`; the audit actions `runner.policy_set` and `runner.tool_install`;
///    the runner protocol gains the `control` driver (`runner.policy`, `tools.install`, `tools.status`).
/// 54: secrets kinds and groups (N24): `SecretInfo` gains `kind`, `description`, `file_name`, `file_mode`, `group`,
///    `effective_runners`, `last_used_at` and `use_count`; `createSecret`/`rotateSecret` take them (a `file` secret is
///    base64, at most 1 MiB; `env_bundle`); `LeasedSecret` gains `kind`, `file_name`, `file_mode`;
///    `listSecretGroups`, `createSecretGroup`, `updateSecretGroup`, `deleteSecretGroup`, `leaseSecretGroup`
///    (`/secret-groups`, `admin`, writes destructive); `ClaimBody.device_name` (N11); `checkAccount`
///    (`POST /accounts/{id}/check`, Claude plan check, N36); the `plan.check` runner op; the `secret_group.*` audit actions.
/// 55: live AI sessions (N41, N42): `AgentSession.state` is also `waiting` (a live session between answers),
///    and gains `live`, `idle_since` and `title`; `createAgentSession` takes `live` (default true) and
///    accepts no `prompt`; `sendAgentMessage` also restarts a live session whose harness is gone;
///    `interruptAgentSession` (`POST /agent-sessions/{id}/interrupt`, destructive) and `titleAgentSession`
///    (`PATCH /agent-sessions/{id}`); the audit actions `agent.interrupted` and `agent.renamed`; the
///    `agents.idle_end_secs` setting; the runner protocol gains `AgentState::waiting`, `AgentStart.live`,
///    `AgentStop.turn` and the `live` capability.
/// 56: `AgentSession.workspace`, the repo and worktree a session was created with (N41), so a client can group by project.
/// 57: the runner op `history.read` (a runner's own harness history for the Brain, off unless the runner
///    lists the `history-read` capability) and its `HistoryRead`, `HistoryChunk`, `HistoryItem` and `HistorySkip`.
///    `RunnerPolicyBody` and the runner's policy also gain `share_history` (the runner lets the Brain read its history).
///
/// 58: no change to what a response carries: the published schema of every response type drops
///    `additionalProperties: false` (a client must ignore a field it does not know; the server still rejects
///    unknown request fields).
/// 59: the local terminal path: `grantLocalTerminal` (`POST /terminals/{id}/local`, `terminal`, destructive: the
///    attach's step-up) answers a Core-signed, single-use grant for the runner host's Unix socket, and
///    `releaseLocalTerminal` (`DELETE`, `terminal`) is its detach. A grant lasts a lease of 45 s and is renewed by
///    asking again. `terminal.attached` / `.detached` events and audit rows carry `local`.
///
/// 60: the audit origin (E1+E2): `AuditEntry.origin` (`EntryOrigin`: what started a row and the root of its chain) and
///    the audit list filters `origin` and `nobody_watching`.
///
/// 61: Code Mode E1 (the MCP tool catalogue).
///
/// 62: Brain import regroup: `brainRegroup` (`POST /imports/{run}/regroup`) and `ProposalCard.suggest_merge`
///    (`MergeSuggestion`), and the audit action `brain.import.regrouped`.
///
/// 63: Brain import semantic suggestions (local model, off without it): `brainSemantic`
///    (`GET /imports/{run}/semantic`: `SemanticView` with duplicate groups, suggested rooms and merge hints),
///    `ProposalCard.semantic` (`pending`, `ready` or `off`), the Brain settings `brainSettings` / `brainSetSetting`
///    (`GET /settings`, `PUT /settings/{name}`: `semantic.enabled`, `semantic.threads`, `semantic.max_tokens`, `semantic.strength`), and the audit action
///    `brain.semantic.run`.
///
/// 64: Code Mode dispatch (E2): the audit action `code_mode.call` and the settings `code_mode.*` (call, run, size and
///    concurrency limits). No route changed.
///
/// 65: Code Mode Brain operations (E4): the Brain routes `brainRoomAccess` / `brainPutRoomAccess` (who may see a room),
///    `brainAi*` (what an AI session reads and proposes), `InboxRecord.proposed_by`, the audit actions
///    `brain.room.access`, `brain.ai.proposed` and `brain.ai.refused`, and the Brain operations in the allow-list.
///
/// 66: Brain closest room. `SemanticView.closest` (`ClosestHint`, with
///    `ClosestRunnerUp`): Unsorted items that look like they belong in an existing room, suggestions only; the
///    audit row `brain.semantic.run` gains a `closest` count. Incremental runs now start the semantic step too.
///
/// 67: Code Mode writes (E6): `write` and `risky` operations through `ainkrad.call` (a body goes in `args.body`;
///    `repeat` and `key` make a write idempotent), the route `GET /agent-sessions/{id}/approvals`
///    (`listAgentApprovals`: the Code Mode writes the Core holds for a person), `decideAgentApproval` also resolving a
///    request id `cm_…`, and the settings `code_mode.approval_secs` and `code_mode.idempotency_secs`.
///
/// 68: Brain semantic search for AI sessions: `brainAiSearch` takes `mode` (`auto`, `keyword`, `meaning`) and answers
///    `ranked_by`; opening a room queues the back-fill of its closest-room centroid (audit action
///    `brain.room.centroid_backfilled`).
///
/// 69: Code Mode script approvals (E6.5): `ToolResult.approval` in the runner contract carries the request id of
///    the approval an `ainkrad.call` waited for; `ainkrad.call` takes `wait_ms`.
///
/// 70: Brain Review progress. `SemanticView.progress` (`SemanticProgress`, optional): while the semantic step is
///    `pending`, how many of its items the local model has read (`done` of `total`).
///
/// 71: Brain AI tidy. `SemanticView.ai_tidy` (`AiTidy` with `TidySummary`, optional): when the semantic step is
///    `ready`, what the local model changed by itself in the Review proposal; the routes
///    `GET /imports/{run}/semantic/changes` (`brainTidyChanges`, `TidyChanges` of `TidyChange`) and
///    `POST /imports/{run}/semantic/undo` (`brainUndoTidy`).
///
/// 72: Brain "same project as" and a tidy that can decline. `POST /imports/{run}/proposals/{p}/same-project`
///    (`brainSameProject`, body `MergeInto`, answers `ProposalCard`) merges a room into another and keeps the
///    alias for later imports and re-sorts; `GET /aliases` (`brainAliases`, `RoomAlias`) and
///    `DELETE /aliases/{from}` (`brainRemoveAlias`). `AiTidy.state` may be `declined` (the AI was not
///    confident; nothing changed). Audit actions `brain.alias.set` and `brain.alias.removed`.
///
/// 73: Brain Review decides in one call. `POST /imports/{run}/commit` takes an optional body `CommitKeep`
///    (`keep`: the proposal ids to import, `keep_unsorted`: optional, default true): every other open room is
///    refused and wiped in the same call. Without a body the accepted rooms are imported as before.
/// 74: Brain room Overview. `GET /rooms/{room}/overview`, `POST /rooms/{room}/overview/write` (202),
///    `PATCH /rooms/{room}/overview/instructions`, `POST /overview/write-all` and `GET /overview/progress`
///    (module routes, `modules/brain/api/openapi.core.json`).
/// 75: AI session modes (E3). `AgentSession.policy` (`ask`, `accept_edits`, `sandboxed`) and `AgentSession.plan`;
///    `NewAgentSession.plan` starts a claude session in Plan mode (400 `plan_unsupported` for another harness);
///    `POST /agent-sessions/{id}/mode` (`setAgentSessionMode`, body `AgentModeChange {policy?, plan?}`) switches a
///    session's mode, live on its runner (runner op `agent.mode`, transcript entry `mode_changed`); audit action
///    `agent.mode_changed`. `Policy.plan` in the runner contract.
/// 76: AI session folders (E2). `AgentSession.folder`: the absolute path of the session's working folder on its
///    runner, once the runner reports it (`AgentEvents.folder` in the runner contract).
/// 77: Terminal in an AI session's folder (E1, KAN-456). `NewTerminal.session` (`as_…`) starts the terminal in that
///    session's reported folder on the same runner, resolved by the Core (403 `forbidden_scope` without `agent`, 404,
///    409 `session_runner_mismatch` / `session_folder_unknown` / `session_folder_gone`; 400 with `cwd` too).
/// 78: Session terminals under the terminal sandbox. Runner contract only: `PtyOpen.session` names the session
///    whose recorded folder `cwd` is; the runner checks it and lets the sandboxed shell into that one folder. A
///    runner refusal (an unrecorded folder, or one `--terminal-user` cannot reach) is the usual 502 `terminal_failed`.
/// 79: File edits with their lines (E5). A file edit's `tool_use` transcript entry carries `edit`
///    (`AgentEdit {changes: [AgentEditChange {path, old, new}], truncated}`), the same for every harness,
///    at most 64 KiB of text. `AgentTranscriptEntry.at_ms` documented as the event's own time (a sub-agent's
///    start, an approval's request).
/// 80: Brain Overview stages. `OverviewView.stage` (`queued`, `waiting_runner`, `picking`, `starting`, `writing`,
///    `reading`, `retrying`; null unless `state` is `writing`), `stage_since` (RFC 3339 UTC ms) and `picked`
///    (items chosen, once known). A write starts at once and a finished AI session is read within seconds.
/// 81: Attachments for AI sessions (E4). `POST /agent-sessions/{id}/attachments` (`addAgentAttachment`, body
///    `NewAgentAttachment {name, content_type?, data}` base64, at most 10 MiB a file and 100 MiB a session; 413
///    `attachment_too_large` / `attachments_full`, 400 `bad_attachment_name`) returns `AgentAttachment {id, name,
///    content_type, size, sha256}`; `AgentMessage.attachments` names them (400 `unknown_attachment`), and the
///    runner writes each into the session's folder before the message (runner op `agent.attach`). Audit action
///    `agent.attachment_added`.
/// 82: AI session card data (E6). `AgentSession.turn_cost_usd_micros` and `turn_cost_approximate` (the running
///    answer's cost so far, from its `usage_so_far` entries and the price book; absent unless `running`; it moves
///    with `agent.transcript`) and `can_stop_subagents`. `POST /agent-sessions/{id}/subagents/{tool_use_id}/stop`
///    (`stopAgentSubagent`, step-up; 404 `unknown_subagent`, 409 `unsupported_command`) stops one Claude Code
///    sub-agent by its `stop_task` (runner op `agent.subagent_stop`). Audit action `agent.subagent_stopped`.
/// 83: Project store (P1-01). Registers the event kinds and audit actions `project.*`; no route yet.
/// 85: Projects API (P1-02; 84 is the runner Podman facts, #276). `GET/POST /projects` (`listProjects`, `createProject`),
///    `GET/PATCH /projects/{id}` (`getProject`, `updateProject`), `POST /projects/{id}/archive` (`archiveProject`),
///    `POST /projects/{id}/repos` (`addProjectRepo`), `DELETE /projects/{id}/repos/{repo}` (`removeProjectRepo`),
///    `POST /projects/{id}/repos/{repo}/primary` (`setProjectRepoPrimary`). Reading is `read`; every write is `admin`
///    and destructive. A project carries its repos, each with its read-only `mirror` state; query `archived`.
/// 86: Leyline runner SSH (Y2-01). Runner wire protocol only (`runner.schema.json`): op `ssh.exec` (`SshExec` ->
///    `ExecResult`), error codes `host_key_unknown`, `host_key_changed`, `ssh_auth_failed`, `ssh_failed`, and
///    `StreamError.host_key`; no route yet. (84 and 85 are the runner Podman facts and the projects API.)
/// 87: the `secret.runners_changed` audit action (a secret's runner scope changed on its own, with its
///    leases dropped); the Leyline key runner sync (Y1-02) is its first user.
/// 90: Lore (Core 0.9 epic). Seven `loreAi*` operations in the Code Mode allow-list (`api/ai-ops.allow.json`), each
///    scoped to the session's project; Lore's own routes, events and audit actions live in `modules/lore/api`.
/// 91: Design (Core 0.9 epic). The runner wire protocol gains the `design.*` commands (`api/runner.schema.json`); the
///    Design module's own routes live in `modules/design/api`.
/// 92: Leyline (Core 0.9 epic). The runner wire protocol gains the ssh ops (exec, sftp, agent) and
///    `PtyOpen.ssh` (`SshTerminal`: the runner starts its own `ssh-pty`, keys over an inherited pipe); eight
///    `leyline*` operations join the Code Mode allow-list; Leyline's routes live in `modules/leyline/api`.
/// 92 (second use, Projects P4-01): Project run spec. `GET/PUT /projects/{id}/spec` (`getProjectSpec`, `saveProjectSpec`: a save is a new
///    version, step-up), `GET /projects/{id}/spec/versions` (`listProjectSpecVersions`) and
///    `GET /projects/{id}/spec/versions/{version}` (`getProjectSpecVersion`). 400 `invalid_spec` names the bad field.
///    Registers the event kind and audit action `project.spec_saved`.
/// 94: project runs (P5-02). Runner wire protocol only (`runner.schema.json`): driver `run` with ops `run.start`
///    (`RunStart` -> `RunInfo`), `run.stop` (`RunStop` -> `RunInfo`) and `run.status` (`RunStatusReq` -> `RunList`);
///    no route yet. (90-93 are taken by open PRs.)
/// 91: Core-held repo mirrors (P3-01). `POST /projects/{id}/repos/{repo}/fetch` (`fetchProjectRepo`, `admin`, no step-up)
///    fetches a repo's remote into the Core's copy now; a failed fetch is still 200 with `mirror.error` set and the older
///    `mirror.head` kept. The copy is served to `runner` devices as git smart HTTP, upload side only
///    (`/mirrors/{repo}/info/refs`, `/git-upload-pack`; `/git-receive-pack` is always 403 `read_only`): not in the contract.
/// 93: Projects from GitHub (P2-01). `GET /projects/github/repos` (`listGithubRepos`:
///    the repos of the project's or default GitHub connection, grouped by owner, `q`, `page`, `per_page`) and
///    `POST /projects/from-github` (`createProjectFromGithub`: creates the project, its repos and, unless the connection is the workspace default, a `project`-scope
///    connection binding). Both `admin`; the POST is destructive. No new audit or event kinds.
/// 94: project runs (P5-02). Runner wire protocol only (`runner.schema.json`): driver `run` with ops `run.start`
///    (`RunStart` -> `RunInfo`), `run.stop` (`RunStop` -> `RunInfo`) and `run.status` (`RunStatusReq` -> `RunList`);
///    no route yet. (92 and 93 are P4-01 and P2-01.)
/// 93: the Projects epic build (assigned 93 of the 0.9 epics: Lore 90, Design 91, Leyline 92, Projects 93) (one bump for every route the epic added after 94: project runs, logs and
///    services, run secrets, the public link; and `PATCH /projects/{id}` taking `slug`, `idle_minutes`,
///    `cpu_limit` and `mem_limit_mb`). Regenerated once, at the epic's build.
/// 94: Brain v2 (Core 0.9 epic, assigned 94 after Lore 90, Design 91, Leyline 92, Projects 93). The Brain module's own
///    routes, audit actions and events live in `modules/brain/api`; the Code Mode allow-list gains the `brainAi*` v2
///    operations (`api/ai-ops.allow.json`) and the runner wire protocol the Brain hook commands (`api/runner.schema.json`).
///    Regenerated once, at the epic's build.
/// 95+ (pending, E14 AI session experience; the coordinator assigns the minor at the epic merge, `API_MINOR` NOT bumped here):
///    `GET /agent-sessions/{id}/files?dir=` (`listAgentSessionFiles` -> `AgentFolderListing {dir, entries: [AgentFolderEntry
///    {name, dir, size?}], truncated}`, runner op `agent.files`); `POST /agent-sessions/{id}/files/revert` (`revertAgentFile`,
///    body `AgentFileRevert {path}` -> `AgentSession`, runner op `agent.revert`, 409 `revert_conflict` / `revert_impossible`,
///    audit `agent.file_reverted`); `POST /agent-sessions/{id}/files/write` (`writeAgentFile`, body `AgentFileWrite {path,
///    content}`, runner op `agent.write`, 413 `file_too_large`, audit `agent.file_written`); `effort` (`low|medium|high|max`)
///    on `AgentSession`, `NewAgentSession` and `AgentModeChange`, with `AgentSession.can_set_effort` (400 `effort_unsupported`;
///    runner `Policy.effort`, capability `effort`); `AgentDecision.always` (400 `rule_not_allowed`, audit `agent.approval_auto`,
///    `approval_decided.note` in the transcript), `GET /projects/{id}/approval-rules` (`listApprovalRules`) and
///    `DELETE /projects/{id}/approval-rules/{rule}` (`deleteApprovalRule`) returning `ApprovalRule {id, tool, pattern,
///    created_at}` (migration 43, audit `agent.approval_rule_added` / `agent.approval_rule_removed`); transcript entry
///    `{"type": "thinking", "text"}` (Claude only, at most 16 KiB). Run `make contract` and `make clients` at the epic's build.
/// 95+ (pending, E15 hardware; F0 freeze, `API_MINOR` NOT bumped here): `GET /hardware` (`listHardware` -> `[Hardware]`),
///    `GET /hardware/pool` (`getHardwarePool` -> `HardwarePool`), `PUT /hardware/{id}/pause` (`pauseHardware`) and
///    `PUT /hardware/pause` (`pauseAllHardware`), body `HardwarePause {until?}`; `POST /jobs` (`createJob` -> 201 `Job` | 200
///    `JobLocal` | 409 `interactive`), `GET /jobs` (`listJobs`, `project`, `session`, `state`, `limit`), `GET /jobs/{id}`
///    (`getJob`), `GET /jobs/{id}/stream` (`streamJob`, WebSocket), `POST /jobs/{id}/signal` (`signalJob`, `JobSignal`),
///    `DELETE /jobs/{id}` (`cancelJob`). Stubs until E15-1 and E15-3. Runner protocol 2.1: `job.run`, `sync.*`, `gateway.call`.
/// 96: account names. `ProviderAccount.display_name` (free text, trimmed, at most 64 characters, no control
///    characters; absent when unnamed), `display_name` on `NewProviderAccount` (`createAccount`) and `NewLogin`
///    (`startAccountLogin`, it lands on the account the sign-in makes), and `PUT /accounts/{id}/name` (`setAccountName`,
///    body `SetName {display_name}`, `admin`, not destructive, audit `account.renamed`). Migration 64.
/// 96 (also, Brain review before filing; same 0.10.2 milestone): the Brain module's `LearningPlace` gains `left`, `retry_at`
///    and `failure` and the state `failed`; `TidySummary.rooms_to_unsorted`; `SemanticView.ai_tidy` is also set when the step
///    is `off` (the Core's tidy by names and sizes); `GET /imports` (`brainImports`, `?state=`, `[RunSummary]`, `read`) and
///    `POST /imports/{run}/proposals/{p}/to-unsorted` (`brainProposalToUnsorted`, `Moved {items}`); `GET /auto-imports` lists
///    only runs auto-accepted before (no new ones).
/// 97: working updates (next milestone after 0.10.2). `UpdateCheck` (`checkCoreUpdate`) reads the signed release feed: `status` is
///    `up_to_date`, `available` or `feed_unavailable`, with the new optional `runner_latest_version` and `reason`.
/// 98: account details (0.10.4). `GET /accounts/{id}/sessions` (`listAccountSessions`, `?limit=` default 10, most 50,
///    `read`) -> `[AccountSession {session_id, title, model?, runner_id?, runner_name?, tokens, usd_micros? (admin only),
///    started_at, ended_at?, moved_to_account?}]` newest first; `account` on `GET /costs/series` (`costSeries`: that
///    account's daily rows); `ProviderAccount.last_check {at, ok, runner_id?, runner_name?, answer_ms?, detail?}`. A plan
///    session's ledger rows carry the model the harness says it runs (`session_started.model` in the transcript, from
///    Claude's `system/init` and Codex's `thread/start`), not `unknown`, when the session left the harness its default.
///    Migration 65.
/// 99: plan models (0.10.5). `AccountModels.billing` (`plan` | `metered`) and `AccountModels.models_enforced`; a plan
///    account's `listAccountModels` lists the models its harness runs on a plan (Claude: the shipped Anthropic models;
///    ChatGPT: the runner's Codex default and the shipped Codex models) and every model its sessions were seen running.
///    Brain distil answers (no contract change): past 100 candidates the rest are dropped `over_limit` (their sources
///    read again) instead of the whole answer rejected, and a trailing comma before `]` or `}` is forgiven.
///    Also in 99: AI tools in terminals use the person's accounts (0.10.5). `POST /runner/terminals/{id}/account`
///    (`runnerTerminalAccount`, `runner` scope, only the runner hosting the running terminal), body
///    `RunnerTerminalAccount {tool}` (`claude` only, else 400) -> `TerminalAccountLease {account, name, lease, var,
///    expires_at}`: the first Claude plan of the opener's AI order that can take work, leased as env
///    (`CLAUDE_CODE_OAUTH_TOKEN`); 404 `no_account` whose message is the line the shim shows.
///    `AccountSession.terminal` (the terminal id) marks a terminal's use in `listAccountSessions`. Migration 66.
/// 100: plan windows from a check (0.10.6). `PlanChecked.plan_limit` (runner schema, optional): a plan check's answer
///    carries the windows Claude reported, kept on the account like a session's (`health.plan_limit`). No Core API change.
/// 101: the Brain redesign (0.10.7), all in the Brain module's contract: `GET /areas` adds `series` and `rule_kinds`;
///    area and learned records add `kind` (`always|never|prefer`), `following`, `everywhere`, `rooms`; `GET /areas/{area}`
///    adds `kind`, `topic`, `q`; `GET /places`, `GET /topics`, `POST /ask`, `GET /activity/days`, `PUT
///    /rooms/{room}/records/{id}/follow`, `POST /areas/rules`; `GET /sources` adds the read counts; inbox candidates add
///    `reason`, `other_id`, `other_body`. Profile answers now count as About you.
/// 103: accounts on the Core (2026-11-23). `ProviderAccount.held` (`core` | `runner`, plans only); `POST
///    /accounts/{id}/move-to-core` (`moveAccountToCore`, `admin`, a normal write like a sign-in, not on the D-4
///    list) -> `ProviderAccount`, 409 `not_portable` (Antigravity), `runner_offline`, `runner_too_old`, `runner_failed`; `POST /runner/sessions/{id}/credential`
///    (`runnerSessionCredential`, `runner` scope) body `ReturnedCredential {files}` -> 204. A ChatGPT or OpenCode
///    sign-in now goes into the vault as soon as it finishes; `NewLogin.runner` is deprecated (the Core places a
///    sign-in on its own runner first). Runner protocol: `login.export` (`LoginExport`, capability `login-export`),
///    `AgentStart.home_lease` (capability `lent-home`).
/// 104: one connection per account (2026-11-25). `replaceConnectionCredential` takes a `token` on an `oauth`
///    connection of the same account and switches it to `token` (409 `different_account`, `identity_unknown`);
///    `createConnection` and a new sign-in flow refuse an account already connected, 409 `already_connected`.
/// 105: guided sign-in stages (2026-11-25). `AccountLogin.stage` (`starting|open_url|enter_code|finishing|done|failed`)
///    and `AccountLogin.message` (plain words, when `failed`); `LoginScreenView.stage` (`starting|open_url|enter_code|
///    finishing`, read from the screen) and `LoginScreenView.message` (why the last attempt failed); its `url` is the newest
///    page (a retry prints a new one); `Provider.sign_in` (`false`: the OpenCode login is offered for no new sign-in).
///    The runner answers Antigravity's login-method menu with Google OAuth itself; any other screen stays the person's.
/// 106: a sign-in switches back (2026-11-25). `startConnectionFlow` with `connection` takes a `token` connection
///    too: a sign-in of the same account turns it back into `oauth` (grants kept), another account ends `failed`
///    `different_account`.
/// 107: harness-free API-key providers (E7-3, E7-5; 2026-11-25). `Provider` gains read-only `session_harness`
///    (the harness the Core runs the provider on: a built-in's own, `opencode` for a preset or user definition),
///    and for a preset `key_url`, `key_hint` and `default_model`. Presets add `together`, `fireworks` and `vercel`.
///    An AI-order entry on a preset that names no model runs its `default_model`.
/// 108: design systems (2026-11-26). The design compose takes `mode: "system"` (a `system` doc only) with an optional
///    `brand` {colors, name}: it writes a design system's tokens and ends `done` with one direction and no frame; an
///    older Core ignores both fields and draws frames. The design edit batch takes the `token` op
///    (`{"op":"token","name","value":{kind,day,night}|null}`).
/// 109: design AI quality and library paging (2026-11-26). The design compose keeps the first `count` directions (fewer
///    are accepted), takes `mode: "edit"` with `frame` (a node id; 400 when the doc lacks it) and `brand` for screens,
///    may answer a single direction as a linked flow of up to six screens; its view adds optional `stage`
///    (`thinking`, `drawing`, `placing`), `flow` and per direction `screens`, and fails a drawing stuck past six
///    minutes. `POST /docs/{doc}/unarchive`; `GET /docs` and `/collections` take `limit`, `offset` and `sort`
///    (`name`, `updated`), `GET /assets` `limit` and `offset`. An older Core ignores the new fields and queries.
/// 110: Projects for the app (2026-11-27). `GET|HEAD|POST|PUT|PATCH|DELETE|OPTIONS
///    /projects/{id}/preview/{path}` (`previewProject`): the running app through the signed API, for a
///    private run too (409 `not_running`, `no_preview`; any query names pass). `GET /agent-sessions`
///    takes `project`. `ProjectRun.steps` (on `GET /run`): [{name `pull`|`build`|`start`|`health`,
///    state `done`|`active`|`pending`|`failed`, detail?}]. `GET /projects/{id}/run/metrics`
///    (`getProjectRunMetrics`): the last 60 CPU/memory samples per service. `color` on `ProjectInfo`,
///    `NewProject` and `UpdateProject` (an app accent name; "" clears). `PATCH
///    /projects/{id}/repos/{repo}` (`updateProjectRepo`, {branch}; 409 `not_fetched`). Event
///    `project.service_crashed` {id, run, service, exit_code, restarts, config, environment}. Every
///    error the Core itself makes carries `Ainkrad-Refusal: 1` (a project's answer through the
///    preview or its public link never does). Preview answers: cookie paths and `Location` under
///    the preview, `Cache-Control: no-store`, a sandbox CSP, `Cross-Origin-Resource-Policy:
///    same-origin`. An older Core 404s the routes and ignores the fields and the query.
/// 111: a project's kind (2026-11-27). `kind` on `ProjectInfo`, `NewProject`, `NewGithubProject` and
///    `UpdateProject`: `web` (default, every existing project), `app`, `infra` or `other`; any other value is
///    400 `bad_kind`. An older Core ignores the field.
/// 112: runs by environment, permanent delete, why a slug is locked (2026-11-28). `POST /projects/{id}/run/start`
///    takes an optional body `{environment}` (default the project's `default_environment`, else its first): the
///    environment's project-level variables are laid over the spec's service, and the run records the environment.
///    New `GET /projects/{id}/run-envs/{name}/env` (`listRunEnvVars`), `PUT`/`DELETE …/env/{key}`
///    (`setRunEnvVar`, `deleteRunEnvVar`): those variables, shaped as a run configuration's (a plain value or a
///    Secret link; values are never returned). `DELETE /projects/{id}` (`deleteProject`, admin and the app
///    unlock): an archived project and everything tied to it, for good; 409 `project_running`, 409
///    `not_archived`; audited and emitted as `project.deleted`. `slug_locked` on `ProjectInfo`: `running`,
///    `has_secrets` or null. `room` (an existing Brain room id) on `NewProject` and `NewGithubProject`: checked
///    before anything is made (400 without the Brain, 404 unknown, 409 `room_linked`), carried in the
///    `project.created` event, and linked by the Brain instead of a room of its own. `POST /projects/from-github`
///    takes 1-50 repos (was 10), read from GitHub eight at a time, and is all or nothing (the kind is set in the
///    same step). An older Core ignores the body, the fields and the 50, and 404s the routes.
/// 113: which module drives a session (2026-11-30). `owner_module` on `AgentSession` (`brain` for a Brain
///    distillation; absent otherwise), so a client keeps the Core's own sessions out of a person's lists. An older
///    Core sends no field.
/// 114: live answer text (2026-11-30). `agent.partial` on the event
///    WebSocket only, with `live: true` on `Event`: `{session, seq, rev, text, thinking, cut}`, the text so
///    far of the block a session's harness is writing, never stored or replayed; the block's
///    `assistant_text`/`thinking` entry at `seq` or later replaces it. `x-event-kinds` lists it. An older
///    Core sends none; an older client skips the kind.
/// 116: a person's Claude Code profile (2026-12-03). `PUT /claude-profile` (`putClaudeProfile`, body `{data}`: base64 of a
///    `.tar.gz` of top-level `*.md`, `skills/`, `agents/`, `commands/`; 400 `bad_profile`, 413 `profile_too_large`) and
///    `GET /claude-profile` (`getClaudeProfile` -> `{sha256, bytes, updated_at}`) for the person's device, and
///    `GET /runner/claude-profiles/{sha256}` (`getRunnerClaudeProfile`) for the runner of one of their sessions. Audit
///    action `claude_profile.updated`. `agent.start` gains `profile` (the hash) for a person's Claude session.
/// 115: a session's repos (2026-12-01). `GET /agent-sessions/{id}/git` (`listAgentSessionRepos` ->
///    `AgentRepos {repos: [AgentRepoState {dir, branch?, upstream?, ahead?, behind?, changed, untracked,
///    unreadable}]}`): each git repo of the session's folder on its runner and where it stands. Asks the runner
///    (`agent.git`); 409 `unsupported_command` from a runner too old. An older Core 404s the route. Also
///    `branch_name` on `NewAgentSession`: with `project_id`, the session branch is named after it
///    (`ainkrad/<words>-<4 random>`); an older Core ignores it and names the branch at random.
pub const API_MINOR: u32 = 116;

use serde::{Deserialize, Serialize};
use utoipa::ToSchema;

/// RFC 3339 UTC with exactly milliseconds, `2026-10-21T12:00:00.250Z`: one shape, so a
/// client's date parser never meets a second one (E0.4).
#[derive(
    Debug,
    Clone,
    PartialEq,
    Eq,
    PartialOrd,
    Ord,
    Serialize,
    Deserialize,
    ToSchema,
    schemars::JsonSchema,
)]
#[schema(value_type = String, format = DateTime)]
pub struct Timestamp(String);

impl Timestamp {
    /// A stored ISO-8601 UTC time in the wire shape: the fraction padded or cut to
    /// milliseconds. Stored times already are, except a few written without a fraction.
    pub fn new(stored: &str) -> Self {
        let body = stored.strip_suffix('Z').unwrap_or(stored);
        let (secs, frac) = body.split_once('.').unwrap_or((body, ""));
        let ms: String = frac.chars().chain("000".chars()).take(3).collect();
        Self(format!("{secs}.{ms}Z"))
    }

    pub fn as_str(&self) -> &str {
        &self.0
    }
}

pub fn ts(stored: &str) -> Timestamp {
    Timestamp::new(stored)
}

pub fn opt_ts(stored: Option<&str>) -> Option<Timestamp> {
    stored.map(Timestamp::new)
}

/// A page of a list. `next_after` is the cursor of the next page, absent on the last.
#[derive(Debug, Serialize, ToSchema)]
pub struct Page<T> {
    pub items: Vec<T>,
    pub next_after: Option<i64>,
}

impl<T> Page<T> {
    /// `items` as fetched with one extra row: the extra one only says there is more.
    pub fn of(mut items: Vec<T>, limit: u32, cursor: impl Fn(&T) -> i64) -> Self {
        let more = items.len() > limit as usize;
        items.truncate(limit as usize);
        let next_after = more.then(|| items.last().map(&cursor)).flatten();
        Self { items, next_after }
    }
}

/// A JSON error: a stable `code` and a message for people.
#[derive(Debug, Serialize, ToSchema)]
pub struct ErrorBody {
    pub code: String,
    pub message: String,
    /// `err_` and a ULID, unique to this answer: logged with it (and, for a refused write,
    /// audited as `api.refused`), for the app's "Copy error".
    pub error_id: String,
    /// The server's clock in unix seconds, on a `clock_skew` refusal only (handshake spec §5.3).
    #[serde(skip_serializing_if = "Option::is_none")]
    pub server_time: Option<i64>,
}

macro_rules! api_enum {
    ($(#[$doc:meta])* $name:ident = $core:ty { $($v:ident),* $(,)? }) => {
        $(#[$doc])*
        #[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize, ToSchema)]
        #[serde(rename_all = "snake_case")]
        pub enum $name { $($v),* }

        impl From<$core> for $name {
            fn from(v: $core) -> Self {
                match v { $(<$core>::$v => Self::$v),* }
            }
        }

        impl From<$name> for $core {
            fn from(v: $name) -> Self {
                match v { $($name::$v => Self::$v),* }
            }
        }
    };
}

use ainkrad_core::settings;

api_enum!(SettingScope = settings::ScopeKind { Server });
api_enum!(
    SettingUnit = settings::Unit {
        Seconds,
        Milliseconds,
        Percent,
        Count,
        Bytes,
        PerMinute
    }
);

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn timestamps_have_exactly_milliseconds() {
        for (stored, wire) in [
            ("2026-10-21T12:00:00Z", "2026-10-21T12:00:00.000Z"),
            ("2026-10-21T12:00:00.25Z", "2026-10-21T12:00:00.250Z"),
            ("2026-10-21T12:00:00.250Z", "2026-10-21T12:00:00.250Z"),
            ("2026-10-21T12:00:00.123456789Z", "2026-10-21T12:00:00.123Z"),
        ] {
            assert_eq!(Timestamp::new(stored).as_str(), wire);
        }
    }

    fn s<T: Serialize>(v: &T) -> String {
        serde_json::to_string(v).unwrap()
    }

    #[test]
    fn enums_speak_the_core_text() {
        assert_eq!(
            s(&SettingUnit::from(settings::Unit::PerMinute)),
            "\"per_minute\""
        );
        assert_eq!(s(&SettingScope::Server), "\"server\"");
    }

    #[test]
    fn a_page_says_whether_there_is_more() {
        let p = Page::of(vec![1, 2, 3], 2, |n| *n);
        assert_eq!((p.items, p.next_after), (vec![1, 2], Some(2)));
        let p = Page::of(vec![1, 2], 2, |n| *n);
        assert_eq!((p.items, p.next_after), (vec![1, 2], None));
    }
}
