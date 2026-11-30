//! One harness turn worked to the run's outcome (`HarnessExecutor::work`), resumed when the
//! provider drops it (E15.4), and the helpers the executor shares.

use std::time::{Duration, Instant};

use ainkrad_harness::{
    DROPPED, Decision, ErrorClass, Harness, HarnessEvent, Meter, PROTOCOL, Spec, TurnOutcome,
    Usage, classify, tokens, weighted_tokens,
};
use ainkrad_proto::runner::{Outcome, PermissionMode, Policy, RepoDiff, TokenCaps, Tokens};
use serde_json::json;
use tokio::sync::mpsc;

use super::HarnessExecutor;
use super::tools::Tools;
use super::watch::Watch;
use crate::{Job, Report};

impl HarnessExecutor {
    /// Works one turn of `prompt` through harness `H` to the run's outcome.
    ///
    /// Token cap (E3.8): the run's tokens are counted from its events (`Meter`) and
    /// reported every `usage_every`, and once more at the end. When a turn's tokens so far
    /// reach its caps (`reached`), the harness is interrupted and stopped and the run ends
    /// `TokenCap`. A turn's closing `Usage` is not checked: the turn is over, and its work stands.
    ///
    /// Provider drops (E15.4): a turn the provider dropped (a transient failure, `classify`,
    /// or a harness that stopped mid-turn after it had begun) is not the run's end: the same
    /// session is resumed after a backoff (`resume_backoff`, doubling up to `resume_backoff_max`;
    /// the server's settings when it sends them) and told to go on,
    /// inside this run. Each drop is reported (`Report::Dropped`) for the account's count. After
    /// `max_resumes` resumes the run gives up on the entry (`DROPPED`), and its fallback chain
    /// takes over (E15.3). A permanent failure ends the run at once.
    pub(super) async fn work<H: Harness>(
        &self,
        job: &Job,
        spec: Spec,
        reports: mpsc::Sender<Report>,
        meter: &mut Meter,
    ) -> Outcome {
        let name = &job.harness;
        let caps = job.caps(self.default_token_cap);
        let limits = self.limits(job);
        if caps.least() == 0 {
            return Outcome::TokenCap;
        }
        // A new session, unless the server named one to continue (E15.5); on a warm server
        // of this agent's when one is idle (E15.6).
        let isolated = spec.env.iter().any(|(n, _)| n == "AINKRAD_SANDBOX");
        let inbox = self.inbox(job.run);
        // A live conversation keeps its own process for as long as it lasts, and a Core that
        // restarts one (a resume) has no turn to run: it waits for the user's next message, and
        // the harness is started, with its own resume, only then.
        let live = inbox.live();
        let resumed_idle = live && job.resume_session.is_some();
        // A live session started with no first message (like opening the CLI) has its harness up
        // and waits for the first one; a resumed one waits for the next. Either says so.
        let mut announce =
            resumed_idle || (live && job.prompt.as_deref().is_none_or(str::is_empty));
        let mut idle = announce;
        let warm = !isolated
            && !live
            && H::LONG_LIVED
            && limits.warm_max > 0
            && job.resume_session.is_none();
        // A server kept warm outlives this run's worktree: it works from the work root (E15.9).
        let mut spec = Spec {
            process_dir: warm.then(|| self.work_root.clone()),
            ..spec
        };
        let key = warm.then(|| super::warm::key(job, &spec));
        let started = match (&job.resume_session, &key) {
            _ if resumed_idle => Ok(None),
            (Some(id), _) => H::resume(&spec, id).await.map(Some),
            (None, Some(key)) => self
                .warm_start::<H>(job, key, &spec, &reports)
                .await
                .map(Some),
            (None, None) => H::start(&spec).await.map(Some),
        };
        let mut harness = match started {
            Ok(harness) => harness,
            Err(e) => return failed(format!("starting {name}: {e}"), "harness_start"),
        };
        let mut prompting = match &job.resume_session {
            Some(_) => CONTINUE.to_owned(),
            None => prompt(job),
        };
        let session = job.resume_session.clone().or(spec.session_id.clone());
        let (mut session, mut drops, mut reported) = (session, 0, Instant::now());
        let mut watch = Watch::new(limits.stall_after, spec.cwd.clone());
        // Whether the turn that just ended was stopped by the user: its process may be gone.
        let mut stopped = false;
        let outcome = loop {
            if announce {
                announce = false;
                let event = json!({"type": "waiting", "outcome": "ready"});
                let _ = reports.send(Report::Event(event)).await;
            }
            if idle {
                match self
                    .idle(job, &reports, &inbox, &mut harness, &mut session, stopped)
                    .await
                {
                    Idle::Message(id, text) => {
                        let event = json!({"type": "user_message", "id": id, "text": text});
                        let _ = reports.send(Report::Event(event)).await;
                        prompting = text;
                        idle = false;
                    }
                    Idle::End(outcome) => break outcome,
                    Idle::Retune => {
                        let resumable = session.is_some();
                        self.retune(job, &inbox, &mut spec, &mut harness, resumable)
                            .await;
                        continue;
                    }
                }
            }
            // The run's mode (E3) is the harness's before each turn: told live, or restarted below.
            inbox.take_retune();
            let resumable = session.is_some();
            self.retune(job, &inbox, &mut spec, &mut harness, resumable)
                .await;
            if harness.is_none() {
                // The process is gone (a restart, a crash, or a harness that exits when its
                // turn is stopped): the conversation goes on in a new one, by the harness's own
                // resume.
                let Some(id) = session.clone() else {
                    break failed(
                        format!("{name} has no session to continue"),
                        "harness_start",
                    );
                };
                match H::resume(&spec, &id).await {
                    Ok(h) => harness = Some(h),
                    Err(e) => break failed(format!("resuming {name}: {e}"), "harness_start"),
                }
            }
            let Some(h) = harness.as_mut() else {
                unreachable!("a harness runs until the loop ends");
            };
            // A stop meant for an earlier turn, and the quiet since, are not this turn's.
            inbox.take_interrupt();
            watch.progress();
            let base = if live {
                meter.total()
            } else {
                Usage::default()
            };
            // A broken pipe means the child already exited: the turn's events say how, with
            // its stderr tail (`with_stderr`), so the result does not depend on timing.
            match h.send(&prompting).await {
                Err(e) if e.kind() != std::io::ErrorKind::BrokenPipe => {
                    break failed(format!("prompting {name}: {e}"), "harness_io");
                }
                _ => {}
            }
            let turn = Turn {
                job,
                spec: &spec,
                reports: &reports,
                caps,
                approval_timeout: limits.approval_timeout,
                tool_output: limits.tool_output,
                base,
            };
            let done = self
                .attempt(&turn, h, meter, &mut watch, &mut reported, &mut session)
                .await;
            // A turn that ended well, or that the user stopped in a live session, is over; the
            // run goes on when a message waits (1.19) or the session is live.
            let over = match &done {
                Attempt::Done(Outcome::Succeeded) => Some("success"),
                Attempt::Done(Outcome::Cancelled { reason }) if live && reason == INTERRUPTED => {
                    Some("interrupted")
                }
                _ => None,
            };
            stopped = over == Some("interrupted");
            let why = match (done, over) {
                (Attempt::Done(outcome), Some(how)) => {
                    if live {
                        // The session's cost so far, per turn: the Core keeps it between turns.
                        meter.close_turn();
                        let _ = reports.send(Report::Usage(wire(meter))).await;
                    }
                    match inbox.take_message() {
                        // The admin's message is the next turn (1.19); the run goes on.
                        Some((id, text)) => {
                            let event = json!({"type": "user_message", "id": id, "text": text});
                            let _ = reports.send(Report::Event(event)).await;
                            prompting = text;
                            continue;
                        }
                        None if live => {
                            let event = json!({"type": "waiting", "outcome": how});
                            let _ = reports.send(Report::Event(event)).await;
                            idle = true;
                            continue;
                        }
                        None => break outcome,
                    }
                }
                (Attempt::Done(outcome), None) => break outcome,
                (Attempt::Dropped(why), _) => why,
            };
            if let Some(h) = harness.take() {
                h.stop().await;
            }
            meter.close_turn();
            drops += 1;
            tracing::warn!(run = job.run, drops, %why, "the provider dropped the turn");
            let event = json!({"type": "provider_dropped", "drop": drops, "reason": why});
            let _ = reports.send(Report::Event(event)).await;
            let _ = reports
                .send(Report::Dropped {
                    reason: why.clone(),
                })
                .await;
            if drops > limits.max_resumes {
                let why = format!("the provider dropped the turn {drops} times; last: {why}");
                break failed(why, &format!("{name}:{DROPPED}"));
            }
            let doublings = (drops - 1).min(5);
            let wait = limits.resume_backoff * (1 << doublings);
            tokio::time::sleep(wait.min(limits.resume_backoff_max)).await;
            let resumed = match &session {
                Some(id) => H::resume(&spec, id).await,
                None => H::start(&spec).await,
            };
            match resumed {
                Ok(h) => harness = Some(h),
                Err(e) => break failed(format!("resuming {name}: {e}"), "harness_start"),
            }
            if session.is_some() {
                prompting = RESUME.to_owned();
            }
        };
        match (harness, key) {
            // A server whose run went well serves the next one (E15.6).
            (Some(h), Some(key)) if outcome == Outcome::Succeeded => {
                self.warm.keep(key, h, limits.warm_max as usize).await;
            }
            (Some(h), _) => drop(h.stop().await),
            (None, _) => {}
        }
        // The run's last diff, for its issue's `done` checks (E15.7) and its repos' sizes (1.18).
        if let Some(repos) = self.diff_stats(job).await {
            let diff_files = Some(repos.iter().map(|d| d.files).sum());
            let _ = reports.send(Report::Progress { diff_files, repos }).await;
        }
        // A turn that never closed (a dropped connection) still counts what was seen of it.
        meter.close_turn();
        let _ = reports.send(Report::Usage(wire(meter))).await;
        outcome
    }

    /// A new session on this agent's idle server under `key`, else a new process.
    async fn warm_start<H: Harness>(
        &self,
        job: &Job,
        key: &str,
        spec: &Spec,
        reports: &mpsc::Sender<Report>,
    ) -> std::io::Result<H> {
        let Some(mut h) = self.warm.take::<H>(key) else {
            return H::start(spec).await;
        };
        match h.renew(spec).await {
            Ok(()) => {
                tracing::info!(run = job.run, harness = %job.harness, "reusing a warm harness");
                let event = json!({"type": "harness_reused"});
                let _ = reports.send(Report::Event(event)).await;
                Ok(h)
            }
            Err(e) => {
                tracing::warn!(run = job.run, error = %e, "a warm harness failed; starting anew");
                h.stop().await;
                H::start(spec).await
            }
        }
    }

    /// One harness process's events, to the turn's end, the provider dropping it, or a stall
    /// (`watch`, E15.7): no progress for the stall limit interrupts it and ends the run
    /// `Stalled`.
    async fn attempt<H: Harness>(
        &self,
        turn: &Turn<'_>,
        harness: &mut H,
        meter: &mut Meter,
        watch: &mut Watch,
        reported: &mut Instant,
        session: &mut Option<String>,
    ) -> Attempt {
        let Turn {
            job,
            spec,
            reports,
            caps,
            approval_timeout,
            ..
        } = *turn;
        let name = &job.harness;
        let emit = |report: Report| {
            let reports = reports.clone();
            async move {
                let _ = reports.send(report).await;
            }
        };
        // Whether this process got going: one that dies before saying anything did not start,
        // which no resume fixes.
        let mut began = false;
        let mut tools = Tools::default();
        let inbox = self.inbox(job.run);
        loop {
            // A pause waits for the tool call in flight to end (1.19, decision #34).
            if inbox.paused() && tools.0.is_empty() {
                return self.pause(job, harness).await;
            }
            // The pending `next` lives across looks at the working dir, so none of its
            // output is lost; it is dropped only on a stall or a pause, and the harness with it.
            let next = {
                let next = harness.next();
                tokio::pin!(next);
                loop {
                    tokio::select! {
                        event = &mut next => break Next::Event(event),
                        () = tokio::time::sleep_until(watch.next_check()) => {
                            if self.look(watch, job, reports).await {
                                break Next::Stalled;
                            }
                        }
                        () = inbox.arrived.notified() => {
                            if inbox.paused() && tools.0.is_empty() {
                                break Next::Paused;
                            }
                            if inbox.take_interrupt() {
                                break Next::Interrupt;
                            }
                            if inbox.take_retune() {
                                break Next::Retune;
                            }
                            let stops = inbox.take_subagent_stops();
                            if !stops.is_empty() {
                                break Next::StopSubagents(stops);
                            }
                        }
                    }
                }
            };
            let next = match next {
                Next::Event(next) => next,
                Next::Stalled => return self.stall(job, harness).await,
                Next::Paused => return self.pause(job, harness).await,
                // Esc: the harness ends the turn (`TurnEnded`, interrupted) and the loop reads it.
                Next::Interrupt => {
                    if let Err(e) = harness.interrupt().await {
                        tracing::warn!(run = job.run, error = %e, "interrupting a turn failed");
                    }
                    continue;
                }
                Next::StopSubagents(ids) => {
                    stop_subagents(job, harness, ids).await;
                    continue;
                }
                // A new mode mid-turn: a harness that switches live is told now; the next turn's
                // start brings the run's spec along (and restarts one that cannot switch).
                Next::Retune => {
                    let tuned = self.tuned(spec, &inbox.policy(&job.policy));
                    match harness.set_mode(&tuned).await {
                        Err(e) if e.kind() != std::io::ErrorKind::Unsupported => {
                            tracing::warn!(run = job.run, error = %e, "switching the mode failed");
                        }
                        _ => {}
                    }
                    continue;
                }
            };
            let Some(event) = next else {
                let why = with_stderr(format!("{name} ended without a result"), &*harness);
                return dropped_or(began, why);
            };
            // The Citadel MCP tools and CLI are scoped by the run token: a harness asking for
            // one is answered at once, with no approval in the transcript.
            if let HarnessEvent::ApprovalRequested { id, tool, input } = &event
                && super::policy::citadel_call(tool, input)
            {
                began = true;
                if let Err(e) = harness.approve(id, Decision::Allow).await {
                    tracing::warn!(run = job.run, error = %e, "answering an approval failed");
                }
                continue;
            }
            emit(match &event {
                HarnessEvent::TextDelta { text } | HarnessEvent::ThinkingDelta { text } => {
                    Report::Partial {
                        thinking: matches!(event, HarnessEvent::ThinkingDelta { .. }),
                        text: text.clone(),
                    }
                }
                HarnessEvent::ToolResult { .. } => {
                    Report::Event(tools.result(&event, turn.tool_output))
                }
                _ => {
                    tools.started(&event);
                    Report::Event(super::tools::event(&event))
                }
            })
            .await;
            began |= !matches!(event, HarnessEvent::Exited { .. });
            let counted = meter.see(&event);
            if watch.see(&event, tokens(&meter.total())) {
                let tool = matches!(event, HarnessEvent::ToolUse { .. });
                self.progressed(watch, job, reports, tool).await;
            }
            // A harness that never goes quiet is looked at too: chatter is no progress.
            if tokio::time::Instant::now() >= watch.next_check()
                && self.look(watch, job, reports).await
            {
                return self.stall(job, harness).await;
            }
            if counted {
                let total = meter.total();
                if matches!(event, HarnessEvent::UsageSoFar(_))
                    && reached(&caps, &since(&total, &turn.base))
                {
                    tracing::warn!(
                        run = job.run,
                        spent = tokens(&total),
                        ?caps,
                        "token cap reached; stopping"
                    );
                    let _ = harness.interrupt().await;
                    return Attempt::Done(Outcome::TokenCap);
                }
                if reported.elapsed() >= self.usage_every {
                    emit(Report::Usage(wire(meter))).await;
                    *reported = Instant::now();
                }
            }
            match event {
                HarnessEvent::SessionStarted { id, .. } => *session = Some(id),
                HarnessEvent::ApprovalRequested { id, tool, input } => {
                    let own = self.connection_call(job, &spec.env, &tool);
                    let decided = if own {
                        Ok(())
                    } else {
                        self.decide(&inbox.policy(&job.policy), &tool, &input, &spec.cwd)
                    };
                    let decision = match decided {
                        Ok(()) => Decision::Allow,
                        Err(why) => {
                            emit(Report::Event(
                                json!({"type": "approval_escalated", "id": id,
                                        "tool": tool, "reason": why}),
                            ))
                            .await;
                            self.escalate(&id, &tool, &input, reports, approval_timeout)
                                .await
                        }
                    };
                    let (approved, reason) = match &decision {
                        Decision::Allow => (true, None),
                        Decision::Deny { reason } => (false, Some(reason)),
                    };
                    emit(Report::Event(json!({"type": "approval_decided", "id": id,
                                "tool": tool, "approved": approved, "reason": reason})))
                    .await;
                    if let Err(e) = harness.approve(&id, decision).await {
                        tracing::warn!(run = job.run, error = %e, "answering an approval failed");
                    }
                    // Waiting on a reviewer is not the agent stalling.
                    watch.progress();
                }
                HarnessEvent::TurnEnded { outcome } => {
                    return Attempt::Done(match outcome {
                        TurnOutcome::Success => Outcome::Succeeded,
                        TurnOutcome::Interrupted => Outcome::Cancelled {
                            reason: INTERRUPTED.to_owned(),
                        },
                        TurnOutcome::Failed { reason, code } => {
                            if classify(&code, &reason) == ErrorClass::Transient {
                                return Attempt::Dropped(reason);
                            }
                            // A newer CLI the adapter does not understand: say which.
                            let reason = if code == PROTOCOL {
                                let versions = self.versions.lock().expect("versions");
                                let version = versions.get(name.as_str());
                                let version = version.map_or("(version unknown)", String::as_str);
                                format!("{name} {version}: {reason}")
                            } else {
                                reason
                            };
                            failed(reason, &format!("{name}:{code}"))
                        }
                    });
                }
                HarnessEvent::Exited { code } => {
                    let why = with_stderr(format!("{name} exited with {code:?}"), &*harness);
                    return dropped_or(began, why);
                }
                _ => {}
            }
        }
    }
}

impl HarnessExecutor {
    /// A live session between two turns: waits for the user's next message, a pause (the end of
    /// the session) or the harness leaving. A process that exits on its own with success is
    /// the CLI ending the session (unless the user just stopped its turn, which some harnesses
    /// answer by exiting); one that dies otherwise is only gone, and `harness` is left empty
    /// for the next message to start again by the harness's own resume.
    async fn idle<H: Harness>(
        &self,
        job: &Job,
        reports: &mpsc::Sender<Report>,
        inbox: &super::inbox::Inbox,
        harness: &mut Option<H>,
        session: &mut Option<String>,
        stopped: bool,
    ) -> Idle {
        loop {
            if inbox.paused() {
                return Idle::End(Outcome::Cancelled {
                    reason: PAUSED.to_owned(),
                });
            }
            if let Some((id, text)) = inbox.take_message() {
                return Idle::Message(id, text);
            }
            if inbox.take_retune() {
                return Idle::Retune;
            }
            // Nothing runs to stop, but a sub-agent may (Claude's background ones).
            inbox.take_interrupt();
            if let Some(h) = harness.as_mut() {
                stop_subagents(job, h, inbox.take_subagent_stops()).await;
            }
            let woke = {
                let event = async {
                    match harness.as_mut() {
                        Some(h) => h.next().await,
                        None => std::future::pending().await,
                    }
                };
                tokio::pin!(event);
                tokio::select! {
                    () = inbox.arrived.notified() => None,
                    event = &mut event => Some(event),
                }
            };
            match woke {
                None => {}
                Some(Some(HarnessEvent::Exited { code })) => {
                    if code == Some(0) && !stopped {
                        tracing::info!(
                            run = job.run,
                            "the harness exited by itself; the session ends"
                        );
                        return Idle::End(Outcome::Succeeded);
                    }
                    tracing::info!(
                        run = job.run,
                        ?code,
                        "the harness is gone; the next message restarts it"
                    );
                    *harness = None;
                }
                Some(None) => *harness = None,
                Some(Some(event)) => {
                    if let HarnessEvent::SessionStarted { id, .. } = &event {
                        *session = Some(id.clone());
                    }
                    let event = super::tools::event(&event);
                    let _ = reports.send(Report::Event(event)).await;
                }
            }
        }
    }

    /// `spec` with the mode `policy` sets: plan, accepted edits, acting unasked in a sandbox.
    fn tuned(&self, spec: &Spec, policy: &Policy) -> Spec {
        Spec {
            plan: policy.plan,
            effort: policy.effort.clone(),
            accept_edits: policy.mode == PermissionMode::AcceptEdits,
            sandboxed: policy.mode == PermissionMode::Sandboxed && self.sandboxed,
            ..spec.clone()
        }
    }

    /// The run's policy changed (`Control::Policy`, E3): `spec` takes its mode, and a running
    /// harness is told. One that cannot switch live is stopped when it has a session to resume, so
    /// the next turn starts it again with the new flags; the runner's own approval decisions
    /// follow the new policy either way.
    async fn retune<H: Harness>(
        &self,
        job: &Job,
        inbox: &super::inbox::Inbox,
        spec: &mut Spec,
        harness: &mut Option<H>,
        resumable: bool,
    ) {
        let tuned = self.tuned(spec, &inbox.policy(&job.policy));
        let mode = |s: &Spec| (s.plan, s.accept_edits, s.sandboxed, s.effort.clone());
        if mode(&tuned) == mode(spec) {
            return;
        }
        // Effort is a start flag no harness switches live: a process that can resume stops, and
        // the next turn starts it again with the new level.
        let effort = tuned.effort != spec.effort;
        *spec = tuned;
        let Some(h) = harness.as_mut() else {
            return;
        };
        if effort && resumable {
            tracing::info!(
                run = job.run,
                "the effort changed; the harness restarts with it"
            );
            if let Some(h) = harness.take() {
                h.stop().await;
            }
            return;
        }
        match h.set_mode(spec).await {
            Ok(()) => {}
            Err(e) if e.kind() == std::io::ErrorKind::Unsupported && resumable => {
                tracing::info!(
                    run = job.run,
                    "the mode changed; the harness restarts with it"
                );
                if let Some(h) = harness.take() {
                    h.stop().await;
                }
            }
            Err(e) => tracing::warn!(run = job.run, error = %e, "switching the mode failed"),
        }
    }

    /// Looks at the run's working dir (a change is progress): `true` when the run is stalled.
    async fn look(&self, watch: &mut Watch, job: &Job, reports: &mpsc::Sender<Report>) -> bool {
        if watch.files_changed().await {
            self.progressed(watch, job, reports, true).await;
        }
        watch.stalled()
    }

    /// Reports progress when due; `measure` re-reads the worktree's diff first.
    async fn progressed(
        &self,
        watch: &mut Watch,
        job: &Job,
        reports: &mpsc::Sender<Report>,
        measure: bool,
    ) {
        let (diff, repos) = match measure {
            true => {
                let repos = self.diff_stats(job).await;
                let files = repos.as_ref().map(|r| r.iter().map(|d| d.files).sum());
                (files, repos.unwrap_or_default())
            }
            false => (watch.diff(), vec![]),
        };
        if watch.report(diff) {
            let diff_files = diff;
            let _ = reports.send(Report::Progress { diff_files, repos }).await;
        }
    }

    /// Stops a paused run's turn (1.19): interrupted, then stopped by the caller; the run ends
    /// `Cancelled`.
    async fn pause<H: Harness>(&self, job: &Job, harness: &mut H) -> Attempt {
        tracing::info!(run = job.run, "paused by the admin; stopping the turn");
        let _ = harness.interrupt().await;
        Attempt::Done(Outcome::Cancelled {
            reason: PAUSED.to_owned(),
        })
    }

    /// Stops a stalled run's turn: the harness is interrupted, then stopped by the caller.
    async fn stall<H: Harness>(&self, job: &Job, harness: &mut H) -> Attempt {
        tracing::warn!(run = job.run, "no progress for the stall limit; stopping");
        let _ = harness.interrupt().await;
        Attempt::Done(Outcome::Stalled)
    }

    /// Each of the job's worktrees against its base; `None` without a worktree.
    pub(super) async fn diff_stats(&self, job: &Job) -> Option<Vec<RepoDiff>> {
        let (Some(_), Some(issue)) = (&job.workspace, job.issue) else {
            return None;
        };
        self.workspaces.diff_stats(issue, &job.trees()).await.ok()
    }
}

/// What one turn works with.
#[derive(Clone, Copy)]
struct Turn<'a> {
    job: &'a Job,
    spec: &'a Spec,
    reports: &'a mpsc::Sender<Report>,
    caps: TokenCaps,
    approval_timeout: Duration,
    /// The most of a tool's output its `tool_result` event carries.
    tool_output: usize,
    /// The run's tokens when the turn began, in a live session: its caps count per turn there,
    /// a conversation having no end to cap.
    base: Usage,
}

/// What woke a turn's wait for the harness.
enum Next {
    Event(Option<HarnessEvent>),
    Stalled,
    Paused,
    Interrupt,
    /// The run's policy changed: its harness is to take the new mode.
    Retune,
    /// Sub-agents to stop, by their tool call ids.
    StopSubagents(Vec<String>),
}

/// Tells `harness` to stop each sub-agent of `ids`; one it does not know, or a harness that cannot,
/// is only logged.
async fn stop_subagents<H: Harness>(job: &Job, harness: &mut H, ids: Vec<String>) {
    for id in ids {
        if let Err(e) = harness.stop_subagent(&id).await {
            tracing::warn!(run = job.run, error = %e, "stopping a sub-agent failed");
        }
    }
}

/// How one harness process's turn ended.
enum Attempt {
    Done(Outcome),
    /// The provider dropped it, for this reason.
    Dropped(String),
}

/// A process gone mid-turn: a reset stream once it had begun, else a failed start.
fn dropped_or(began: bool, why: String) -> Attempt {
    match began {
        true => Attempt::Dropped(why),
        false => Attempt::Done(failed(why, "harness_exit")),
    }
}

/// How a turn stopped by the user ends (`TurnOutcome::Interrupted`).
const INTERRUPTED: &str = "interrupted";

/// What a live session did while it waited for its next message.
enum Idle {
    Message(i64, String),
    End(Outcome),
    /// The run's policy changed while it waited.
    Retune,
}

/// `total` less `base`, field by field.
fn since(total: &Usage, base: &Usage) -> Usage {
    Usage {
        input: total.input.saturating_sub(base.input),
        output: total.output.saturating_sub(base.output),
        cache_read: total.cache_read.saturating_sub(base.cache_read),
        cache_write: total.cache_write.saturating_sub(base.cache_write),
        cost_usd: None,
    }
}

/// Why a paused run ended (1.19).
pub(crate) const PAUSED: &str = "paused by admin";

/// What a session continued from an unfinished run is told (E15.5).
const CONTINUE: &str = "Your previous run on this task ended before it finished. Continue the \
                        task from where you left off; do not redo work already done.";

/// What a resumed session is told.
const RESUME: &str = "The connection to the model provider dropped in the middle of your turn. \
                      Continue the task from where you left off; do not redo work already done.";

/// Whether `total` reaches one of `caps`: the budgets' cap in full, or `run.token_cap` with cache
/// reads and writes weighted (1.27).
pub(super) fn reached(caps: &TokenCaps, total: &Usage) -> bool {
    caps.exact.is_some_and(|exact| tokens(total) >= exact)
        || weighted_tokens(total, caps.cache_weight_divisor) >= caps.run
}

fn wire(meter: &Meter) -> Tokens {
    let u = meter.total();
    Tokens {
        input: u.input,
        output: u.output,
        cache_read: u.cache_read,
        cache_write: u.cache_write,
        cost_usd_micros: meter
            .cost_usd()
            .filter(|c| c.is_finite() && *c >= 0.0)
            .map(|c| (c * 1e6).round() as u64),
    }
}

/// The turn's prompt: the server's (1.22), else only which issue; the rest comes through the
/// Citadel MCP tools.
fn prompt(job: &Job) -> String {
    if let Some(prompt) = &job.prompt {
        return prompt.clone();
    }
    match &job.issue_key {
        Some(key) => {
            format!("You are working on {key}. Use the citadel MCP tools to read it and report.")
        }
        None => format!(
            "You are working Citadel run {}. Use the citadel MCP tools to read your context \
             and report.",
            job.run
        ),
    }
}

/// `why`, with the harness's stderr tail when it has one. The run's task redacts it.
fn with_stderr(why: String, harness: &impl Harness) -> String {
    match harness.stderr_tail() {
        tail if tail.is_empty() => why,
        tail => format!("{why}; stderr: {tail}"),
    }
}

pub(super) fn failed(reason: String, fingerprint: &str) -> Outcome {
    Outcome::Failed {
        reason,
        fingerprint: Some(fingerprint.to_owned()),
    }
}
