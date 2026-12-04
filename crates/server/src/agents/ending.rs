//! How the Core ends a session on its own: the kill before an end, the acknowledgement read after
//! it, and the end of a client session whose creator device was revoked (B-M1b).

use super::*;

/// The repos of `s` that hold work only its copy has (2026-12-03: "the session should not end while
/// it holds an uncommitted or unfinished work"): changed or new files, commits no remote has, or a
/// repo the runner would not read. `None` when it cannot be told (no folder, a runner too old,
/// offline or slow): the caller decides what that means.
pub(crate) async fn unsaved(app: &App, s: &Session) -> Option<Vec<String>> {
    use ainkrad_proto::v2::{AgentGit, Body, OP_AGENT_GIT, Reply};
    if s.folder.is_none() || !offers(app, &s.runner, OP_AGENT_GIT) {
        return None;
    }
    let cmd = Command::AgentGit(AgentGit {
        session: s.id.clone(),
    });
    let sent = app.hub.dispatch_agent_read(&s.runner, cmd).ok()?;
    let answer = tokio::time::timeout(app.agents.config.answer, sent.outcome())
        .await
        .ok()?
        .ok()?;
    let Body::Result(Reply::AgentGit(got)) = answer else {
        return None;
    };
    Some(
        got.repos
            .into_iter()
            .filter(|r| r.unsaved())
            .map(|r| {
                if r.dir.is_empty() {
                    ".".to_owned()
                } else {
                    r.dir
                }
            })
            .collect(),
    )
}

/// What the supervisor does about a session whose creator may be revoked.
pub(super) enum Revoked {
    /// The creator is fine, or the session is not a client's: nothing to do.
    No,
    /// The session is over (or settled): the supervisor returns.
    Over,
    /// The runner did not answer; tried again at the next pass, until it is gone or `lost_after`.
    Retry,
}

/// Best effort, before the Core ends a session itself: tells the runner to kill it so a harness that
/// may still run stops spending, and stores the runner's answer (the gateway's final reports, the
/// usage). `Ok(held)`: the stored transcript length, when the runner answered; `None` when there is
/// nothing to ask (no elevation) or the runner does not know the session. `Err`: it did not get
/// through. Never logs a value.
pub(super) async fn stop_for_end(app: &App, s: &Session) -> Result<Option<u64>, ()> {
    let Some(proof) = app.agents.elevated.lock().unwrap().get(&s.id).copied() else {
        return Ok(None);
    };
    let stop = Command::AgentStop(ainkrad_proto::v2::AgentStop {
        session: s.id.clone(),
        kill: true,
        turn: false,
        discard: false,
    });
    match ask(app, &s.runner, stop, app.agents.config.answer, Some(proof)).await {
        Ok(ev) => match store::apply(&app.pool, &s.id, &ev, &app.clock.now()).await {
            Ok(held) => Ok(Some(held)),
            Err(e) => {
                tracing::warn!(session = s.id, error = %e, "storing the answer to a kill failed");
                Err(())
            }
        },
        Err(e) if e.code == ErrorCode::InvalidArgs => Ok(None),
        Err(e) => {
            tracing::warn!(session = s.id, code = ?e.code, "the kill before an end did not get through");
            Err(())
        }
    }
}

/// The read after a session's end: the runner may drop its copy (the Core holds all of it), and
/// what this last answer carries is stored too: the gateway's final reports (the requests a stop
/// aborted, charged approximately) may come only with it.
pub(super) async fn acknowledge(app: &App, s: &Session, held: u64) -> Result<(), sqlx::Error> {
    let ack = Command::AgentRead(AgentRead {
        gw_after: crate::store::gateway::ack_after(&app.pool, &s.id).await?,
        session: s.id.clone(),
        after: held,
        wait_ms: None,
        partial_after: None,
    });
    if let Ok(ev) = ask(app, &s.runner, ack, app.agents.config.answer, None).await {
        store::apply(&app.pool, &s.id, &ev, &app.clock.now()).await?;
    }
    Ok(())
}

/// How long a killed session may take to report its end (the runner drains the gateway's in-flight
/// requests for up to 10 s first) before the Core ends it itself.
const KILL_GRACE: Duration = Duration::from_secs(30);

/// [`KILL_GRACE`], and never longer than `lost_after` (so a test paces both with one setting). Only
/// a `running` session gets it: one the runner lost or restarted must not be launched again.
fn kill_grace(app: &App) -> Duration {
    KILL_GRACE.min(app.agents.config.lost_after)
}

/// A client session does not outlive the device that created it. A module's session is the
/// module's to stop; one created by its own runner is ended by the runner's revocation.
///
/// The harness is killed once, then the normal read loop carries on until the runner reports the
/// end (its last gateway reports come with the drain, after the kill), so the usage is stored and
/// the hold settled as for any end. Only a runner that never reports it within [`KILL_GRACE`]
/// is overruled: the session is ended here.
pub(super) async fn creator_revoked(
    app: &App,
    s: &Session,
    away: &mut Option<tokio::time::Instant>,
    killed: &mut Option<tokio::time::Instant>,
) -> Revoked {
    use crate::auth::{DeviceNow, device_now};
    if s.owner_module.is_some()
        || s.created_by == s.runner
        || device_now(&app.pool, &s.created_by, None).await != DeviceNow::Gone
        || killed.is_some_and(|at| s.state == "running" && at.elapsed() < kill_grace(app))
    {
        return Revoked::No;
    }
    let now = app.clock.now();
    let why = "its creator was revoked";
    // A chain session that never reached its runner has nothing to kill.
    let ended = match crate::store::alloc::end_unstarted_why(&app.pool, &s.id, &now, why).await {
        Ok(true) => true,
        _ => match stop_for_end(app, s).await {
            // The runner answered a running session: it ends when the runner says so, unless it already
            // was told once. A session that is not running (interrupted, starting) is ended here: the
            // loop would launch it again.
            Ok(Some(_)) if killed.is_none() && s.state == "running" => {
                *killed = Some(tokio::time::Instant::now());
                return Revoked::No;
            }
            Ok(held) => {
                let outcome = json!({"kind": "failed", "reason": "the session's creator device was revoked", "fingerprint": "core"});
                let done = store::end(&app.pool, &s.id, "ended", &outcome, &now).await;
                if done.is_ok()
                    && let Some(held) = held
                {
                    let _ = acknowledge(app, s, held).await;
                }
                done.is_ok()
            }
            Err(()) => false,
        },
    };
    if ended {
        if let Err(e) = crate::store::failover::settle_with(&app.pool, &s.id, why).await {
            tracing::error!(session = s.id, error = %e, "settling a failover failed");
        }
        app.agents.leases.lock().unwrap().remove(&s.id);
        return Revoked::Over;
    }
    // The runner is gone for good, or has been away too long: the session is lost now, as in the
    // supervisor's own runner checks.
    let gone = device_now(&app.pool, &s.runner, None).await == DeviceNow::Gone;
    let since = *away.get_or_insert_with(tokio::time::Instant::now);
    if gone || since.elapsed() >= app.agents.config.lost_after {
        let reason = if gone {
            "the runner was revoked"
        } else {
            "the runner never came back"
        };
        let outcome = json!({"kind": "lost", "reason": reason});
        if store::end(&app.pool, &s.id, "lost", &outcome, &now)
            .await
            .is_ok()
        {
            return Revoked::Over;
        }
    }
    Revoked::Retry
}
