//! Live AI sessions (N41), the supervisor's part: delivers a message that waited for the runner to
//! run its session again, and ends a session whose user has not come back for
//! `agents.idle_end_secs`. A `waiting` session still holds its runner slot and its account's cap
//! (its stored state is `running`), which is what the idle end bounds.

use ainkrad_core::settings::{Key, Scope};

use super::*;

/// What the supervisor does before it reads a `running` session. `true`: the session was ended
/// here (the next pass settles it).
pub(crate) async fn before_read(app: &App, s: &Session) -> Result<bool, Refusal> {
    if let Some(text) = s.pending.as_ref().filter(|_| s.state == "running") {
        deliver(app, s, text).await?;
    }
    idle_end(app, s).await
}

/// Sends the pending message, after its attachments (E4), to the runner's session, once, then
/// forgets it.
async fn deliver(app: &App, s: &Session, text: &str) -> Result<(), Refusal> {
    let proof = app.agents.elevated.lock().unwrap().get(&s.id).copied();
    let ids = crate::store::attachments::pending(&app.pool, &s.id).await?;
    let ev = super::attach::send_with(app, s, text.to_owned(), &ids, proof).await?;
    store::apply(&app.pool, &s.id, &ev, &app.clock.now()).await?;
    store::clear_pending(&app.pool, &s.id, text).await?;
    Ok(())
}

async fn idle_end(app: &App, s: &Session) -> Result<bool, Refusal> {
    let Some(since) = s
        .waiting_since
        .filter(|_| s.state == "running" && s.pending.is_none())
    else {
        return Ok(false);
    };
    let secs = crate::store::settings::value(&app.pool, Key::AgentsIdleEndSecs, Scope::Server)
        .await
        .unwrap_or(7_200);
    if app.clock.unix() - since < secs {
        return Ok(false);
    }
    // A session never ends idle while its copies hold unsaved work (2026-12-03): it waits on, and
    // is asked again later (at most every 5 minutes: each ask reads every repo on the runner). One
    // that cannot be read waits too.
    if s.folder.is_some() {
        static ASKED: std::sync::Mutex<Option<HashMap<String, i64>>> = std::sync::Mutex::new(None);
        let now = app.clock.unix();
        {
            let mut asked = ASKED.lock().unwrap();
            let asked = asked.get_or_insert_with(HashMap::new);
            asked.retain(|_, t| now - *t < 300);
            if asked.contains_key(&s.id) {
                return Ok(false);
            }
            asked.insert(s.id.clone(), now);
        }
        if ending::unsaved(app, s).await.is_none_or(|u| !u.is_empty()) {
            return Ok(false);
        }
    }
    let Ok(held) = ending::stop_for_end(app, s).await else {
        return Ok(false); // the runner did not answer: tried again at the next pass
    };
    let outcome = json!({"kind": "succeeded", "reason": "idle_timeout"});
    if store::end(&app.pool, &s.id, "ended", &outcome, &app.clock.now()).await?
        && let Some(held) = held
    {
        ending::acknowledge(app, s, held).await?;
    }
    Ok(true)
}
