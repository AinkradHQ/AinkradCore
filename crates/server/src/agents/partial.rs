//! The answer a session's harness is writing, to the clients watching (`agent.partial`): live
//! only. It is never stored, never in the transcript route and never replayed; a client that
//! missed one waits for the next, or for the block's whole entry, which replaces it.
//!
//! The supervisor's read asks the runner for partials (`AgentRead::partial_after`) only while a
//! socket listens, so an unwatched Core reads as it did. Each event socket of an `agent` device
//! subscribes, and is sent a partial only of a session it could read the transcript of (its user's;
//! one holding secrets only to its creator or an admin; a module's only to an admin).
//! ponytail: one session-row read per partial published (at most 10 a second a session, and only
//! while a client listens); cache the owner if that shows up.

use std::sync::Arc;

use ainkrad_proto::v2::{AgentEvents, AgentPartial, AgentState};
use serde_json::{Value, json};
use tokio::sync::broadcast;

use crate::api::App;
use crate::store::agents::Session;

/// Partials queued per socket; one that falls further behind skips to the newest.
const QUEUE: usize = 256;

/// One partial, with who may see it.
#[derive(Debug, Clone)]
pub struct Published {
    session: String,
    user: i64,
    created_by: String,
    secrets: bool,
    module: bool,
    partial: AgentPartial,
}

impl Published {
    /// The `agent.partial` payload.
    pub fn payload(&self) -> Value {
        let p = &self.partial;
        json!({"session": self.session, "seq": p.seq, "rev": p.rev, "text": p.text,
               "thinking": p.thinking, "cut": p.cut})
    }
}

/// An event socket's caller, for [`Partials::sees`].
#[derive(Debug, Clone)]
pub struct Viewer {
    pub user: i64,
    pub device: String,
    pub admin: bool,
}

pub struct Partials {
    tx: broadcast::Sender<Arc<Published>>,
}

impl Default for Partials {
    fn default() -> Self {
        Self {
            tx: broadcast::channel(QUEUE).0,
        }
    }
}

impl std::fmt::Debug for Partials {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("Partials").finish_non_exhaustive()
    }
}

impl Partials {
    pub fn subscribe(&self) -> broadcast::Receiver<Arc<Published>> {
        self.tx.subscribe()
    }

    /// Whether any socket listens.
    pub fn listening(&self) -> bool {
        self.tx.receiver_count() > 0
    }

    /// The transcript route's rules (`agents::transcript`) for `p` and `v`.
    pub fn sees(p: &Published, v: &Viewer) -> bool {
        p.user == v.user
            && (!p.secrets || p.created_by == v.device || v.admin)
            && (!p.module || v.admin)
    }
}

/// What the read's `partial_after` is: the rev the Core was last shown, while a socket listens.
pub(crate) fn after(app: &App, seen: u64) -> Option<u64> {
    app.agents.partials.listening().then_some(seen)
}

/// Publishes the read's partial when it is new (`seen` is the last rev shown). `true` when the
/// read brought nothing else the store needs: no entry, no gateway report, the session still live.
pub(crate) async fn after_read(
    app: &App,
    s: &Session,
    ev: &AgentEvents,
    after: u64,
    seen: &mut u64,
) -> bool {
    let Some(p) = ev.partial.as_ref().filter(|p| p.rev != *seen) else {
        return false;
    };
    *seen = p.rev;
    if app.agents.partials.listening() {
        match crate::store::chains::sched_of(&app.pool, &s.id).await {
            Ok(Some(c)) => {
                let _ = app.agents.partials.tx.send(Arc::new(Published {
                    session: s.id.clone(),
                    user: c.user,
                    created_by: s.created_by.clone(),
                    secrets: !s.secrets.is_empty(),
                    module: s.owner_module.is_some(),
                    partial: p.clone(),
                }));
            }
            Ok(None) => {}
            Err(e) => tracing::debug!(session = s.id, error = %e, "a partial's owner was not read"),
        }
    }
    ev.entries.is_empty()
        && ev.gateway.is_empty()
        && ev.last_seq <= after
        && matches!(ev.state, AgentState::Running | AgentState::Waiting)
}
