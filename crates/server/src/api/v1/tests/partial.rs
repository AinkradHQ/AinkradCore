//! `agent.partial` (live answer text): a read's new partial reaches the event socket of a device
//! that may read the session's transcript, as a live frame that repeats the stored seq; it is never
//! stored, an unchanged one is not sent again, and a device that may not read the session (here: a
//! session holding secrets, not its creator) never gets it.

use ainkrad_proto::v2::{AgentEvents, AgentPartial, AgentState};

use super::events::{connect, next, quick, serve};
use super::*;
use crate::agents::partial;
use crate::store::agents::{self as store, NewSession, SessionSecret};

fn answer(s: &store::Session, rev: u64, text: &str) -> AgentEvents {
    AgentEvents {
        session: s.id.clone(),
        state: AgentState::Running,
        last_seq: 0,
        entries: vec![],
        harness_session: None,
        usage: None,
        outcome: None,
        gateway: vec![],
        plan_limit: None,
        folder: None,
        partial: Some(AgentPartial {
            rev,
            seq: 1,
            thinking: false,
            text: text.to_owned(),
            cut: false,
        }),
    }
}

#[tokio::test]
async fn a_partial_goes_live_to_the_devices_that_may_read_it_and_is_never_stored() {
    let fx = fx().await;
    let vm = super::secrets::runner(&fx, "vm").await;
    let owner = fx.enroll("owner", &["read", "agent"]).await;
    let other = fx.enroll("other", &["read", "agent"]).await;
    let secrets = [SessionSecret {
        name: "token".to_owned(),
        var: "TOKEN".to_owned(),
    }];
    let policy = json!({});
    let new = NewSession {
        runner: &vm.id,
        harness: "claude",
        model: None,
        prompt: None,
        workspace: None,
        policy: &policy,
        secrets: &secrets,
        created_by: &owner.id,
    };
    let sys = ainkrad_core::audit::AuditActor::System;
    let s = store::create(&fx.app.pool, &new, sys, NOW).await.unwrap();
    let app = serve(&fx, quick()).await;
    assert_eq!(partial::after(&fx.app, 7), None, "nobody listens yet");
    let mut ws = connect(&app, &owner, None).await.unwrap();
    let mut bystander = connect(&app, &other, None).await.unwrap();
    assert_eq!(partial::after(&fx.app, 7), Some(7));

    let mut seen = 0;
    let only = partial::after_read(&fx.app, &s, &answer(&s, 1, "Hello "), 0, &mut seen).await;
    assert!(only, "a partial alone stores nothing");
    assert_eq!(seen, 1);
    let got = next(&mut ws).await;
    assert_eq!(got["kind"], "agent.partial");
    assert_eq!(got["live"], true);
    assert_eq!(
        got["payload"],
        json!({"session": s.id, "seq": 1, "rev": 1, "text": "Hello ", "thinking": false, "cut": false})
    );

    // The same rev again is not sent; the next stored event is what both sockets get next.
    assert!(!partial::after_read(&fx.app, &s, &answer(&s, 1, "Hello "), 0, &mut seen).await);
    sqlx::query("INSERT INTO events (kind, payload) VALUES ('agent.message', '{}')")
        .execute(&fx.app.pool)
        .await
        .unwrap();
    let stored = next(&mut ws).await;
    assert_eq!(stored["kind"], "agent.message");
    // The partial repeated the seq the socket stood at: the next stored event is one past it.
    assert_eq!(stored["seq"].as_i64(), got["seq"].as_i64().map(|n| n + 1));
    assert_eq!(
        next(&mut bystander).await["kind"],
        "agent.message",
        "not the creator of a session holding secrets: no partial"
    );
    let stored: i64 =
        sqlx::query_scalar("SELECT count(*) FROM events WHERE kind = 'agent.partial'")
            .fetch_one(&fx.app.pool)
            .await
            .unwrap();
    assert_eq!(stored, 0);
}
