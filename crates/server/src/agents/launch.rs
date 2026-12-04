//! Idempotent start attempts retain leases until acknowledgement or their actual expiry.
use super::*;

/// Leases each of the session's secrets to its runner for one start, and builds the gateway grant
/// of an API-key account (which is never leased as an env secret, KAN-435).
async fn leases(app: &App, s: &Session) -> Result<Leased, Refusal> {
    let mut expires = i64::MAX;
    let mut out = Vec::with_capacity(s.secrets.len());
    for secret in s
        .secrets
        .iter()
        .filter(|x| !gateway_bound(x) && !bound::is_bound(x))
    {
        // A subscription's token is leased as env after its account is read live (L5).
        let (lease, until) = if subscription::is_subscription(secret) {
            subscription::lease(app, s, secret).await?
        } else {
            crate::store::secrets::lease(
                &app.pool,
                &secret.name,
                &s.runner,
                None,
                &s.created_by,
                AuditActor::System,
                &app.clock.now(),
                app.clock.unix(),
            )
            .await?
        };
        expires = expires.min(until);
        out.push(SecretGrant {
            lease,
            var: secret.var.clone(),
        });
    }
    let gateway = match gateway::grant(app, s).await? {
        Some(issued) => {
            expires = expires.min(issued.until);
            Some(issued.grant)
        }
        None => None,
    };
    let (home, home_lease) = match bound::home(app, s).await? {
        bound::Home::None => (None, None),
        bound::Home::Bound(h) => (Some(h), None),
        bound::Home::Lent(lease, until) => {
            expires = expires.min(until);
            (None, Some(lease))
        }
    };
    Ok(Leased {
        until: expires,
        secrets: out,
        gateway,
        home,
        home_lease,
    })
}

/// What the owning module mints for this start (the run token): held in memory for the
/// runner to redeem once, sent as a lease like any other, never stored. Minted afresh for
/// every attempt and never cached: the runner may have spent the last attempt's single-use
/// lease before the answer was lost, and resending it would fail the session.
async fn minted(app: &App, s: &Session) -> Result<Vec<SecretGrant>, Refusal> {
    let invalid = |why: String| Refusal::Runner(StreamError::new(ErrorCode::InvalidArgs, why));
    let mut minted = Vec::new();
    if let Some(module) = s
        .owner_module
        .as_deref()
        .and_then(|id| app.modules.iter().find(|m| m.id() == id))
    {
        minted = module.credentials(app, s).await.map_err(invalid)?;
    } else if let Some(token) = github_token(app, s).await {
        minted.push(crate::module::Credential {
            var: GITHUB_TOKEN_VAR.to_owned(),
            value: token,
        });
    }
    if !minted.is_empty() {
        crate::store::secrets::require_enabled(&app.pool).await?;
    }
    let now = app.clock.unix();
    let mut out = Vec::new();
    for c in minted {
        if !ainkrad_proto::v2::valid_secret_var(&c.var) {
            return Err(invalid(
                "a module credential names an illegal variable".into(),
            ));
        }
        let lease = crate::auth::crypto::random_id("l_");
        let until = now + EPHEMERAL_SECS;
        let held = Ephemeral {
            runner: s.runner.clone(),
            var: c.var.to_lowercase(),
            value: c.value,
            expires: until,
        };
        if !app.agents.stash(&lease, held, now) {
            return Err(busy("too many credentials await redemption"));
        }
        out.push(SecretGrant { lease, var: c.var });
    }
    Ok(out)
}

/// The variable a Full access session's GitHub token arrives in: `gh` reads it, and the runner's
/// git credential helper prints it for github.com.
pub const GITHUB_TOKEN_VAR: &str = "GH_TOKEN";

/// The token of the person's "Sign in with GitHub" connection, for a Full access session of theirs
/// (2026-12-03: sessions push and open PRs as the person, as their own CLI does). An OAuth app's
/// token does not expire; a fresh one is read at every start and resume. `None` without such a
/// connection, with the broker off, or for any other mode: the session then works without GitHub.
async fn github_token(app: &App, s: &Session) -> Option<zeroize::Zeroizing<String>> {
    if s.policy["mode"].as_str() != Some("full_access") {
        return None;
    }
    let user: i64 = sqlx::query_scalar("SELECT user_id FROM core_agent_sessions WHERE id = ?")
        .bind(&s.id)
        .fetch_optional(&app.pool)
        .await
        .ok()??;
    github_token_of(&app.pool, app.secrets.as_ref()?, user).await
}

/// `user`'s first enabled "Sign in with GitHub" connection's token: never an App install (it acts
/// as the bot) nor a pasted token.
pub(crate) async fn github_token_of(
    pool: &sqlx::SqlitePool,
    sealer: &crate::ops::secretbox::SecretBox,
    user: i64,
) -> Option<zeroize::Zeroizing<String>> {
    let id: i64 = sqlx::query_scalar(
        "SELECT id FROM core_connections WHERE user_id = ? AND kind = 'github' \
         AND auth_method = 'oauth' AND disabled = 0 ORDER BY id LIMIT 1",
    )
    .bind(user)
    .fetch_optional(pool)
    .await
    .ok()??;
    let (m, _) = crate::store::connections::secret::open(pool, sealer, user, id)
        .await
        .ok()?;
    Some(zeroize::Zeroizing::new(m.access().to_owned()))
}

/// The `agent.start` of `s`, continuing the harness's own session when `resume`. A workspace or
/// policy that does not parse is refused, never replaced by a default (a weaker policy).
fn start_command(
    s: &Session,
    secrets: Vec<SecretGrant>,
    gateway: Option<Box<ainkrad_proto::v2::GatewayGrant>>,
    instructions: Option<String>,
    (home, home_lease): (Option<String>, Option<String>),
    resume: bool,
) -> Result<Command, Refusal> {
    let bad = || {
        Refusal::Runner(StreamError::new(
            ErrorCode::InvalidArgs,
            "the session's workspace or policy does not have its shape",
        ))
    };
    let workspace = match &s.workspace {
        Some(w) => Some(serde_json::from_value(w.clone()).map_err(|_| bad())?),
        None => None,
    };
    let policy: ainkrad_proto::runner::Policy =
        serde_json::from_value(s.policy.clone()).map_err(|_| bad())?;
    if policy.problem().is_some() {
        return Err(bad());
    }
    Ok(Command::AgentStart(AgentStart {
        session: s.id.clone(),
        harness: s.harness.clone(),
        model: s.model.clone(),
        // A live session restarted by a resume starts no turn: its next message is delivered by
        // the supervisor (`live::before_read`), and its first prompt is never sent twice.
        prompt: s.prompt.clone().filter(|_| !(resume && s.conversation)),
        workspace,
        policy,
        resume: resume.then(|| s.harness_session.clone()).flatten(),
        secrets,
        gateway,
        epoch: if resume {
            u32::try_from(s.resumes + 1).unwrap_or(u32::MAX)
        } else {
            0
        },
        live: s.conversation,
        instructions,
        folder: None,
        home,
        home_lease,
        profile: None,
    }))
}

/// Leases the Core's copies of the repos `s`'s workspace names to its runner (P3-02, see
/// `crate::mirrors`). A workspace naming copies without a project to lease them for is refused:
/// only a project's session may read them, whatever the workspace says.
pub(crate) async fn project_mirrors(app: &App, s: &Session) -> Result<(), String> {
    let Some(w) = s
        .workspace
        .as_ref()
        .and_then(|w| serde_json::from_value::<ainkrad_proto::runner::Workspace>(w.clone()).ok())
    else {
        return Ok(());
    };
    let repos: Vec<i64> = std::iter::once(&w)
        .chain(&w.also)
        .filter_map(|w| w.mirror)
        .collect();
    if repos.is_empty() {
        return Ok(());
    }
    let project = s
        .project_id
        .ok_or("the workspace names repo copies but the session has no project")?;
    crate::mirrors::for_session(app, &s.runner, project, &repos).await
}

/// Whether `s` may go to its runner now.
pub enum Placement {
    Ok,
    /// The hub does not know the runner or it is not connected.
    Away,
    Refused(String),
}

/// The runner as the hub sees it this moment, against what the session's policy needs.
pub fn placement(app: &App, s: &Session) -> Placement {
    let live = app.hub.runners();
    match live.get(&s.runner) {
        None => Placement::Away,
        Some(r) if !r.online => Placement::Away,
        Some(r) => {
            placement_refusal(r, &s.secrets, &s.policy).map_or(Placement::Ok, Placement::Refused)
        }
    }
}

/// Starts (or resumes) `s` on its runner with fresh leases; its state moves to `running`.
/// A refusal that retrying cannot fix ends the session as failed.
pub(super) async fn launch(app: &App, s: &Session, resume: bool) -> Result<(), Refusal> {
    // A chain session with no account is never started: the runner would use its own login. The
    // supervisor picks first (`allocate::ready`); this is the refusal behind it.
    if crate::store::alloc::unassigned(&app.pool, &s.id, &s.secrets).await? {
        let why = "the session is waiting for an account";
        return Err(Refusal::Runner(StreamError::new(ErrorCode::Offline, why)));
    }
    // No lease for a runner that cannot redeem it now: they would only pile up to the cap.
    if !app.hub.online(&s.runner) {
        let why = "the runner is not connected";
        return Err(Refusal::Runner(StreamError::new(ErrorCode::Offline, why)));
    }
    if let Err(e) = start_command(s, Vec::new(), None, None, (None, None), resume) {
        fail(app, s, &describe(&e)).await;
        return Err(e);
    }
    // An account secret sits only in its harness's own authentication variable, and nothing in
    // the session can redirect traffic (checked at create, again here for a stored row).
    if let Some(why) = gateway::secrets_problem(&s.harness, &s.secrets) {
        let e = Refusal::Runner(StreamError::new(ErrorCode::InvalidArgs, why));
        fail(app, s, &describe(&e)).await;
        return Err(e);
    }
    // A revoked or de-scoped creator gets no fresh secrets, on a restart or a resume either
    // (B-M1): the session ends.
    if !s.secrets.is_empty() {
        let admin = crate::store::gov::get_device(&app.pool, &s.created_by)
            .await?
            .is_some_and(|d| d.usable() && d.scopes.iter().any(|x| x == "admin"));
        if !admin {
            let e = Refusal::Runner(StreamError::new(
                ErrorCode::InvalidArgs,
                "the session's creator is no longer an active admin device",
            ));
            fail(app, s, &describe(&e)).await;
            return Err(e);
        }
    }
    // A stored module session naming an API-key account (created before the refusal) is refused too.
    if s.owner_module.is_some()
        && let Some(why) = gateway::module_refusal(&s.secrets)
    {
        let e = Refusal::Runner(StreamError::new(ErrorCode::InvalidArgs, why));
        fail(app, s, &describe(&e)).await;
        return Err(e);
    }
    // A session holding a provider-account secret is placed before any lease is minted, so a
    // runner that may not take it (macOS, no proven filter) never sees one.
    if holds_account(&s.secrets)
        && let Placement::Refused(why) = placement(app, s)
    {
        let e = Refusal::Runner(StreamError::new(ErrorCode::InvalidArgs, why));
        fail(app, s, &describe(&e)).await;
        return Err(e);
    }
    let cached = { app.agents.leases.lock().unwrap().get(&s.id).cloned() };
    let leased = match cached {
        Some(l) if l.until > app.clock.unix() => l,
        _ => match leases(app, s).await {
            Ok(l) => {
                app.agents
                    .leases
                    .lock()
                    .unwrap()
                    .insert(s.id.clone(), l.clone());
                l
            }
            Err(e) => {
                // The account the pick chose was refused after a race (disabled, cooled, out of
                // budget): another is picked, at most twice. Only before the session has ever run (a
                // resume keeps its account for good: one session, one account), and not a failover hop.
                if !resume
                    && matches!(&e, Refusal::Runner(r) if r.code == ErrorCode::InvalidArgs)
                    && allocate::repick(app, s).await?
                {
                    return Ok(());
                }
                fail(app, s, &format!("leasing its secrets: {}", describe(&e))).await;
                return Err(e);
            }
        },
    };
    let mut secrets = leased.secrets.clone();
    match minted(app, s).await {
        Ok(grants) => secrets.extend(grants),
        Err(e) => {
            fail(
                app,
                s,
                &format!("minting its credentials: {}", describe(&e)),
            )
            .await;
            return Err(e);
        }
    }
    // A restart or resume is placed again, as late as possible: the runner may have lost the tier
    // since, or an old runner may have reconnected under the same id while the leases were made.
    // A runner the hub does not know, or that is not connected, is a refusal, never a pass.
    match placement(app, s) {
        Placement::Ok => {}
        Placement::Away => {
            let why = "the runner is not connected";
            return Err(Refusal::Runner(StreamError::new(ErrorCode::Offline, why)));
        }
        Placement::Refused(why) => {
            let e = Refusal::Runner(StreamError::new(ErrorCode::InvalidArgs, why));
            fail(app, s, &describe(&e)).await;
            return Err(e);
        }
    }
    // The repo copies a project session clones are leased to this runner now, at every start, and
    // before the account is committed to: a fetch that fails must not fail a session holding one.
    if let Some(project) = s.project_id {
        for module in app.modules.iter() {
            if let Err(why) = module.project_launch(app, &s.id, project).await {
                fail(app, s, &why).await;
                return Err(Refusal::Runner(StreamError::new(
                    ErrorCode::InvalidArgs,
                    why,
                )));
            }
        }
    }
    if let Err(why) = project_mirrors(app, s).await {
        fail(app, s, &why).await;
        return Err(Refusal::Runner(StreamError::new(
            ErrorCode::InvalidArgs,
            why,
        )));
    }
    // What a module says the session starts with, read at every start (P3-03), behind what a
    // project's session is told about its project, repos and the Brain (2026-12-01).
    let mut instructions = None;
    for module in app.modules.iter() {
        if let Some(text) = module.session_instructions(app, &s.id).await {
            instructions = Some(text);
            break;
        }
    }
    if let Some(head) = super::orientation::for_session(app, s, instructions.is_some()).await {
        instructions = Some(match instructions {
            Some(rest) => format!("{head}\n\n{rest}"),
            None => head,
        });
    }
    // From here the harness may start on this account whatever the answer: it is final.
    // A session cancelled meanwhile is not started.
    if !resume && !crate::store::alloc::mark_or_release(&app.pool, &s.id).await? {
        app.agents.leases.lock().unwrap().remove(&s.id);
        crate::mirrors::release_session(app, s).await;
        return Ok(());
    }
    let wait = app.agents.config.answer;
    let proof = app.agents.elevated.lock().unwrap().get(&s.id).copied();
    let mut start = start_command(
        s,
        secrets.clone(),
        leased.gateway.clone(),
        instructions,
        (leased.home.clone(), leased.home_lease.clone()),
        resume,
    )?;
    // E15-2: a session on the built-in runner works in the canonical workspace.
    if let Command::AgentStart(a) = &mut start {
        a.folder = crate::workspace::adopt::core_folder(&app.pool, &s.id, &s.runner).await?;
        // A person's own Claude session gets their profile (API 116): the hash only, the runner downloads it.
        if s.owner_module.is_none() && s.harness == "claude" {
            a.profile = crate::store::claude_profiles::for_session(&app.pool, &s.id).await?;
        }
    }
    match ask(app, &s.runner, start, wait, proof).await {
        Ok(ev) => {
            app.agents.leases.lock().unwrap().remove(&s.id);
            let why = if resume { "resumed" } else { "started" };
            store::set_state(&app.pool, &s.id, "running", why, resume, &app.clock.now()).await?;
            store::apply(&app.pool, &s.id, &ev, &app.clock.now()).await?;
            Ok(())
        }
        Err(e) if matches!(e.code, ErrorCode::Busy | ErrorCode::InvalidArgs) => {
            let code = (e.code == ErrorCode::Busy).then_some(RUNNER_BUSY);
            fail_coded(app, s, &e.message, code).await;
            Err(e.into())
        }
        Err(e) => Err(e.into()),
    }
}
