//! What a project's session is told at start (2026-12-01): which project it is, that its repos sit
//! side by side in the current folder, and how to reach the project's knowledge. Without it a session
//! went looking for a local memory file and said it found no project details, though the Brain had
//! them. Read at every start, beside what the modules add (the Brain's room memory), and in front of
//! it. Names are the owner's own text: defanged like the Brain's instructions.

use super::*;
use ainkrad_proto::runner::Workspace;

/// The orientation of `s`; a session of no project gets only [`GENERAL`], when its runner has the
/// Ainkrad tools. `memory_loaded`: a module (the Brain) gave start text, so the session is told
/// when none came.
/// A person's session (not a module's own) also gets [`PLAN`] and [`NEXT`], last.
pub(super) async fn for_session(app: &App, s: &Session, memory_loaded: bool) -> Option<String> {
    let head = about(app, s, memory_loaded).await;
    if s.owner_module.is_some() {
        return head;
    }
    let tools = match s.policy["mode"].as_str() {
        Some("full_access") => format!("\n\n{FULL_ACCESS}"),
        _ => String::new(),
    };
    Some(match head {
        Some(h) => format!("{h}\n\n{PLAN}\n\n{NEXT}{tools}"),
        None => format!("{PLAN}\n\n{NEXT}{tools}"),
    })
}

/// What a Full access session may do for itself (2026-12-03: a session whose build tool was missing
/// told the person to ask an admin to install Rust). Its sandbox has the public internet and a
/// home kept between sessions; it never has root, and the Core's own files are not in it.
pub(super) const FULL_ACCESS: &str = "You run in Full access: you have the public internet and \
    a home folder of your own that is kept between sessions ($HOME). When a tool you need is \
    missing (a Rust toolchain, Node, Python packages, Go), install it yourself into $HOME without \
    sudo, for example with rustup, npm or pip --user, and carry on. A build may run on another \
    machine when this one is busy; if it says it could not start there, it runs here. Never ask \
    the person to install tools or fix a machine for you; you have no root, so only report a \
    problem you cannot solve inside $HOME. When GH_TOKEN is set, it is the person's own GitHub \
    sign-in: git push to github.com and the gh CLI (install it into $HOME if it is missing) work \
    as them, so you may push your branch and open pull requests yourself, even where the text \
    above says never to push; never push to a protected or default branch, and never print the \
    token.";

/// How a turn offers the person's likely next messages (2026-12-02: a fixed "Explain the Change"
/// chip "looks dummy"; Ahmed wants them to follow the answer, as Claude Code's do). An HTML comment,
/// so any Markdown view hides it; the app reads it and shows the chips.
pub(super) const NEXT: &str = "At the very end of every answer, add one line that offers the \
    person's likely next messages, written as they would type them (each under 8 words, 1 to 3 of \
    them, separated by ` | `), in exactly this form: `<!-- next: Run the tests | Open a PR -->`. \
    Make them specific to what you just did or asked; leave the line out when nothing useful \
    follows. Never mention this line.";

/// How a plan reaches the person (2026-12-02: a plan as prose ending "Reply go" is what a terminal
/// does; Ahmed wants a card of steps he can change and start). The app draws the block as that
/// card and ticks its steps off the step lines (2026-12-03: Claude Code no longer has TodoWrite, so a
/// plan tracked by a tool name never moved; an HTML comment works in every harness).
pub(super) const PLAN: &str = "The person reads this session in an app, not a terminal. When you \
    propose a plan for them to approve before you change anything, write it as one fenced block \
    tagged plan holding JSON, in exactly this form:\n```plan\n{\"title\": \"Short name\", \
    \"steps\": [{\"title\": \"Under 8 words\", \"detail\": \"One or two plain sentences\", \
    \"files\": [\"repo/path/or/file\"]}]}\n```\nUse 2 to 8 steps, then stop and wait: the app shows \
    the steps with Start, Change and Remove buttons, so do not ask them to reply \"go\". When you \
    build it, start each step with one short sentence on what you are doing, then a line in \
    exactly this form with the step's number: `<!-- step: 1 -->`. The app ticks off the earlier \
    steps and shows that one as running. After the last step write `<!-- step: done -->`. Never \
    mention these lines. When you need the person to choose between options, ask \
    with your question tool (AskUserQuestion) rather than in prose.";

async fn about(app: &App, s: &Session, memory_loaded: bool) -> Option<String> {
    let Some(project) = s.project_id else {
        return offers(app, &s.runner, ainkrad_proto::v2::CAP_TOOLS).then(|| GENERAL.to_owned());
    };
    let name = {
        let mut conn = app.pool.acquire().await.ok()?;
        crate::store::projects::get(&mut conn, project)
            .await
            .ok()?
            .name
    };
    let workspace = s
        .workspace
        .as_ref()
        .and_then(|w| serde_json::from_value::<Workspace>(w.clone()).ok());
    let tools = offers(app, &s.runner, ainkrad_proto::v2::CAP_TOOLS);
    Some(ainkrad_core::untrusted::defang(&text(
        &name,
        workspace.as_ref(),
        tools,
        memory_loaded,
    )))
}

/// What a session of no project is told: it is the person's general session, and the Brain shows it
/// every room (2026-12-02: one said the Brain had nothing, because it then saw no room).
pub(super) const GENERAL: &str = "This session is not in a project. The Ainkrad Brain holds the \
    person's knowledge across all their projects (memory, decisions, people, state), one room per \
    project, and this session may read every room through the Ainkrad tools: `ainkrad_search` finds \
    an operation and `ainkrad_run` calls it, for example `brainAiRooms`, `brainAiSearch` and \
    `brainAiProjectState`. Use them before guessing; there is no local memory file.";

/// The words, from what is known: the project's name, its workspace, whether the runner gives the
/// Ainkrad tools, and whether start memory came.
pub(super) fn text(
    name: &str,
    workspace: Option<&Workspace>,
    tools: bool,
    memory_loaded: bool,
) -> String {
    let mut out = format!("This session works on the project \"{name}\".");
    match workspace {
        Some(w) if !w.also.is_empty() => {
            let repos: Vec<String> = std::iter::once(w)
                .chain(&w.also)
                .map(|r| format!("`{}/`", r.name))
                .collect();
            out += &format!(
                " Its {} repositories are checked out side by side in the current folder, one \
                 folder each: {}. Each starts on its base branch; when you change one, Ainkrad \
                 moves that work onto the branch `{}` at the end of your turn (commit there, never \
                 push). Work across them as one project.",
                repos.len(),
                repos.join(", "),
                w.branch
            );
        }
        Some(w) if w.mirror.is_some() => {
            out += &format!(
                " Its repository is the current folder, on its base branch; when you change it, \
                 Ainkrad moves that work onto the branch `{}` at the end of your turn.",
                w.branch
            );
        }
        Some(w) => {
            out += &format!(
                " Its repository is the current folder, on the branch `{}`.",
                w.branch
            );
        }
        None => out += " It has no repositories yet: the current folder starts empty.",
    }
    if tools {
        out += " Project knowledge (memory, decisions, people, state) is in the Ainkrad Brain, \
                reached through the Ainkrad tools: `ainkrad_search` finds an operation and \
                `ainkrad_run` calls it, for example `brainAiContext`, `brainAiSearch` and \
                `brainAiProjectState`. Use them before guessing; there is no local memory file.";
    } else {
        out += " The Ainkrad tools (the Brain and connections) are not available on this runner.";
    }
    if memory_loaded {
        // It may be only the person's own card: the project's memory comes with it only when the
        // project's room is linked and open (the review found it claimed otherwise, 2026-12-02).
        out += " What the Brain gave at start follows: the person's own notes, and the project's \
                memory when its room is open. If no project memory is in it, ask the Brain with \
                `brainAiProjectState` and read `why_empty` when it returns nothing.";
    } else {
        out += " No project memory was loaded at start.";
    }
    out
}

#[cfg(test)]
mod tests {
    use super::*;

    fn repo(name: &str) -> Workspace {
        Workspace {
            repo: format!("https://github.com/acme/{name}.git"),
            base: "main".into(),
            branch: "ainkrad/abc".into(),
            push: false,
            name: name.into(),
            also: vec![],
            expected_head: None,
            mirror: Some(1),
        }
    }

    /// Several repos are named folder by folder, with the branch; the tools are named when the
    /// runner has them; a missing start memory is said.
    #[test]
    fn the_plan_block_is_the_form_the_app_reads() {
        // AinkradCoreApp `PlanDraft.fenced` reads a ```plan fence of JSON with these keys.
        assert!(PLAN.contains("```plan\n{\"title\": "), "{PLAN}");
        assert!(
            PLAN.contains("\"steps\": [{\"title\": ") && PLAN.contains("\"files\": ["),
            "{PLAN}"
        );
        // AinkradCoreApp `PlanDraft.stepMarks` reads exactly these lines.
        assert!(PLAN.contains("`<!-- step: 1 -->`"), "{PLAN}");
        assert!(PLAN.contains("`<!-- step: done -->`"), "{PLAN}");
        assert!(
            !PLAN.contains("TodoWrite"),
            "no harness tool by name: {PLAN}"
        );
    }

    /// Full access says what the session may do for itself, and what it never has.
    #[test]
    fn full_access_installs_its_own_tools_without_root() {
        for word in [
            "$HOME",
            "install it yourself",
            "without",
            "sudo",
            "no root",
            "GH_TOKEN",
        ] {
            assert!(FULL_ACCESS.contains(word), "{word}: {FULL_ACCESS}");
        }
    }

    #[test]
    fn the_next_line_is_the_form_the_app_reads() {
        // AinkradCoreApp `NextLine.mark` reads exactly this opening.
        assert!(NEXT.contains("`<!-- next: "), "{NEXT}");
        assert!(NEXT.contains(" | ") && NEXT.contains("-->`"), "{NEXT}");
    }

    #[test]
    fn a_project_session_is_told_its_repos_and_how_to_reach_the_brain() {
        let mut w = repo("web");
        w.also = vec![repo("api"), repo("docs")];
        let t = text("Shop", Some(&w), true, true);
        assert!(t.contains("\"Shop\""), "{t}");
        assert!(t.contains("3 repositories"), "{t}");
        assert!(t.contains("`web/`, `api/`, `docs/`"), "{t}");
        assert!(t.contains("`ainkrad/abc`"), "{t}");
        assert!(t.contains("brainAiContext"), "{t}");
        assert!(t.contains("What the Brain gave at start follows"), "{t}");

        let one = text("Shop", Some(&repo("web")), false, false);
        assert!(one.contains("repository is the current folder"), "{one}");
        assert!(one.contains("not available on this runner"), "{one}");
        assert!(!one.contains("brainAiContext"), "{one}");
        assert!(one.contains("No project memory was loaded"), "{one}");

        assert!(text("Shop", None, true, false).contains("no repositories yet"));
    }
}
