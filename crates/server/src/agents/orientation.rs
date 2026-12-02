//! What a project's session is told at start (2026-12-01): which project it is, that its repos sit
//! side by side in the current folder, and how to reach the project's knowledge. Without it a session
//! went looking for a local memory file and said it found no project details, though the Brain had
//! them. Read at every start, beside what the modules add (the Brain's room memory), and in front of
//! it. Names are the owner's own text: defanged like the Brain's instructions.

use super::*;
use ainkrad_proto::runner::Workspace;

/// The orientation of `s`, or `None` for a session of no project. `memory_loaded`: a module (the
/// Brain) gave start text, so the session is told when none came.
pub(super) async fn for_session(app: &App, s: &Session, memory_loaded: bool) -> Option<String> {
    let project = s.project_id?;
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
