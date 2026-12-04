//! A session's repos and where each stands (`agent.git`, 2026-12-01): the branch, how far it is
//! from its upstream, and how many files are changed or new, for every git repo of the session's
//! folder: the folder itself when it is one repo, else each repo directly inside it (a project
//! session's repos side by side). Read only, like `agent.files`; the runner reads each repo with
//! its sealed git (`ainkrad_sys::git`), and a repo it cannot read safely is listed `unreadable`.

use serde::{Deserialize, Serialize};

pub const OP_AGENT_GIT: &str = "agent.git";

/// Core to runner: the repos of session `session`'s folder.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, schemars::JsonSchema)]
pub struct AgentGit {
    pub session: String,
}

/// One repo of a session's folder.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize, schemars::JsonSchema)]
pub struct RepoState {
    /// Relative to the folder; empty when the folder itself is the repo.
    pub dir: String,
    /// The checked-out branch; absent on a detached `HEAD`.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub branch: Option<String>,
    /// The branch's upstream (`origin/main`); absent when it has none.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub upstream: Option<String>,
    /// Commits on the branch and not on its upstream, and the other way; with an upstream only.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub ahead: Option<u32>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub behind: Option<u32>,
    /// Tracked files changed (staged or not) or in conflict.
    pub changed: u32,
    /// Files git does not track and does not ignore.
    pub untracked: u32,
    /// Commits in no remote-tracking ref: work only this copy holds (2026-12-03). Absent from an
    /// older runner.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub unpushed: Option<u32>,
    /// The repo could not be read safely (a link, a borrowed store, a filter in its config…):
    /// every other field is empty.
    #[serde(default)]
    pub unreadable: bool,
}

impl RepoState {
    /// Holds work that would be lost with this copy: a changed or new file, a commit no remote has,
    /// or a repo that could not be read (assumed to).
    pub fn unsaved(&self) -> bool {
        self.unreadable
            || self.changed > 0
            || self.untracked > 0
            || self.unpushed.unwrap_or(0) > 0
            || self.ahead.unwrap_or(0) > 0
    }
}

/// Runner to Core: the repos of the folder, by `dir`, at most `MAX_REPOS`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, schemars::JsonSchema)]
pub struct AgentGitState {
    pub session: String,
    pub repos: Vec<RepoState>,
}
