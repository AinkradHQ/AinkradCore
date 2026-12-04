//! `agent.git`: each repo of a session's folder and where it stands (see the proto's
//! `git_state`). The folder itself when it is a repo, else every repo directly inside it, by name.
//! A link is never followed; git runs sealed (`ainkrad_sys::git::status`), off the async threads.

use std::fs;
use std::path::{Path, PathBuf};

use ainkrad_proto::runner::MAX_REPOS;
use ainkrad_proto::v2::{AgentGit, AgentGitState, ErrorCode, RepoState, StreamError};

use super::{AgentDriver, refuse};

impl AgentDriver {
    pub async fn git_state(&self, req: AgentGit) -> Result<AgentGitState, StreamError> {
        let root = self.folder_of(&req.session)?;
        let branch = {
            let all = self.sessions.lock().unwrap();
            all.get(&req.session)
                .and_then(|s| s.meta.work_branch.clone())
        };
        let repos = tokio::task::spawn_blocking(move || {
            if let Some(b) = &branch {
                adopt_all(&root, b);
            }
            repos_of(&root)
                .into_iter()
                .map(|(dir, work)| read(dir, &work))
                .collect()
        })
        .await
        .map_err(|_| refuse(ErrorCode::Internal, "the repo read stopped"))?;
        Ok(AgentGitState {
            session: req.session,
            repos,
        })
    }
}

/// Moves every repo of `root` that has work onto `branch` (`ainkrad_sys::git::adopt`).
pub(super) fn adopt_all(root: &Path, branch: &str) {
    for (_, work) in repos_of(root) {
        let _ = ainkrad_sys::git::adopt(&work, branch);
    }
}

/// [`adopt_all`] for a session whose turn just ended, off the async threads; nothing for a session
/// that is not a project's.
pub(super) fn adopt_later(meta: &super::Meta) {
    let (Some(folder), Some(branch)) = (meta.folder.clone(), meta.work_branch.clone()) else {
        return;
    };
    tokio::task::spawn_blocking(move || adopt_all(Path::new(&folder), &branch));
}

fn is_dir(p: &Path) -> bool {
    fs::symlink_metadata(p).is_ok_and(|m| m.is_dir())
}

/// The repos of `root`: itself (`""`), or its child folders holding a `.git` folder, by name, at
/// most [`MAX_REPOS`].
fn repos_of(root: &Path) -> Vec<(String, PathBuf)> {
    if is_dir(&root.join(".git")) {
        return vec![(String::new(), root.to_path_buf())];
    }
    let Ok(rd) = fs::read_dir(root) else {
        return Vec::new();
    };
    let mut found: Vec<(String, PathBuf)> = rd
        .filter_map(|e| e.ok())
        .filter_map(|e| Some((e.file_name().into_string().ok()?, e.path())))
        .filter(|(_, p)| is_dir(p) && is_dir(&p.join(".git")))
        .collect();
    found.sort();
    found.truncate(MAX_REPOS);
    found
}

/// The repos of `root` that hold work only this copy has ([`RepoState::unsaved`]), by `dir`.
pub(super) fn unsaved_in(root: &Path) -> Vec<String> {
    repos_of(root)
        .into_iter()
        .map(|(dir, work)| read(dir, &work))
        .filter(RepoState::unsaved)
        .map(|r| r.dir)
        .collect()
}

fn read(dir: String, work: &Path) -> RepoState {
    match ainkrad_sys::git::status(work) {
        Some(s) => RepoState {
            dir,
            branch: s.branch,
            upstream: s.upstream,
            ahead: s.ahead,
            behind: s.behind,
            changed: s.changed,
            untracked: s.untracked,
            unpushed: ainkrad_sys::git::unpushed(work),
            unreadable: false,
        },
        None => RepoState {
            dir,
            unreadable: true,
            ..RepoState::default()
        },
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::process::{Command, Stdio};

    fn git(dir: &Path, args: &[&str]) {
        let ok = Command::new("git")
            .args(["-c", "user.name=t", "-c", "user.email=t@t"])
            .args(["-c", "init.defaultBranch=main"])
            .args(args)
            .current_dir(dir)
            .env("GIT_CONFIG_GLOBAL", "/dev/null")
            .env("GIT_CONFIG_NOSYSTEM", "1")
            .stdout(Stdio::null())
            .stderr(Stdio::null())
            .status()
            .unwrap();
        assert!(ok.success(), "git {args:?}");
    }

    fn repo(at: &Path) {
        fs::create_dir_all(at).unwrap();
        fs::write(at.join("a.txt"), "x\n").unwrap();
        git(at, &["init", "-q"]);
        git(at, &["add", "."]);
        git(at, &["commit", "-qm", "x"]);
    }

    #[test]
    fn a_project_folder_lists_each_repo_inside_it_and_never_a_link() {
        let root = std::env::temp_dir().join(format!("ainkrad-git-state-{}", std::process::id()));
        let _ = fs::remove_dir_all(&root);
        repo(&root.join("web"));
        repo(&root.join("api"));
        fs::create_dir_all(root.join("notes")).unwrap();
        std::os::unix::fs::symlink(root.join("api"), root.join("via")).unwrap();
        fs::write(root.join("web/b.txt"), "new\n").unwrap();
        let found: Vec<RepoState> = repos_of(&root)
            .into_iter()
            .map(|(d, w)| read(d, &w))
            .collect();
        let names: Vec<&str> = found.iter().map(|r| r.dir.as_str()).collect();
        assert_eq!(names, ["api", "web"]);
        assert_eq!((found[1].untracked, found[1].changed), (1, 0));
        assert_eq!(found[1].branch.as_deref(), Some("main"));
        // A folder that is one repo is listed as itself.
        let one = repos_of(&root.join("web"));
        assert_eq!(one.len(), 1);
        assert_eq!(one[0].0, "");
        let _ = fs::remove_dir_all(root);
    }

    /// Unsaved (2026-12-03): a new file, or a commit no remote-tracking ref holds; a repo whose
    /// commits are all on a remote is saved.
    #[test]
    fn work_only_this_copy_has_is_unsaved() {
        let root = std::env::temp_dir().join(format!("ainkrad-unsaved-{}", std::process::id()));
        let _ = fs::remove_dir_all(&root);
        repo(&root.join("up"));
        git(&root, &["clone", "-q", "up", "web"]);
        git(&root, &["clone", "-q", "up", "api"]);
        assert!(
            unsaved_in(&root).iter().all(|d| d == "up"),
            "clones are saved"
        );
        let web = root.join("web");
        fs::write(web.join("b.txt"), "new\n").unwrap();
        assert!(unsaved_in(&root).contains(&"web".to_owned()), "a new file");
        git(&web, &["checkout", "-qb", "ainkrad/s1"]);
        git(&web, &["add", "."]);
        git(&web, &["commit", "-qm", "b"]);
        let r = read("web".into(), &web);
        assert_eq!(
            (r.untracked, r.upstream.as_deref(), r.unpushed),
            (0, None, Some(1))
        );
        assert!(r.unsaved(), "a commit on a branch no remote has");
        git(&web, &["push", "-q", "origin", "ainkrad/s1"]);
        assert!(!read("web".into(), &web).unsaved(), "pushed");
        assert!(!unsaved_in(&root).contains(&"api".to_owned()));
        let _ = fs::remove_dir_all(root);
    }
}
