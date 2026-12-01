//! Where a session's repo stands (`status`, for `agent.git`) and the lazy move onto the session's
//! branch at its first change (`adopt`). Both run the sealed git of the parent module.

use std::path::Path;

use super::{repo_clean, sealed};

/// Where the repo at `work` stands, from `git status`: `None` when it is not a real, safe repo
/// ([`enclosing_repo`]'s checks) or git fails. Unlike `cat-file`, `status` reads the work tree and
/// could run a clean filter the repo's own config names, so a config that mentions `filter` is
/// refused too; submodules are not entered.
pub fn status(work: &Path) -> Option<Status> {
    let git = work.join(".git");
    if !std::fs::symlink_metadata(&git).is_ok_and(|m| m.is_dir()) || !repo_clean(&git) {
        return None;
    }
    let config = std::fs::read(git.join("config")).unwrap_or_default();
    if String::from_utf8_lossy(&config)
        .to_ascii_lowercase()
        .contains("filter")
    {
        return None;
    }
    let out = sealed(work)
        .args(["-c", "core.untrackedCache=false", "--no-optional-locks"])
        .args([
            "status",
            "--porcelain=v2",
            "--branch",
            "-z",
            "--no-renames",
            "--ignore-submodules=all",
            "--untracked-files=normal",
        ])
        .output()
        .ok()?;
    out.status
        .success()
        .then(|| parse_status(&String::from_utf8_lossy(&out.stdout)))
}

/// Moves the repo at `work` onto the session's `branch` once it has work (2026-12-01, lazy worktrees):
/// a project session's repos start on their base branch, and the first change (a file changed or new,
/// or a commit) names the session's branch here. Only refs are written, with plumbing (`update-ref`,
/// `symbolic-ref`): no file of the work tree is touched and no hook or filter runs. Commits made on the
/// base branch move with it, and the base goes back to its remote copy. `Some(true)` when it moved,
/// `Some(false)` when there was nothing to do, `None` when the repo is not safe to touch.
pub fn adopt(work: &Path, branch: &str) -> Option<bool> {
    let s = status(work)?;
    let base = s.branch.clone()?;
    if base == branch || !ainkrad_proto::runner::branch_name_ok(branch) {
        return Some(false);
    }
    let ahead = s.ahead.unwrap_or(0) > 0;
    if s.changed + s.untracked == 0 && !ahead {
        return Some(false);
    }
    let run = |args: &[&str]| {
        sealed(work)
            .args(args)
            .status()
            .ok()
            .is_some_and(|x| x.success())
    };
    let target = format!("refs/heads/{branch}");
    // Create only when missing (an empty old value), then point HEAD at it.
    if !run(&["update-ref", &target, "HEAD", ""]) && !run(&["rev-parse", "--verify", "-q", &target])
    {
        return None;
    }
    if !run(&["symbolic-ref", "HEAD", &target]) {
        return None;
    }
    if ahead && let Some(up) = s.upstream.as_deref() {
        run(&[
            "update-ref",
            &format!("refs/heads/{base}"),
            &format!("refs/remotes/{up}"),
        ]);
    }
    Some(true)
}

/// One repo's place, as [`status`] reads it.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct Status {
    pub branch: Option<String>,
    pub upstream: Option<String>,
    pub ahead: Option<u32>,
    pub behind: Option<u32>,
    pub changed: u32,
    pub untracked: u32,
}

/// `git status --porcelain=v2 --branch -z` read into a [`Status`].
fn parse_status(text: &str) -> Status {
    let mut s = Status::default();
    for rec in text.split('\0') {
        if let Some(h) = rec.strip_prefix("# branch.head ") {
            s.branch = (h != "(detached)").then(|| h.to_owned());
        } else if let Some(u) = rec.strip_prefix("# branch.upstream ") {
            s.upstream = Some(u.to_owned());
        } else if let Some(ab) = rec.strip_prefix("# branch.ab ") {
            let mut n = ab
                .split(' ')
                .map(|x| x.trim_start_matches(['+', '-']).parse().ok());
            (s.ahead, s.behind) = (n.next().flatten(), n.next().flatten());
        } else if rec.starts_with("1 ") || rec.starts_with("2 ") || rec.starts_with("u ") {
            s.changed += 1;
        } else if rec.starts_with("? ") {
            s.untracked += 1;
        }
    }
    s
}

#[cfg(test)]
mod tests {
    use super::super::tests::{repo, temp};
    use super::*;

    #[test]
    fn status_counts_changes_and_reads_the_branch() {
        let text = "# branch.oid abc\0# branch.head main\0# branch.upstream origin/main\0\
                    # branch.ab +2 -1\x001 .M N... 100644 100644 100644 a b x.rs\0\
                    1 A. N... 0 100644 100644 0 b y.rs\0u UU N... 1 2 3 4 a b c z.rs\0\
                    ? new.txt\0? other.txt\0";
        assert_eq!(
            parse_status(text),
            Status {
                branch: Some("main".into()),
                upstream: Some("origin/main".into()),
                ahead: Some(2),
                behind: Some(1),
                changed: 3,
                untracked: 2,
            }
        );
        let detached = parse_status("# branch.head (detached)\0");
        assert_eq!(detached.branch, None);
        assert_eq!(detached.ahead, None);
    }

    #[test]
    fn a_repo_moves_onto_the_session_branch_at_its_first_change() {
        let root = temp("adopt");
        repo(&root);
        // Nothing changed: it stays on its base.
        assert_eq!(adopt(&root, "ainkrad/fix-x7k2"), Some(false));
        std::fs::write(root.join("src/a.txt"), "changed\n").unwrap();
        assert_eq!(adopt(&root, "ainkrad/fix-x7k2"), Some(true));
        let s = status(&root).unwrap();
        assert_eq!(s.branch.as_deref(), Some("ainkrad/fix-x7k2"));
        assert_eq!(s.changed, 1, "the work tree is untouched");
        // Already there: nothing to do; a bad name is never written.
        assert_eq!(adopt(&root, "ainkrad/fix-x7k2"), Some(false));
        assert_eq!(adopt(&root, "../x"), Some(false));
        let _ = std::fs::remove_dir_all(root);
    }

    #[test]
    fn status_reads_a_real_repo_and_refuses_a_filter() {
        let root = temp("status");
        repo(&root);
        std::fs::write(root.join("src/a.txt"), "changed\n").unwrap();
        std::fs::write(root.join("b.txt"), "new\n").unwrap();
        let s = status(&root).unwrap();
        assert_eq!(s.branch.as_deref(), Some("main"));
        assert_eq!((s.changed, s.untracked, s.upstream), (1, 1, None));
        let cfg = root.join(".git/config");
        let marker = root.join("ran");
        let clean = std::fs::read_to_string(&cfg).unwrap();
        std::fs::write(
            &cfg,
            format!(
                "{clean}[filter \"x\"]\n\tclean = touch {}\n",
                marker.display()
            ),
        )
        .unwrap();
        std::fs::write(root.join(".gitattributes"), "* filter=x\n").unwrap();
        assert_eq!(status(&root), None);
        assert!(!marker.exists());
        let _ = std::fs::remove_dir_all(root);
    }

    use super::*;

    fn temp(tag: &str) -> PathBuf {
        let d = std::env::temp_dir().join(format!("ainkrad-sys-git-{tag}-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&d);
        std::fs::create_dir_all(&d).unwrap();
        d
    }

    fn git(dir: &Path, args: &[&str]) {
        let ok = Command::new("git")
            .args([
                "-c",
                "user.name=t",
                "-c",
                "user.email=t@t",
                "-c",
                "init.defaultBranch=main",
            ])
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
        std::fs::create_dir_all(at.join("src")).unwrap();
        std::fs::write(at.join("src/a.txt"), "head text\n").unwrap();
        git(at, &["init", "-q"]);
        git(at, &["add", "."]);
        git(at, &["commit", "-qm", "x"]);
    }
}
