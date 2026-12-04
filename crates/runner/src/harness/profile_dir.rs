//! Lays a cached Claude profile (`v2::agent::profile`) into a session's own config dir (API 116, 2026-12-03).
//! Only ever called with a dir that is this session's alone, never a shared account home.

use std::fs;
use std::io;
use std::path::Path;

/// What a profile may hold at the top of a config dir, besides `*.md` files.
const FOLDERS: [&str; 3] = ["skills", "agents", "commands"];

/// Replaces the profile's parts of `config` with `tree`'s, and removes any `settings.json` there, so Claude's
/// user scope brings CLAUDE.md, skills, agents and commands but no hook, plugin or setting.
pub fn lay(tree: &Path, config: &Path) -> io::Result<()> {
    for entry in fs::read_dir(config)?.flatten() {
        let (path, name) = (entry.path(), entry.file_name());
        let name = name.to_string_lossy();
        if FOLDERS.contains(&name.as_ref()) && path.is_dir() {
            fs::remove_dir_all(path)?;
        } else if name.ends_with(".md") && path.is_file() {
            fs::remove_file(path)?;
        }
    }
    copy(tree, config)?;
    match fs::remove_file(config.join("settings.json")) {
        Err(e) if e.kind() != io::ErrorKind::NotFound => Err(e),
        _ => Ok(()),
    }
}

/// Files and folders only: a link in the cache (there is none, the untar refuses them) is not followed.
fn copy(from: &Path, to: &Path) -> io::Result<()> {
    fs::create_dir_all(to)?;
    for entry in fs::read_dir(from)?.flatten() {
        let (src, dst) = (entry.path(), to.join(entry.file_name()));
        match entry.file_type()? {
            t if t.is_dir() => copy(&src, &dst)?,
            t if t.is_file() => {
                fs::copy(&src, &dst)?;
            }
            _ => {}
        }
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_cached_profile_replaces_the_old_one_and_no_settings_file_stays() {
        let base = std::env::temp_dir().join(format!("profile-lay-{}", std::process::id()));
        let _ = fs::remove_dir_all(&base);
        let (tree, config) = (base.join("tree"), base.join("config"));
        fs::create_dir_all(tree.join("skills/a")).unwrap();
        fs::write(tree.join("CLAUDE.md"), "new").unwrap();
        fs::write(tree.join("skills/a/SKILL.md"), "skill").unwrap();
        fs::create_dir_all(config.join("skills/old")).unwrap();
        fs::write(config.join("CLAUDE.md"), "old").unwrap();
        fs::write(config.join("settings.json"), "{\"hooks\":{}}").unwrap();
        fs::write(config.join(".credentials.json"), "keep").unwrap();
        lay(&tree, &config).unwrap();
        assert_eq!(fs::read_to_string(config.join("CLAUDE.md")).unwrap(), "new");
        assert!(config.join("skills/a/SKILL.md").is_file());
        assert!(!config.join("skills/old").exists());
        assert!(!config.join("settings.json").exists());
        assert!(config.join(".credentials.json").is_file());
        let _ = fs::remove_dir_all(&base);
    }
}
