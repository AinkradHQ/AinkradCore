//! A person's Claude Code profile on the runner (API 116, 2026-12-03). `AgentStart::profile` names the
//! profile by its SHA-256; the runner downloads the bundle (`GET /api/v1/runner/claude-profiles/{sha}`),
//! checks the hash, unpacks it with the safe in-process untar (no links) and keeps the tree at
//! `<state>/claude-profiles/<sha>/`, the three newest at most. `harness::profile_dir::lay` then copies it
//! into the session's own config dir. A profile that cannot be had never fails the session.

use std::future::Future;
use std::path::{Path, PathBuf};
use std::pin::Pin;
use std::sync::{Arc, Mutex};

use base64::Engine as _;
use ring::digest;

use crate::v2::client::{Client, Signer};
use crate::v2::key::{Enrolment, Key};

/// Profile trees kept beside the one in use.
const KEEP: usize = 3;

/// Downloads a profile's `.tar.gz` by its hash: the bytes, or why not.
pub type Fetch = Arc<
    dyn Fn(String) -> Pin<Box<dyn Future<Output = Result<Vec<u8>, String>> + Send>> + Send + Sync,
>;

fn hex(bytes: &[u8]) -> String {
    bytes.iter().map(|b| format!("{b:02x}")).collect()
}

/// The tree for `sha` under `root`, downloading and unpacking it if it is not cached. The hash is a name
/// only once it is 64 lowercase hex characters, so it can never be a path.
pub async fn ensure(root: &Path, sha: &str, fetch: &Fetch) -> Result<PathBuf, String> {
    if sha.len() != 64 || !sha.bytes().all(|b| matches!(b, b'0'..=b'9' | b'a'..=b'f')) {
        return Err("the profile's hash is not a SHA-256".to_owned());
    }
    let tree = root.join(sha);
    if tree.is_dir() {
        // Touched, so the pruning below keeps what sessions still use.
        let _ =
            std::fs::File::open(&tree).and_then(|f| f.set_modified(std::time::SystemTime::now()));
        return Ok(tree);
    }
    let bytes = fetch(sha.to_owned()).await?;
    if hex(digest::digest(&digest::SHA256, &bytes).as_ref()) != sha {
        return Err("the downloaded profile does not match its hash".to_owned());
    }
    std::fs::create_dir_all(root).map_err(|e| format!("{}: {e}", root.display()))?;
    let tmp = root.join(format!(".tmp-{sha}-{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&tmp);
    let file = tmp.with_extension("tar.gz");
    let unpacked = async {
        std::fs::create_dir_all(&tmp).map_err(|e| e.to_string())?;
        std::fs::write(&file, &bytes).map_err(|e| e.to_string())?;
        crate::v2::untar::unpack(&file, &tmp, 0, false).await
    }
    .await;
    let _ = std::fs::remove_file(&file);
    let placed = unpacked.and_then(|()| match std::fs::rename(&tmp, &tree) {
        Ok(()) => Ok(()),
        // A start of another session of the same user got there first.
        Err(_) if tree.is_dir() => Ok(()),
        Err(e) => Err(e.to_string()),
    });
    if let Err(why) = placed {
        let _ = std::fs::remove_dir_all(&tmp);
        return Err(format!("the profile could not be unpacked: {why}"));
    }
    prune(root, sha);
    Ok(tree)
}

/// Removes all but the [`KEEP`] newest trees, never `keep` itself.
fn prune(root: &Path, keep: &str) {
    let Ok(read) = std::fs::read_dir(root) else {
        return;
    };
    let mut trees: Vec<_> = read
        .flatten()
        .filter(|e| e.path().is_dir() && !e.file_name().to_string_lossy().starts_with('.'))
        .filter_map(|e| Some((e.metadata().ok()?.modified().ok()?, e.path())))
        .collect();
    trees.sort_by_key(|a| std::cmp::Reverse(a.0));
    for (_, path) in trees.into_iter().skip(KEEP) {
        if path.file_name().is_some_and(|n| n != keep) {
            let _ = std::fs::remove_dir_all(path);
        }
    }
}

/// Downloads with this runner's own signed requests.
pub fn http_fetch(client: Arc<Client>, key: Arc<Key>, enrolment: Arc<Mutex<Enrolment>>) -> Fetch {
    Arc::new(move |sha: String| {
        let (client, key, enrolment) = (
            Arc::clone(&client),
            Arc::clone(&key),
            Arc::clone(&enrolment),
        );
        Box::pin(async move {
            let (device, core_fp) = {
                let e = enrolment.lock().unwrap();
                (e.device_id.clone(), e.core_fp.clone())
            };
            let signer = Signer {
                key: &key,
                device: &device,
                core_fp: &core_fp,
            };
            let why = |e: crate::v2::client::LinkError| format!("fetching the profile: {e}");
            let session = client.session(signer).await.map_err(why)?;
            let path = format!("/api/v1/runner/claude-profiles/{sha}");
            let (_, v) = client
                .call("GET", &path, None, Some((signer, Some(&session))))
                .await
                .map_err(why)?;
            let data = v["data"].as_str().ok_or("the Core's answer has no data")?;
            base64::engine::general_purpose::STANDARD
                .decode(data)
                .map_err(|_| "the profile is not base64".to_owned())
        })
    })
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::io::Write;

    fn bundle() -> Vec<u8> {
        let mut tar = tar::Builder::new(Vec::new());
        for (path, data) in [("CLAUDE.md", "be brief"), ("skills/x/SKILL.md", "skill")] {
            let mut h = tar::Header::new_gnu();
            h.set_size(data.len() as u64);
            h.set_mode(0o644);
            h.set_cksum();
            tar.append_data(&mut h, path, data.as_bytes()).unwrap();
        }
        let mut gz = flate2::write::GzEncoder::new(Vec::new(), flate2::Compression::fast());
        gz.write_all(&tar.into_inner().unwrap()).unwrap();
        gz.finish().unwrap()
    }

    fn fetching(bytes: Vec<u8>) -> Fetch {
        Arc::new(move |_| {
            let bytes = bytes.clone();
            Box::pin(async move { Ok(bytes) })
        })
    }

    #[tokio::test]
    async fn a_downloaded_profile_is_checked_unpacked_and_cached() {
        let root = std::env::temp_dir().join(format!("profile-ensure-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&root);
        let bytes = bundle();
        let sha = hex(digest::digest(&digest::SHA256, &bytes).as_ref());
        let tree = ensure(&root, &sha, &fetching(bytes.clone())).await.unwrap();
        assert_eq!(
            std::fs::read_to_string(tree.join("CLAUDE.md")).unwrap(),
            "be brief"
        );
        // Cached: a second ensure downloads nothing.
        let nothing: Fetch = Arc::new(|_| Box::pin(async { Err("no".to_owned()) }));
        assert_eq!(ensure(&root, &sha, &nothing).await.unwrap(), tree);
        // A wrong hash, or a hash that is a path, is refused.
        let other = "0".repeat(64);
        assert!(ensure(&root, &other, &fetching(bytes)).await.is_err());
        assert!(ensure(&root, "../x", &nothing).await.is_err());
        let _ = std::fs::remove_dir_all(&root);
    }
}
