//! Secret delivery to one agent session (E2-07.2, P2.9).
//!
//! - **Redeemed by the runner itself**, once per lease, with its own signed request
//!   (`POST /api/v1/secret-leases/redeem`, [`http_redeem`]): the lease is only ever this runner's.
//! - **Delivered to that session's harness only**, never to the runner's own environment:
//!   `env` sets the variable on the harness's processes; `file` writes the value to a file
//!   created 0600 in the session's 0700 dir and sets the variable to its path; `askpass` does
//!   the same and adds a 0700 helper that prints the file (never the value itself), set as the
//!   variable and as `GIT_ASKPASS`. The value never goes on a command line.
//! - **Removed** when the session ends or is killed ([`Delivered`]'s drop), and, after a crash
//!   or `kill -9`, when the next driver starts ([`sweep`]).
//! - The plaintext is held in `Zeroizing` buffers here, best effort: the HTTP body, the JSON
//!   value and the harness's environment are not wiped (secrets review L2).

use std::fs::{DirBuilder, File, OpenOptions};
use std::future::Future;
use std::io::{self, Write};
use std::os::unix::fs::{DirBuilderExt, MetadataExt, OpenOptionsExt, PermissionsExt};
use std::path::{Path, PathBuf};
use std::pin::Pin;
use std::sync::{Arc, Mutex};

use serde_json::json;
use zeroize::Zeroizing;

use crate::v2::client::{Client, Signer};
use crate::v2::key::{Enrolment, Key};

/// A redeemed secret. No `Debug`: nothing may print it.
pub struct Leased {
    pub name: String,
    /// `env`, `file` or `askpass`.
    pub delivery: String,
    pub value: Zeroizing<String>,
    pub form: Form,
}

/// What a leased value is (N24).
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub enum Form {
    /// Text or multi-line text: the value as it is.
    #[default]
    Text,
    /// A file: the value is its bytes in base64; written as `name` with `mode`.
    File { name: String, mode: u32 },
    /// A `.env` bundle: `NAME=value` lines, each a variable (or, delivered as a file, the text).
    Bundle,
}

/// Redeems a lease: the secret, or why not (never holding the lease or a value).
pub type Redeem = Arc<
    dyn Fn(String) -> Pin<Box<dyn Future<Output = Result<Leased, String>> + Send>> + Send + Sync,
>;

pub use ainkrad_proto::v2::valid_secret_var as valid_var;

/// A session's delivered secrets: the variables for its harness, and its dir, removed on drop.
pub struct Delivered {
    /// One of the secrets is a provider account's (an `acct.` name).
    pub account: bool,
    dir: Option<PathBuf>,
    pub env: Vec<(String, String)>,
}

impl Delivered {
    /// Convert the broker askpass into a credential helper scoped to runner-configured hosts.
    pub fn git_helper(&mut self, hosts: &[String]) -> io::Result<Option<PathBuf>> {
        let Some(askpass) = self
            .env
            .iter()
            .find(|(k, _)| k == "GIT_ASKPASS")
            .map(|(_, v)| v.clone())
        else {
            self.github_helper();
            return Ok(None);
        };
        let Some(dir) = &self.dir else {
            return Ok(None);
        };
        if askpass.contains('\'') {
            return Err(io::Error::other("invalid askpass path"));
        }
        let hosts: Vec<_> = hosts
            .iter()
            .filter(|h| {
                !h.is_empty()
                    && h.bytes()
                        .all(|b| b.is_ascii_alphanumeric() || b".-:[]".contains(&b))
            })
            .collect();
        let cases = hosts
            .iter()
            .map(|h| format!("'https:{h}'"))
            .collect::<Vec<_>>()
            .join("|");
        let cases = if cases.is_empty() {
            "'never:allowed'".to_owned()
        } else {
            cases
        };
        let script = format!(
            "#!/bin/sh\n[ \"$1\" = get ] || exit 0\nprotocol= host=\nwhile IFS='=' read -r key value; do\n case \"$key\" in protocol) protocol=$value;; host) host=$value;; esac\ndone\ncase \"$protocol:$host\" in {cases}) ;; *) exit 0;; esac\nprintf 'username=x-access-token\\npassword='\n'{askpass}' \"Password for 'https://$host': \"\nprintf '\\n'\n"
        );
        let helper = dir.join("git-credential");
        write_new(&helper, script.as_bytes(), 0o700)?;
        self.env.retain(|(k, _)| k != "GIT_ASKPASS");
        self.env.extend([
            ("GIT_CONFIG_COUNT".into(), "2".into()),
            ("GIT_CONFIG_KEY_0".into(), "credential.helper".into()),
            ("GIT_CONFIG_VALUE_0".into(), String::new()),
            ("GIT_CONFIG_KEY_1".into(), "credential.helper".into()),
            (
                "GIT_CONFIG_VALUE_1".into(),
                format!("! '{}'", path_str(&helper)?),
            ),
        ]);
        Ok(Some(helper))
    }
}

/// The Core delivers a Full access session's GitHub token as this variable (`gh` reads it too).
pub const GITHUB_TOKEN_VAR: &str = "GH_TOKEN";

/// git's credential helper for a GitHub token in [`GITHUB_TOKEN_VAR`]: it answers only `get` for
/// `https://github.com`, and prints the variable git's own environment holds, so the token is in no
/// file and on no command line.
pub const GITHUB_HELPER: &str = "!f() { [ \"$1\" = get ] || exit 0; p= h=; \
    while IFS='=' read -r k v; do case \"$k\" in protocol) p=$v;; host) h=$v;; esac; done; \
    [ \"$p:$h\" = https:github.com ] && [ -n \"$GH_TOKEN\" ] || exit 0; \
    printf 'username=x-access-token\\npassword=%s\\n' \"$GH_TOKEN\"; }; f";

impl Delivered {
    /// With a GitHub token delivered and no broker askpass, git asks [`GITHUB_HELPER`] (after
    /// clearing any helper a config file names).
    fn github_helper(&mut self) {
        if !self.env.iter().any(|(k, _)| k == GITHUB_TOKEN_VAR)
            || self.env.iter().any(|(k, _)| k == "GIT_CONFIG_COUNT")
        {
            return;
        }
        self.env.extend([
            ("GIT_CONFIG_COUNT".into(), "3".into()),
            ("GIT_CONFIG_KEY_0".into(), "credential.helper".into()),
            ("GIT_CONFIG_VALUE_0".into(), String::new()),
            (
                "GIT_CONFIG_KEY_1".into(),
                "credential.https://github.com.helper".into(),
            ),
            ("GIT_CONFIG_VALUE_1".into(), GITHUB_HELPER.into()),
            // An SSH remote goes over HTTPS: the session has the token, never a key.
            (
                "GIT_CONFIG_KEY_2".into(),
                "url.https://github.com/.insteadOf".into(),
            ),
            ("GIT_CONFIG_VALUE_2".into(), "git@github.com:".into()),
        ]);
    }
}

impl Drop for Delivered {
    fn drop(&mut self) {
        if let Some(dir) = &self.dir
            && let Err(e) = std::fs::remove_dir_all(dir)
            && e.kind() != io::ErrorKind::NotFound
        {
            tracing::error!(dir = %dir.display(), error = %e, "removing delivered secrets failed");
        }
    }
}

/// A directory only this user can enter (created, or narrowed if it exists).
pub fn private_dir(dir: &Path) -> io::Result<()> {
    DirBuilder::new().recursive(true).mode(0o700).create(dir)?;
    let metadata = std::fs::symlink_metadata(dir)?;
    let uid = std::process::Command::new("/usr/bin/id")
        .arg("-u")
        .output()?;
    let current_uid = String::from_utf8_lossy(&uid.stdout)
        .trim()
        .parse::<u32>()
        .map_err(|_| io::Error::other("cannot determine runner uid"))?;
    if !metadata.is_dir() || metadata.uid() != current_uid {
        return Err(io::Error::new(
            io::ErrorKind::PermissionDenied,
            format!(
                "private directory is not owned by this user: {}",
                dir.display()
            ),
        ));
    }
    std::fs::set_permissions(dir, std::fs::Permissions::from_mode(0o700))
}

/// A file only this user can read, 0600 from its creation: appended to, or replaced.
pub fn private_file(path: &Path, append: bool) -> io::Result<File> {
    let mut o = OpenOptions::new();
    o.mode(0o600).create(true);
    if append {
        o.append(true);
    } else {
        o.write(true).truncate(true);
    }
    o.open(path)
}

/// Empties `root` (what a crashed runner left) and leaves it 0700.
pub fn sweep(root: &Path) -> io::Result<()> {
    match std::fs::remove_dir_all(root) {
        Ok(()) => tracing::info!(dir = %root.display(), "removed secrets a previous runner left"),
        Err(e) if e.kind() == io::ErrorKind::NotFound => {}
        Err(e) => return Err(e),
    }
    private_dir(root)
}

/// Writes `value` to a new file, 0600 at its creation (never widened, never truncated over).
fn write_new(path: &Path, value: &[u8], mode: u32) -> io::Result<()> {
    let mut f = OpenOptions::new()
        .write(true)
        .create_new(true)
        .mode(mode)
        .open(path)?;
    f.write_all(value)?;
    Ok(())
}

/// Fail closed for file/askpass secrets: an environment variable naming a runtime dir
/// is not evidence that its backing filesystem is volatile.
pub fn verify_memory_fs(root: &Path) -> io::Result<()> {
    let mut existing = root;
    while !existing.exists() {
        existing = existing
            .parent()
            .ok_or_else(|| io::Error::other("no runtime mount"))?;
    }
    #[cfg(target_os = "linux")]
    {
        let out = std::process::Command::new("stat")
            .args(["-f", "-c", "%T"])
            .arg(existing)
            .output()?;
        if out.status.success() && out.stdout == b"tmpfs\n" {
            return Ok(());
        }
    }
    #[cfg(target_os = "macos")]
    {
        // hdiutil, rather than a volume's user-selected name, proves RAM backing.
        let mount = std::process::Command::new("/bin/df")
            .arg(existing)
            .output()?;
        let text = String::from_utf8_lossy(&mount.stdout);
        let device = text
            .lines()
            .nth(1)
            .and_then(|l| l.split_whitespace().next())
            .unwrap_or("");
        let info = std::process::Command::new("/usr/bin/hdiutil")
            .arg("info")
            .output()?;
        let info = String::from_utf8_lossy(&info.stdout);
        if !device.is_empty()
            && info
                .split("================================================")
                .any(|section| {
                    section
                        .lines()
                        .any(|l| l.starts_with("image-path") && l.contains("ram://"))
                        && section
                            .lines()
                            .any(|l| l.split_whitespace().next() == Some(device))
                })
        {
            return Ok(());
        }
    }
    Err(io::Error::new(
        io::ErrorKind::PermissionDenied,
        "secret files require a verified tmpfs/ramdisk",
    ))
}

/// Delivers `leased` (variable, secret) for `session` under `root/<session>`.
pub fn deliver(root: &Path, session: &str, leased: Vec<(String, Leased)>) -> io::Result<Delivered> {
    if leased.is_empty() {
        return Ok(Delivered {
            account: false,
            dir: None,
            env: vec![],
        });
    }
    if leased
        .iter()
        .any(|(_, s)| s.delivery != "env" || matches!(s.form, Form::File { .. }))
    {
        verify_memory_fs(root)?;
    }
    let dir = root.join(session);
    // A dir left by an earlier run of the session goes first: create_new below must not fail.
    let _ = std::fs::remove_dir_all(&dir);
    private_dir(root)?;
    private_dir(&dir)?;
    let mut out = Delivered {
        account: leased.iter().any(|(_, s)| s.name.starts_with("acct.")),
        dir: Some(dir.clone()),
        env: vec![],
    };
    for (i, (var, secret)) in leased.into_iter().enumerate() {
        // Named by position: a secret's name never becomes a path.
        let file = dir.join(format!("s{i}"));
        if let Form::File { name, mode } = &secret.form {
            use base64::Engine;
            let bytes = Zeroizing::new(
                base64::engine::general_purpose::STANDARD
                    .decode(secret.value.as_bytes())
                    .map_err(|_| io::Error::other("a file secret's value is not base64"))?,
            );
            // `s<i>/<name>`: the name is a validated plain component, the dir is by position.
            private_dir(&file)?;
            let path = file.join(name);
            write_new(&path, &bytes, *mode)?;
            // `create_new` obeys the umask; the mode the owner chose is the mode it gets.
            std::fs::set_permissions(&path, std::fs::Permissions::from_mode(*mode))?;
            out.env.push((var, path_str(&path)?));
            continue;
        }
        if secret.form == Form::Bundle && secret.delivery == "env" {
            let pairs =
                ainkrad_proto::v2::parse_env_bundle(&secret.value).map_err(io::Error::other)?;
            out.env.extend(pairs);
            continue;
        }
        match secret.delivery.as_str() {
            "env" => out.env.push((var, secret.value.to_string())),
            "file" => {
                write_new(&file, secret.value.as_bytes(), 0o600)?;
                out.env.push((var, path_str(&file)?));
            }
            "askpass" => {
                write_new(&file, secret.value.as_bytes(), 0o600)?;
                let helper = dir.join(format!("s{i}.askpass"));
                let script = format!("#!/bin/sh\nexec cat '{}'\n", path_str(&file)?);
                write_new(&helper, script.as_bytes(), 0o700)?;
                let helper = path_str(&helper)?;
                out.env.push((var, helper.clone()));
                out.env.push(("GIT_ASKPASS".to_owned(), helper));
                out.env
                    .push(("GIT_TERMINAL_PROMPT".to_owned(), "0".to_owned()));
            }
            other => {
                return Err(io::Error::other(format!(
                    "secret {}: unknown delivery {other}",
                    secret.name
                )));
            }
        }
    }
    Ok(out)
}

/// A path as UTF-8 with no quote, so it is safe inside the helper's single quotes.
fn path_str(p: &Path) -> io::Result<String> {
    p.to_str()
        .filter(|s| !s.contains('\''))
        .map(str::to_owned)
        .ok_or_else(|| io::Error::other("the secrets dir's path is not plain UTF-8"))
}

/// Redeems leases against the Core with this runner's own signed requests.
pub fn http_redeem(client: Arc<Client>, key: Arc<Key>, enrolment: Arc<Mutex<Enrolment>>) -> Redeem {
    Arc::new(move |lease: String| {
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
            let why = |e: super::super::client::LinkError| format!("redeeming a lease: {e}");
            let session = client.session(signer).await.map_err(why)?;
            let body = json!({"lease": lease});
            let (_, mut v) = client
                .call(
                    "POST",
                    "/api/v1/secret-leases/redeem",
                    Some(&body),
                    Some((signer, Some(&session))),
                )
                .await
                .map_err(why)?;
            let value = match v.get_mut("value").map(serde_json::Value::take) {
                Some(serde_json::Value::String(s)) => Zeroizing::new(s),
                _ => return Err("the Core's answer has no value".to_owned()),
            };
            let text = |k: &str| v[k].as_str().unwrap_or_default().to_owned();
            let form = match v["kind"].as_str() {
                Some("file") => {
                    let mode = v["file_mode"]
                        .as_str()
                        .and_then(|m| u32::from_str_radix(m, 8).ok())
                        .unwrap_or(0o600);
                    let name = text("file_name");
                    if !ainkrad_proto::v2::valid_secret_file_name(&name) {
                        return Err("the Core's file secret has no usable file name".to_owned());
                    }
                    Form::File { name, mode }
                }
                Some("env_bundle") => Form::Bundle,
                _ => Form::Text,
            };
            Ok(Leased {
                name: text("name"),
                delivery: text("delivery"),
                value,
                form,
            })
        })
    })
}

#[cfg(test)]
mod tests {
    use super::*;
    /// git itself asks the helper: the token for https://github.com, nothing for any other host.
    #[test]
    fn a_github_token_answers_git_for_github_only() {
        let root = std::env::temp_dir().join(format!("ghhelper-{}", std::process::id()));
        let leased = Leased {
            name: "gh".into(),
            delivery: "env".into(),
            value: Zeroizing::new("tok-123".into()),
            form: Form::Text,
        };
        let mut got = deliver(&root, "s1", vec![(GITHUB_TOKEN_VAR.into(), leased)]).unwrap();
        assert_eq!(got.git_helper(&[]).unwrap(), None);
        let fill = |host: &str| {
            let mut c = std::process::Command::new("git");
            c.args(["credential", "fill"])
                .env_clear()
                .env("PATH", "/usr/bin:/bin")
                .env("HOME", &root)
                .env("GIT_TERMINAL_PROMPT", "0")
                .envs(got.env.iter().map(|(k, v)| (k.as_str(), v.as_str())))
                .stdin(std::process::Stdio::piped())
                .stdout(std::process::Stdio::piped())
                .stderr(std::process::Stdio::null());
            let mut p = c.spawn().unwrap();
            p.stdin
                .take()
                .unwrap()
                .write_all(format!("protocol=https\nhost={host}\n\n").as_bytes())
                .unwrap();
            String::from_utf8(p.wait_with_output().unwrap().stdout).unwrap()
        };
        assert!(fill("github.com").contains("password=tok-123"));
        assert!(!fill("gitlab.com").contains("tok-123"));
        drop(got);
        let _ = std::fs::remove_dir_all(root);
    }
    #[test]
    fn a_runtime_variable_is_not_proof_of_tmpfs() {
        // The checkout filesystem is persistent on both test hosts.
        assert!(verify_memory_fs(Path::new(".")).is_err());
        let leased = Leased {
            name: "fake".into(),
            delivery: "file".into(),
            value: Zeroizing::new("canary-value".into()),
            form: Form::Text,
        };
        assert!(
            deliver(
                Path::new("."),
                "must-not-create",
                vec![("TOKEN_FILE".into(), leased)]
            )
            .is_err()
        );
        assert!(!Path::new("must-not-create").exists());
    }
    #[test]
    fn an_env_bundle_becomes_one_variable_per_line() {
        let root = std::env::temp_dir().join(format!("bundle-{}", std::process::id()));
        let leased = Leased {
            name: "dotenv".into(),
            delivery: "env".into(),
            value: Zeroizing::new("# c\nA_1=one\nB=\"two words\"\n".into()),
            form: Form::Bundle,
        };
        let got = deliver(&root, "s1", vec![("IGNORED".into(), leased)]).unwrap();
        assert_eq!(
            got.env,
            [
                ("A_1".into(), "one".into()),
                ("B".into(), "two words".into())
            ]
        );
        drop(got);
        let _ = std::fs::remove_dir_all(root);
    }
    #[test]
    fn a_file_secret_is_written_with_its_name_and_mode() {
        let root = std::env::temp_dir().join(format!("filesecret-{}", std::process::id()));
        let leased = Leased {
            name: "svc".into(),
            delivery: "file".into(),
            value: Zeroizing::new("aGk=".into()),
            form: Form::File {
                name: "svc.json".into(),
                mode: 0o440,
            },
        };
        // Written only on a verified RAM filesystem: here the refusal is the behaviour.
        match deliver(&root, "s1", vec![("SVC_FILE".into(), leased)]) {
            Err(e) => assert_eq!(e.kind(), io::ErrorKind::PermissionDenied),
            Ok(got) => {
                let path = std::path::PathBuf::from(&got.env[0].1);
                assert_eq!(path.file_name().unwrap(), "svc.json");
                assert_eq!(std::fs::read(&path).unwrap(), b"hi");
                let mode = std::fs::metadata(&path).unwrap().permissions().mode() & 0o777;
                assert_eq!(mode, 0o440);
            }
        }
        let _ = std::fs::remove_dir_all(root);
    }
    #[test]
    fn a_symlink_cannot_be_a_private_directory() {
        let root = std::env::temp_dir().join(format!("private-dir-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&root);
        std::fs::create_dir_all(root.join("target")).unwrap();
        std::os::unix::fs::symlink(root.join("target"), root.join("link")).unwrap();
        assert!(private_dir(&root.join("link")).is_err());
        let _ = std::fs::remove_dir_all(root);
    }
}
