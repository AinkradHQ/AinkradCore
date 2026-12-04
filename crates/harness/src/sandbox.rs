//! Default-deny filesystem compilation. Bubblewrap supplies user/mount/PID namespaces
//! without bespoke unsafe Landlock/seccomp code. No host-root bind: adding a toolchain
//! is an explicit read-only grant. Process isolation is not VM isolation (E8).
use crate::Spec;
use std::ffi::OsStr;
use std::io;
use std::path::{Path, PathBuf};
use tokio::process::Command;
mod budget;
mod tools;
pub(crate) mod tree;
pub(crate) use budget::configure as configure_budget;
pub(crate) use budget::{Budget, Watch};

/// The value of `key`; when it is set more than once the LAST one wins (`crate::last_env`).
fn env<'a>(spec: &'a Spec, key: &str) -> &'a OsStr {
    crate::last_env(&spec.env, key).map_or(OsStr::new(""), |v| v.as_os_str())
}
fn writable(spec: &Spec) -> Vec<PathBuf> {
    [&spec.cwd, &spec.config_dir]
        .into_iter()
        .cloned()
        .chain(
            // `AINKRAD_SANDBOX_HOME`: a Full access session's own home, where it installs its tools.
            [
                "AINKRAD_SANDBOX_TMP",
                "AINKRAD_SANDBOX_SECRETS",
                "AINKRAD_SANDBOX_HOME",
            ]
            .map(|k| PathBuf::from(env(spec, k))),
        )
        .filter(|p| p.is_absolute() && p.exists())
        .collect()
}
const TOOLS: &[&str] = &[
    "/usr",
    "/bin",
    "/sbin",
    "/lib",
    "/lib64",
    "/System/Library",
    "/Library/Apple",
    "/opt/homebrew",
];
/// macOS: the Command Line Tools / Xcode toolchain the `/usr/bin` shims forward to.
const MAC_DEV_TOOLS: &[&str] = &[
    "/Library/Developer/CommandLineTools",
    "/Applications/Xcode.app/Contents/Developer",
    "/private/var/select",
];

pub(crate) fn profile(spec: &Spec, program: &OsStr) -> String {
    let quote = |p: &Path| {
        p.to_string_lossy()
            .replace('\\', "\\\\")
            .replace('"', "\\\"")
    };
    // `(deny default)` alone kills every process at launch (dyld, the shared cache and
    // libSystem need file maps, mach services, sysctls and /dev nodes). `system.sb` is
    // Apple's own base profile for exactly that; it grants no home, state or network.
    let mut s = String::from(
        "(version 1)\n(deny default)\n(import \"system.sb\")\n(allow process-exec process-fork)\n(allow process-info* (target self))\n(allow signal (target self))\n(allow sysctl-read (sysctl-name \"hw.ncpu\") (sysctl-name \"hw.memsize\") (sysctl-name \"kern.osrelease\") (sysctl-name \"kern.ostype\"))\n(allow mach-lookup (global-name \"com.apple.system.logger\"))\n",
    );
    // MAC_DEV_TOOLS is read-only too: the python3/git shims find the active developer dir.
    for p in TOOLS.iter().chain(MAC_DEV_TOOLS) {
        s.push_str(&format!(
            "(allow file-read* file-map-executable (subpath \"{p}\"))\n"
        ));
    }
    // The TLS config and CA bundle. /etc is a link to /private/etc and Seatbelt matches the resolved
    // path, so this one spelling covers both. Apple curl (LibreSSL) cannot start without openssl.cnf.
    // Read-only, ssl only: never the rest of /etc.
    s.push_str("(allow file-read* (subpath \"/private/etc/ssl\"))\n");
    // The /usr/bin developer shims (python3, git, make, ...) run xcode-select, which reads
    // this one symlink (both spellings, /var being a link to /private/var) to find the
    // developer dir, then stats its target (granted above). Nothing else in /var/db.
    for p in [
        "/private/var/db/xcode_select_link",
        "/var/db/xcode_select_link",
    ] {
        s.push_str(&format!("(allow file-read* (literal \"{p}\"))\n"));
    }
    for p in ["/private/var", "/private/var/db", "/var", "/var/db"] {
        s.push_str(&format!("(allow file-read-metadata (literal \"{p}\"))\n"));
    }
    // Explicit denies, before the session grants so a grant inside one of these trees (a
    // worktree under the state dir) still wins. They also hold if system.sb ever widens.
    let mut hidden = vec![PathBuf::from(env(spec, "AINKRAD_SANDBOX_STATE"))];
    for home in [
        std::env::var_os("HOME").map(PathBuf::from),
        Some(PathBuf::from(env(spec, "HOME"))),
    ]
    .into_iter()
    .flatten()
    {
        hidden.extend([".ssh", ".gnupg", ".aws", "Library/Keychains"].map(|d| home.join(d)));
    }
    for p in hidden.iter().filter(|p| p.is_absolute()) {
        s.push_str(&format!(
            "(deny file-read* file-write* (subpath \"{}\"))\n",
            quote(p)
        ));
    }
    // Every unix socket (ptyhost, docker, ssh-agent) is denied; the DNS resolver's is
    // granted again below when the network policy allows it.
    s.push_str("(deny network-outbound (remote unix-socket))\n");
    for p in writable(spec) {
        s.push_str(&format!(
            "(allow file-read* file-write* (subpath \"{}\"))\n",
            quote(&p)
        ));
    }
    for p in [&spec.instructions, &spec.mcp_config].into_iter().flatten() {
        s.push_str(&format!("(allow file-read* (literal \"{}\"))\n", quote(p)));
    }
    for dir in program_dirs(program, spec) {
        s.push_str(&format!(
            "(allow file-read* (subpath \"{}\"))\n",
            quote(&dir)
        ));
    }
    // Heavy-job toolchains (E15-4): readable and executable, native libraries included.
    for dir in extra_ro(spec) {
        s.push_str(&format!(
            "(allow file-read* file-map-executable (subpath \"{}\"))\n",
            quote(&dir)
        ));
    }
    // Path resolution stats each ancestor of a grant: that reveals names, never data.
    let mut ancestors: Vec<PathBuf> = writable(spec)
        .into_iter()
        .chain(program_dirs(program, spec))
        .chain(
            [&spec.instructions, &spec.mcp_config]
                .into_iter()
                .flatten()
                .cloned(),
        )
        .flat_map(|p| p.ancestors().map(Path::to_path_buf).collect::<Vec<_>>())
        .collect();
    ancestors.sort();
    ancestors.dedup();
    for p in ancestors {
        s.push_str(&format!(
            "(allow file-read-metadata (literal \"{}\"))\n",
            quote(&p)
        ));
    }
    s.push_str("(allow file-read* (literal \"/dev/null\") (literal \"/dev/urandom\") (literal \"/dev/random\"))\n(allow file-write* (literal \"/dev/null\"))\n");
    // No keychain mach services and no home/state grants, including metadata lookups.
    // Network policy (`AINKRAD_SANDBOX_NETWORK`, set per session by the runner):
    //  - `deny`, missing or anything but `allow`: nothing at all.
    //  - `allow`: agents must reach their model API and package hosts, so outbound
    //    HTTPS and DNS stay open. It is NOT `network*`: that also covers AF_UNIX connects,
    //    which would let a same-uid agent reach ptyhost, docker or ssh-agent sockets. Only
    //    TCP/443, DNS and loopback IP are granted; unix sockets other than the DNS resolver
    //    are not, and plain-HTTP/link-local hosts (cloud metadata, port 80) are not reachable.
    //    Residual: loopback services on this host are reachable (a harness may run a local
    //    HTTP API); Seatbelt cannot separate those from the internet.
    if env(spec, "AINKRAD_SANDBOX_NETWORK") == "allow" {
        s.push_str(concat!(
            "(allow network-outbound (remote tcp \"*:443\") (remote udp \"*:53\") (remote tcp \"*:53\") (remote ip \"localhost:*\"))\n",
            "(allow network-bind (local ip \"localhost:*\"))\n",
            "(allow network-inbound (local ip \"localhost:*\"))\n",
            "(allow network-outbound (literal \"/private/var/run/mDNSResponder\"))\n",
            "(allow mach-lookup (global-name \"com.apple.dnssd.service\") (global-name \"com.apple.SystemConfiguration.DNSConfiguration\"))\n",
        ));
    }
    // The runner's forwarder slots (macOS has no network namespace, so these are Seatbelt rules):
    // the sandbox may talk to the runner's unix socket (the forwarder inside copies loopback to it)
    // and to its own forwarder's loopback port, and to nothing else. See [`slots`].
    let mode = env(spec, "AINKRAD_SANDBOX_NETWORK");
    if mode != "allow" {
        for slot in slots(spec) {
            let (sock, fwd, port) = (quote(&slot.sock), quote(&slot.fwd), slot.port);
            s.push_str(&format!(
                "(allow network-outbound (remote unix-socket (path-literal \"{sock}\")))\n\
                 (allow file-read* file-write* (literal \"{sock}\"))\n\
                 (allow file-read* file-map-executable (literal \"{fwd}\"))\n\
                 (allow network-bind (local ip \"localhost:{port}\"))\n\
                 (allow network-inbound (local ip \"localhost:{port}\"))\n\
                 (allow network-outbound (remote ip \"localhost:{port}\"))\n"
            ));
            // Path resolution stats each ancestor of the forwarder and the socket.
            for p in slot.fwd.ancestors().chain(slot.sock.ancestors()) {
                s.push_str(&format!(
                    "(allow file-read-metadata (literal \"{}\"))\n",
                    quote(p)
                ));
            }
        }
    }
    // Mac-direct agent sockets (Leyline Y6-01: `ainkrad-ssh.*` in the runner's own temporary
    // directory, which the runner names in `AINKRAD_SANDBOX_HIDE_TMP`) are denied by name, last, so
    // no grant above reaches them. Every unix-socket connect is denied above already; this also
    // keeps the directory's files (the socket, its ssh_config) out of reach.
    let hide = Path::new(env(spec, "AINKRAD_SANDBOX_HIDE_TMP"));
    if hide.is_absolute() {
        for dir in spellings(hide) {
            match regex_quote(&dir) {
                Some(r) => s.push_str(&format!(
                    "(deny file-read* file-write* (regex #\"^{r}/ainkrad-ssh\\.\"))\n"
                )),
                // A path a regex literal cannot hold: the whole directory goes instead.
                None => s.push_str(&format!(
                    "(deny file-read* file-write* (subpath \"{}\"))\n",
                    quote(Path::new(&dir))
                )),
            }
        }
    }
    s
}

/// `dir` as Seatbelt may see it: `/var` is a link to `/private/var`, so both spellings.
fn spellings(dir: &Path) -> Vec<String> {
    let d = dir.to_string_lossy().trim_end_matches('/').to_owned();
    let other = match (d.strip_prefix("/private/var/"), d.strip_prefix("/var/")) {
        (Some(rest), _) => Some(format!("/var/{rest}")),
        (_, Some(rest)) => Some(format!("/private/var/{rest}")),
        _ => None,
    };
    std::iter::once(d).chain(other).collect()
}

/// `s` with every regex metacharacter escaped; `None` for what a `#"..."` literal cannot hold.
fn regex_quote(s: &str) -> Option<String> {
    if s.contains(['"', '#']) || s.chars().any(char::is_control) {
        return None;
    }
    let mut out = String::with_capacity(s.len());
    for c in s.chars() {
        if r"\.^$|()[]{}*+?".contains(c) {
            out.push('\\');
        }
        out.push(c);
    }
    Some(out)
}

/// One forwarder slot of a macOS sandbox: the runner's unix socket, the executable run inside as
/// the forwarder (`mcp-forward`) and the loopback port it listens on.
struct Slot {
    name: &'static str,
    sock: PathBuf,
    fwd: PathBuf,
    port: u16,
}

/// The slots this session has: the auth gateway's (`AINKRAD_SANDBOX_GW_*`) and, only in the
/// `filtered` mode, the egress proxy's (`AINKRAD_SANDBOX_EGRESS_*`). A slot counts only when all
/// three variables are set, the paths are absolute and the port is a port: anything else is no
/// slot, so the sandbox has no route (fail closed). The MCP slot is not carried on macOS.
fn slots(spec: &Spec) -> Vec<Slot> {
    let filtered = env(spec, "AINKRAD_SANDBOX_NETWORK") == "filtered";
    [("GW", "gateway", false), ("EGRESS", "egress", true)]
        .into_iter()
        .filter(|(_, _, only_filtered)| filtered || !only_filtered)
        .filter_map(|(var, name, _)| {
            let get = |part: &str| env(spec, &format!("AINKRAD_SANDBOX_{var}_{part}"));
            let (sock, fwd) = (PathBuf::from(get("SOCK")), PathBuf::from(get("FWD")));
            let port = get("PORT")
                .to_str()?
                .parse::<u16>()
                .ok()
                .filter(|p| *p > 0)?;
            (sock.is_absolute() && fwd.is_absolute()).then_some(Slot {
                name,
                sock,
                fwd,
                port,
            })
        })
        .collect()
}

/// `'…'`, safe as one shell word.
fn sh_quote(p: &Path) -> String {
    format!("'{}'", p.to_string_lossy().replace('\'', "'\\''"))
}

/// What the macOS launch script runs before the harness: each slot's forwarder in the
/// background, and for the egress slot the proxy variables (the namespace-less twin of bwrap's
/// `--setenv`; the runner clears the environment after building the command, so they go here).
fn mac_prelude(spec: &Spec) -> String {
    let mut s = String::new();
    for slot in slots(spec) {
        s.push_str(&format!(
            "{} mcp-forward {} {} --with-parent </dev/null >/dev/null 2>&1 & ",
            sh_quote(&slot.fwd),
            slot.port,
            sh_quote(&slot.sock)
        ));
        if slot.name == "egress" {
            let proxy = format!("http://127.0.0.1:{}", slot.port);
            for k in ["HTTPS_PROXY", "https_proxy", "HTTP_PROXY", "http_proxy"] {
                s.push_str(&format!("export {k}={proxy}; "));
            }
            s.push_str("export NO_PROXY=127.0.0.1,localhost no_proxy=127.0.0.1,localhost NODE_USE_ENV_PROXY=1; ");
        }
    }
    s
}

/// Where the harness executable lives, read-only, when that is outside the toolchain paths:
/// the directory the name resolves to and the one its symlink points into (an `nvm` or
/// `~/.local` install). Never `/`, a home directory or its parent, which would expose
/// `~/.ssh`.
/// `<state>/ai-tools/<tool>` for a launcher at `<state>/ai-tools/bin/<tool>`; `None` for any other file.
fn managed_dir(file: &Path) -> Option<PathBuf> {
    let bin = file.parent()?;
    let tools = bin.parent()?;
    if bin.file_name()? == "bin" && tools.file_name()? == "ai-tools" {
        Some(tools.join(file.file_name()?))
    } else {
        None
    }
}

/// `AINKRAD_SANDBOX_RO`: absolute existing directories (colon-separated) the sandbox may read and
/// run from, read-only: the runner's heavy-job toolchains (E15-4). Nothing else of the state.
fn extra_ro(spec: &Spec) -> Vec<PathBuf> {
    let mut dirs: Vec<PathBuf> = Vec::new();
    for p in std::env::split_paths(env(spec, "AINKRAD_SANDBOX_RO")) {
        if p.is_absolute() && p.parent().is_some() && p.is_dir() && !dirs.contains(&p) {
            dirs.push(p);
        }
    }
    dirs
}

fn program_dirs(program: &OsStr, spec: &Spec) -> Vec<PathBuf> {
    let path = Path::new(program);
    let found = if path.is_absolute() {
        Some(path.to_path_buf())
    } else if path.components().count() == 1 {
        let search = spec
            .env
            .iter()
            .find(|(n, _)| n == "PATH")
            .map(|(_, v)| v.clone());
        let search = search
            .or_else(|| std::env::var_os("PATH"))
            .unwrap_or_default();
        std::env::split_paths(&search)
            .map(|d| d.join(path))
            .find(|p| p.is_file())
    } else {
        None
    };
    let home = std::env::var_os("HOME").map(PathBuf::from);
    let mut dirs = extra_ro(spec);
    for file in found
        .into_iter()
        .flat_map(|f| [f.canonicalize().ok(), Some(f)])
        .flatten()
    {
        // A tool the runner installed itself is `<state>/ai-tools/bin/<tool>`, a launcher that execs
        // `<state>/ai-tools/<tool>/<version>/...`: that one tool's folder is readable (and executable),
        // read-only, and nothing else of the state.
        if let Some(m) = managed_dir(&file)
            && m.is_dir()
            && !dirs.contains(&m)
        {
            dirs.push(m);
        }
        let Some(dir) = file.parent().map(Path::to_path_buf) else {
            continue;
        };
        let broad = dir.parent().is_none()
            || Some(&dir) == home.as_ref()
            || home.as_ref().is_some_and(|h| h.starts_with(&dir))
            || TOOLS.iter().any(|t| dir.starts_with(t))
            || writable(spec).iter().any(|w| dir.starts_with(w));
        if !broad && dir.is_dir() && !dirs.contains(&dir) {
            dirs.push(dir);
        }
    }
    dirs
}

pub(crate) fn command(program: &OsStr, args: &[String], spec: &Spec) -> Command {
    match compile(program, args, spec) {
        Ok(c) => c,
        Err(e) => {
            tracing::error!(error = %e, "sandbox compilation failed closed");
            // Preserve adapters' command-building API; spawn fails before any agent starts.
            Command::new("/nonexistent/ainkrad-sandbox-refused")
        }
    }
}
/// [`command`] for a caller that expects the refusal (the runner's self-test negative control):
/// the same fail-closed command, logged at DEBUG instead of ERROR.
pub(crate) fn command_expecting_refusal(program: &OsStr, args: &[String], spec: &Spec) -> Command {
    compile(program, args, spec).unwrap_or_else(|e| {
        tracing::debug!(error = %e, "sandbox compilation refused, as the self-test expects");
        Command::new("/nonexistent/ainkrad-sandbox-refused")
    })
}
/// The parts of /etc a Linux sandbox reads, never all of it (it can hold credentials): resolver
/// and CA data, the loader cache, and `alternatives`, the symlinks Debian and Ubuntu put
/// `/usr/bin/cc`, `c++` and `editor` through (without it `cc` is a dead link: "linker `cc` not
/// found" in every Rust job, e2e 2026-11-20).
const ETC_READ: [&str; 5] = [
    "/etc/resolv.conf",
    "/etc/hosts",
    "/etc/ssl/certs",
    "/etc/ld.so.cache",
    "/etc/alternatives",
];

/// Where the sandboxed process starts: its `process_dir` when that lies inside the bound `cwd`
/// (a heavy job's folder below the project root), else `cwd`. bwrap's `--chdir` wins over the
/// `current_dir` the caller sets, so without this every Linux job ran in the project root.
fn workdir(spec: &Spec) -> &Path {
    spec.process_dir
        .as_deref()
        .filter(|d| d.starts_with(&spec.cwd))
        .unwrap_or(&spec.cwd)
}

fn compile(program: &OsStr, args: &[String], spec: &Spec) -> io::Result<Command> {
    for path in [
        &spec.cwd,
        &spec.config_dir,
        &PathBuf::from(env(spec, "AINKRAD_SANDBOX_TMP")),
    ] {
        if !path.is_absolute() || path.parent().is_none() || !path.is_dir() {
            return Err(io::Error::other(
                "sandbox grants must be existing absolute session directories",
            ));
        }
    }
    let uid = std::process::Command::new("/usr/bin/id")
        .arg("-u")
        .output()?;
    if !uid.status.success() || uid.stdout == b"0\n" {
        return Err(io::Error::other(
            "sandbox requires an unprivileged runner uid for fork limits",
        ));
    }
    // A gateway session never has the host network, on either OS: the harness would otherwise
    // reach the provider (and the host) around the gateway.
    if env(spec, "AINKRAD_SANDBOX_NETWORK") == "allow"
        && !env(spec, "AINKRAD_SANDBOX_GW_SOCK").is_empty()
    {
        return Err(io::Error::other(
            "a gateway session cannot have the host network",
        ));
    }
    // `filtered` without its egress socket is refused, never run with less than it names.
    if cfg!(target_os = "macos")
        && env(spec, "AINKRAD_SANDBOX_NETWORK") == "filtered"
        && !slots(spec).iter().any(|s| s.name == "egress")
    {
        return Err(io::Error::other(
            "a filtered sandbox needs its egress socket",
        ));
    }
    let mut c;
    if cfg!(target_os = "macos") {
        // The profile contains paths, never values. Passing it directly also prevents a
        // prior agent from planting a profile-file symlink in its writable private tmp.
        c = Command::new("/usr/bin/sandbox-exec");
        c.arg("-p").arg(profile(spec, program));
    } else {
        c = Command::new("/usr/bin/bwrap");
        // bubblewrap passes inherited descriptors through to the program it runs.
        ainkrad_sys::close_fds_on_exec(c.as_std_mut());
        c.args([
            "--die-with-parent",
            "--unshare-user",
            "--unshare-pid",
            "--unshare-ipc",
            "--unshare-uts",
            "--proc",
            "/proc",
            "--dev",
            "/dev",
            // `--dev` gives an unsized /dev/shm tmpfs that counts against no limit.
            "--size",
            "16777216",
            "--tmpfs",
            "/dev/shm",
            "--dir",
            "/tmp",
            // A detached tty (TIOCSTI), no capabilities, and no nested user namespace: a
            // nested `unshare -U` would restart the per-user process count.
            "--new-session",
            "--cap-drop",
            "ALL",
            "--disable-userns",
            "--unshare-cgroup-try",
        ]);
        for p in TOOLS.iter().filter(|p| Path::new(p).exists()) {
            c.args(["--ro-bind", p, p]);
        }
        // Only resolver/CA data, never all of /etc (which can contain credentials). A filtered
        // sandbox gets no resolver config: names are resolved by the egress proxy, outside.
        let filtered = env(spec, "AINKRAD_SANDBOX_NETWORK") == "filtered";
        for p in ETC_READ {
            if filtered && matches!(p, "/etc/resolv.conf" | "/etc/hosts") {
                continue;
            }
            if Path::new(p).exists() {
                c.args(["--ro-bind", p, p]);
            }
        }
        // The private tmp is `/tmp` too (2026-12-03): tools that hard-code `/tmp` write to the
        // session's disk-backed folder, removed with the session, not to an unsized RAM root.
        // Only when none of the session's own paths lives under the host's `/tmp`: mounting over
        // them would hide them, or leave a writable stand-in where the host path was.
        let tmp = PathBuf::from(env(spec, "AINKRAD_SANDBOX_TMP"));
        let own_in_tmp = writable(spec)
            .iter()
            .chain([&spec.instructions, &spec.mcp_config].into_iter().flatten())
            .any(|p| p.starts_with("/tmp"));
        if tmp.is_absolute() && tmp.exists() && !own_in_tmp {
            c.arg("--bind").arg(&tmp).arg("/tmp");
        }
        for p in writable(spec) {
            c.arg("--bind").arg(&p).arg(&p);
        }
        for p in program_dirs(program, spec) {
            c.arg("--ro-bind").arg(&p).arg(&p);
        }
        for p in [&spec.instructions, &spec.mcp_config].into_iter().flatten() {
            c.arg("--ro-bind").arg(p).arg(p);
        }
        // Network: the default is none. A run's MCP route comes in through a unix socket the
        // runner bridges to the Core, and a forwarder (the runner itself) on the namespace's
        // own loopback; the host's loopback and the metadata address stay unreachable.
        // Every value but the literal `allow` gets a network namespace of its own: `filtered` is
        // never mapped to `allow`, and a filtered sandbox without its egress socket is refused.
        // A gateway session never has the host network: its slot lives in a namespace of its own,
        // and the harness would otherwise reach the provider (and the host) around the gateway.
        // The forwarder executable, bound once however many slots use it.
        let mut bound: Vec<&OsStr> = Vec::new();
        if env(spec, "AINKRAD_SANDBOX_NETWORK") != "allow" {
            c.arg("--unshare-net");
            let (sock, fwd, port) = (
                env(spec, "AINKRAD_SANDBOX_MCP_SOCK"),
                env(spec, "AINKRAD_SANDBOX_MCP_FWD"),
                env(spec, "AINKRAD_SANDBOX_MCP_PORT"),
            );
            if [sock, fwd, port].iter().all(|v| !v.is_empty()) {
                c.arg("--bind").arg(sock).arg(sock);
                c.arg("--ro-bind").arg(fwd).arg(fwd);
                bound.push(fwd);
                for (k, v) in [
                    ("AINKRAD_MCP_SOCK", sock),
                    ("AINKRAD_MCP_FWD", fwd),
                    ("AINKRAD_MCP_PORT", port),
                ] {
                    c.arg("--setenv").arg(k).arg(v);
                }
            }
            // The auth gateway's slot (KAN-435): a socket into the runner and a forwarder on this
            // namespace's loopback. It carries no key; the runner points the harness at it (`gateway::wiring`).
            let (sock, fwd, port) = (
                env(spec, "AINKRAD_SANDBOX_GW_SOCK"),
                env(spec, "AINKRAD_SANDBOX_GW_FWD"),
                env(spec, "AINKRAD_SANDBOX_GW_PORT"),
            );
            if [sock, fwd, port].iter().all(|v| !v.is_empty()) {
                c.arg("--bind").arg(sock).arg(sock);
                // Bound by the MCP slot only if that slot was itself bound (above); the egress
                // slot, when filtered, binds the same executable below.
                let egress_binds = filtered && fwd == env(spec, "AINKRAD_SANDBOX_EGRESS_FWD");
                if !bound.contains(&fwd) && !egress_binds {
                    c.arg("--ro-bind").arg(fwd).arg(fwd);
                    bound.push(fwd);
                }
                for (k, v) in [
                    ("AINKRAD_GW_SOCK", sock),
                    ("AINKRAD_GW_FWD", fwd),
                    ("AINKRAD_GW_PORT", port),
                ] {
                    c.arg("--setenv").arg(k).arg(v);
                }
            }
            if filtered {
                let (sock, fwd, port) = (
                    env(spec, "AINKRAD_SANDBOX_EGRESS_SOCK"),
                    env(spec, "AINKRAD_SANDBOX_EGRESS_FWD"),
                    env(spec, "AINKRAD_SANDBOX_EGRESS_PORT"),
                );
                if [sock, fwd, port].iter().any(|v| v.is_empty()) {
                    return Err(io::Error::other(
                        "a filtered sandbox needs its egress socket",
                    ));
                }
                c.arg("--bind").arg(sock).arg(sock);
                if !bound.contains(&fwd) {
                    c.arg("--ro-bind").arg(fwd).arg(fwd);
                    bound.push(fwd);
                }
                for (k, v) in [
                    ("AINKRAD_EGRESS_SOCK", sock),
                    ("AINKRAD_EGRESS_FWD", fwd),
                    ("AINKRAD_EGRESS_PORT", port),
                ] {
                    c.arg("--setenv").arg(k).arg(v);
                }
                // Clients reach the proxy on the namespace's own loopback. The MCP route is on
                // loopback too and is not proxied; a client that sends it to the proxy is refused.
                let proxy = format!("http://127.0.0.1:{}", port.to_string_lossy());
                for k in ["HTTPS_PROXY", "https_proxy", "HTTP_PROXY", "http_proxy"] {
                    c.arg("--setenv").arg(k).arg(&proxy);
                }
                for k in ["NO_PROXY", "no_proxy"] {
                    c.arg("--setenv").arg(k).arg("127.0.0.1,localhost");
                }
                // Node's fetch ignores the proxy variables without this.
                c.args(["--setenv", "NODE_USE_ENV_PROXY", "1"]);
            }
        }
        // The session's connection tools socket (C4b), whatever the network mode.
        tools::apply(&mut c, spec, &mut bound)?;
        // The heavy-job shims (E15-3): their links and the session's own socket directory,
        // read-only; connecting to the socket needs no write access.
        if let Some(j) = &spec.job_shims {
            let dir = j.socket.parent().filter(|d| d.is_absolute());
            let (Some(dir), true) = (dir, j.bin_dir.is_absolute()) else {
                return Err(io::Error::other("the job shims slot needs absolute paths"));
            };
            for d in [j.bin_dir.as_path(), dir] {
                if !d.is_dir() {
                    return Err(io::Error::other("the job shims slot needs its directories"));
                }
                c.arg("--ro-bind").arg(d).arg(d);
            }
        }
        c.args(["--remount-ro", "/dev", "--remount-ro", "/"])
            .arg("--chdir")
            .arg(workdir(spec))
            .arg("--");
    }
    let limits = |name, default: &str| {
        let v = env(spec, name).to_string_lossy();
        if v.is_empty() {
            Ok(default.to_owned())
        } else if v.parse::<u64>().is_ok_and(|n| n > 0) {
            Ok(v.into_owned())
        } else {
            Err(io::Error::other("invalid sandbox limit"))
        }
    };
    // Starts the MCP and egress forwarders (when bwrap was given them) before the harness; they die
    // with the sandbox. Descriptors above 2 that the runner leaked are closed first, so a connected
    // socket inherited from the host is not reachable from inside.
    const FORWARDER: &str = "for f in /proc/$$/fd/*; do n=${f##*/}; [ \"$n\" -gt 2 ] 2>/dev/null && eval \"exec $n>&-\"; done; if [ -n \"$AINKRAD_MCP_FWD\" ]; then \"$AINKRAD_MCP_FWD\" mcp-forward \"$AINKRAD_MCP_PORT\" \"$AINKRAD_MCP_SOCK\" </dev/null >/dev/null 2>&1 & fi; if [ -n \"$AINKRAD_EGRESS_SOCK\" ]; then \"$AINKRAD_EGRESS_FWD\" mcp-forward \"$AINKRAD_EGRESS_PORT\" \"$AINKRAD_EGRESS_SOCK\" </dev/null >/dev/null 2>&1 & fi; if [ -n \"$AINKRAD_GW_SOCK\" ]; then \"$AINKRAD_GW_FWD\" mcp-forward \"$AINKRAD_GW_PORT\" \"$AINKRAD_GW_SOCK\" </dev/null >/dev/null 2>&1 & fi; ";
    let script = if cfg!(target_os = "macos") {
        "ulimit -S -u \"$1\" && ulimit -H -u \"$1\" && ulimit -S -t \"$2\" && ulimit -H -t \"$2\" && ulimit -S -f \"$3\" && ulimit -H -f \"$3\" || exit 125; shift 4; MAC_PRELUDE exec \"$@\""
    } else {
        "ulimit -S -u \"$1\" && ulimit -H -u \"$1\" && ulimit -S -t \"$2\" && ulimit -H -t \"$2\" && ulimit -S -f \"$3\" && ulimit -H -f \"$3\" && ulimit -S -v \"$4\" && ulimit -H -v \"$4\" || exit 125; shift 4; FORWARDER_HERE exec \"$@\""
    };
    let script = script.replace("FORWARDER_HERE ", FORWARDER);
    // macOS: the forwarders and proxy variables go where `FORWARDER_HERE` is on Linux.
    let script = script.replace("MAC_PRELUDE ", &mac_prelude(spec));
    let mut processes = limits("AINKRAD_SANDBOX_PROCESSES", "64")?
        .parse::<u64>()
        .map_err(io::Error::other)?;
    if cfg!(target_os = "macos") {
        // Darwin charges NPROC to the uid, not a session. Include pre-existing host
        // processes in the inherited hard ceiling; the host watchdog separately counts
        // this session's group. Concurrent host churn can reduce its headroom. Strict
        // independent tenant quotas require separate uids/VMs, outside isolation v1.
        let ps = std::process::Command::new("/bin/ps")
            .args(["-A", "-o", "uid="])
            .output()?;
        if !ps.status.success() {
            return Err(io::Error::other("cannot count uid processes"));
        }
        let uid = String::from_utf8_lossy(&uid.stdout);
        let existing = String::from_utf8_lossy(&ps.stdout)
            .lines()
            .filter(|s| s.trim() == uid.trim())
            .count()
            .saturating_sub(1);
        processes = processes
            .checked_add(existing as u64)
            .ok_or_else(|| io::Error::other("process limit overflow"))?;
    }
    c.arg("/bin/bash")
        .args(["-c", script.as_str(), "ainkrad-sandbox"])
        .arg(processes.to_string())
        .arg(limits("AINKRAD_SANDBOX_CPU", "900")?)
        .arg(limits("AINKRAD_SANDBOX_FILE", "1048576")?)
        .arg(limits("AINKRAD_SANDBOX_MEMORY", "4194304")?)
        .arg(program)
        .args(args);
    budget::configure(&mut c, spec);
    Ok(c)
}

/// Kills the group a restart record names. Safe on a recycled pid: it signals when the leader
/// still matches the record's start time, or when it is gone but a process still has that group id
/// (a pgid cannot be reused while a member lives), so a leader that exited leaving a member is reaped.
pub fn reap_group(record: &str) -> bool {
    let Ok(pgid) = record.split(':').next().unwrap_or("").parse::<u32>() else {
        return false;
    };
    if pgid <= 1 {
        return false;
    }
    // A process with this pid exists: it is the recorded leader only if its start time
    // matches, else the number was recycled by an unrelated process. No such process: the
    // number cannot have been reused while a member of the group lives, so members mean the
    // recorded group, orphaned.
    let ours = match identity(pgid) {
        Ok(id) => id == record,
        Err(_) => tree::group_alive(pgid),
    };
    if !ours {
        return false;
    }
    ainkrad_sys::killpg(pgid, 9).unwrap_or(false)
}

/// A restart record includes kernel-reported start time, uid and pgid. A recycled pid
/// must never authorize signalling an unrelated group. Linux's start tick has full precision.
pub fn identity(pid: u32) -> io::Result<String> {
    if cfg!(target_os = "linux") {
        let stat = std::fs::read_to_string(format!("/proc/{pid}/stat"))?;
        let fields: Vec<_> = stat
            .rsplit_once(')')
            .ok_or_else(|| io::Error::other("pid stat"))?
            .1
            .split_whitespace()
            .collect();
        return Ok(format!("{pid}:{}:{}", fields[2], fields[19]));
    }
    let o = std::process::Command::new("/bin/ps")
        .args(["-o", "uid=,pgid=,lstart=", "-p", &pid.to_string()])
        .output()?;
    if !o.status.success() || o.stdout.is_empty() {
        return Err(io::Error::other("process is gone"));
    }
    Ok(format!(
        "{pid}:{}",
        String::from_utf8_lossy(&o.stdout).trim()
    ))
}

#[cfg(test)]
mod tests;

#[cfg(test)]
mod egress_tests;

#[cfg(test)]
mod orphan_tests;
