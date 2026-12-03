use std::path::Path;
use std::process::ExitCode;
use std::sync::Arc;
use std::time::Duration;

use ainkrad_core::audit::AuditActor;
use ainkrad_core::ids::UserId;
use ainkrad_core_server::api::{App, router};
use ainkrad_core_server::module::Module;
use ainkrad_core_server::ops::secretbox::SecretBox;
use ainkrad_core_server::scheduler::{Clock, Scheduler, SystemClock};
use ainkrad_core_server::store::{self, gov};
use ainkrad_core_server::{gateway, push};
use sqlx::sqlite::{SqliteConnectOptions, SqlitePool};

mod admin;
mod module_admin;

fn usage() -> String {
    format!(
        "{USAGE}\nSettings (E15.17, as the admin):\n{}\n{}\n{}",
        admin::USAGE,
        ainkrad_core_server::ops::USAGE,
        admin::bootstrap::USAGE
    )
}

const USAGE: &str = "usage:
  ainkrad-core-server serve <db> [--listen unix:<path>|loopback:<port>|public]
                 [--bind <addr:port>] [--host <name>]
                 [--hostname <dns-name> --acme-contact <email>
                 [--acme-directory <url>] [--acme-http01]]
                 [--projects-domain <domain> [--projects-allow-direct]]
                 [--trusted-proxy <addr|cidr>[,…]]
                 [--passkeys] [--allow-origin <origin>[,…]] [--allow-plain-runner]
                 [--max-host-load <per-core>]
                 [--enable-module <id>[,…]]
                 [--iroh [--iroh-relay <https-url>[,…]] [--iroh-bind <addr:port>[,…]]]
                 [--apns-key <file.p8> --apns-key-id <id> --apns-team-id <id>
                 --apns-topic <bundle-id>] [--log-format text|json]
  ainkrad-core-server iroh-id <db>
  ainkrad-core-server openapi
  ainkrad-core-server host-call status
  ainkrad-core-server backup <db> <dest>
  ainkrad-core-server restore [--force] <src> <db>
  ainkrad-core-server --help
  ainkrad-core-server --version
  ainkrad-core-server device list <db>
  ainkrad-core-server device revoke <db> <device-id>
  ainkrad-core-server identity rotate <db>
  ainkrad-core-server secrets rotate-master <db>
  ainkrad-core-server secrets purge-retired-keys <db> [--older-than-days <n>]

serve listens on a Unix socket next to the database (<db dir>/core.sock, 0600) by default and
serves the app at /api/v1 (signed requests from a paired device) and the modules mounted
inside it. --listen loopback:<port> serves 127.0.0.1, --bind any address (plain HTTP, as before). --listen public
serves TLS 1.3 on :443 with a certificate from ACME (Let's Encrypt production unless
--acme-directory says otherwise, kept in <db dir>/tls) and needs --hostname and --acme-contact;
the challenge is TLS-ALPN-01 on :443, or HTTP-01 on :80 with --acme-http01. Unsigned, only
/handshake, pairing and /healthz answer. The Core identity key is <db dir>/core-identity.p8
(0600), made on first start and sealed under keys/master.key (as is the ACME account in
<db dir>/tls); without that key serve refuses to start. Its fingerprint is what /handshake
shows and every request signs.
--host is the Host header clients must send (default: localhost on a socket, the address on loopback, the hostname in public); --trusted-proxy the
proxies whose X-Forwarded-For names the client for the lockouts and logs (default: none; the
Core terminates TLS itself). --passkeys turns on passkeys for the web client (E1-08): the
relying party is the --host name (a DNS name, never an IP; localhost only on loopback), paired
from an elevated admin device only. A browser Origin is refused unless it is the Core's own
(https://<host>, http://localhost:<port> on loopback) or one --allow-origin names. SIGTERM or Ctrl-C shuts serve
down: it stops accepting, gives requests in flight up to 10 s, closes event sockets so they
reconnect, and checkpoints the database. Limits and intervals are settings (`setting list`),
read when serve starts. With the four --apns-* flags, what a module's push rules pick is pushed
to the app's devices through APNs; without them it is only logged. The platform alone pushes
nothing. --log-format json writes JSON lines; both formats are redacted (E1-13.4).
Runners connect over TLS, end to end to the Core (a TLS-terminating proxy in front breaks their
channel-bound proof), or over the Unix socket as the Core's own user; --allow-plain-runner also
lets them in over plain HTTP from loopback TCP (development and tests only).
--projects-domain (public only; off unless given) serves https://<slug>.<domain> for exposed
projects (P6-02): a TLS connection whose SNI is one label under <domain> (not the --hostname, not a
reserved name) gets the wildcard certificate /etc/ainkrad/projects-wildcard.{pem,key} and the Host
router, which reaches only the project's running run and never the Core's routes. Project hosts
are taken only from Cloudflare's published ranges (and --trusted-proxy); --projects-allow-direct
also takes them from any peer. The key file must not be readable by group or others.
--max-host-load sets the one-minute load per CPU past which a runner's host is refused new
commands as busy (default 4).
--iroh (E2-19; off unless given) also serves the same API over iroh, for a Core behind NAT: QUIC with
hole punching, through the relays named by --iroh-relay (your own `iroh-relay`; none means direct
connections only, and no third-party relay is ever used), on the UDP addresses of --iroh-bind. iroh
is transport only: a peer authenticates with the same signed device handshake as on any listener.
The transport key is <db dir>/iroh.key (0600); iroh-id prints the endpoint id clients pin.
--enable-module (off unless given) mounts a module this build carries at /modules/<id>/v1: its
migrations run first, so a refused one stops the start. A plain build carries none; a release build
carries the Brain and mounts it without the flag.
openapi prints the client API's contract (api/openapi.json; `make contract`).
device list shows every device (id, kind, name, status, fingerprint); device revoke stops one at
once (its open sockets close within 2 s); the row stays listed. A device enrolls only by
pairing (bootstrap for the first): there are no keys to hand out.
identity rotate starts a planned rotation of the Core identity key (never for a stolen key: use
recover --revoke-runners): a new key beside the current one, which keeps signing for 7 days while
serve sends every runner the statement; the first start after that switches keys.
secrets rotate-master makes a new master key and re-seals every secret under it in one
transaction (stopped server only; the old key is kept as keys/master.<id>.key.retired);
secrets purge-retired-keys deletes retired keys no secret names after the retention window
(--older-than-days, default 30).
backup <db> <dest> is a raw, unencrypted local snapshot (VACUUM INTO); restore [--force] <src>
<db> swaps such a snapshot over a stopped database in place. The encrypted, signed backups and
the fresh-home restore are under Operations.";

/// Devices are revoked as the one admin user (#18).
pub(crate) const ADMIN: AuditActor = AuditActor::User(UserId(1));

/// The CLI of `ainkrad-core-server`. `available` are the modules this build *can* mount; `serve`
/// mounts none unless `--enable-module <id>` names it (off by default). The plain binary passes
/// none; a composed binary (`modules/citadel/bin`) passes its modules. The dependency direction
/// (no Core crate depends on `modules/`) is why the module is handed in, never named here.
pub async fn run(available: Vec<Arc<dyn Module>>) -> ExitCode {
    run_with_defaults(available, &[]).await
}

/// `run`, with the modules in `default_on` mounted by `serve` even without `--enable-module` (a
/// release binary that carries a core feature, the Brain, so an unchanged unit still serves it).
/// An id in `default_on` that the build does not carry stops the start, like `--enable-module`.
pub async fn run_with_defaults(available: Vec<Arc<dyn Module>>, default_on: &[&str]) -> ExitCode {
    let args: Vec<String> = std::env::args().skip(1).collect();
    let args: Vec<&str> = args.iter().map(String::as_str).collect();
    let seeded = match args.first() {
        Some(&"setting" | &"audit") => admin::run(&args).await,
        Some(&("init" | "backup" | "backup-keygen" | "restore" | "export" | "import")) => {
            ainkrad_core_server::ops::run(&args).await
        }
        _ => None,
    };
    let result = match args.as_slice() {
        _ if seeded.is_some() => seeded.expect("checked"),
        [] | ["--version" | "-V" | "version"] => {
            println!("ainkrad-core-server {}", env!("CARGO_PKG_VERSION"));
            return ExitCode::SUCCESS;
        }
        ["--help" | "-h" | "help"] => {
            println!("{}", usage());
            return ExitCode::SUCCESS;
        }
        ["serve", "--config", file, given @ ..] => {
            match ainkrad_core_server::ops::config::Config::load(Path::new(file)) {
                Ok(config) => {
                    ainkrad_core_server::heavy::set_workspace_root(config.workspace_root.clone());
                    let flags = config.serve_flags(given);
                    let flags: Vec<&str> = flags.iter().map(String::as_str).collect();
                    match serve_flags(&flags) {
                        Some(flags) => {
                            serve(&config.home().db(), flags, available, default_on).await
                        }
                        None => {
                            eprintln!("{}", usage());
                            return ExitCode::from(2);
                        }
                    }
                }
                Err(e) => Err(e.into()),
            }
        }
        ["serve", db, flags @ ..] => match serve_flags(flags) {
            Some(flags) => serve(Path::new(db), flags, available, default_on).await,
            None => {
                eprintln!("{}", usage());
                return ExitCode::from(2);
            }
        },
        ["backup", db, dest] => backup(Path::new(db), Path::new(dest))
            .await
            .map_err(Into::into),
        ["restore", src, db] => store::restore(Path::new(src), Path::new(db), false)
            .await
            .map_err(Into::into),
        ["restore", "--force", src, db] => store::restore(Path::new(src), Path::new(db), true)
            .await
            .map_err(Into::into),
        ["iroh-id", db] => iroh_id(Path::new(db)),
        ["host-call", "status"] => host_call_status().await,
        ["openapi"] => {
            print!("{}", ainkrad_core_server::api::v1::spec::json());
            return ExitCode::SUCCESS;
        }
        ["device", "list", db] => list_devices(Path::new(db)).await,
        ["bootstrap", db] => admin::bootstrap::bootstrap(Path::new(db), "first device").await,
        ["bootstrap", db, name] => admin::bootstrap::bootstrap(Path::new(db), name).await,
        ["pairing-invite", db, host] => {
            admin::bootstrap::invite(Path::new(db), host, "first owner").await
        }
        ["pairing-invite", db, host, name] => {
            admin::bootstrap::invite(Path::new(db), host, name).await
        }
        ["mdns-service", db, host] => admin::bootstrap::mdns_service(Path::new(db), host).await,
        ["rendezvous-post", base] => admin::rendezvous::post(base).await,
        ["runner-enroll-local", db, out, url] => {
            admin::runner_local::enrol_local(Path::new(db), Path::new(out), url).await
        }
        ["recover", db, rest @ ..] => {
            let flag = |f: &str| rest.contains(&f);
            let names: Vec<&&str> = rest.iter().filter(|a| !a.starts_with("--")).collect();
            let known = rest.iter().all(|a| {
                !a.starts_with("--") || ["--keep-devices", "--revoke-runners"].contains(a)
            });
            match (known, names.as_slice()) {
                (true, [] | [_]) => {
                    let name = names.first().map_or("recovered admin", |n| **n);
                    let (keep, runners) = (flag("--keep-devices"), flag("--revoke-runners"));
                    admin::bootstrap::recover(Path::new(db), name, keep, runners).await
                }
                _ => {
                    eprintln!("{}", usage());
                    return ExitCode::from(2);
                }
            }
        }
        ["device", "revoke", db, id] => revoke_device(Path::new(db), id).await,
        ["identity", "rotate", db] => rotate_identity(Path::new(db)).await,
        ["secrets", "rotate-master", db] => secrets_keys(Path::new(db), None).await,
        ["secrets", "purge-retired-keys", db] => secrets_keys(Path::new(db), Some(30)).await,
        ["secrets", "purge-retired-keys", db, "--older-than-days", n] => match n.parse() {
            Ok(n) => secrets_keys(Path::new(db), Some(n)).await,
            Err(_) => Err("--older-than-days is a whole number".into()),
        },
        // Last, so a module command can never shadow a platform verb.
        _ => match module_admin::find(&available, &args) {
            Some(module) => module_admin::run(module, &args).await,
            None => {
                eprintln!("{}", usage());
                return ExitCode::from(2);
            }
        },
    };
    match result {
        Ok(()) => ExitCode::SUCCESS,
        Err(e) => {
            eprintln!("ainkrad-core-server: {e}");
            // Evidence of a rewritten audit log (verify-anchors) is told apart from a failure.
            if e.is::<ainkrad_core_server::ops::anchor::Tampered>() {
                ExitCode::from(3)
            } else {
                ExitCode::FAILURE
            }
        }
    }
}

fn comma_list(list: &str) -> Vec<String> {
    list.split(',')
        .map(str::trim)
        .filter(|t| !t.is_empty())
        .map(str::to_owned)
        .collect()
}

type Result_ = Result<(), Box<dyn std::error::Error>>;

/// One line per device: id, kind, name, status, fingerprint, created, last used, revoked.
async fn list_devices(db: &Path) -> Result_ {
    let pool = store::connect(db).await?;
    for d in gov::list_devices(&pool).await? {
        println!(
            "{}\t{}\t{}\t{}\t{}\tcreated {}\tlast used {}{}",
            d.id,
            d.kind,
            d.name,
            d.status,
            d.fingerprint,
            d.created_at,
            d.last_used_at.as_deref().unwrap_or("never"),
            d.revoked_at
                .map(|at| format!("\trevoked {at}"))
                .unwrap_or_default(),
        );
    }
    Ok(())
}

/// `identity rotate`: a planned rotation of the Core identity key (handshake spec §13).
async fn rotate_identity(db: &Path) -> Result_ {
    use ainkrad_core_server::auth::identity::{Identity, WINDOW, audit};
    // Like `recover`: the database's owner only, opened first so a refused audit is known
    // before the key files change.
    admin::bootstrap::owner_only(db)?;
    let pool = store::connect(db).await?;
    let seal = SecretBox::for_home(state_dir(db))?;
    let r = Identity::rotate(state_dir(db), SystemClock.unix(), &seal)?;
    let details = serde_json::json!({"old_fp": r.old_fp, "new_fp": r.new_fp,
        "not_before": r.not_before, "by": "local-admin"});
    audit(&pool, "started", details).await.map_err(|e| {
        format!(
            "the rotation started but its audit row failed ({e}); the statement file is the record"
        )
    })?;
    eprintln!(
        "rotation to {} started; the current key {} signs for at least {} more days.\n\
         Restart serve now so runners receive the statement: the window counts from that \
         start, and the first start {} days after it (and not before {}) switches to the new key. \
         Native clients and runners offline for the whole window pair again.",
        r.new_fp,
        r.old_fp,
        WINDOW / 86_400,
        WINDOW / 86_400,
        r.not_before
    );
    Ok(())
}

/// `secrets rotate-master` (`purge` None) and `secrets purge-retired-keys` (`purge` Some(days)):
/// offline on the database, never beside a server (E2-07.1; `ops::master_rotate`).
async fn secrets_keys(db: &Path, purge: Option<u64>) -> Result_ {
    use ainkrad_core_server::ops::master_rotate::{self, Stop};
    if !db.is_file() {
        return Err(format!("{}: no database (init or serve creates it)", db.display()).into());
    }
    admin::bootstrap::owner_only(db)?;
    let _held = module_admin::lock(db)?;
    if let Some(sock) = module_admin::live_server(db) {
        return Err(format!(
            "a server may be running on {}: stop it before changing the master key",
            sock.display()
        )
        .into());
    }
    let keys = state_dir(db).join("keys");
    match purge {
        None => {
            let r = master_rotate::rotate(db, &keys, Stop::Never).await?;
            eprintln!("{}", master_rotate::describe(&r));
        }
        Some(days) => {
            let gone = master_rotate::purge_retired(db, &keys, days).await?;
            eprintln!(
                "{} retired master key(s) removed: {}",
                gone.len(),
                gone.join(" ")
            );
        }
    }
    Ok(())
}

async fn revoke_device(db: &Path, id: &str) -> Result_ {
    let pool = store::connect(db).await?;
    let now = SystemClock.now();
    if gov::revoke_device(&pool, id, ADMIN, None, &now).await? {
        eprintln!("device {id} revoked; it no longer authenticates");
        Ok(())
    } else {
        Err(format!("no live device {id}").into())
    }
}

/// Snapshots an existing database without creating or migrating it.
async fn backup(db: &Path, dest: &Path) -> Result<(), store::BackupError> {
    let options = SqliteConnectOptions::new()
        .filename(db)
        .busy_timeout(Duration::from_secs(5));
    let pool = SqlitePool::connect_with(options).await?;
    store::backup(&pool, dest).await
}

/// `serve`'s flags.
struct Serve {
    /// `--listen` or `--bind`; `None` is the default socket next to the database.
    listen: Option<String>,
    host: Option<String>,
    hostname: Option<String>,
    acme_contact: Option<String>,
    acme_directory: String,
    acme_http01: bool,
    /// `--apns-key`, `--apns-key-id`, `--apns-team-id`, `--apns-topic`, all or none.
    apns: Option<[String; 4]>,
    trusted_proxies: Option<Vec<ainkrad_core_server::api::limit::Cidr>>,
    log_json: bool,
    /// `--passkeys`.
    passkeys: bool,
    /// `--allow-origin`: browser origins let through beside the Core's own.
    origins: Vec<String>,
    /// `--allow-plain-runner`: runners over plain HTTP from loopback TCP (RH2).
    plain_runner: bool,
    /// `--max-host-load`: load per CPU past which a runner is busy (E2-15.2).
    max_host_load: Option<f64>,
    /// `--iroh`: the opt-in iroh listener (E2-19). Off by default.
    iroh: bool,
    /// `--projects-domain`: the Host router for `<slug>.<domain>` (P6-02). Off by default.
    projects_domain: Option<String>,
    /// `--projects-allow-direct`: project hosts from any peer, not only Cloudflare's edge.
    projects_direct: bool,
    /// `--enable-module`: the ids of the modules to mount. None by default.
    modules: Vec<String>,
    iroh_relays: Vec<String>,
    iroh_bind: Vec<std::net::SocketAddr>,
}

/// `serve`'s flags; `None` (after saying why) on anything else.
fn serve_flags(flags: &[&str]) -> Option<Serve> {
    let mut s = Serve {
        listen: None,
        host: None,
        hostname: None,
        acme_contact: None,
        acme_directory: gateway::acme::LETS_ENCRYPT.to_owned(),
        acme_http01: false,
        apns: None,
        trusted_proxies: None,
        log_json: false,
        passkeys: false,
        origins: Vec::new(),
        plain_runner: false,
        max_host_load: None,
        iroh: false,
        projects_domain: None,
        projects_direct: false,
        modules: Vec::new(),
        iroh_relays: Vec::new(),
        iroh_bind: Vec::new(),
    };
    let mut apns: [Option<String>; 4] = Default::default();
    let mut it = flags.iter();
    while let Some(flag) = it.next() {
        if *flag == "--acme-http01" {
            s.acme_http01 = true;
            continue;
        }
        if *flag == "--passkeys" {
            s.passkeys = true;
            continue;
        }
        if *flag == "--allow-plain-runner" {
            s.plain_runner = true;
            continue;
        }
        if *flag == "--iroh" {
            s.iroh = true;
            continue;
        }
        if *flag == "--projects-allow-direct" {
            s.projects_direct = true;
            continue;
        }
        let value = (*it.next()?).to_owned();
        match *flag {
            "--max-host-load" => match value.parse::<f64>() {
                Ok(v) if v.is_finite() && v > 0.0 => s.max_host_load = Some(v),
                _ => return None,
            },
            "--bind" | "--listen" if s.listen.is_some() => {
                eprintln!("ainkrad-core-server: one of --bind and --listen");
                return None;
            }
            "--bind" => s.listen = Some(format!("tcp:{value}")),
            "--listen" => s.listen = Some(value),
            "--host" => s.host = Some(value),
            "--log-format" => match value.as_str() {
                "text" | "json" => s.log_json = value == "json",
                _ => return None,
            },
            "--hostname" => s.hostname = Some(value),
            "--projects-domain" => {
                let ok = value.contains('.')
                    && value.split('.').all(|l| {
                        !l.is_empty() && l.bytes().all(|b| b.is_ascii_alphanumeric() || b == b'-')
                    });
                if !ok {
                    eprintln!("ainkrad-core-server: --projects-domain {value}: a DNS name");
                    return None;
                }
                s.projects_domain = Some(value.to_ascii_lowercase());
            }
            "--allow-origin" => {
                for o in comma_list(&value) {
                    let localhost = o == "http://localhost"
                        || o.strip_prefix("http://localhost:").is_some_and(|p| {
                            !p.is_empty() && p.bytes().all(|b| b.is_ascii_digit())
                        });
                    let https = o
                        .strip_prefix("https://")
                        .is_some_and(|h| !h.is_empty() && !h.contains(['/', '?', '#', '@']));
                    let ok = https || localhost;
                    if !ok {
                        eprintln!("ainkrad-core-server: --allow-origin {o}: an https:// origin");
                        return None;
                    }
                    s.origins.push(o.to_ascii_lowercase());
                }
            }
            "--enable-module" => s.modules.extend(comma_list(&value)),
            "--iroh-relay" => s.iroh_relays.extend(comma_list(&value)),
            "--iroh-bind" => {
                for a in comma_list(&value) {
                    match a.parse() {
                        Ok(addr) => s.iroh_bind.push(addr),
                        Err(_) => {
                            eprintln!(
                                "ainkrad-core-server: --iroh-bind {a}: an address like 0.0.0.0:7000"
                            );
                            return None;
                        }
                    }
                }
            }
            "--acme-contact" => s.acme_contact = Some(value),
            "--acme-directory" => s.acme_directory = value,
            "--trusted-proxy" => {
                let parsed: Result<Vec<_>, _> =
                    comma_list(&value).iter().map(|c| c.parse()).collect();
                match parsed {
                    Ok(list) => s.trusted_proxies = Some(list),
                    Err(why) => {
                        eprintln!("ainkrad-core-server: --trusted-proxy: {why}");
                        return None;
                    }
                }
            }
            "--apns-key" => apns[0] = Some(value),
            "--apns-key-id" => apns[1] = Some(value),
            "--apns-team-id" => apns[2] = Some(value),
            "--apns-topic" => apns[3] = Some(value),
            _ => return None,
        }
    }
    if !s.iroh && (!s.iroh_relays.is_empty() || !s.iroh_bind.is_empty()) {
        eprintln!("ainkrad-core-server: --iroh-relay and --iroh-bind only go with --iroh");
        return None;
    }
    s.apns = match apns {
        [Some(a), Some(b), Some(c), Some(d)] => Some([a, b, c, d]),
        [None, None, None, None] => None,
        _ => return None,
    };
    Some(s)
}

/// The directory the database is in: where the socket, the TLS state and the identity key go.
fn state_dir(db: &Path) -> &Path {
    db.parent()
        .filter(|p| !p.as_os_str().is_empty())
        .unwrap_or(Path::new("."))
}

/// Where to listen, from the flags: `unix:<path>`, `loopback:<port>`, `public[:<port>]`
/// (443), or `--bind`'s address; a socket next to the database by default. Public needs a
/// hostname and an ACME contact.
fn listen(db: &Path, flags: &Serve) -> Result<gateway::Listen, String> {
    let state = state_dir(db);
    let spec = flags.listen.as_deref().unwrap_or("unix:");
    let port = |p: &str| p.parse::<u16>().map_err(|_| format!("{p:?} is not a port"));
    let public = matches!(spec.split(':').next(), Some("public"));
    if !public
        && (flags.hostname.is_some()
            || flags.acme_contact.is_some()
            || flags.acme_http01
            || flags.projects_domain.is_some())
    {
        return Err("--hostname, --acme-*, --projects-domain only go with --listen public".into());
    }
    Ok(match spec.split_once(':').unwrap_or((spec, "")) {
        ("unix", "") => gateway::Listen::Unix(state.join("core.sock")),
        ("unix", path) => gateway::Listen::Unix(path.into()),
        ("loopback", p) => gateway::Listen::Tcp(format!("127.0.0.1:{}", port(p)?)),
        ("tcp", addr) => gateway::Listen::Tcp(addr.to_owned()),
        ("public", p) => {
            let (Some(hostname), Some(contact)) = (&flags.hostname, &flags.acme_contact) else {
                return Err("--listen public needs --hostname and --acme-contact".into());
            };
            if hostname.is_empty() || !contact.contains('@') {
                return Err("--hostname must be a name and --acme-contact an email".into());
            }
            gateway::Listen::Public {
                port: if p.is_empty() { 443 } else { port(p)? },
                http01: flags.acme_http01.then_some(80),
                acme: gateway::acme::Acme {
                    hostname: hostname.clone(),
                    contact: contact.clone(),
                    directory: flags.acme_directory.clone(),
                    http01: flags.acme_http01,
                    ca_root: None,
                    dir: state.join("tls"),
                    seal: Arc::new(SecretBox::for_home(state).map_err(|e| e.to_string())?),
                },
            }
        }
        _ => {
            return Err(format!(
                "--listen {spec}: unix:<path>, loopback:<port> or public"
            ));
        }
    })
}

/// Turns the iroh listener on (`--iroh`) and logs the endpoint id clients pin.
#[cfg(feature = "iroh")]
async fn with_iroh(
    gateway: gateway::Gateway,
    db: &Path,
    flags: &Serve,
) -> Result<gateway::Gateway, Box<dyn std::error::Error>> {
    let config = gateway::p2p::Config {
        key_path: state_dir(db).join("iroh.key"),
        relays: flags.iroh_relays.clone(),
        bind: flags.iroh_bind.clone(),
    };
    let gateway = gateway.with_iroh(config).await?;
    if let Some(e) = gateway.iroh_endpoint() {
        tracing::info!(endpoint_id = %e.id(), relays = flags.iroh_relays.len(), "iroh listener on");
    }
    Ok(gateway)
}

#[cfg(not(feature = "iroh"))]
async fn with_iroh(
    _: gateway::Gateway,
    _: &Path,
    _: &Serve,
) -> Result<gateway::Gateway, Box<dyn std::error::Error>> {
    Err("this build has no iroh support (built without the `iroh` feature)".into())
}

/// Prints the endpoint id of the iroh key next to `db`, making the key if there is none.
#[cfg(feature = "iroh")]
fn iroh_id(db: &Path) -> Result_ {
    println!(
        "{}",
        gateway::p2p::endpoint_id(&state_dir(db).join("iroh.key"))?
    );
    Ok(())
}

#[cfg(not(feature = "iroh"))]
fn iroh_id(_: &Path) -> Result_ {
    Err("this build has no iroh support (built without the `iroh` feature)".into())
}

/// `host-call status`: asks the root host helper for its status, as the installer's `--check` does.
async fn host_call_status() -> Result_ {
    let actor = ainkrad_core_server::host::Actor {
        device: "d_cli".to_owned(),
        audit_seq: 0,
    };
    let id = ainkrad_core_server::host::request_id();
    let client = ainkrad_core_server::host::Client::default();
    match client
        .call(&id, "status", serde_json::json!({}), &actor)
        .await
    {
        Ok(v) => {
            println!("{v}");
            Ok(())
        }
        Err(f) => Err(format!("host helper: {f:?}").into()),
    }
}

/// SIGTERM (systemd's stop) or Ctrl-C.
async fn stop_signal() {
    use tokio::signal::unix::{SignalKind, signal};
    match signal(SignalKind::terminate()) {
        Ok(mut term) => tokio::select! {
            _ = term.recv() => {}
            _ = tokio::signal::ctrl_c() => {}
        },
        Err(_) => drop(tokio::signal::ctrl_c().await),
    }
}

/// The listener for the log, without the ACME account's contact.
struct ListenLog<'a>(&'a gateway::Listen);

impl std::fmt::Debug for ListenLog<'_> {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self.0 {
            gateway::Listen::Unix(path) => write!(f, "unix:{}", path.display()),
            gateway::Listen::Tcp(addr) => write!(f, "tcp:{addr}"),
            gateway::Listen::Public { port, http01, acme } => write!(
                f,
                "public:{port} {} via {}{}",
                acme.hostname,
                acme.directory,
                if http01.is_some() {
                    " (HTTP-01 on :80)"
                } else {
                    ""
                }
            ),
        }
    }
}

/// The modules `--enable-module` names, from the ones this build carries; an id it does not
/// carry is an error, never a silent no-op.
fn enabled(
    available: Vec<Arc<dyn Module>>,
    ids: &[String],
) -> Result<Arc<[Arc<dyn Module>]>, String> {
    let mut picked: Vec<Arc<dyn Module>> = Vec::new();
    for id in ids {
        if picked.iter().any(|m| m.id() == id) {
            continue;
        }
        let m = available.iter().find(|m| m.id() == id).ok_or_else(|| {
            let carried: Vec<&str> = available.iter().map(|m| m.id()).collect();
            format!("--enable-module {id}: this build carries {carried:?}")
        })?;
        picked.push(Arc::clone(m));
    }
    Ok(Arc::from(picked))
}

/// The projects' wildcard certificate (`.pem` chain, `.key`), installed by P6-03.
const PROJECTS_CERT: &str = "/etc/ainkrad/projects-wildcard";

/// Refuses a key file that group or others can read.
fn private_key(path: &str) -> Result<(), String> {
    use std::os::unix::fs::PermissionsExt;
    let mode = std::fs::metadata(path)
        .map_err(|e| format!("reading {path}: {e}"))?
        .permissions()
        .mode();
    if mode & 0o044 != 0 {
        return Err(format!(
            "{path} is readable by group or others (mode {:o}): chmod 600 it",
            mode & 0o777
        ));
    }
    Ok(())
}

/// Serves the client API and runs the scheduler and the pusher until SIGTERM or Ctrl-C, then
/// shuts down cleanly (`USAGE`).
async fn serve(
    db: &Path,
    mut flags: Serve,
    available: Vec<Arc<dyn Module>>,
    default_on: &[&str],
) -> Result<(), Box<dyn std::error::Error>> {
    ainkrad_core_server::ops::logging::init(flags.log_json);
    flags
        .modules
        .extend(default_on.iter().map(|id| (*id).to_owned()));
    // Flags first: a refused --listen never creates or migrates the database.
    let listen = listen(db, &flags)?;
    let modules = enabled(available, &flags.modules)?;
    // Held for the whole run: a module admin command refuses to run beside this server.
    let _db_lock = module_admin::lock(db)?;
    // Declarations first (typos in a scope or step-up table panic here, not at the first request).
    drop(ainkrad_core_server::module::mount(&modules));
    let pool = store::connect(db).await?;
    // Before anything is mounted or served: a refused migration, id, event kind or audit action
    // stops the start. Registers the module's event kinds and audit actions.
    store::migrate::migrate_modules(&pool, &modules).await?;
    // Read once: a change to these takes effect at the next start (E15.17).
    let [tick, push_every] = ainkrad_core_server::scheduler::loop_intervals(&pool).await?;
    let limits = Arc::new(ainkrad_core_server::api::v1::Limits::from_settings(&pool).await?);
    let apns = match &flags.apns {
        Some([key, key_id, team, topic]) => {
            let pem = std::fs::read_to_string(key)
                .map_err(|e| format!("reading the APNs key {key}: {e}"))?;
            Some(push::apns::ApnsNotifier::new(&pem, key_id, team, topic)?)
        }
        None => None,
    };
    let pusher = push::Pusher::new(
        pool.clone(),
        push::providers(apns),
        Arc::new(push::modules::Modules(Arc::clone(&modules))),
        push_every,
        Arc::new(SystemClock),
    );
    let host = flags.host.clone().unwrap_or_else(|| listen.default_host());
    let mut gateway = gateway::Gateway::bind(listen.clone(), gateway::Limits::default()).await?;
    // On TCP the host still gets a Unix socket, for `bootstrap`'s first device (§7.3).
    if !matches!(listen, gateway::Listen::Unix(_)) {
        gateway = gateway.with_admin_socket(&state_dir(db).join("admin.sock"))?;
    }
    if flags.iroh {
        gateway = with_iroh(gateway, db, &flags).await?;
    }
    tracing::info!(listen = ?ListenLog(&listen), %host, "serving");
    let health = Arc::new(ainkrad_core_server::health::Health::new(db));
    let scheduler = Scheduler {
        pool: pool.clone(),
        clock: SystemClock,
        every: tick,
        health: Some(Arc::clone(&health)),
    };
    // Dropping `stop` ends both loops.
    let (stop, mut stopped) = tokio::sync::watch::channel(());
    let mut stopped_push = stopped.clone();
    let mut stopped_jobs = stopped.clone();
    let stopped_anchor = stopped.clone();
    // The jobs of the mounted modules come from `Module::jobs`; the platform's own (the agent
    // wake queue) ride the same registry, as a module that is not mounted.
    let wake_jobs = Arc::new(ainkrad_core_server::agents::wake::WakeJobs::default());
    let scheduled: Vec<Arc<dyn Module>> = modules
        .iter()
        .cloned()
        .chain([Arc::clone(&wake_jobs) as Arc<dyn Module>])
        .collect();
    ainkrad_core_server::jobs::register(&pool, &SystemClock.now(), &scheduled).await?;
    // A sign-in the last run left in `storing` is settled now: nothing is in flight at startup.
    let now = ainkrad_core_server::scheduler::unix_secs(&SystemClock.now()).unwrap_or(0);
    ainkrad_core_server::store::logins::settle_leftover(&pool, AuditActor::System, now).await?;
    let pushing = tokio::spawn(async move {
        pusher
            .run(async { drop(stopped_push.changed().await) })
            .await
    });
    let ticking =
        tokio::spawn(async move { scheduler.run(async { drop(stopped.changed().await) }).await });
    // The Core identity is sealed under the master key: without it the Core does not start
    // (no plaintext fallback, no new identity: pinned clients would see core_identity_mismatch).
    let seal = SecretBox::for_home(state_dir(db))?;
    let identity = Arc::new(ainkrad_core_server::auth::Identity::load_or_create(
        state_dir(db),
        &seal,
    )?);
    tracing::info!(core_fp = identity.fp, "Core identity");
    ainkrad_core_server::auth::identity::audit_switch(&pool, &identity).await;
    if let Some(r) = &identity.rotation {
        // This serve announces the statement: the window counts from the first one that does.
        if ainkrad_core_server::auth::Identity::announce(state_dir(db), SystemClock.unix())? {
            let details = serde_json::json!({"new_fp": r.new_fp, "not_before": r.not_before,
                "window_secs": ainkrad_core_server::auth::identity::WINDOW});
            ainkrad_core_server::auth::identity::audit_logged(&pool, "announced", details).await;
        }
        tracing::warn!(
            new_fp = r.new_fp,
            "Core identity rotation pending: runners get the statement; the new key takes over at \
             the first start a full window after the first announcement"
        );
    }
    // Off-box anchors of the audit chain head (E1-10.4), only with the backup bucket configured.
    // A bad bucket setting is logged, never fatal: the Core and its audit log do not depend on it.
    let anchor_secs = store::settings::value(
        &pool,
        ainkrad_core::settings::Key::AuditAnchorIntervalSecs,
        ainkrad_core::settings::Scope::Server,
    )
    .await;
    match (
        ainkrad_core_server::ops::s3::Bucket::from_env(),
        anchor_secs,
    ) {
        (Ok(Some(bucket)), Ok(secs)) => {
            let job = ainkrad_core_server::ops::anchor::AnchorJob {
                pool: pool.clone(),
                home: state_dir(db).to_path_buf(),
                identity: Arc::clone(&identity),
                sinks: ainkrad_core_server::ops::anchor::Sinks {
                    bucket: Some(bucket),
                    file: std::env::var_os("AINKRAD_ANCHOR_FILE")
                        .filter(|v| !v.is_empty())
                        .map(Into::into),
                },
                clock: SystemClock,
                interval: Duration::from_secs(secs as u64),
            };
            let mut stopped_anchor = stopped_anchor;
            tokio::spawn(async move {
                job.run(async { drop(stopped_anchor.changed().await) })
                    .await;
            });
        }
        (Ok(None), _) => {}
        (Err(e), _) => {
            tracing::warn!(error = %e, "audit anchors are off: the backup bucket setting is unusable")
        }
        (_, Err(e)) => {
            tracing::warn!(error = %e, "audit anchors are off: the anchor interval setting is unreadable")
        }
    }
    let mut app = App::new(pool, Arc::new(SystemClock), host, identity);
    app.limits = limits;
    app.health = health;
    app.modules = Arc::clone(&modules);
    if flags.plain_runner {
        tracing::warn!("runners may connect over plain HTTP from loopback (--allow-plain-runner)");
    }
    if flags.plain_runner || flags.max_host_load.is_some() {
        let default = ainkrad_core_server::hub::HubConfig::default();
        app.hub = Arc::new(ainkrad_core_server::hub::Hub::new(
            ainkrad_core_server::hub::HubConfig {
                allow_plain_loopback: flags.plain_runner,
                max_host_load: flags.max_host_load.unwrap_or(default.max_host_load),
                ..default
            },
        ));
    }
    let master = ainkrad_core_server::ops::config::Home(state_dir(db).to_path_buf()).master_key();
    app.secrets = ainkrad_core_server::ops::secretbox::SecretBox::for_serve(&master).map(Arc::new);
    // Ainkrad's OAuth apps (C5): the sealed config goes into the shared adapters.
    if let Err(e) = ainkrad_core_server::connections::apps::reload(&app).await {
        tracing::warn!(error = ?e, "the connection apps' config was not loaded");
    }
    if let Some(list) = flags.trusted_proxies {
        app.trusted_proxies = list.into();
    }
    if !flags.origins.is_empty() {
        app.origins = app.origins.iter().cloned().chain(flags.origins).collect();
    }
    if flags.passkeys {
        let loopback = match &listen {
            gateway::Listen::Unix(_) => true,
            gateway::Listen::Tcp(addr) => addr
                .parse::<std::net::SocketAddr>()
                .is_ok_and(|a| a.ip().is_loopback()),
            gateway::Listen::Public { .. } => false,
        };
        let passkeys = ainkrad_core_server::auth::web::Passkeys::new(&app.host, loopback)?;
        tracing::info!(
            rp_id = passkeys.rp_id,
            origin = passkeys.origin,
            "passkeys on"
        );
        app.passkeys = Some(Arc::new(passkeys));
    }
    app.mirrors = Some(Arc::new(ainkrad_core_server::mirrors::Mirrors::new(
        state_dir(db).join("mirrors"),
    )));
    // Every agent session not over is supervised again: its runner re-claims it (E2-08.5). Only
    // once the app is whole: each supervisor keeps a copy of it, and one made before the repo
    // copies were attached failed every project session an update interrupted with "this Core
    // keeps no repo copies" (2026-12-03).
    let supervised = ainkrad_core_server::agents::resume_all(&app).await?;
    tracing::info!(supervised, "agent sessions");
    tokio::spawn(ainkrad_core_server::api::v1::terminal_sweep_loop(
        app.clone(),
    ));
    tokio::spawn(ainkrad_core_server::mirrors::sweep_loop(app.clone()));
    tokio::spawn(ainkrad_core_server::runs::sweep_loop(app.clone()));
    tokio::spawn(ainkrad_core_server::hardware::changed_loop(app.clone()));
    // A removed account is wiped for real when its Undo window ends, and at once on a stop below.
    tokio::spawn(ainkrad_core_server::agents::account_wipe::sweep_loop(
        app.clone(),
    ));
    tokio::spawn(ainkrad_core_server::runner_update::sweep_loop(app.clone()));
    tokio::spawn(ainkrad_core_server::agents::plan_check::refresh_loop(
        app.clone(),
    ));
    for m in modules.iter() {
        m.attach(&app);
    }
    wake_jobs.attach(&app);
    // After the attach: a queued job finds its module's app, also the first one after a restart.
    let engine = ainkrad_core_server::jobs::Engine::new(
        app.pool.clone(),
        Arc::new(SystemClock),
        &scheduled,
        Default::default(),
    );
    let working = tokio::spawn(async move {
        engine
            .run(async { drop(stopped_jobs.changed().await) })
            .await
    });
    if let Some(domain) = &flags.projects_domain {
        let read = |ext: &str| {
            let path = format!("{PROJECTS_CERT}.{ext}");
            std::fs::read_to_string(&path).map_err(|e| format!("reading {path}: {e}"))
        };
        private_key(&format!("{PROJECTS_CERT}.key"))?;
        let cert = gateway::tls::Cert::from_pem(&read("pem")?, &read("key")?)
            .map_err(|e| format!("the projects certificate: {e}"))?;
        let dial = Arc::new(gateway::projects::HubDial(Arc::clone(&app.hub)));
        let router = gateway::projects::router(app.clone(), dial, domain);
        let only_from =
            (!flags.projects_direct).then(|| gateway::projects::edge(&app.trusted_proxies));
        gateway = gateway.with_projects(domain, cert, router, only_from)?;
        tracing::info!(%domain, "serving project hosts");
    }
    let (closing, pool) = (Arc::clone(&app.closing), app.pool.clone());
    let hub = Arc::clone(&app.hub);
    let wiping = app.clone();
    let server = gateway.serve(router(app), Arc::clone(&closing), gateway::SHUTDOWN_GRACE);
    tokio::pin!(server);
    tokio::select! {
        served = &mut server => served?,
        () = stop_signal() => {
            tracing::info!("stopping: finishing requests in flight, closing sockets");
            // Stops accepting; event sockets close themselves (`App::closing`); requests in
            // flight get the grace.
            closing.send_replace(true);
            server.await?;
        }
    }
    // Removed accounts do not outlive the Core: wiped now (their Undo window ends with it), while the
    // runners are still connected to be asked to delete a bound login.
    ainkrad_core_server::agents::account_wipe::sweep(&wiping, true).await;
    // Upgraded sockets outlive the server's drain: let each runner connection write its
    // `runner.disconnected` before the pool closes.
    hub.drained(std::time::Duration::from_secs(5)).await;
    drop(stop);
    ticking.await?;
    working.await?;
    pushing.await?;
    // Folds the WAL back into the database file, so a stopped server leaves one file.
    sqlx::query("PRAGMA wal_checkpoint(TRUNCATE)")
        .execute(&pool)
        .await?;
    pool.close().await;
    tracing::info!("stopped");
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::{enabled, private_key, serve_flags};

    #[test]
    fn a_projects_key_readable_by_group_or_others_is_refused() {
        use std::os::unix::fs::PermissionsExt;
        let key = std::env::temp_dir().join(format!("ainkrad-key-{}.key", std::process::id()));
        std::fs::write(&key, "x").unwrap();
        let path = key.to_str().unwrap();
        for (mode, ok) in [(0o600, true), (0o400, true), (0o640, false), (0o604, false)] {
            std::fs::set_permissions(&key, std::fs::Permissions::from_mode(mode)).unwrap();
            assert_eq!(private_key(path).is_ok(), ok, "{mode:o}");
        }
        std::fs::remove_file(&key).unwrap();
        assert!(private_key(path).is_err(), "a missing key is an error");
    }

    #[test]
    fn project_hosts_come_only_through_the_edge_unless_allowed_direct() {
        assert!(
            !serve_flags(&["--projects-domain", "p.test"])
                .unwrap()
                .projects_direct
        );
        let s = serve_flags(&["--projects-domain", "p.test", "--projects-allow-direct"]).unwrap();
        assert!(s.projects_direct);
    }

    #[test]
    fn modules_are_off_unless_asked_for_and_unknown_ids_are_refused() {
        assert!(serve_flags(&[]).unwrap().modules.is_empty());
        let s = serve_flags(&["--enable-module", "citadel,ops"]).unwrap();
        assert_eq!(s.modules, ["citadel", "ops"]);
        assert!(enabled(Vec::new(), &[]).unwrap().is_empty());
        assert!(enabled(Vec::new(), &["citadel".into()]).is_err());
    }

    #[test]
    fn iroh_is_off_unless_asked_for() {
        let s = serve_flags(&[]).unwrap();
        assert!(!s.iroh && s.iroh_relays.is_empty() && s.iroh_bind.is_empty());
        assert!(serve_flags(&["--iroh"]).unwrap().iroh);
        // Its options mean nothing without it.
        assert!(serve_flags(&["--iroh-relay", "https://relay.example.test"]).is_none());
        assert!(serve_flags(&["--iroh-bind", "0.0.0.0:7000"]).is_none());
        let s = serve_flags(&["--iroh", "--iroh-relay", "https://relay.example.test"]).unwrap();
        assert_eq!(s.iroh_relays, ["https://relay.example.test"]);
    }
}
