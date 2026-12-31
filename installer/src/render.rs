// SPDX-License-Identifier: BSD-3-Clause

//! `render`: a manifest and the answers made into a Docker Compose project.
//!
//! What it writes into the install's directory:
//!
//! - `compose.yaml`: a pure function of the manifest, the answers and the
//!   internal network, so the same three give the same bytes. It holds no
//!   secret: containers get theirs from `env/<container>.env`.
//! - `config/<container>/<file>`: the entry's `Caddyfile` and start page,
//!   the database's `databases.sh`, the list of what the backup leaves out,
//!   and the files the manifest itself carries. No secret is in them either.
//! - `secrets/<name>`: see `secrets.rs`.
//! - `env/<container>.env`: the secret variables of each container.
//!
//! Secret files and env files are readable by their owner only. No secret
//! is ever printed.

use std::collections::{BTreeMap, BTreeSet};
use std::fs;
use std::net::{IpAddr, SocketAddr};
use std::path::Path;

use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};

use crate::answers::Answers;
use crate::files::{self, make_private_dir, walk, Mode};
use crate::manifest::{
    expand, Container, Context, Kind, Login, Manifest, Mount, Role, Root, Says, Secret, Service,
    Site, STYLES,
};
use crate::network::Subnet;
use crate::secrets::{self, Secrets};

/// Every container is on this network, which has no way out.
const INTERNAL: &str = "zerg";
/// The entry, and containers marked `egress`, are also on this one.
const EDGE: &str = "edge";
/// The job the renderer adds to make data directories and set their owners.
pub const PREPARE: &str = "prepare";
/// How it begins: with whether the data directory is this install's.
const CLAIM: &str = include_str!("claim.sh");
/// How it makes the folder of a household's own files.
const FOLDER: &str = include_str!("folder.sh");
/// The profile of the containers only the installer runs.
const TASK: &str = "task";
/// The label that holds the hash of what configures a container beside its
/// own settings. Compose starts a container anew when those change, not when
/// a file mounted into it does: with this, it sees that too.
const CONFIG_LABEL: &str = "zerg.config";
const HEADER: &str = "Written by zerg; it is written again at every run.";

/// What an install runs from. It says which secret goes where, and holds
/// none: it can be kept, compared and read.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Rendered {
    /// `compose.yaml` and what is in `config/`, by path.
    pub files: BTreeMap<String, String>,
    /// By container: its secret variables, and the name of the secret each
    /// one holds.
    pub env: BTreeMap<String, BTreeMap<String, String>>,
}

/// What a render did, for a person to read. No secret is in it.
#[derive(Debug, Default)]
pub struct Report {
    pub services: Vec<String>,
    pub containers: usize,
    pub files: usize,
    /// How many of the files this render wrote or removed; the rest were
    /// already as they should be.
    pub files_changed: usize,
    pub secrets_made: usize,
}

/// Renders into `out`: makes the secrets the services need that are not
/// there yet, then writes every file.
pub fn render_to(
    out: &Path,
    manifest: &Manifest,
    answers: &Answers,
    network: Subnet,
) -> Result<Report, String> {
    unix_only()?;
    let rendered = render(manifest, answers, network)?;
    let (secrets, secrets_made) =
        Secrets::open(&out.join("secrets"), &needed_secrets(manifest, answers))?;
    Ok(Report {
        services: manifest
            .services
            .iter()
            .filter(|s| s.wanted(answers))
            .map(|s| s.name.clone())
            .collect(),
        containers: manifest.wanted(answers).count(),
        files: rendered.files.len() + rendered.env.len(),
        files_changed: rendered.write(out, &secrets)?,
        secrets_made,
    })
}

/// Secrets are kept from everyone but their owner by Unix permissions; a
/// Windows file system has none of those, so nothing is written there.
pub fn unix_only() -> Result<(), String> {
    if cfg!(unix) {
        Ok(())
    } else {
        Err(
            "this keeps secrets readable by their owner only, which needs a Unix file \
             system: on Windows, run it inside the Linux the services run in"
                .into(),
        )
    }
}

pub fn render(m: &Manifest, a: &Answers, network: Subnet) -> Result<Rendered, String> {
    a.check()?;
    let r = Renderer { m, a, network };
    let mut files = BTreeMap::from([("compose.yaml".to_string(), r.compose()?)]);
    let mut env = BTreeMap::new();
    for (_, c) in m.wanted(a) {
        for (name, text) in r.config_files(c)? {
            files.insert(config_path(c, &name), text);
        }
        let vars = r.secret_vars(c);
        if !vars.is_empty() {
            env.insert(c.name.clone(), vars);
        }
    }
    Ok(Rendered { files, env })
}

/// The secrets the services the answers keep use, by name.
pub fn needed_secrets<'a>(m: &'a Manifest, a: &Answers) -> Vec<&'a Secret> {
    let names: BTreeSet<&str> = m.wanted(a).flat_map(|(_, c)| c.secrets_with(a)).collect();
    names.into_iter().filter_map(|n| m.secret(n)).collect()
}

impl Rendered {
    /// Writes it into `out`, and removes files an earlier render left in
    /// `config/` and `env/` that this one does not have (a service the
    /// answers dropped). Returns how many were written or removed: none when
    /// nothing changed.
    ///
    /// A variable whose secret is not there yet is left out: the login makes
    /// those of its clients when they are registered, and until then no
    /// container that needs them is started.
    pub fn write(&self, out: &Path, secrets: &Secrets) -> Result<usize, String> {
        let mut changed = 0;
        let mut kept = BTreeSet::new();
        let mut put = |rel: String, text: &str, mode: Mode| -> Result<(), String> {
            let path = out.join(&rel);
            if let Some(parent) = path.parent() {
                match mode {
                    Mode::Private => make_private_dir(parent)?,
                    Mode::Public => files::make_dir(parent)?,
                }
            }
            changed += usize::from(files::write(&path, text, mode)?);
            kept.insert(path);
            Ok(())
        };
        for (rel, text) in &self.files {
            put(rel.clone(), text, Mode::Public)?;
        }
        for (container, vars) in &self.env {
            let text: String = vars
                .iter()
                .filter_map(|(var, name)| Some(format!("{var}={}\n", secrets.get(name)?)))
                .collect();
            put(env_path(container), &text, Mode::Private)?;
        }
        for top in ["config", "env"] {
            for path in walk(&out.join(top)) {
                if !kept.contains(&path) {
                    fs::remove_file(&path).map_err(|e| format!("{}: {e}", path.display()))?;
                    changed += 1;
                    if let Some(parent) = path.parent() {
                        // Removed only if now empty.
                        let _ = fs::remove_dir(parent);
                    }
                }
            }
        }
        Ok(changed)
    }
}

fn config_path(c: &Container, file: &str) -> String {
    format!("config/{}/{file}", c.name)
}

fn env_path(container: &str) -> String {
    format!("env/{container}.env")
}

fn database_password_var(database: &str) -> String {
    format!("ZERG_DB_{}_PASSWORD", database.to_ascii_uppercase())
}

// ------------------------------------------------------------- compose

#[derive(Serialize)]
struct Compose {
    name: String,
    services: BTreeMap<String, ComposeService>,
    networks: BTreeMap<&'static str, Network>,
}

#[derive(Serialize)]
struct Network {
    #[serde(skip_serializing_if = "std::ops::Not::not")]
    internal: bool,
    #[serde(skip_serializing_if = "Option::is_none")]
    ipam: Option<Ipam>,
}

#[derive(Serialize)]
struct Ipam {
    config: [Range; 1],
}

#[derive(Serialize)]
struct Range {
    subnet: String,
    gateway: String,
    /// What the engine gives out by itself.
    ip_range: String,
}

#[derive(Serialize, Default)]
struct ComposeService {
    image: String,
    #[serde(skip_serializing_if = "Vec::is_empty")]
    profiles: Vec<&'static str>,
    #[serde(skip_serializing_if = "Option::is_none")]
    user: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    entrypoint: Option<Vec<String>>,
    #[serde(skip_serializing_if = "Option::is_none")]
    command: Option<Vec<String>>,
    #[serde(skip_serializing_if = "BTreeMap::is_empty")]
    environment: BTreeMap<String, String>,
    #[serde(skip_serializing_if = "Vec::is_empty")]
    env_file: Vec<String>,
    #[serde(skip_serializing_if = "Vec::is_empty")]
    ports: Vec<String>,
    #[serde(skip_serializing_if = "Vec::is_empty")]
    volumes: Vec<Volume>,
    #[serde(skip_serializing_if = "Vec::is_empty")]
    tmpfs: Vec<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    network_mode: Option<&'static str>,
    #[serde(skip_serializing_if = "BTreeMap::is_empty")]
    networks: BTreeMap<&'static str, Attachment>,
    #[serde(skip_serializing_if = "BTreeMap::is_empty")]
    depends_on: BTreeMap<String, Dependency>,
    #[serde(skip_serializing_if = "Option::is_none")]
    healthcheck: Option<Healthcheck>,
    #[serde(skip_serializing_if = "BTreeMap::is_empty")]
    labels: BTreeMap<&'static str, String>,
    logging: Logging,
    mem_limit: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    stop_signal: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    stop_grace_period: Option<String>,
    restart: &'static str,
}

#[derive(Serialize)]
#[serde(untagged)]
enum Volume {
    /// `source:target`. The engine makes the source if it is not there.
    Short(String),
    /// One that has to be there: if a disk is not connected, the container
    /// does not start, and fills no folder that only has the same path.
    There {
        r#type: &'static str,
        source: String,
        target: String,
        #[serde(skip_serializing_if = "std::ops::Not::not")]
        read_only: bool,
        bind: Bind,
    },
}

#[derive(Serialize)]
struct Bind {
    create_host_path: bool,
}

impl Volume {
    fn there(source: &str, target: &str, read_only: bool) -> Volume {
        Volume::There {
            r#type: "bind",
            source: source.into(),
            target: target.into(),
            read_only,
            bind: Bind {
                create_host_path: false,
            },
        }
    }
}

/// Where a container's messages go. Docker's default keeps them for ever,
/// and a busy service fills the disk in time.
#[derive(Serialize)]
struct Logging {
    driver: &'static str,
    #[serde(skip_serializing_if = "BTreeMap::is_empty")]
    options: BTreeMap<&'static str, &'static str>,
}

/// The engine's own store: the last 50 MB of each container.
impl Default for Logging {
    fn default() -> Logging {
        Logging {
            driver: "local",
            options: BTreeMap::from([("max-size", "10m"), ("max-file", "5")]),
        }
    }
}

impl Logging {
    /// For what prints secrets to the installer.
    fn none() -> Logging {
        Logging {
            driver: "none",
            options: BTreeMap::new(),
        }
    }
}

#[derive(Serialize, Default)]
struct Attachment {
    #[serde(skip_serializing_if = "Option::is_none")]
    ipv4_address: Option<String>,
    #[serde(skip_serializing_if = "Vec::is_empty")]
    aliases: Vec<String>,
}

#[derive(Serialize)]
struct Dependency {
    condition: &'static str,
}

const HEALTHY: Dependency = Dependency {
    condition: "service_healthy",
};
const DONE: Dependency = Dependency {
    condition: "service_completed_successfully",
};

#[derive(Serialize)]
struct Healthcheck {
    test: Vec<String>,
    interval: String,
    timeout: String,
    retries: u32,
    start_period: String,
    start_interval: &'static str,
}

/// Compose reads `$` in its file as the start of a variable; the
/// manifest's strings mean it literally.
fn literal(s: &str) -> String {
    s.replace('$', "$$")
}

/// The hash of what configures a container, by name.
fn config_hash(parts: &BTreeMap<String, String>) -> String {
    let mut h = Sha256::new();
    for (name, text) in parts {
        // The lengths keep one part's end from passing as another's start.
        for part in [name, text] {
            h.update((part.len() as u64).to_le_bytes());
            h.update(part);
        }
    }
    h.finalize().iter().map(|b| format!("{b:02x}")).collect()
}

/// The bind address as Compose's port syntax takes it: an IPv6 address in
/// brackets, so its colons are not read as separators.
fn bind_address(bind: &str) -> String {
    match bind.parse::<IpAddr>() {
        Ok(IpAddr::V6(v6)) => format!("[{v6}]"),
        _ => bind.to_string(),
    }
}

/// The routes of the containers the answers keep, by host.
pub fn routes<'a>(
    m: &'a Manifest,
    a: &'a Answers,
) -> impl Iterator<Item = (&'a Container, &'a crate::manifest::Route)> {
    let mut v: Vec<_> = m
        .wanted(a)
        .filter_map(|(_, c)| c.route.as_ref().map(|r| (c, r)))
        .collect();
    v.sort_by(|x, y| x.1.host.cmp(&y.1.host));
    v.into_iter()
}

/// The pages the entry serves itself, by host.
pub fn sites<'a>(m: &'a Manifest, a: &'a Answers) -> impl Iterator<Item = &'a Site> {
    let mut v: Vec<_> = m.wanted(a).flat_map(|(_, c)| &c.sites).collect();
    v.sort_by(|x, y| x.host.cmp(&y.host));
    v.into_iter()
}

struct Renderer<'a> {
    m: &'a Manifest,
    a: &'a Answers,
    network: Subnet,
}

impl Renderer<'_> {
    /// Where a data mount is on the machine: under the data directory of its
    /// own service, or of the service it names.
    fn data_path(&self, s: &Service, mount: &Mount) -> Option<String> {
        let service = mount.service.as_deref().unwrap_or(&s.name);
        Some(format!(
            "{}/{service}/{}",
            self.a.data_dir,
            mount.data.as_deref()?
        ))
    }

    /// Where the household's own files are.
    fn folder(&self) -> &str {
        let home = self.a.home.as_ref();
        home.and_then(|h| h.folder_here())
            .expect("checked: only what the answers keep mounts it")
    }

    /// Where a program on the household's file server finds the gateway, and
    /// the option it is told that with.
    fn outside<'c>(&self, c: &'c Container) -> Option<(&'c str, SocketAddr)> {
        let out = c.from_outside.as_ref()?;
        let elsewhere = self.a.home.as_ref()?.elsewhere.as_ref()?;
        let at = SocketAddr::new(elsewhere.address, c.ports[&out.port]);
        Some((&out.option, at))
    }

    fn image(&self, c: &Container) -> Result<String, String> {
        self.m.image(c, self.a).ok_or_else(|| {
            let name = c.image_of.as_ref().unwrap_or(&c.name);
            format!("no image is named for {name}: `zerg setup` asks for it")
        })
    }

    /// A container's secret variables, by the secret each holds. The
    /// database is also given every password of the databases it makes.
    fn secret_vars(&self, c: &Container) -> BTreeMap<String, String> {
        let own = c.secret_env_with(self.a);
        let mut vars: BTreeMap<_, _> = own.map(|(k, v)| (k.clone(), v.clone())).collect();
        if let Some(o) = &c.oidc {
            vars.insert(o.id_env.clone(), secrets::client_id(&o.key));
            vars.insert(o.secret_env.clone(), secrets::client_secret(&o.key));
        }
        if c.role == Some(Role::Database) {
            for d in self.databases() {
                vars.insert(database_password_var(&d.name), d.password.clone());
            }
        }
        vars
    }

    fn databases(&self) -> Vec<&crate::manifest::DatabaseUse> {
        let mut v: Vec<_> = self
            .m
            .wanted(self.a)
            .filter_map(|(_, c)| c.database.as_ref())
            .collect();
        v.sort_by(|x, y| x.name.cmp(&y.name));
        v
    }

    /// The configuration files of a container, by name: the manifest's with
    /// their placeholders filled, and those its role has the renderer write.
    fn config_files(&self, c: &Container) -> Result<BTreeMap<String, String>, String> {
        let ctx = self.m.context(self.a, self.network);
        let mut files = BTreeMap::new();
        for (name, text) in &c.files {
            files.insert(name.clone(), expand(text, &ctx)?);
        }
        for name in c.role.map_or(&[][..], Role::generated_files) {
            let text = match *name {
                "Caddyfile" => self.caddyfile()?,
                "index.html" => crate::start_page::start_page(self.m, self.a),
                "databases.sh" => self.databases_sh(),
                "not-backed-up" => self.not_backed_up(),
                other => unreachable!("{other} has no renderer"),
            };
            files.insert((*name).into(), text);
        }
        Ok(files)
    }

    /// What starts a container anew when it changes, beside its settings:
    /// its files, and what the jobs do whose work it starts from.
    fn config(&self, c: &Container) -> Result<BTreeMap<String, String>, String> {
        let mut parts = self.config_files(c)?;
        for job in self.m.waits_for(c, self.a) {
            if job.kind == Kind::Job {
                parts.insert(
                    format!("job {}", job.name),
                    format!("{}\n{:?}", self.image(job)?, job.command),
                );
            }
        }
        Ok(parts)
    }

    /// `compose.yaml`.
    fn compose(&self) -> Result<String, String> {
        let mut services = BTreeMap::new();
        for (s, c) in self.m.wanted(self.a) {
            services.insert(c.name.clone(), self.container(s, c)?);
        }
        services.insert(PREPARE.into(), self.prepare()?);
        let internal = Network {
            internal: true,
            ipam: Some(Ipam {
                config: [Range {
                    subnet: self.network.to_string(),
                    gateway: self.network.gateway().to_string(),
                    ip_range: self.network.given_out(),
                }],
            }),
        };
        let edge = Network {
            internal: false,
            ipam: None,
        };
        let compose = Compose {
            name: self.a.project.clone(),
            services,
            networks: BTreeMap::from([(INTERNAL, internal), (EDGE, edge)]),
        };
        let yaml = serde_norway::to_string(&compose).map_err(|e| format!("compose: {e}"))?;
        Ok(format!("# {HEADER}\n{yaml}"))
    }

    fn container(&self, s: &Service, c: &Container) -> Result<ComposeService, String> {
        let a = self.a;
        let ctx = self.m.context(a, self.network);
        let fill = |list: &Option<Vec<String>>| -> Result<Option<Vec<String>>, String> {
            list.as_ref()
                .map(|l| {
                    l.iter()
                        .map(|s| expand(s, &ctx).map(|s| literal(&s)))
                        .collect()
                })
                .transpose()
        };

        let mut internal = Attachment::default();
        if c.role == Some(Role::Entry) {
            // The services behind it know it by this address, and believe
            // what it says of where a request came from.
            internal.ipv4_address = Some(self.network.entry().to_string());
            // Inside, the public names lead to it too: step-ca reaches it
            // by them to check a certificate request, and the services
            // reach the login.
            internal.aliases = std::iter::once(a.portal_domain.clone())
                .chain(routes(self.m, a).map(|(_, r)| a.name_of(&r.host)))
                .chain(sites(self.m, a).map(|s| a.name_of(&s.host)))
                .collect();
        }
        if c.role == Some(Role::Gateway) {
            internal.ipv4_address = Some(self.network.home_gateway().to_string());
        }
        let mut networks = BTreeMap::from([(INTERNAL, internal)]);
        let outside = self.outside(c);
        if c.egress || !c.publish.is_empty() || c.direct.is_some() || outside.is_some() {
            networks.insert(EDGE, Attachment::default());
        }
        let network_mode = c.on_the_machines_network.as_ref().map(|_| "host");
        if network_mode.is_some() {
            networks.clear();
        }

        let mut depends_on: BTreeMap<String, Dependency> = self
            .m
            .waits_for(c, a)
            .map(|d| {
                let condition = match d.kind {
                    Kind::Service => HEALTHY,
                    Kind::Job | Kind::Task => DONE,
                };
                (d.name.clone(), condition)
            })
            .collect();
        let made = |mt: &Mount| mt.owner.is_some() || mt.root == Some(Root::Folder);
        if c.mounts.iter().any(made) {
            depends_on.insert(PREPARE.into(), DONE);
        }

        let volumes = self
            .m
            .mounts(c, a)
            .map(|mt| {
                if mt.root == Some(Root::Folder) {
                    return Volume::there(self.folder(), &mt.at, mt.read_only);
                }
                let (source, ro) = match (&mt.data, &mt.file, mt.root) {
                    (Some(_), _, _) => (self.data_path(s, mt).expect("data"), mt.read_only),
                    (_, Some(f), _) => (format!("./{}", config_path(c, f)), true),
                    (_, _, Some(Root::Data)) => (a.data_dir.clone(), mt.read_only),
                    (_, _, Some(Root::Backup)) => (a.backup_dir.clone(), mt.read_only),
                    // Compose takes it from where the project is.
                    (_, _, Some(Root::Install)) => (".".into(), true),
                    (_, _, Some(Root::Folder)) => unreachable!("mounted above"),
                    _ => unreachable!("a validated mount has a source"),
                };
                Volume::Short(format!("{source}:{}{}", mt.at, if ro { ":ro" } else { "" }))
            })
            .collect();

        let ports = c
            .publish
            .iter()
            .map(|p| {
                let host = if p == "https" {
                    a.entry.https_port
                } else {
                    a.entry.http_port
                };
                format!("{}:{host}:{}", bind_address(&a.entry.bind), c.ports[p])
            })
            .chain(outside.iter().map(|(_, at)| {
                let port = at.port();
                // An entry that is kept to one address says that this machine
                // is not to be open on all. The file server's way in may be
                // by another of them.
                let on = match a.entry.bind.parse::<IpAddr>() {
                    Ok(bind) if !bind.is_unspecified() => bind_address(&at.ip().to_string()),
                    _ => bind_address(&a.entry.bind),
                };
                format!("{on}:{port}:{port}/udp")
            }))
            .chain(c.direct_ports().map(|(kind, port)| {
                format!("{}:{port}:{port}/{kind}", bind_address(&a.entry.bind))
            }))
            .collect();
        let mut command: Option<Vec<String>> = fill(&c.command)?;
        if let Some((option, at)) = outside {
            let more = [option.to_string(), at.to_string()];
            command.get_or_insert_default().extend(more);
        }

        let config = self.config(c)?;
        let labels = (!config.is_empty()).then(|| (CONFIG_LABEL, config_hash(&config)));
        Ok(ComposeService {
            image: self.image(c)?,
            profiles: match c.kind {
                Kind::Task => vec![TASK],
                Kind::Service | Kind::Job => Vec::new(),
            },
            user: c.user.as_ref().map(|u| expand(u, &ctx)).transpose()?,
            entrypoint: fill(&c.entrypoint)?,
            command,
            environment: c
                .env_with(a)
                .map(|(k, v)| Ok((k.clone(), literal(&expand(v, &ctx)?))))
                .collect::<Result<_, String>>()?,
            env_file: (!self.secret_vars(c).is_empty())
                .then(|| format!("./{}", env_path(&c.name)))
                .into_iter()
                .collect(),
            ports,
            volumes,
            tmpfs: c.tmpfs.clone(),
            network_mode,
            networks,
            depends_on,
            healthcheck: c.health.as_ref().map(|h| Healthcheck {
                test: std::iter::once("CMD".to_string())
                    .chain(h.test.iter().map(|t| literal(t)))
                    .collect(),
                interval: h.interval.clone(),
                timeout: h.timeout.clone(),
                retries: h.retries,
                start_period: h.start_period.clone(),
                start_interval: "2s",
            }),
            labels: labels.into_iter().collect(),
            logging: match c.kind {
                Kind::Task => Logging::none(),
                Kind::Service | Kind::Job => Logging::default(),
            },
            mem_limit: c.memory.clone(),
            stop_signal: c.stop.as_ref().and_then(|s| s.signal.clone()),
            stop_grace_period: c.stop.as_ref().and_then(|s| s.grace.clone()),
            restart: match c.kind {
                Kind::Service => "unless-stopped",
                Kind::Job | Kind::Task => "no",
            },
        })
    }

    /// The job that makes the data directories that must belong to a given
    /// owner, and gives them to it.
    fn prepare(&self) -> Result<ComposeService, String> {
        let ctx = self.m.context(self.a, self.network);
        let mut owned = BTreeSet::new();
        let mut beside = false;
        for (s, c) in self.m.wanted(self.a) {
            for mt in &c.mounts {
                if let Some((path, owner)) = self.data_path(s, mt).zip(mt.owner.as_ref()) {
                    owned.insert((path, expand(owner, &ctx)?));
                }
                beside |= mt.root == Some(Root::Folder);
            }
        }
        let (_, helper) = self
            .m
            .container(&self.m.helper)
            .expect("a validated helper");
        let inside = |p: &str| format!("/zerg-data{}", &p[self.a.data_dir.len()..]);
        // What the services keep is no other user's of this machine to read.
        // The containers do not need the way in: the engine mounts their
        // directories as root.
        let mut script = format!("{CLAIM}chmod 700 /zerg-data");
        for (p, owner) in &owned {
            let p = inside(p);
            script += &format!("\nmkdir -p {p}\nchown {owner} {p}");
        }
        let mut volumes = vec![Volume::Short(format!("{}:/zerg-data", self.a.data_dir))];
        let here = self.a.home.as_ref().filter(|h| h.elsewhere.is_none());
        if let (true, Some(home)) = (beside, here) {
            let (dir, name) = home.folder.rsplit_once('/').expect("an absolute path");
            let dir = if dir.is_empty() { "/" } else { dir };
            volumes.push(Volume::Short(format!("{dir}:/zerg-folder")));
            let word = |s: &str| format!("'{}'", s.replace('\'', r"'\''"));
            script += &format!(
                "\n{FOLDER}folder {} {} {}",
                word(&home.folder),
                word(&format!("/zerg-folder/{name}")),
                home.files_user
            );
        }
        Ok(ComposeService {
            image: self.image(helper)?,
            // What follows it are its arguments: none, unless it is asked
            // whose the directory is.
            entrypoint: Some(vec![
                "sh".into(),
                "-c".into(),
                literal(&script),
                PREPARE.into(),
            ]),
            volumes,
            network_mode: Some("none"),
            mem_limit: "128m".into(),
            restart: "no",
            ..ComposeService::default()
        })
    }

    // --------------------------------------------------------- entry

    /// The entry's configuration. A route behind forward_auth is never
    /// written without it: with no forward_auth container to ask, this
    /// fails rather than let everyone through.
    fn caddyfile(&self) -> Result<String, String> {
        let (m, a) = (self.m, self.a);
        // Redirects to https are written out below, since Caddy's own do
        // not know the port the machine gives it. No HTTP/3: it would be
        // offered to browsers, and is on a port that is not published.
        let mut s = format!(
            "# {HEADER}\n{{\n\tauto_https disable_redirects\n\tservers {{\n\t\tprotocols h1 h2\n\t}}\n}}\n"
        );
        // Each site names its issuer. A global `acme_ca` or `cert_issuer` is
        // not enough: Caddy still gives names under .internal, .local and the
        // like certificates of its own, unless the site sets an issuer.
        let tls = m.own_authority(a);
        let import = match tls {
            Some(tls) => {
                s += &format!(
                    "\n(certificates) {{\n\ttls {{\n\t\tissuer acme {{\n\t\t\tdir {}\n\t\t\ttrusted_roots {}\n\t\t}}\n\t}}\n}}\n",
                    tls.acme_ca, tls.acme_ca_root
                );
                "\timport certificates\n"
            }
            None => "",
        };
        // Browsers name the port the machine gives the entry, when it is
        // not 443, and so do the services inside, which reach it by the
        // same address: it listens on both.
        let site = |name: &str| match a.entry.https_port {
            443 => name.to_string(),
            port => format!("{name}, {name}:{port}"),
        };
        // The start page, and with it the certificate to trust, which a
        // computer that does not trust it yet can only get without https.
        let ca = tls.and_then(|t| {
            let (dir, file) = t.acme_ca_root.rsplit_once('/')?;
            Some(format!(
                "\thandle /ca.crt {{\n\
                 \t\troot * {dir}\n\
                 \t\trewrite * /{file}\n\
                 \t\theader Content-Type application/x-x509-ca-cert\n\
                 \t\tfile_server\n\
                 \t}}\n"
            ))
        });
        s += &format!(
            "\n(start) {{\n{}\
             \thandle {{\n\
             \t\troot * /srv\n\
             \t\trewrite * /index.html\n\
             \t\tfile_server\n\
             \t}}\n\
             }}\n\
             \nhttp:// {{\n\timport start\n}}\n\
             \n{} {{\n{import}\timport start\n}}\n",
            ca.unwrap_or_default(),
            site(&a.portal_domain)
        );
        let auth = m
            .wanted(a)
            .find(|(_, c)| c.role == Some(Role::ForwardAuth))
            .and_then(|(_, c)| Some(format!("{}:{}", c.name, c.ports.get("http")?)));
        for (c, r) in routes(m, a) {
            let name = a.name_of(&r.host);
            let upstream = format!("{}:{}", c.name, c.ports[&r.port]);
            s += &format!(
                "\nhttp://{name} {{\n\tredir {}{{uri}}\n}}\n\n{} {{\n{import}",
                a.public_url(&r.host),
                site(&name)
            );
            if let Some(home) = &r.home {
                // For people alone: a service's pages may themselves have
                // something to ask of it at `/`.
                s += &format!(
                    "\t@home {{\n\
                     \t\tmethod GET\n\
                     \t\tpath /\n\
                     \t\theader Accept *text/html*\n\
                     \t}}\n\
                     \tredir @home {home}\n"
                );
            }
            match (&r.login, &auth) {
                (Login::ForwardAuth, None) => {
                    return Err(format!(
                        "route {} is behind forward_auth, but no forward_auth container with an http port is running",
                        r.host
                    ))
                }
                (Login::ForwardAuth, Some(auth)) => {
                    s += &format!(
                        "\thandle /oauth2/* {{\n\
                         \t\treverse_proxy {auth} {{\n\
                         \t\t\theader_up X-Real-IP {{remote_host}}\n\
                         \t\t\theader_up X-Forwarded-Uri {{uri}}\n\
                         \t\t}}\n\
                         \t}}\n\
                         \thandle {{\n\
                         \t\tforward_auth {auth} {{\n\
                         \t\t\turi /oauth2/auth\n\
                         \t\t\theader_up X-Real-IP {{remote_host}}\n\
                         \t\t\tcopy_headers X-Auth-Request-User X-Auth-Request-Email\n\
                         \t\t\t@error status 401\n\
                         \t\t\thandle_response @error {{\n\
                         \t\t\t\tredir * /oauth2/sign_in?rd={{scheme}}://{{hostport}}{{uri}}\n\
                         \t\t\t}}\n\
                         \t\t}}\n\
                         \t\treverse_proxy {upstream}\n\
                         \t}}\n"
                    );
                }
                (Login::Oidc | Login::Own, _) => {
                    let below = m.wanted(a).filter_map(|(_, x)| Some((x, x.beneath.as_ref()?)));
                    let below: Vec<_> = below.filter(|(_, b)| b.host == r.host).collect();
                    for (x, b) in &below {
                        s += &format!(
                            "\t@{0} path {1} {1}/*\n\thandle @{0} {{\n\t\treverse_proxy {0}:{2}\n\t}}\n",
                            x.name, b.path, x.ports[&b.port]
                        );
                    }
                    s += &match below.is_empty() {
                        true => format!("\treverse_proxy {upstream}\n"),
                        false => format!("\thandle {{\n\t\treverse_proxy {upstream}\n\t}}\n"),
                    };
                }
            }
            s += "}\n";
        }
        let ctx = m.context(a, self.network);
        for page in sites(m, a) {
            let name = a.name_of(&page.host);
            s += &format!(
                "\nhttp://{name} {{\n\tredir {}{{uri}}\n}}\n\n{} {{\n{import}{}}}\n",
                a.public_url(&page.host),
                site(&name),
                self.site(page, &ctx)?
            );
        }
        Ok(s)
    }

    /// How a page of the entry's own is served.
    fn site(&self, page: &Site, ctx: &Context) -> Result<String, String> {
        const BY_CADDY: &str = "{styles}";
        let files = &page.files;
        let mut s = String::new();
        let mut policy = String::new();
        for (n, part) in page.policy.split(STYLES).enumerate() {
            if n > 0 {
                policy += BY_CADDY;
            }
            policy += &expand(part, ctx)?;
        }
        if policy.contains(BY_CADDY) {
            // Read at every request, since the files change without the
            // entry being told. What is no hash is not taken: with one such
            // word in its style-src, the page has none of its styles.
            s += &format!(
                "\tmap {{file.{files}/index.html}} {BY_CADDY} {{\n\
                 \t\t`~style-src 'self'((?: '(?:sha256-[A-Za-z0-9+/]{{43}}=|sha384-[A-Za-z0-9+/]{{64}}|sha512-[A-Za-z0-9+/]{{86}}==)')*)[;\"]` \"${{1}}\"\n\
                 \t\tdefault \"\"\n\
                 \t}}\n"
            );
        }
        s += &format!(
            "\theader Content-Security-Policy \"{policy}\"\n\theader Cache-Control no-cache\n"
        );
        for (path, says) in &page.says {
            s += &format!("\thandle {path} {{\n\t\theader Content-Type application/json\n");
            s += &match says {
                Says::Json(text) => format!("\t\trespond `{}`\n", expand(text, ctx)?),
                Says::File(file) => {
                    let (dir, file) = file.rsplit_once('/').expect("a validated path");
                    format!("\t\troot * {dir}\n\t\trewrite * /{file}\n\t\tfile_server\n")
                }
            };
            s += "\t}\n";
        }
        s += &format!("\thandle {{\n\t\troot * {files}\n\t\tfile_server\n\t}}\n");
        Ok(s)
    }

    // --------------------------------------------------------- database

    /// Run in PostgreSQL at every `zerg apply`: one role and one database
    /// for each container that asks for one, and, for a database that is
    /// still empty, what a restored backup has for it. The passwords come
    /// from the environment, not from this file.
    fn databases_sh(&self) -> String {
        let mut s = format!("#!/bin/sh\n# {HEADER}\n{}", include_str!("databases.sh"));
        for d in self.databases() {
            s += &format!(
                "database {} \"${}\"\n",
                d.name,
                database_password_var(&d.name)
            );
        }
        s
    }

    // --------------------------------------------------------- backup

    /// What the services' data has that the backup leaves out, as the
    /// container that takes it sees the data directory.
    fn not_backed_up(&self) -> String {
        let at = self
            .m
            .with_role(Role::Backup)
            .and_then(|(_, c)| c.mounts.iter().find(|mt| mt.root == Some(Root::Data)))
            .map_or("", |mt| mt.at.as_str());
        self.m
            .services
            .iter()
            .flat_map(|s| {
                s.not_backed_up
                    .iter()
                    .map(move |p| format!("{at}/{}/{p}\n", s.name))
            })
            .collect()
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::answers::{Meetings, Provider};
    use crate::files::Scratch;

    fn manifest() -> Manifest {
        Manifest::base()
    }

    /// Render writes only into its output directory; the data and backup
    /// directories are names in compose.yaml, never touched. So they are
    /// fixed here, whatever the temporary directory looks like (on Windows,
    /// `C:\…`, which the answers rightly refuse as a Linux path).
    fn answers() -> Answers {
        Answers {
            data_dir: "/srv/zerg-test/data".into(),
            backup_dir: "/srv/zerg-test/backup".into(),
            images: BTreeMap::from([("lair".into(), "registry.example.com/lair:1.0".into())]),
            ..Answers::default()
        }
    }

    fn everything() -> Answers {
        Answers {
            office: true,
            meetings: meetings(),
            model_provider: Provider::Kimi,
            search: true,
            ..answers()
        }
    }

    fn meetings() -> Option<Meetings> {
        Some(Meetings {
            address: "192.168.1.10".parse().unwrap(),
        })
    }

    fn rendered(m: &Manifest, a: &Answers) -> Rendered {
        render(m, a, Subnet::DEFAULT).unwrap()
    }

    fn compose(m: &Manifest, a: &Answers) -> String {
        rendered(m, a).files["compose.yaml"].clone()
    }

    fn caddyfile(a: &Answers) -> String {
        rendered(&manifest(), a).files["config/caddy/Caddyfile"].clone()
    }

    /// compose.yaml's services, by name.
    fn services(m: &Manifest, a: &Answers) -> serde_norway::Mapping {
        let c: serde_norway::Value = serde_norway::from_str(&compose(m, a)).unwrap();
        c["services"].as_mapping().unwrap().clone()
    }

    /// A container's environment, as compose.yaml gives it.
    fn environment(container: &str) -> BTreeMap<String, String> {
        services(&manifest(), &answers())[container]["environment"]
            .as_mapping()
            .unwrap()
            .iter()
            .map(|(k, v)| {
                (
                    k.as_str().unwrap().to_string(),
                    v.as_str().unwrap().to_string(),
                )
            })
            .collect()
    }

    fn scratch(name: &str) -> Scratch {
        Scratch::new(&format!("render-{name}"))
    }

    #[cfg(unix)]
    fn render_into(out: &Path, a: &Answers) -> Report {
        render_to(out, &manifest(), a, Subnet::DEFAULT).unwrap()
    }

    #[cfg(unix)]
    fn read_tree(dir: &Path) -> BTreeMap<String, String> {
        walk(dir)
            .into_iter()
            .map(|p| {
                (
                    p.strip_prefix(dir).unwrap().to_string_lossy().into_owned(),
                    fs::read_to_string(&p).unwrap(),
                )
            })
            .collect()
    }

    #[cfg(not(unix))]
    #[test]
    fn render_refuses_where_secrets_cannot_be_kept() {
        let out = scratch("not-unix");
        let err = render_to(&out, &manifest(), &answers(), Subnet::DEFAULT).unwrap_err();
        assert!(err.contains("Unix file system"), "{err}");
        assert!(!out.join("secrets").exists());
    }

    #[cfg(unix)]
    #[test]
    fn render_leaves_the_data_directories_alone() {
        let dir = scratch("alone");
        render_into(&dir.join("out"), &answers());
        assert!(!Path::new("/srv/zerg-test").exists());
    }

    #[cfg(unix)]
    #[test]
    fn a_whole_render_is_the_same_bytes_every_time() {
        let dir = scratch("again");
        let out = dir.join("out");
        assert!(render_into(&out, &answers()).secrets_made > 0);
        let first = read_tree(&out);
        let report = render_into(&out, &answers());
        assert_eq!(report.secrets_made, 0);
        assert_eq!(report.files_changed, 0);
        assert_eq!(read_tree(&out), first);
    }

    #[test]
    fn an_image_no_one_named_is_asked_for() {
        let mut a = answers();
        a.images.clear();
        let err = render(&manifest(), &a, Subnet::DEFAULT).unwrap_err();
        assert!(
            err.contains("no image is named for lair: `zerg setup`"),
            "{err}"
        );
    }

    #[test]
    fn the_answers_images_take_the_manifests_place() {
        let mut a = answers();
        a.images
            .insert("caddy".into(), "registry.example.com/caddy:2.11.9".into());
        let s = services(&manifest(), &a);
        let image = |c: &str| s[c]["image"].as_str().unwrap().to_string();
        for lair in ["lair", "lair-migrate", "lair-apply", "wiki-login-theme"] {
            assert_eq!(image(lair), "registry.example.com/lair:1.0", "{lair}");
        }
        assert_eq!(image("caddy"), "registry.example.com/caddy:2.11.9");
        assert_eq!(image(PREPARE), "registry.example.com/caddy:2.11.9");
        assert_eq!(image("postgres-dump"), image("postgres"));
    }

    #[test]
    fn optional_services_drop_out() {
        let m = manifest();
        let y = compose(&m, &everything());
        for c in ["onlyoffice", "higress", "livekit", "meilisearch"] {
            assert!(y.contains(c), "{c}");
        }
        assert!(caddyfile(&everything()).contains("gateway.zerg.internal"));
        // Nothing in the base tier uses them yet: each runs only when the
        // answers ask for it, and its secrets are made only then.
        let y = compose(&m, &answers());
        for c in ["onlyoffice", "higress", "livekit", "meilisearch"] {
            assert!(!y.contains(c), "{c}");
        }
        assert!(!caddyfile(&answers()).contains("office.zerg.internal"));
        assert!(!needed_secrets(&m, &answers()).iter().any(|s| {
            ["office-jwt-secret", "search-master-key", "meetings-secret"].contains(&s.name.as_str())
        }));
    }

    #[test]
    fn every_name_has_a_certificate_from_the_installs_ca() {
        let c = caddyfile(&answers());
        assert!(c.contains("\t\t\tdir https://step-ca:9000/acme/acme/directory\n"));
        assert!(c.contains("\t\t\ttrusted_roots /ca-certs/root_ca.crt\n"));
        // The start page and four routes: neither office nor the gateway is
        // in by default.
        let https = |l: &&str| l.contains("zerg.internal") && !l.starts_with("http://");
        let sites: Vec<&str> = c
            .lines()
            .filter(|l| l.ends_with(" {") && !l.starts_with('\t'))
            .filter(https)
            .collect();
        assert_eq!(sites.len(), 5, "{sites:?}");
        for site in sites {
            assert!(
                c.contains(&format!("\n{site}\n\timport certificates\n")),
                "{site}"
            );
        }
    }

    #[test]
    fn a_moved_port_is_the_same_inside_and_out() {
        let c = caddyfile(&answers());
        assert!(c.contains("\nwiki.zerg.internal {\n"), "{c}");
        assert!(c.contains("redir https://wiki.zerg.internal{uri}\n"), "{c}");
        let mut a = answers();
        a.entry.https_port = 8443;
        a.entry.http_port = 8080;
        let c = caddyfile(&a);
        assert!(
            c.contains("\nwiki.zerg.internal, wiki.zerg.internal:8443 {\n"),
            "{c}"
        );
        assert!(
            c.contains(
                "\nhttp://wiki.zerg.internal {\n\tredir https://wiki.zerg.internal:8443{uri}\n}"
            ),
            "{c}"
        );
        // The names lead to the entry from inside, too.
        let s = services(&manifest(), &a);
        let aliases = s["caddy"]["networks"][INTERNAL]["aliases"]
            .as_sequence()
            .unwrap();
        for name in ["zerg.internal", "login.zerg.internal", "wiki.zerg.internal"] {
            assert!(aliases.iter().any(|x| x.as_str() == Some(name)), "{name}");
        }
        assert_eq!(
            environment("lair")["LAIR_PUBLIC_URL"],
            "https://login.zerg.internal"
        );
    }

    #[test]
    fn the_entry_leads_people_to_a_services_pages_and_lets_its_calls_through() {
        let caddyfile = caddyfile(&answers());
        let site = caddyfile.split("\nobjects.zerg.internal {").nth(1).unwrap();
        let site = site.split("\n}\n").next().unwrap();
        let only = "\t@home {\n\t\tmethod GET\n\t\tpath /\n\t\theader Accept *text/html*\n\t}\n";
        assert!(
            site.contains(&format!("{only}\tredir @home /rustfs/console/\n")),
            "{site}"
        );
    }

    #[test]
    fn a_forward_auth_route_without_forward_auth_fails_closed() {
        // Past validation (which refuses both), the renderer still refuses.
        for edit in [
            |m: &mut Manifest| {
                for s in &mut m.services {
                    for c in &mut s.containers {
                        if c.name == "oauth2-proxy" {
                            c.ports.clear();
                        }
                    }
                }
            },
            |m: &mut Manifest| {
                for s in &mut m.services {
                    s.containers.retain(|c| c.name != "oauth2-proxy");
                }
            },
        ] {
            let mut m = manifest();
            edit(&mut m);
            let err = render(&m, &answers(), Subnet::DEFAULT).unwrap_err();
            assert!(
                err.contains("route objects is behind forward_auth"),
                "{err}"
            );
        }
    }

    #[test]
    fn only_administrators_get_past_forward_auth() {
        let env = environment("oauth2-proxy");
        assert_eq!(env["OAUTH2_PROXY_OIDC_GROUPS_CLAIM"], crate::lair::ROLES);
        assert_eq!(env["OAUTH2_PROXY_ALLOWED_GROUPS"], crate::lair::ADMIN);
        // Said outright, or oauth2-proxy asks for one named groups as well.
        let scopes: Vec<&str> = env["OAUTH2_PROXY_SCOPE"].split(' ').collect();
        assert_eq!(scopes, ["openid", "email", "profile"]);
    }

    /// Seconds in a duration like 90s, 5m or 168h.
    fn seconds(d: &str) -> u64 {
        let (n, unit) = d.split_at(d.len() - 1);
        let n: u64 = n.parse().unwrap();
        n * match unit {
            "s" => 1,
            "m" => 60,
            "h" => 3600,
            "d" => 86400,
            _ => panic!("{d:?} is not a duration"),
        }
    }

    #[test]
    fn one_who_is_no_longer_an_administrator_loses_the_consoles_within_minutes() {
        // Roles are read again only when oauth2-proxy refreshes the session
        // against login; without a refresh period, never before the cookie
        // expires (168h by default).
        let env = environment("oauth2-proxy");
        let refresh = seconds(&env["OAUTH2_PROXY_COOKIE_REFRESH"]);
        let expire = env
            .get("OAUTH2_PROXY_COOKIE_EXPIRE")
            .map_or(168 * 3600, |e| seconds(e));
        assert!(refresh > 0 && refresh < expire);
        // With a token past its life, oauth2-proxy would end the session of
        // everyone, not refresh it.
        assert!(refresh < crate::lair::ACCESS_TOKEN_SECONDS);
    }

    #[test]
    fn administrators_administer_grafana_and_everyone_else_views() {
        let env = environment("grafana");
        assert_eq!(
            env["GF_AUTH_GENERIC_OAUTH_ROLE_ATTRIBUTE_PATH"],
            format!(
                "contains({}[*] || `[]`, '{}') && 'GrafanaAdmin' || 'Viewer'",
                crate::lair::ROLES,
                crate::lair::ADMIN
            )
        );
        assert_eq!(
            env["GF_AUTH_GENERIC_OAUTH_ALLOW_ASSIGN_GRAFANA_ADMIN"],
            "true"
        );
        // Grafana reads roles at a sign-in: one lasts a day at most, and a
        // closed account's ends when its token cannot be refreshed.
        assert!(seconds(&env["GF_AUTH_LOGIN_MAXIMUM_LIFETIME_DURATION"]) <= 86400);
        assert_eq!(env["GF_AUTH_GENERIC_OAUTH_USE_REFRESH_TOKEN"], "true");
    }

    #[test]
    fn administrators_administer_the_wiki_until_they_no_longer_are() {
        let env = environment("bookstack");
        assert_eq!(env["OIDC_USER_TO_GROUPS"], "true");
        assert_eq!(env["OIDC_GROUPS_CLAIM"], crate::lair::ROLES);
        // BookStack's own way to take a role away takes those given in the
        // wiki too; the module does it for this one alone.
        assert_eq!(env["OIDC_REMOVE_FROM_GROUPS"], "false");
        let r = rendered(&manifest(), &answers());
        let module = &r.files["config/bookstack/functions.php"];
        assert!(module.contains(&format!(
            "!in_array('{}', $claims['{}']",
            crate::lair::ADMIN,
            crate::lair::ROLES
        )));
        assert!(module.contains("getSystemRole('admin')"));
    }

    #[test]
    fn what_a_request_says_of_its_origin_is_believed_from_the_entry_alone() {
        let entry = Subnet::DEFAULT.entry().to_string();
        assert_eq!(environment("lair")["LAIR_BEHIND_PROXY"], entry);
        let env = environment("oauth2-proxy");
        assert_eq!(env["OAUTH2_PROXY_REVERSE_PROXY"], "true");
        assert_eq!(env["OAUTH2_PROXY_TRUSTED_PROXY_IPS"], entry);
        let y: serde_norway::Value =
            serde_norway::from_str(&compose(&manifest(), &answers())).unwrap();
        for (name, s) in y["services"].as_mapping().unwrap() {
            let fixed = s
                .get("networks")
                .and_then(|n| n.get(INTERNAL))
                .and_then(|n| n.get("ipv4_address"))
                .and_then(|a| a.as_str());
            let want = (name.as_str() == Some("caddy")).then_some(entry.as_str());
            assert_eq!(fixed, want, "{name:?}");
        }
        let range = &y["networks"][INTERNAL]["ipam"]["config"][0];
        assert_eq!(range["subnet"].as_str().unwrap(), "172.31.250.0/24");
        assert_eq!(range["ip_range"].as_str().unwrap(), "172.31.250.128/25");
        assert_eq!(y["networks"][INTERNAL]["internal"].as_bool(), Some(true));
    }

    #[test]
    fn the_session_cookie_is_its_hosts_own() {
        // A cookie for the whole domain would reach every service under
        // it, including those that do not sign in through forward_auth.
        let y = compose(&manifest(), &answers());
        assert!(y.contains("OAUTH2_PROXY_COOKIE_SECURE"));
        assert!(!y.contains("COOKIE_DOMAIN"), "{y}");
    }

    #[cfg(unix)]
    #[test]
    fn a_dropped_service_leaves_no_files_behind() {
        let dir = scratch("drop");
        let out = dir.join("out");
        render_into(&out, &everything());
        assert!(out.join("env/onlyoffice.env").exists());
        assert!(render_into(&out, &answers()).files_changed > 0);
        assert!(!out.join("env/onlyoffice.env").exists());
        // The secret itself is kept, for when the service comes back.
        assert!(out.join("secrets/office-jwt-secret").exists());
    }

    #[cfg(unix)]
    #[test]
    fn a_logins_client_gets_its_secret_once_the_login_made_it() {
        let dir = scratch("client");
        let out = dir.join("out");
        render_into(&out, &answers());
        let env = |c: &str| fs::read_to_string(out.join(format!("env/{c}.env"))).unwrap();
        assert!(!env("grafana").contains("CLIENT_SECRET"));
        let (mut secrets, _) = Secrets::open(&out.join("secrets"), &[]).unwrap();
        secrets
            .keep(&secrets::client_id("metrics"), "app_1")
            .unwrap();
        secrets
            .keep(&secrets::client_secret("metrics"), "made-by-the-login")
            .unwrap();
        // Its env file alone changes, so it alone is started anew.
        assert_eq!(render_into(&out, &answers()).files_changed, 1);
        let env = env("grafana");
        for line in [
            "GF_AUTH_GENERIC_OAUTH_CLIENT_ID=app_1",
            "GF_AUTH_GENERIC_OAUTH_CLIENT_SECRET=made-by-the-login",
        ] {
            assert!(env.lines().any(|l| l == line), "{line}");
        }
    }

    #[cfg(unix)]
    #[test]
    fn secret_files_are_the_owners_only() {
        use std::os::unix::fs::PermissionsExt;
        let dir = scratch("mode");
        let out = dir.join("out");
        render_into(&out, &answers());
        let mode = |p: &Path| fs::metadata(p).unwrap().permissions().mode() & 0o777;
        for top in ["secrets", "env"] {
            assert_eq!(mode(&out.join(top)), 0o700);
            for p in walk(&out.join(top)) {
                assert_eq!(mode(&p), 0o600, "{}", p.display());
            }
        }
    }

    #[cfg(unix)]
    #[test]
    fn no_secret_is_in_compose_or_config() {
        let dir = scratch("leak");
        let out = dir.join("out");
        render_into(&out, &everything());
        let secrets: Vec<String> = walk(&out.join("secrets"))
            .iter()
            .map(|p| fs::read_to_string(p).unwrap())
            .collect();
        assert!(secrets.len() > 10);
        let mut public = walk(&out.join("config"));
        public.push(out.join("compose.yaml"));
        for p in public {
            let text = fs::read_to_string(&p).unwrap();
            for s in &secrets {
                assert!(!text.contains(s.as_str()), "a secret is in {}", p.display());
            }
        }
        // And the containers do get them, from their env files.
        let env = fs::read_to_string(out.join("env/postgres.env")).unwrap();
        let lair = fs::read_to_string(out.join("secrets/login-db-password")).unwrap();
        assert!(env.contains(&format!("ZERG_DB_LAIR_PASSWORD={lair}\n")));
    }

    #[test]
    fn what_prints_secrets_to_the_installer_is_not_logged() {
        let s = services(&manifest(), &answers());
        let task = &s["lair-apply"];
        assert_eq!(task["logging"]["driver"], "none");
        // It is started by the installer, and by nothing else.
        assert_eq!(task["profiles"][0], TASK);
        assert_eq!(task["restart"], "no");
        // What it is given is a file in memory only.
        assert!(task["tmpfs"][0].as_str().unwrap().starts_with("/run/zerg:"));
        assert!(task["entrypoint"][2]
            .as_str()
            .unwrap()
            .contains("/run/zerg/"));
    }

    #[test]
    fn every_database_is_made_with_its_own_password() {
        let r = rendered(&manifest(), &answers());
        let script = &r.files["config/postgres/databases.sh"];
        assert!(script.contains("\ndatabase grafana \"$ZERG_DB_GRAFANA_PASSWORD\"\n"));
        assert!(script.contains("\ndatabase lair \"$ZERG_DB_LAIR_PASSWORD\"\n"));
        assert_eq!(
            r.env["postgres"]["ZERG_DB_LAIR_PASSWORD"],
            "login-db-password"
        );
        assert_eq!(r.env["lair"]["PGPASSWORD"], "login-db-password");
    }

    #[test]
    fn the_backup_leaves_out_what_its_dumps_hold_and_never_the_master_key() {
        let r = rendered(&manifest(), &answers());
        let list = &r.files["config/restic/not-backed-up"];
        for out in [
            "/data/database/pg",
            "/data/wiki/mariadb",
            "/data/cache/valkey",
        ] {
            assert!(list.lines().any(|l| l == out), "{out} in {list}");
        }
        assert!(!list.contains("/login/"), "{list}");
        let s = services(&manifest(), &answers());
        let mounts: Vec<&str> = s["restic"]["volumes"]
            .as_sequence()
            .unwrap()
            .iter()
            .map(|v| v.as_str().unwrap())
            .collect();
        assert!(mounts.contains(&"/srv/zerg-test/data:/data:ro"));
        assert!(mounts.contains(&".:/install:ro"));
    }

    #[test]
    fn only_the_entry_publishes_on_the_answered_address() {
        let mut a = answers();
        a.entry.bind = "127.0.0.1".into();
        a.entry.http_port = 18080;
        a.entry.https_port = 18443;
        for (name, svc) in services(&manifest(), &a) {
            let ports = svc.get("ports");
            if name.as_str() == Some("caddy") {
                let ports: Vec<&str> = ports
                    .unwrap()
                    .as_sequence()
                    .unwrap()
                    .iter()
                    .map(|p| p.as_str().unwrap())
                    .collect();
                assert_eq!(ports, ["127.0.0.1:18080:80", "127.0.0.1:18443:443"]);
            } else {
                assert!(ports.is_none(), "{name:?} publishes");
            }
        }
        assert!(compose(&manifest(), &a).contains("https://login.zerg.internal:18443"));
    }

    #[test]
    fn meetings_open_two_ports_and_are_told_where_people_reach_them() {
        let with = |bind: &str| {
            let mut a = answers();
            a.meetings = meetings();
            a.entry.bind = bind.into();
            a
        };
        let words = |v: &serde_norway::Value| serde_norway::to_string(v).unwrap();
        let a = with("0.0.0.0");
        let s = services(&manifest(), &a);
        let node = &s["livekit"];
        assert_eq!(
            words(&node["ports"]),
            "- 0.0.0.0:7881:7881/tcp\n- 0.0.0.0:7882:7882/udp\n"
        );
        assert_eq!(words(&node["command"]), "- --node-ip\n- 192.168.1.10\n");
        // By the one it is spoken to from inside, by the other from outside.
        for network in [INTERNAL, EDGE] {
            assert!(node["networks"].get(network).is_some(), "{network}");
        }
        assert!(node.get("depends_on").is_none());
        // The port it is told what to do at is not among them, and the entry
        // has its own two only.
        assert!(!words(&node["ports"]).contains("7880"));
        assert_eq!(s["caddy"]["ports"].as_sequence().unwrap().len(), 2);
        // An entry kept to one address keeps these there too.
        let s = services(&manifest(), &with("10.0.0.5"));
        assert!(words(&s["livekit"]["ports"]).starts_with("- 10.0.0.5:7881:7881/tcp\n"));

        let settings = &rendered(&manifest(), &a).files["config/livekit/node.yaml"];
        let yaml: serde_norway::Value = serde_norway::from_str(settings).unwrap();
        let rtc = &yaml["rtc"];
        assert_eq!(rtc["ips"]["excludes"][0], Subnet::DEFAULT.to_string());
        // Without one, browsers ask a server of Google's.
        assert_eq!(rtc["stun_servers"][0], "192.168.1.10:7882");
        assert_eq!(yaml["room"]["auto_create"], false);
        assert_eq!(yaml["token_revocation"]["enabled"], true);
    }

    #[test]
    fn the_login_and_the_node_have_the_same_key_and_no_file_does() {
        let mut a = answers();
        let of = |a: &Answers, name: &str| services(&manifest(), a)[name].clone();
        let told = |a: &Answers| {
            let environment = of(a, "lair")["environment"].clone();
            let all = environment.as_mapping().unwrap().clone();
            let names = all.keys().map(|k| k.as_str().unwrap().to_string());
            names
                .filter(|k| {
                    k.starts_with("LAIR_MEET") || k.ends_with("_NETS") || k.ends_with("GIB")
                })
                .collect::<Vec<_>>()
        };
        let secrets = |a: &Answers, name: &str| -> Option<String> {
            let vars = rendered(&manifest(), a).env.remove(name)?;
            vars.get("ZERG_MEETINGS_SECRET").cloned()
        };
        assert!(told(&a).is_empty());
        assert_eq!(secrets(&a, "lair"), None);

        a.meetings = meetings();
        assert_eq!(told(&a), ["LAIR_MEET_KEY_FILE", "LAIR_MEET_NODE"]);
        for name in ["lair", "livekit"] {
            let secret = secrets(&a, name);
            assert_eq!(secret.as_deref(), Some("meetings-secret"), "{name}");
            // The file the start writes is in memory, and its user's alone.
            let kept = of(&a, name)["tmpfs"][0].as_str().unwrap().to_string();
            assert!(kept.starts_with("/run/zerg:mode=0700,uid="), "{kept}");
        }
        // What the login runs for the installer is not given it.
        for other in ["lair-migrate", "lair-apply", "caddy"] {
            assert_eq!(secrets(&a, other), None, "{other}");
        }
        a.models_at = vec!["10.0.0.7".parse().unwrap(), "fd00::7".parse().unwrap()];
        a.files_gib = Some(250);
        let login = of(&a, "lair");
        assert_eq!(login["environment"]["LAIR_INSIDE_NETS"], "10.0.0.7,fd00::7");
        assert_eq!(login["environment"]["LAIR_TENANT_FILES_GIB"], "250");
    }

    #[test]
    fn the_entry_sends_the_node_one_path_of_the_logins() {
        let mut a = answers();
        assert!(!caddyfile(&a).contains("/rtc"));
        a.meetings = meetings();
        let c = caddyfile(&a);
        let login = c.split("\nlogin.zerg.internal {").nth(1).unwrap();
        let login = login.split("\n}\n").next().unwrap();
        let sent = "\t@livekit path /rtc /rtc/*\n\thandle @livekit {\n\t\treverse_proxy livekit:7880\n\t}\n\thandle {\n\t\treverse_proxy lair:8640\n\t}";
        assert!(login.ends_with(sent), "{login}");
        assert_eq!(c.matches("livekit:7880").count(), 1, "{c}");
    }

    #[test]
    fn an_ipv6_entry_is_bracketed() {
        let mut a = answers();
        a.entry.bind = "::1".into();
        let y = compose(&manifest(), &a);
        assert!(y.contains("[::1]:80:80"), "{y}");
        assert!(y.contains("[::1]:443:443"));
        a.entry.bind = "::".into();
        assert!(compose(&manifest(), &a).contains("[::]:443:443"));
        assert_eq!(bind_address("0.0.0.0"), "0.0.0.0");
    }

    #[test]
    fn no_container_takes_the_machine_or_fills_the_disk() {
        for (name, s) in services(&manifest(), &everything()) {
            assert!(s["mem_limit"].is_string(), "{name:?}");
            if name.as_str() != Some("lair-apply") {
                assert_eq!(s["logging"]["driver"], "local", "{name:?}");
                assert_eq!(s["logging"]["options"]["max-size"], "10m", "{name:?}");
            }
        }
    }

    #[test]
    fn a_service_is_told_to_stop_the_way_it_takes() {
        let s = services(&manifest(), &answers());
        for db in ["postgres", "mariadb"] {
            assert_eq!(s[db]["stop_grace_period"], "2m", "{db}");
        }
        assert_eq!(s["lair"]["stop_signal"], "SIGINT");
        assert!(s["caddy"].get("stop_grace_period").is_none());
    }

    /// The label a container is started anew by.
    fn label(m: &Manifest, a: &Answers, c: &str) -> Option<String> {
        services(m, a)[c]
            .get("labels")
            .map(|l| l[CONFIG_LABEL].as_str().unwrap().to_string())
    }

    #[test]
    fn a_changed_configuration_file_starts_its_container_anew() {
        let (m, a) = (manifest(), answers());
        let mut edited = manifest();
        for c in edited.services.iter_mut().flat_map(|s| &mut s.containers) {
            for text in c.files.values_mut() {
                text.push_str("\n# changed\n");
            }
        }
        assert_ne!(label(&m, &a, "grafana"), label(&edited, &a, "grafana"));
        // Only its own: the entry's files did not change.
        assert_eq!(label(&m, &a, "caddy"), label(&edited, &a, "caddy"));
        // One with no file of its own has no label.
        assert_eq!(label(&m, &a, "valkey"), None);
    }

    #[test]
    fn what_a_job_prepares_anew_is_read_anew() {
        // A new image of the login brings a new theme for the wiki, which
        // reads it when it starts.
        let (m, a) = (manifest(), answers());
        let mut newer = answers();
        newer
            .images
            .insert("lair".into(), "registry.example.com/lair:1.1".into());
        assert_ne!(label(&m, &a, "bookstack"), label(&m, &newer, "bookstack"));
        assert_eq!(label(&m, &a, "grafana"), label(&m, &newer, "grafana"));
    }

    #[test]
    fn two_files_are_not_mistaken_for_others() {
        let files = |v: &[(&str, &str)]| {
            v.iter()
                .map(|(k, t)| (k.to_string(), t.to_string()))
                .collect::<BTreeMap<_, _>>()
        };
        assert_ne!(
            config_hash(&files(&[("a", "bc")])),
            config_hash(&files(&[("ab", "c")]))
        );
    }

    #[test]
    fn the_data_directory_is_closed_to_others() {
        let s = services(&manifest(), &answers());
        let script = s[PREPARE]["entrypoint"][2].as_str().unwrap();
        assert!(script.contains("chmod 700 /zerg-data"), "{script}");
        assert!(
            script.contains("\nchown 8640:8640 /zerg-data/login/lair"),
            "{script}"
        );
    }

    #[test]
    fn dollars_reach_the_container_as_written() {
        let y = compose(&manifest(), &answers());
        assert!(y.contains("\"$$VALKEY_PASSWORD\""));
        assert!(!y.contains(" $VALKEY_PASSWORD"));
    }

    use crate::fake::home_answers;

    /// A home with a domain of its own.
    fn anywhere() -> Answers {
        let mut a = home_answers();
        a.portal_domain = "home.example.com".into();
        a.home.as_mut().unwrap().reach = crate::answers::Reach::Anywhere;
        a
    }

    fn home_caddyfile(a: &Answers) -> String {
        rendered(&Manifest::home(), a).files["config/caddy/Caddyfile"].clone()
    }

    #[test]
    fn a_homes_pages_are_served_with_the_policy_they_need() {
        let c = home_caddyfile(&home_answers());
        for name in [
            "home.local",
            "pub-home.local",
            "setup-home.local",
            "relay-home.local",
        ] {
            assert!(
                c.contains(&format!("\n{name} {{\n\timport certificates\n")),
                "{name}: {c}"
            );
        }
        // The relay's page is reached by both, and nothing else is.
        let policy = "header Content-Security-Policy \"default-src 'none'; script-src 'self' 'wasm-unsafe-eval'; style-src 'self'{styles}; img-src 'self' https://staticdelivery.nexusmods.com; connect-src 'self' https://relay-home.local wss://relay-home.local https://api.nexusmods.com https://staticdelivery.nexusmods.com; base-uri 'self'; form-action 'none'; frame-ancestors 'none'\"\n";
        assert_eq!(c.matches(policy).count(), 2, "{c}");
        assert_eq!(c.matches("header Cache-Control no-cache").count(), 2);
        let says = "\thandle /.kuri/app.json {\n\t\theader Content-Type application/json\n\t\trespond `{\"kind\":\"app\",\"name\":\"kuri-pub\",\"channel\":\"stable\",\"setup\":\"https://setup-home.local\",\"elsewhere\":{}}`\n\t}\n";
        assert!(c.contains(says), "{c}");
        assert!(c.contains("map {file./pages/stable/index.html} {styles} {"));
        assert!(c.contains("map {file./setup-page/now/index.html} {styles} {"));
        // Nothing answers for the previews until what shows them runs.
        assert!(!c.contains("preview"), "{c}");
    }

    #[test]
    fn a_page_at_another_port_names_it_wherever_it_names_the_relay() {
        let mut a = home_answers();
        a.entry.https_port = 8443;
        let c = home_caddyfile(&a);
        let relay = "https://relay-home.local:8443 wss://relay-home.local:8443 ";
        assert!(c.contains(relay), "{c}");
        assert!(c.contains("\"setup\":\"https://setup-home.local:8443\""));
    }

    #[test]
    fn a_home_with_its_own_domain_has_public_certificates() {
        let (m, a) = (Manifest::home(), anywhere());
        let c = home_caddyfile(&a);
        assert!(!c.contains("certificates"), "{c}");
        assert!(!c.contains("ca.crt") && !c.contains("step-ca"), "{c}");
        assert!(c.contains("\npub.home.example.com {\n\tmap "), "{c}");
        let services = services(&m, &a);
        for gone in ["step-ca", "names"] {
            assert!(!services.contains_key(gone), "{gone}");
        }
        let caddy = &services["caddy"];
        assert!(!serde_norway::to_string(caddy).unwrap().contains("ca-certs"));
        let waits = caddy["depends_on"].as_mapping().unwrap();
        assert!(!waits.contains_key("step-ca"));
    }

    #[test]
    fn a_home_is_reached_by_its_entry_alone_and_no_program_of_pubs_is_root() {
        let (m, a) = (Manifest::home(), home_answers());
        for (name, c) in services(&m, &a) {
            let name = name.as_str().unwrap();
            assert_eq!(c.get("ports").is_some(), name == "caddy", "{name}");
            let image = c["image"].as_str().unwrap();
            let user = c.get("user").and_then(|u| u.as_str()).unwrap_or("");
            if image.contains("/pub:") {
                let (uid, gid) = user
                    .split_once(':')
                    .unwrap_or_else(|| panic!("{name}: {user:?}"));
                assert_ne!(uid.parse::<u32>().unwrap(), 0, "{name}");
                assert_ne!(gid.parse::<u32>().unwrap(), 0, "{name}");
            }
            let on_the_machines = c.get("network_mode").is_some_and(|n| n == "host");
            assert_eq!(on_the_machines, name == "names", "{name}");
            if on_the_machines {
                assert!(c.get("networks").is_none(), "{name}");
            }
        }
    }

    #[test]
    fn who_sees_the_files_is_said_and_they_have_to_be_there() {
        let (m, mut a) = (Manifest::home(), home_answers());
        a.home.as_mut().unwrap().folder = "/mnt/it's/pub".into();
        a.home.as_mut().unwrap().files_user = "1234:1235".into();
        let services = services(&m, &a);
        for (name, c) in &services {
            let mounts =
                serde_norway::to_string(c.get("volumes").unwrap_or(&serde_norway::Value::Null))
                    .unwrap();
            let sees = mounts.contains("/mnt/it's");
            let name = name.as_str().unwrap();
            let reads = ["kavita", "library"].contains(&name);
            let may = reads || ["files", PREPARE].contains(&name);
            assert_eq!(sees, may, "{name}: {mounts}");
            if reads {
                let folder = c["volumes"].as_sequence().unwrap().last().unwrap();
                assert_eq!(folder["source"], "/mnt/it's/pub", "{name}");
                assert_eq!(folder["read_only"], true, "{name}");
                assert_eq!(c["user"], "1234:1235", "{name}");
                // Nor could it send any of it out of the machine.
                let networks = c["networks"].as_mapping().unwrap();
                assert!(networks.keys().all(|n| n == INTERNAL), "{name}");
                assert!(c.get("ports").is_none(), "{name}");
            }
        }
        let files = &services["files"];
        assert_eq!(files["user"], "1234:1235");
        let folder = files["volumes"].as_sequence().unwrap().last().unwrap();
        assert_eq!(folder["source"], "/mnt/it's/pub");
        assert_eq!(folder["target"], "/files");
        assert_eq!(folder["bind"]["create_host_path"], false);
        // Made for whoever it is, by the one job that may.
        let script = services[PREPARE]["entrypoint"][2].as_str().unwrap();
        let line = r"folder '/mnt/it'\''s/pub' '/zerg-folder/pub' 1234:1235";
        assert!(script.contains(line), "{script}");
        assert!(services[PREPARE]["volumes"][1] == "/mnt/it's:/zerg-folder");
    }

    #[test]
    fn a_home_whose_files_are_elsewhere_is_reached_from_there_alone() {
        let far = |share: bool| {
            let mut a = crate::fake::home_answers();
            a.home.as_mut().unwrap().elsewhere = Some(crate::answers::Elsewhere {
                address: "192.168.1.10".parse().unwrap(),
                share: share.then(|| crate::answers::Share {
                    here: "/mnt/nas".into(),
                    there: "/volume1/family".into(),
                }),
            });
            a
        };
        let words = |v: &serde_norway::Value| serde_norway::to_string(v).unwrap();
        for share in [true, false] {
            let a = far(share);
            let all = services(&Manifest::home(), &a);
            // What changes the files does not run here.
            assert!(all.get("files").is_none());
            assert_eq!(all.get("kavita").is_some(), share);
            assert_eq!(all.get("library").is_some(), share);
            for (name, svc) in &all {
                let ports = svc.get("ports").map(words).unwrap_or_default();
                match name.as_str().unwrap() {
                    "caddy" => {}
                    "gateway" => assert_eq!(ports, "- 0.0.0.0:4455:4455/udp\n"),
                    other => assert_eq!(ports, "", "{other}"),
                }
            }
            let gateway = &all["gateway"];
            assert!(words(&gateway["command"]).ends_with("- --address\n- 192.168.1.10:4455\n"));
            assert!(gateway["networks"].get(EDGE).is_some());
            // What copies the library's database has none of it to copy.
            let dump = words(&all["kavita-dump"]["volumes"]);
            assert_eq!(dump.contains("/from:ro"), share, "{dump}");
            // Nobody makes a folder here for what is there.
            assert!(!words(&all[PREPARE]).contains("/srv/pub"));
        }
        // An entry that is on one address keeps this port to one as well: to
        // the one that the file server knows.
        let mut a = far(false);
        a.entry.bind = "192.168.7.1".into();
        let ports = words(&services(&Manifest::home(), &a)["gateway"]["ports"]);
        assert_eq!(ports, "- 192.168.1.10:4455:4455/udp\n");
        let m = Manifest::home();
        let books = render(&m, &far(true), Subnet::DEFAULT).unwrap();
        let toml = &books.files["config/library/library.toml"];
        assert!(toml.contains("share = \"/volume1/family\""), "{toml}");
        let kavita = words(&services(&m, &far(true))["kavita"]["volumes"]);
        assert!(kavita.contains("source: /mnt/nas"), "{kavita}");
        // At home nothing but the entry is published, and nobody is told an
        // address.
        let here = services(&m, &crate::fake::home_answers());
        assert!(here["gateway"].get("ports").is_none());
        assert!(!words(&here["gateway"]).contains("--address"));
        assert!(here["gateway"]["networks"].get(EDGE).is_none());
    }

    #[test]
    fn the_port_a_file_server_is_told_is_the_one_the_gateway_has() {
        let m = Manifest::home();
        let gateway = m.with_role(Role::Gateway).unwrap().1;
        let port = gateway.from_outside.as_ref().unwrap().port.as_str();
        assert_eq!(gateway.ports[port], crate::manifest::LINK_PORT);
        let at = gateway.command.as_ref().unwrap();
        let at = at.iter().skip_while(|w| *w != "--port").nth(1).unwrap();
        assert_eq!(*at, crate::manifest::LINK_PORT.to_string());
    }

    /// A database that is written to is copied from its dump, so one that the
    /// dump leaves out is in no copy that can be relied on.
    #[test]
    fn every_database_of_the_household_is_dumped_and_filled_again() {
        let files = rendered(&Manifest::home(), &home_answers()).files;
        let left_out: Vec<&str> = files["config/restic/not-backed-up"]
            .lines()
            .filter_map(|l| {
                l.strip_prefix("/data/household/dot/state/")?
                    .strip_suffix(".sqlite")
            })
            .collect();
        assert_eq!(left_out, ["household", "chat", "calendar", "note"]);
        let m = Manifest::home();
        let of = |name: &str| {
            let all = m.services.iter().flat_map(|s| &s.containers);
            all.into_iter().find(|c| c.name == name).unwrap()
        };
        let dumped: Vec<String> = left_out
            .iter()
            .map(|name| format!("/from/state/{name}.sqlite"))
            .collect();
        let env = &of("dot-dump").env;
        let copied = format!("{} {}", env["FROM"], env["IF_THERE"]);
        assert_eq!(copied, dumped.join(" "));
        let filled = format!("for name in {}; do", left_out.join(" "));
        assert!(of("dot").files["start.sh"].contains(&filled), "{filled}");
    }

    #[test]
    fn a_home_backs_up_all_but_what_it_makes_again() {
        let files = rendered(&Manifest::home(), &home_answers()).files;
        let left_out = &files["config/restic/not-backed-up"];
        for path in [
            "entry/caddy",
            "home/page",
            "page/www",
            "backup/state",
            "household/dot/state/chat.sqlite-wal",
            "household/dot/state/calendar.sqlite",
            "household/dot/state/note.sqlite-shm",
            "library/kavita/kavita.db",
            "files/beside/program",
        ] {
            assert!(
                left_out.lines().any(|l| l == format!("/data/{path}")),
                "{path}: {left_out}"
            );
        }
        for kept in [
            "gateway",
            "setup",
            "dumps",
            "beside\n",
            "beside/state",
            "kavita\n",
            "kavita/covers",
            "bridge\n",
            "/dot/state\n",
            "ca/certs",
        ] {
            assert!(!left_out.contains(kept), "{kept}: {left_out}");
        }
    }

    /// The job that makes the folder, run as it is on a machine of its own.
    #[cfg(unix)]
    #[test]
    fn the_folder_of_the_household_is_made_once() {
        use std::process::Command;
        let dir = Scratch::new("render-folder");
        let (data, disk) = (dir.join("data"), dir.join("disk"));
        std::fs::create_dir(&data).unwrap();
        std::fs::create_dir(&disk).unwrap();
        let made = disk.join("it's pub");
        let me = {
            use std::os::unix::fs::MetadataExt;
            let m = std::fs::metadata(&*disk).unwrap();
            format!("{}:{}", m.uid(), m.gid())
        };
        let run = |folder: &str| {
            let script = FOLDER.replace("/zerg-data", data.to_str().unwrap());
            let out = Command::new("sh")
                .args(["-ec", &format!("{script}\nfolder \"$@\""), "sh", folder])
                .args([made.to_str().unwrap(), me.as_str()])
                .output()
                .unwrap();
            (out.status.code(), String::from_utf8(out.stderr).unwrap())
        };
        assert_eq!(run("/srv/pub").0, Some(0));
        assert!(made.is_dir());
        assert_eq!(run("/srv/pub"), (Some(0), String::new()));
        // Its disk is gone.
        std::fs::remove_dir(&made).unwrap();
        let (code, said) = run("/srv/pub");
        assert_eq!(code, Some(6));
        assert!(said.contains("connect the disk"), "{said}");
        assert!(!made.exists());
        // Another was chosen.
        assert_eq!(run("/srv/other").0, Some(0));
        assert!(made.is_dir());
    }
}
