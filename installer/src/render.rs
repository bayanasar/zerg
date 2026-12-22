// SPDX-License-Identifier: BSD-3-Clause

//! `render`: a manifest and the answers made into a Docker Compose project.
//!
//! What it writes into the output directory:
//!
//! - `compose.yaml`: a pure function of the manifest and the answers, so
//!   the same two give the same bytes. It holds no secret: containers get
//!   theirs from `env/<container>.env`.
//! - `config/<container>/<file>`: the entry's `Caddyfile`, the login
//!   realm's `realm.json`, the database's `init-databases.sh`, and the
//!   files the manifest itself carries. No secret is in them either.
//! - `secrets/<name>`: one random secret per file, made from the operating
//!   system's random source the first time and never again: a render
//!   after the first keeps them, since the services' data depends on them.
//! - `env/<container>.env`: the secret variables of each container.
//!
//! Secret files and env files are readable by their owner only. No secret
//! is ever printed.

use std::collections::{BTreeMap, BTreeSet};
use std::fs;
use std::path::Path;

use serde::Serialize;
use serde_json::json;
use sha2::{Digest, Sha256};

use crate::answers::Answers;
use crate::files::{self, make_private_dir, walk, Mode};
use crate::manifest::{
    expand, Container, Kind, Login, Manifest, Mount, Role, Root, Secret, SecretFormat, Service,
};

/// The Compose project's name: containers are `zerg-<name>-1`.
pub const PROJECT: &str = "zerg";
/// Every container is on this network, which has no way out.
const INTERNAL: &str = "zerg";
/// The entry, and containers marked `egress`, are also on this one.
const EDGE: &str = "edge";
/// The job the renderer adds to make data directories and set their owners.
const PREPARE: &str = "prepare";
/// The label that holds the hash of a container's configuration files.
/// Compose starts a container anew when its own settings change, not when a
/// file mounted into it does: with this, it sees that too.
const CONFIG_LABEL: &str = "zerg.config";
const HEADER: &str = "Written by zerg render; a new render replaces it.";

/// A file to write, relative to the output directory.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct File {
    pub text: String,
    /// Holds secrets: readable by its owner only.
    pub secret: bool,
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
    pub secrets_kept: usize,
}

/// Renders into `out`: makes the secrets the services need that are not
/// there yet, then writes every file.
pub fn render_to(out: &Path, manifest: &Manifest, answers: &Answers) -> Result<Report, String> {
    // Secrets are kept from everyone but their owner by Unix permissions;
    // a Windows file system has none of those, so nothing is written there.
    if !cfg!(unix) {
        return Err(
            "render keeps secrets readable by their owner only, which needs a Unix \
                    file system: on Windows, run it inside the Linux the services run in"
                .into(),
        );
    }
    answers.check()?;
    let needed = needed_secrets(manifest, answers);
    let (values, made) = ensure_secrets(&out.join("secrets"), &needed)?;
    let files = files(manifest, answers, &values)?;
    let files_changed = write_files(out, &files)?;
    Ok(Report {
        services: manifest
            .services
            .iter()
            .filter(|s| s.wanted(answers))
            .map(|s| s.name.clone())
            .collect(),
        containers: manifest.wanted(answers).count(),
        files: files.len(),
        files_changed,
        secrets_made: made,
        secrets_kept: needed.len() - made,
    })
}

/// Every file of a render but the secrets themselves, by relative path.
pub fn files(
    m: &Manifest,
    a: &Answers,
    secrets: &BTreeMap<String, String>,
) -> Result<BTreeMap<String, File>, String> {
    let mut files = BTreeMap::new();
    let mut put = |path: String, text: String, secret: bool| {
        files.insert(path, File { text, secret });
    };
    put("compose.yaml".into(), compose(m, a)?, false);
    for (_, c) in m.wanted(a) {
        for (name, text) in config_files(m, a, c)? {
            put(config_path(c, &name), text, false);
        }
        let env = secret_env(m, a, c, secrets)?;
        if !env.is_empty() {
            let text: String = env.iter().map(|(k, v)| format!("{k}={v}\n")).collect();
            put(env_path(c), text, true);
        }
    }
    Ok(files)
}

/// The secrets the services the answers keep use, by name.
pub fn needed_secrets<'a>(m: &'a Manifest, a: &Answers) -> Vec<&'a Secret> {
    let names: BTreeSet<&str> = m.wanted(a).flat_map(|(_, c)| c.secrets()).collect();
    names.into_iter().filter_map(|n| m.secret(n)).collect()
}

fn config_path(c: &Container, file: &str) -> String {
    format!("config/{}/{file}", c.name)
}

fn env_path(c: &Container) -> String {
    format!("env/{}.env", c.name)
}

/// The variable a login client's secret reaches the login container in;
/// the realm file names it, so the secret is not written there.
fn client_secret_var(client: &str) -> String {
    format!("ZERG_CLIENT_{}_SECRET", upper(client))
}

fn database_password_var(database: &str) -> String {
    format!("ZERG_DB_{}_PASSWORD", upper(database))
}

fn upper(name: &str) -> String {
    name.to_ascii_uppercase().replace('-', "_")
}

/// A container's secret variables, by the secret each holds. Login is
/// also given every client's secret, and the database every password of
/// the databases it makes.
fn secret_vars<'a>(m: &'a Manifest, a: &'a Answers, c: &'a Container) -> BTreeMap<String, &'a str> {
    let mut vars: BTreeMap<String, &str> = c
        .secret_env
        .iter()
        .map(|(k, v)| (k.clone(), v.as_str()))
        .collect();
    for (_, other) in m.wanted(a) {
        match (c.role, &other.oidc, &other.database) {
            (Some(Role::Login), Some(o), _) => {
                vars.insert(client_secret_var(&o.client), &o.secret);
            }
            (Some(Role::Database), _, Some(d)) => {
                vars.insert(database_password_var(&d.name), &d.password);
            }
            _ => {}
        }
    }
    vars
}

/// The same variables, with their values.
fn secret_env(
    m: &Manifest,
    a: &Answers,
    c: &Container,
    secrets: &BTreeMap<String, String>,
) -> Result<BTreeMap<String, String>, String> {
    secret_vars(m, a, c)
        .into_iter()
        .map(|(k, name)| {
            secrets
                .get(name)
                .map(|v| (k, v.clone()))
                .ok_or_else(|| format!("secret {name} was not made"))
        })
        .collect()
}

// ------------------------------------------------------------- compose

#[derive(Serialize)]
struct Compose {
    name: &'static str,
    services: BTreeMap<String, ComposeService>,
    networks: BTreeMap<&'static str, Network>,
}

#[derive(Serialize)]
struct Network {
    #[serde(skip_serializing_if = "std::ops::Not::not")]
    internal: bool,
}

#[derive(Serialize)]
struct ComposeService {
    image: String,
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
    volumes: Vec<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    network_mode: Option<String>,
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

/// Where a container's messages go. Docker's default keeps them for ever,
/// and a busy service fills the disk in time.
#[derive(Serialize)]
struct Logging {
    driver: &'static str,
    #[serde(skip_serializing_if = "BTreeMap::is_empty")]
    options: BTreeMap<&'static str, &'static str>,
}

impl Logging {
    /// The engine's own store: the last 50 MB of each container.
    fn kept() -> Logging {
        Logging {
            driver: "local",
            options: BTreeMap::from([("max-size", "10m"), ("max-file", "5")]),
        }
    }
}

#[derive(Serialize)]
struct Attachment {
    #[serde(skip_serializing_if = "Vec::is_empty")]
    aliases: Vec<String>,
}

#[derive(Serialize)]
struct Dependency {
    condition: &'static str,
}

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

/// Where a data mount is on the machine: under the data directory of its
/// own service, or of the service it names.
fn data_path(a: &Answers, s: &Service, mount: &Mount) -> Option<String> {
    let service = mount.service.as_deref().unwrap_or(&s.name);
    Some(format!(
        "{}/{service}/{}",
        a.data_dir,
        mount.data.as_deref()?
    ))
}

/// The configuration files of a container, by name: the manifest's with
/// their placeholders filled, and the one its role has the renderer write.
fn config_files(
    m: &Manifest,
    a: &Answers,
    c: &Container,
) -> Result<BTreeMap<String, String>, String> {
    let ctx = m.context(a);
    let mut files = BTreeMap::new();
    for (name, text) in &c.files {
        files.insert(name.clone(), expand(text, &ctx)?);
    }
    let generated = match c.role {
        Some(Role::Entry) => Some(caddyfile(m, a, c)?),
        Some(Role::Login) => Some(realm(m, a)),
        Some(Role::Database) => Some(init_databases(m, a)),
        Some(Role::ForwardAuth) | None => None,
    };
    if let (Some(name), Some(text)) = (c.role.and_then(Role::generated_file), generated) {
        files.insert(name.into(), text);
    }
    Ok(files)
}

/// The hash of a container's configuration files, names and texts.
fn config_hash(files: &BTreeMap<String, String>) -> String {
    let mut h = Sha256::new();
    for (name, text) in files {
        // The lengths keep one file's end from passing as another's start.
        for part in [name, text] {
            h.update((part.len() as u64).to_le_bytes());
            h.update(part);
        }
    }
    h.finalize().iter().map(|b| format!("{b:02x}")).collect()
}

/// `compose.yaml`, from the manifest and the answers alone.
pub fn compose(m: &Manifest, a: &Answers) -> Result<String, String> {
    let ctx = m.context(a);
    let fill = |list: &Option<Vec<String>>| -> Result<Option<Vec<String>>, String> {
        list.as_ref()
            .map(|l| {
                l.iter()
                    .map(|s| expand(s, &ctx).map(|s| literal(&s)))
                    .collect()
            })
            .transpose()
    };

    // Data directories that must belong to a given owner.
    let owned: Vec<(String, &str)> = m
        .wanted(a)
        .flat_map(|(s, c)| {
            c.mounts
                .iter()
                .filter_map(move |mt| Some((data_path(a, s, mt)?, mt.owner.as_deref()?)))
        })
        .collect();

    let mut services = BTreeMap::new();
    for (s, c) in m.wanted(a) {
        let mut networks = BTreeMap::new();
        let aliases = if c.role == Some(Role::Entry) {
            // Inside, the public names lead to the entry too: step-ca
            // reaches it by them to check a certificate request.
            routes(m, a)
                .map(|(_, r)| format!("{}.{}", r.host, a.portal_domain))
                .collect()
        } else {
            Vec::new()
        };
        networks.insert(INTERNAL, Attachment { aliases });
        if c.egress || !c.publish.is_empty() {
            networks.insert(
                EDGE,
                Attachment {
                    aliases: Vec::new(),
                },
            );
        }

        let mut depends_on: BTreeMap<String, Dependency> = c
            .depends_on
            .iter()
            .map(|d| {
                let job = m.container(d).is_some_and(|(_, x)| x.kind == Kind::Job);
                let condition = if job {
                    "service_completed_successfully"
                } else {
                    "service_healthy"
                };
                (d.clone(), Dependency { condition })
            })
            .collect();
        if c.mounts.iter().any(|mt| mt.owner.is_some()) {
            depends_on.insert(
                PREPARE.into(),
                Dependency {
                    condition: "service_completed_successfully",
                },
            );
        }

        let volumes = c
            .mounts
            .iter()
            .map(|mt| {
                let (source, ro) = match (&mt.data, &mt.file, mt.root) {
                    (Some(_), _, _) => (data_path(a, s, mt).expect("data"), mt.read_only),
                    (_, Some(f), _) => (format!("./{}", config_path(c, f)), true),
                    (_, _, Some(Root::Data)) => (a.data_dir.clone(), mt.read_only),
                    (_, _, Some(Root::Backup)) => (a.backup_dir.clone(), mt.read_only),
                    _ => unreachable!("a validated mount has a source"),
                };
                format!("{source}:{}{}", mt.at, if ro { ":ro" } else { "" })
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
            .collect();

        let environment = c
            .env
            .iter()
            .map(|(k, v)| Ok((k.clone(), literal(&expand(v, &ctx)?))))
            .collect::<Result<_, String>>()?;
        let has_secrets = !secret_vars(m, a, c).is_empty();
        let config = config_files(m, a, c)?;
        let labels = (!config.is_empty())
            .then(|| (CONFIG_LABEL, config_hash(&config)))
            .into_iter()
            .collect();

        services.insert(
            c.name.clone(),
            ComposeService {
                image: c.image_ref(),
                user: c.user.clone(),
                entrypoint: fill(&c.entrypoint)?,
                command: fill(&c.command)?,
                environment,
                env_file: if has_secrets {
                    vec![format!("./{}", env_path(c))]
                } else {
                    Vec::new()
                },
                ports,
                volumes,
                network_mode: None,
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
                labels,
                logging: Logging::kept(),
                mem_limit: c.memory.clone(),
                stop_signal: c.stop.as_ref().and_then(|s| s.signal.clone()),
                stop_grace_period: c.stop.as_ref().and_then(|s| s.grace.clone()),
                restart: match c.kind {
                    Kind::Service => "unless-stopped",
                    Kind::Job => "no",
                },
            },
        );
    }

    if !owned.is_empty() {
        let (_, helper) = m.container(&m.helper).expect("a validated helper");
        let inside = |p: &str| format!("/zerg-data{}", &p[a.data_dir.len()..]);
        // What the services keep is no other user's of this machine to read.
        // The containers do not need the way in: the engine mounts their
        // directories as root.
        let mut script = String::from("set -e\nchmod 700 /zerg-data");
        let dirs: BTreeSet<String> = owned.iter().map(|(p, _)| inside(p)).collect();
        script += &format!(
            "\nmkdir -p {}",
            dirs.iter().cloned().collect::<Vec<_>>().join(" ")
        );
        for (p, owner) in &owned {
            script += &format!("\nchown {owner} {}", inside(p));
        }
        services.insert(
            PREPARE.into(),
            ComposeService {
                image: helper.image_ref(),
                user: None,
                entrypoint: Some(vec!["sh".into(), "-c".into()]),
                command: Some(vec![literal(&script)]),
                environment: BTreeMap::new(),
                env_file: Vec::new(),
                ports: Vec::new(),
                volumes: vec![format!("{}:/zerg-data", a.data_dir)],
                network_mode: Some("none".into()),
                networks: BTreeMap::new(),
                depends_on: BTreeMap::new(),
                healthcheck: None,
                labels: BTreeMap::new(),
                logging: Logging::kept(),
                mem_limit: "128m".into(),
                stop_signal: None,
                stop_grace_period: None,
                restart: "no",
            },
        );
    }

    let mut networks = BTreeMap::new();
    networks.insert(INTERNAL, Network { internal: true });
    networks.insert(EDGE, Network { internal: false });
    let compose = Compose {
        name: PROJECT,
        services,
        networks,
    };
    let yaml = serde_norway::to_string(&compose).map_err(|e| format!("compose: {e}"))?;
    Ok(format!("# {HEADER}\n{yaml}"))
}

/// The bind address as Compose's port syntax takes it: an IPv6 address in
/// brackets, so its colons are not read as separators.
fn bind_address(bind: &str) -> String {
    match bind.parse::<std::net::IpAddr>() {
        Ok(std::net::IpAddr::V6(v6)) => format!("[{v6}]"),
        _ => bind.to_string(),
    }
}

/// The routes of the containers the answers keep, by host.
fn routes<'a>(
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

// ------------------------------------------------------------- entry

/// The entry's configuration. A route behind forward_auth is never written
/// without it: with no forward_auth container to ask, this fails rather
/// than let everyone through.
fn caddyfile(m: &Manifest, a: &Answers, entry: &Container) -> Result<String, String> {
    let mut s = format!("# {HEADER}\n");
    // Each site names its issuer. A global `acme_ca` or `cert_issuer` is
    // not enough: Caddy still gives names under .internal, .local and the
    // like certificates of its own, unless the site sets an issuer.
    let import = match &entry.tls {
        Some(tls) => {
            s += &format!(
                "(certificates) {{\n\ttls {{\n\t\tissuer acme {{\n\t\t\tdir {}\n\t\t\ttrusted_roots {}\n\t\t}}\n\t}}\n}}\n",
                tls.acme_ca, tls.acme_ca_root
            );
            "\timport certificates\n"
        }
        None => "",
    };
    let auth = m
        .wanted(a)
        .find(|(_, c)| c.role == Some(Role::ForwardAuth))
        .and_then(|(_, c)| Some(format!("{}:{}", c.name, c.ports.get("http")?)));
    for (c, r) in routes(m, a) {
        let upstream = format!("{}:{}", c.name, c.ports[&r.port]);
        s += &format!("\n{}.{} {{\n{import}", r.host, a.portal_domain);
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
            (Login::Oidc | Login::Own, _) => s += &format!("\treverse_proxy {upstream}\n"),
        }
        s += "}\n";
    }
    Ok(s)
}

// ------------------------------------------------------------- login

/// The claim a client's tokens name the person's groups in, when its
/// manifest asks for them.
pub const GROUPS_CLAIM: &str = "groups";

/// How long, in seconds, an access token from the realm is good for.
/// Keycloak's own default, said outright so the services that refresh
/// their sessions against login can be held to it.
pub const ACCESS_TOKEN_LIFESPAN: u64 = 300;

/// The realm, with one client per service that logs people in, and one
/// for the entry's forward_auth, and the group of the people who run the
/// install, empty until someone is put in it. Client secrets are named,
/// not written: Keycloak fills `${VAR}` from its environment when it
/// imports the file.
fn realm(m: &Manifest, a: &Answers) -> String {
    let forward_auth_urls: Vec<String> = routes(m, a)
        .filter(|(_, r)| r.login == Login::ForwardAuth)
        .map(|(_, r)| a.public_url(&r.host))
        .collect();
    let mut clients = Vec::new();
    let mut wanted: Vec<_> = m.wanted(a).collect();
    wanted.sort_by(|x, y| {
        let key = |c: &Container| c.oidc.as_ref().map(|o| o.client.clone());
        key(x.1).cmp(&key(y.1))
    });
    for (s, c) in wanted {
        let Some(o) = &c.oidc else { continue };
        let bases: Vec<String> = if c.role == Some(Role::ForwardAuth) {
            forward_auth_urls.clone()
        } else {
            c.route.iter().map(|r| a.public_url(&r.host)).collect()
        };
        let redirects: Vec<String> = bases.iter().map(|b| format!("{b}{}", o.callback)).collect();
        let after_logout: Vec<String> = bases.iter().map(|b| format!("{b}/*")).collect();
        // Group names, not paths: the services compare them with the
        // manifest's admin_group as it is written.
        let mappers: Vec<serde_json::Value> = o
            .groups
            .then(|| {
                json!({
                    "name": GROUPS_CLAIM,
                    "protocol": "openid-connect",
                    "protocolMapper": "oidc-group-membership-mapper",
                    "consentRequired": false,
                    "config": {
                        "claim.name": GROUPS_CLAIM,
                        "full.path": "false",
                        "id.token.claim": "true",
                        "access.token.claim": "true",
                        "userinfo.token.claim": "true",
                        "introspection.token.claim": "true",
                    },
                })
            })
            .into_iter()
            .collect();
        clients.push(json!({
            "clientId": o.client,
            "name": s.name,
            "enabled": true,
            "protocol": "openid-connect",
            "publicClient": false,
            "clientAuthenticatorType": "client-secret",
            "secret": format!("${{{}}}", client_secret_var(&o.client)),
            "standardFlowEnabled": true,
            "implicitFlowEnabled": false,
            "directAccessGrantsEnabled": false,
            "serviceAccountsEnabled": false,
            "redirectUris": redirects,
            "webOrigins": ["+"],
            "attributes": {
                "pkce.code.challenge.method": "S256",
                "post.logout.redirect.uris": after_logout.join("##"),
            },
            "protocolMappers": mappers,
        }));
    }
    let realm = json!({
        "realm": m.realm,
        "displayName": "Zerg",
        "enabled": true,
        "sslRequired": "external",
        "registrationAllowed": false,
        "loginWithEmailAllowed": true,
        "bruteForceProtected": true,
        "accessTokenLifespan": ACCESS_TOKEN_LIFESPAN,
        "groups": [{ "name": m.admin_group, "path": format!("/{}", m.admin_group) }],
        "clients": clients,
    });
    serde_json::to_string_pretty(&realm).expect("realm serialises") + "\n"
}

// ------------------------------------------------------------- database

/// Run once by PostgreSQL's image, when its data directory is new: one
/// role and one database for each container that asks for one. The
/// passwords come from the environment, not from this file.
fn init_databases(m: &Manifest, a: &Answers) -> String {
    let mut names: Vec<&str> = m
        .wanted(a)
        .filter_map(|(_, c)| c.database.as_ref().map(|d| d.name.as_str()))
        .collect();
    names.sort_unstable();
    let mut s = format!(
        "#!/bin/sh\n# {HEADER}\n\
         make_database() {{\n\
         \tpsql -v ON_ERROR_STOP=1 --username \"$POSTGRES_USER\" --dbname postgres \\\n\
         \t\t--set=name=\"$1\" --set=password=\"$2\" <<'SQL'\n\
         CREATE ROLE :\"name\" LOGIN PASSWORD :'password';\n\
         CREATE DATABASE :\"name\" OWNER :\"name\";\n\
         SQL\n\
         }}\n"
    );
    for n in names {
        s += &format!("make_database {n} \"${}\"\n", database_password_var(n));
    }
    s
}

// ------------------------------------------------------------- secrets

/// Reads the secrets already in `dir` and makes the missing ones. Returns
/// every needed secret's value, and how many were made.
fn ensure_secrets(
    dir: &Path,
    needed: &[&Secret],
) -> Result<(BTreeMap<String, String>, usize), String> {
    make_private_dir(dir)?;
    let mut values = BTreeMap::new();
    let mut made = 0;
    for s in needed {
        let path = dir.join(&s.name);
        let value = match fs::read_to_string(&path) {
            Ok(v) if !v.is_empty() && !v.contains('\n') => v,
            Ok(_) => {
                return Err(format!(
                    "{}: not one line; remove it to have it made again",
                    path.display()
                ))
            }
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => {
                let v = generate(s)?;
                files::write(&path, &v, Mode::Private)?;
                made += 1;
                v
            }
            Err(e) => return Err(format!("{}: {e}", path.display())),
        };
        values.insert(s.name.clone(), value);
    }
    Ok((values, made))
}

/// A new secret, from the operating system's random source.
pub fn generate(s: &Secret) -> Result<String, String> {
    match s.format {
        SecretFormat::Alnum => {
            const ALNUM: &[u8] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789";
            let n = s.length.unwrap_or(32);
            let mut out = String::with_capacity(n);
            // 248 is the largest multiple of 62 a byte holds: bytes above
            // it are dropped, so every character is as likely as another.
            let mut buf = [0u8; 64];
            while out.len() < n {
                getrandom::fill(&mut buf).map_err(|e| format!("random source: {e}"))?;
                for b in buf {
                    if b < 248 && out.len() < n {
                        out.push(ALNUM[usize::from(b % 62)] as char);
                    }
                }
            }
            Ok(out)
        }
        SecretFormat::LaravelKey => {
            let mut key = [0u8; 32];
            getrandom::fill(&mut key).map_err(|e| format!("random source: {e}"))?;
            Ok(format!("base64:{}", base64(&key)))
        }
    }
}

fn base64(bytes: &[u8]) -> String {
    const T: &[u8] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";
    let mut out = String::new();
    for chunk in bytes.chunks(3) {
        let b = [
            chunk[0],
            *chunk.get(1).unwrap_or(&0),
            *chunk.get(2).unwrap_or(&0),
        ];
        let n = (u32::from(b[0]) << 16) | (u32::from(b[1]) << 8) | u32::from(b[2]);
        for i in 0..4 {
            if i <= chunk.len() {
                out.push(T[((n >> (18 - 6 * i)) & 63) as usize] as char);
            } else {
                out.push('=');
            }
        }
    }
    out
}

// ------------------------------------------------------------- files

/// Writes the files, and removes files an earlier render left in `config/`
/// and `env/` that this one does not make (a service the answers dropped).
/// Returns how many were written or removed: none when nothing changed.
fn write_files(out: &Path, files: &BTreeMap<String, File>) -> Result<usize, String> {
    let mut changed = 0;
    for (rel, f) in files {
        let path = out.join(rel);
        if let Some(parent) = path.parent() {
            if f.secret {
                make_private_dir(parent)?;
            } else {
                fs::create_dir_all(parent).map_err(|e| format!("{}: {e}", parent.display()))?;
            }
        }
        let mode = if f.secret {
            Mode::Private
        } else {
            Mode::Public
        };
        changed += usize::from(files::write(&path, &f.text, mode)?);
    }
    for top in ["config", "env"] {
        for path in walk(&out.join(top)) {
            let rel = path
                .strip_prefix(out)
                .expect("under out")
                .to_string_lossy()
                .replace('\\', "/");
            if !files.contains_key(&rel) {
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

#[cfg(test)]
mod tests {
    use super::*;
    use crate::answers::Provider;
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
            ..Answers::default()
        }
    }

    fn scratch(name: &str) -> Scratch {
        Scratch::new(&format!("render-{name}"))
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
        let err = render_to(&out, &manifest(), &answers()).unwrap_err();
        assert!(err.contains("Unix file system"), "{err}");
        assert!(!out.join("secrets").exists());
    }

    #[cfg(unix)]
    #[test]
    fn render_leaves_the_data_directories_alone() {
        let dir = scratch("alone");
        let out = dir.join("out");
        render_to(&out, &manifest(), &answers()).unwrap();
        assert!(!Path::new("/srv/zerg-test").exists());
    }

    #[test]
    fn compose_is_the_same_bytes_every_time() {
        let a = Answers::default();
        let m = manifest();
        assert_eq!(compose(&m, &a).unwrap(), compose(&m, &a).unwrap());
    }

    #[cfg(unix)]
    #[test]
    fn a_whole_render_is_the_same_bytes_every_time() {
        let dir = scratch("again");
        let a = answers();
        let out = dir.join("out");
        render_to(&out, &manifest(), &a).unwrap();
        let first = read_tree(&out);
        let report = render_to(&out, &manifest(), &a).unwrap();
        assert_eq!(report.secrets_made, 0);
        assert_eq!(report.files_changed, 0);
        assert_eq!(read_tree(&out), first);
    }

    #[test]
    fn services_are_sorted() {
        let y = compose(&manifest(), &Answers::default()).unwrap();
        let c: serde_norway::Value = serde_norway::from_str(&y).unwrap();
        let names: Vec<String> = c["services"]
            .as_mapping()
            .unwrap()
            .keys()
            .map(|k| k.as_str().unwrap().to_string())
            .collect();
        let mut sorted = names.clone();
        sorted.sort();
        assert_eq!(names, sorted);
        assert!(names.contains(&"prepare".to_string()));
    }

    #[test]
    fn optional_services_drop_out() {
        let m = manifest();
        let mut a = Answers {
            office: false,
            model_provider: Provider::None,
            ..Answers::default()
        };
        let y = compose(&m, &a).unwrap();
        assert!(!y.contains("onlyoffice"));
        assert!(!y.contains("higress"));
        assert!(!y.contains("meilisearch"));
        let realm_file = realm(&m, &a);
        assert!(!realm_file.contains("gateway"));
        assert!(!needed_secrets(&m, &a)
            .iter()
            .any(|s| s.name == "office-jwt-secret"));

        a.office = true;
        a.model_provider = Provider::Minimax;
        a.search = true;
        let y = compose(&m, &a).unwrap();
        assert!(y.contains("onlyoffice"));
        assert!(y.contains("higress"));
        assert!(y.contains("meilisearch"));
        assert!(realm(&m, &a).contains("https://gateway.zerg.internal/oauth2/callback"));
        assert!(caddyfile(&m, &a, m.container("caddy").unwrap().1)
            .unwrap()
            .contains("gateway.zerg.internal"));
    }

    #[test]
    fn the_defaults_start_no_optional_service() {
        // Nothing in the base tier uses them yet: each runs only when the
        // answers ask for it.
        let m = manifest();
        let a = Answers::default();
        let y = compose(&m, &a).unwrap();
        assert!(!y.contains("onlyoffice"), "{y}");
        assert!(!y.contains("meilisearch"), "{y}");
        assert!(!needed_secrets(&m, &a)
            .iter()
            .any(|s| s.name == "office-jwt-secret" || s.name == "search-master-key"));
        let c = caddyfile(&m, &a, m.container("caddy").unwrap().1).unwrap();
        assert!(!c.contains("office.zerg.internal"), "{c}");
    }

    #[test]
    fn the_entry_takes_certificates_from_the_ca_for_every_name() {
        let m = manifest();
        let c = caddyfile(&m, &Answers::default(), m.container("caddy").unwrap().1).unwrap();
        assert!(c.contains("\t\t\tdir https://step-ca:9000/acme/acme/directory\n"));
        assert!(c.contains("\t\t\ttrusted_roots /ca-certs/root_ca.crt\n"));
        // Neither office nor the gateway is in by default.
        let sites = c.matches(".zerg.internal {\n").count();
        assert_eq!(sites, 4);
        assert_eq!(
            c.matches(".zerg.internal {\n\timport certificates\n")
                .count(),
            sites
        );
    }

    #[test]
    fn the_entry_leads_people_to_a_services_pages_and_lets_its_calls_through() {
        let m = manifest();
        let c = caddyfile(&m, &answers(), m.container("caddy").unwrap().1).unwrap();
        let site = c.split("\nobjects.zerg.internal {").nth(1).unwrap();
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
        let a = Answers::default();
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
            let entry = m.container("caddy").unwrap().1.clone();
            let err = caddyfile(&m, &a, &entry).unwrap_err();
            assert!(
                err.contains("route objects is behind forward_auth"),
                "{err}"
            );
            assert!(files(&m, &a, &BTreeMap::new()).is_err());
        }
    }

    fn client<'a>(realm: &'a serde_json::Value, id: &str) -> &'a serde_json::Value {
        realm["clients"]
            .as_array()
            .unwrap()
            .iter()
            .find(|c| c["clientId"] == id)
            .unwrap()
    }

    #[test]
    fn the_realm_has_the_admin_group_and_names_groups_to_who_asks() {
        let mut m = manifest();
        m.admin_group = "operators".into();
        for c in m.services.iter_mut().flat_map(|s| s.containers.iter_mut()) {
            if let Some(o) = &mut c.oidc {
                o.groups = o.client == "wiki";
            }
        }
        let r: serde_json::Value = serde_json::from_str(&realm(&m, &Answers::default())).unwrap();
        assert_eq!(
            r["groups"],
            json!([{ "name": "operators", "path": "/operators" }])
        );
        let mappers = client(&r, "wiki")["protocolMappers"].as_array().unwrap();
        assert_eq!(mappers.len(), 1);
        let g = &mappers[0];
        assert_eq!(g["protocolMapper"], "oidc-group-membership-mapper");
        assert_eq!(g["config"]["claim.name"], GROUPS_CLAIM);
        assert_eq!(g["config"]["full.path"], "false");
        for token in [
            "id.token.claim",
            "access.token.claim",
            "userinfo.token.claim",
        ] {
            assert_eq!(g["config"][token], "true", "{token}");
        }
        // A client that does not ask is told nothing of anyone's groups.
        assert_eq!(client(&r, "entry")["protocolMappers"], json!([]));
    }

    /// A container's environment, as compose.yaml gives it.
    fn environment(compose: &str, container: &str) -> BTreeMap<String, String> {
        let c: serde_norway::Value = serde_norway::from_str(compose).unwrap();
        c["services"][container]["environment"]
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

    #[test]
    fn only_the_admin_group_gets_past_forward_auth() {
        let m = manifest();
        let a = Answers::default();
        let env = environment(&compose(&m, &a).unwrap(), "oauth2-proxy");
        assert_eq!(env["OAUTH2_PROXY_ALLOWED_GROUPS"], m.admin_group);
        assert_eq!(env["OAUTH2_PROXY_OIDC_GROUPS_CLAIM"], GROUPS_CLAIM);
        // No scope the realm lacks is asked for.
        let scopes: Vec<&str> = env["OAUTH2_PROXY_SCOPE"].split(' ').collect();
        assert_eq!(scopes, ["openid", "email", "profile"]);
        // And the entry's tokens carry the claim it checks.
        let r: serde_json::Value = serde_json::from_str(&realm(&m, &a)).unwrap();
        assert_eq!(r["groups"][0]["name"], m.admin_group.as_str());
        let mappers = client(&r, "entry")["protocolMappers"].as_array().unwrap();
        assert!(mappers
            .iter()
            .any(|g| g["config"]["claim.name"] == GROUPS_CLAIM));
    }

    /// Seconds in a duration like 90s, 5m or 168h.
    fn seconds(d: &str) -> u64 {
        let (n, unit) = d.split_at(d.len() - 1);
        let n: u64 = n.parse().unwrap();
        n * match unit {
            "s" => 1,
            "m" => 60,
            "h" => 3600,
            _ => panic!("{d:?} is not a duration"),
        }
    }

    #[test]
    fn leaving_the_admin_group_ends_console_access_within_minutes() {
        // Groups are read again only when oauth2-proxy refreshes the
        // session against login; without a refresh period, never before
        // the cookie expires (168h by default).
        let m = manifest();
        let a = Answers::default();
        let env = environment(&compose(&m, &a).unwrap(), "oauth2-proxy");
        let refresh = seconds(&env["OAUTH2_PROXY_COOKIE_REFRESH"]);
        let expire = env
            .get("OAUTH2_PROXY_COOKIE_EXPIRE")
            .map_or(168 * 3600, |e| seconds(e));
        assert!(refresh > 0);
        assert!(refresh <= 600, "{refresh}s is not minutes");
        assert!(refresh < expire);
        let r: serde_json::Value = serde_json::from_str(&realm(&m, &a)).unwrap();
        assert_eq!(r["accessTokenLifespan"], ACCESS_TOKEN_LIFESPAN);
        assert!(refresh <= ACCESS_TOKEN_LIFESPAN);
    }

    #[test]
    fn the_admin_group_administers_grafana_and_everyone_else_views() {
        let m = manifest();
        let a = Answers::default();
        let env = environment(&compose(&m, &a).unwrap(), "grafana");
        assert_eq!(
            env["GF_AUTH_GENERIC_OAUTH_ROLE_ATTRIBUTE_PATH"],
            format!(
                "contains({GROUPS_CLAIM}[*] || `[]`, '{}') && 'GrafanaAdmin' || 'Viewer'",
                m.admin_group
            )
        );
        assert_eq!(
            env["GF_AUTH_GENERIC_OAUTH_ALLOW_ASSIGN_GRAFANA_ADMIN"],
            "true"
        );
        let r: serde_json::Value = serde_json::from_str(&realm(&m, &a)).unwrap();
        let mappers = client(&r, "metrics")["protocolMappers"].as_array().unwrap();
        assert!(mappers
            .iter()
            .any(|g| g["config"]["claim.name"] == GROUPS_CLAIM
                && g["config"]["userinfo.token.claim"] == "true"));
    }

    #[test]
    fn the_session_cookie_is_its_hosts_own() {
        // A cookie for the whole domain would reach every service under
        // it, including those that do not sign in through forward_auth.
        let y = compose(&manifest(), &Answers::default()).unwrap();
        assert!(y.contains("OAUTH2_PROXY_COOKIE_SECURE"));
        assert!(!y.contains("COOKIE_DOMAIN"), "{y}");
    }

    #[cfg(unix)]
    #[test]
    fn a_dropped_service_leaves_no_files_behind() {
        let dir = scratch("drop");
        let mut a = Answers {
            office: true,
            ..answers()
        };
        let out = dir.join("out");
        render_to(&out, &manifest(), &a).unwrap();
        assert!(out.join("env/onlyoffice.env").exists());
        a.office = false;
        render_to(&out, &manifest(), &a).unwrap();
        assert!(!out.join("env/onlyoffice.env").exists());
        // The secret itself is kept, for when the service comes back.
        assert!(out.join("secrets/office-jwt-secret").exists());
    }

    #[cfg(unix)]
    #[test]
    fn secrets_are_not_made_again() {
        let dir = scratch("keep");
        let a = answers();
        let out = dir.join("out");
        let first = render_to(&out, &manifest(), &a).unwrap();
        assert!(first.secrets_made > 0);
        assert_eq!(first.secrets_kept, 0);
        let pw = fs::read_to_string(out.join("secrets/postgres-password")).unwrap();
        let again = render_to(&out, &manifest(), &a).unwrap();
        assert_eq!(again.secrets_made, 0);
        assert_eq!(again.secrets_kept, first.secrets_made);
        assert_eq!(
            fs::read_to_string(out.join("secrets/postgres-password")).unwrap(),
            pw
        );
    }

    #[cfg(unix)]
    #[test]
    fn secret_files_are_the_owners_only() {
        use std::os::unix::fs::PermissionsExt;
        let dir = scratch("mode");
        let out = dir.join("out");
        render_to(&out, &manifest(), &answers()).unwrap();
        let mode = |p: &Path| fs::metadata(p).unwrap().permissions().mode() & 0o777;
        assert_eq!(mode(&out.join("secrets")), 0o700);
        for p in walk(&out.join("secrets"))
            .iter()
            .chain(&walk(&out.join("env")))
        {
            assert_eq!(mode(p), 0o600, "{}", p.display());
        }
    }

    #[cfg(unix)]
    #[test]
    fn no_secret_is_in_compose_or_config() {
        let dir = scratch("leak");
        let out = dir.join("out");
        render_to(&out, &manifest(), &answers()).unwrap();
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
        let env = fs::read_to_string(out.join("env/keycloak.env")).unwrap();
        let wiki = fs::read_to_string(out.join("secrets/wiki-oidc-secret")).unwrap();
        assert!(env.contains(&format!("ZERG_CLIENT_WIKI_SECRET={wiki}\n")));
    }

    #[test]
    fn secrets_have_their_format() {
        let s = Secret {
            name: "x".into(),
            format: SecretFormat::Alnum,
            length: Some(40),
        };
        let v = generate(&s).unwrap();
        assert_eq!(v.len(), 40);
        assert!(v.chars().all(|c| c.is_ascii_alphanumeric()));
        assert_ne!(v, generate(&s).unwrap());
        let k = generate(&Secret {
            name: "k".into(),
            format: SecretFormat::LaravelKey,
            length: None,
        })
        .unwrap();
        assert!(k.starts_with("base64:"));
        assert_eq!(k.len(), "base64:".len() + 44);
        assert_eq!(base64(b"Man"), "TWFu");
        assert_eq!(base64(b"Ma"), "TWE=");
        assert_eq!(base64(b"M"), "TQ==");
    }

    #[test]
    fn only_the_entry_publishes_on_the_answered_address() {
        let mut a = Answers::default();
        a.entry.bind = "127.0.0.1".into();
        a.entry.http_port = 18080;
        a.entry.https_port = 18443;
        let y = compose(&manifest(), &a).unwrap();
        let c: serde_norway::Value = serde_norway::from_str(&y).unwrap();
        for (name, svc) in c["services"].as_mapping().unwrap() {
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
        assert!(y.contains("https://login.zerg.internal:18443"));
    }

    #[test]
    fn an_ipv6_entry_is_bracketed() {
        let mut a = Answers::default();
        a.entry.bind = "::1".into();
        let y = compose(&manifest(), &a).unwrap();
        assert!(y.contains("[::1]:80:80"), "{y}");
        assert!(y.contains("[::1]:443:443"));
        a.entry.bind = "::".into();
        assert!(compose(&manifest(), &a).unwrap().contains("[::]:443:443"));
        assert_eq!(bind_address("0.0.0.0"), "0.0.0.0");
    }

    /// compose.yaml's services, by name.
    fn services(compose: &str) -> serde_norway::Mapping {
        let c: serde_norway::Value = serde_norway::from_str(compose).unwrap();
        c["services"].as_mapping().unwrap().clone()
    }

    #[test]
    fn no_container_takes_the_machine_or_fills_the_disk() {
        let a = Answers {
            office: true,
            model_provider: Provider::Kimi,
            search: true,
            ..Answers::default()
        };
        for (name, s) in services(&compose(&manifest(), &a).unwrap()) {
            assert!(s["mem_limit"].is_string(), "{name:?}");
            assert_eq!(s["logging"]["driver"], "local", "{name:?}");
            assert_eq!(s["logging"]["options"]["max-size"], "10m", "{name:?}");
        }
    }

    #[test]
    fn databases_have_time_to_stop() {
        let s = services(&compose(&manifest(), &Answers::default()).unwrap());
        for db in ["postgres", "mariadb"] {
            assert_eq!(s[db]["stop_grace_period"], "2m", "{db}");
        }
        assert!(s["caddy"].get("stop_grace_period").is_none());
    }

    #[test]
    fn a_changed_configuration_file_starts_its_container_anew() {
        let label = |m: &Manifest, c: &str| {
            services(&compose(m, &Answers::default()).unwrap())[c]["labels"][CONFIG_LABEL]
                .as_str()
                .unwrap()
                .to_string()
        };
        let m = manifest();
        let mut edited = manifest();
        for c in edited.services.iter_mut().flat_map(|s| &mut s.containers) {
            for text in c.files.values_mut() {
                text.push_str("\n# changed\n");
            }
        }
        assert_ne!(label(&m, "grafana"), label(&edited, "grafana"));
        // Only its own: the entry's file did not change.
        assert_eq!(label(&m, "caddy"), label(&edited, "caddy"));
        // One with no file of its own has no label.
        let s = services(&compose(&m, &Answers::default()).unwrap());
        assert!(s["valkey"].get("labels").is_none());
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
        let s = services(&compose(&manifest(), &Answers::default()).unwrap());
        let script = s[PREPARE]["command"][0].as_str().unwrap();
        assert!(script.contains("chmod 700 /zerg-data"), "{script}");
    }

    #[test]
    fn dollars_reach_the_container_as_written() {
        let y = compose(&manifest(), &Answers::default()).unwrap();
        assert!(y.contains("\"$$VALKEY_PASSWORD\""));
        assert!(!y.contains(" $VALKEY_PASSWORD"));
    }
}
