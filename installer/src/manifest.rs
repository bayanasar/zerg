// SPDX-License-Identifier: BSD-3-Clause

//! The stack manifest: every service of a tier, the containers each is made
//! of, and what they need, in a format of Zerg's own (not Compose), so that
//! one manifest feeds every renderer. `stack/base.yaml` is the base tier's;
//! it is built into the installer, and `plan` and `render` both read it.
//!
//! A manifest is checked whole before anything is made from it: see
//! [`Manifest::validate`].

use std::collections::{BTreeMap, BTreeSet};

use serde::Deserialize;

use crate::answers::{Answers, Provider};

pub const MANIFEST_VERSION: u32 = 1;

/// The base tier's manifest, as shipped.
pub const BASE: &str = include_str!("../../stack/base.yaml");

/// Names the renderer gives to things it makes itself.
pub const RESERVED: [&str; 1] = ["prepare"];

#[derive(Debug, Clone, PartialEq, Eq, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Manifest {
    pub version: u32,
    pub tier: String,
    /// The login realm every service signs people in through.
    pub realm: String,
    /// The realm's group of the people who run the install. Services that
    /// have an administrator role give it to this group's members.
    pub admin_group: String,
    /// The container whose image runs jobs the renderer makes itself.
    pub helper: String,
    pub secrets: Vec<Secret>,
    pub services: Vec<Service>,
}

#[derive(Debug, Clone, PartialEq, Eq, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Secret {
    pub name: String,
    pub format: SecretFormat,
    /// Characters, for `alnum`.
    #[serde(default)]
    pub length: Option<usize>,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Deserialize)]
#[serde(rename_all = "kebab-case")]
pub enum SecretFormat {
    /// Letters and digits.
    Alnum,
    /// `base64:` and 32 random bytes in base64: a Laravel application key.
    LaravelKey,
}

#[derive(Debug, Clone, PartialEq, Eq, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Service {
    pub name: String,
    /// What it is made of, for a person to read.
    pub component: String,
    /// Set for a service the answers may leave out.
    #[serde(default)]
    pub when: Option<When>,
    #[serde(default)]
    pub note: Option<String>,
    pub containers: Vec<Container>,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum When {
    /// Only if `office` is answered yes.
    Office,
    /// Only if a model provider is chosen.
    ModelProvider,
    /// Only if `search` is answered yes.
    Search,
}

#[derive(Debug, Clone, PartialEq, Eq, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Container {
    pub name: String,
    #[serde(default)]
    pub kind: Kind,
    #[serde(default)]
    pub role: Option<Role>,
    /// The repository, with its registry: `docker.io/library/caddy`.
    pub image: String,
    /// An exact version tag; never `latest`.
    pub tag: String,
    /// `sha256:…`, filled when images are mirrored.
    #[serde(default)]
    pub digest: Option<String>,
    /// The SPDX licence of what the image runs.
    pub licence: String,
    #[serde(default)]
    pub user: Option<String>,
    #[serde(default)]
    pub entrypoint: Option<Vec<String>>,
    #[serde(default)]
    pub command: Option<Vec<String>>,
    #[serde(default)]
    pub env: BTreeMap<String, String>,
    /// Variables whose values are secrets, by the secret's name. They never
    /// appear in a rendered file other than the secrets' own.
    #[serde(default)]
    pub secret_env: BTreeMap<String, String>,
    /// The ports it listens on, inside the internal network, by name.
    #[serde(default)]
    pub ports: BTreeMap<String, u16>,
    /// Ports published on the machine, by name. The entry's alone.
    #[serde(default)]
    pub publish: Vec<String>,
    /// Whether it may reach outside the machine.
    #[serde(default)]
    pub egress: bool,
    /// Certificates for the entry.
    #[serde(default)]
    pub tls: Option<Tls>,
    #[serde(default)]
    pub mounts: Vec<Mount>,
    /// Files rendered from the manifest (placeholders filled), by name.
    #[serde(default)]
    pub files: BTreeMap<String, String>,
    /// A PostgreSQL database of its own, made by the database container.
    #[serde(default)]
    pub database: Option<DatabaseUse>,
    /// An OpenID Connect client of its own in the login realm.
    #[serde(default)]
    pub oidc: Option<Oidc>,
    /// How people reach it through the entry, and how they log in.
    #[serde(default)]
    pub route: Option<Route>,
    #[serde(default)]
    pub health: Option<Health>,
    /// The most memory it may take, as `512m` or `2g`. Past it the
    /// container is stopped and started again, not the machine.
    pub memory: String,
    #[serde(default)]
    pub stop: Option<Stop>,
    #[serde(default)]
    pub depends_on: Vec<String>,
}

#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum Kind {
    /// Runs all the time.
    #[default]
    Service,
    /// Runs once to the end; what depends on it waits for it to succeed.
    Job,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum Role {
    /// The reverse proxy; the renderer writes its `Caddyfile`.
    Entry,
    /// The identity provider; the renderer writes its `realm.json`.
    Login,
    /// What the entry asks before routes marked `forward_auth`.
    ForwardAuth,
    /// PostgreSQL; the renderer writes its `init-databases.sh`.
    Database,
}

impl Role {
    /// The file the renderer writes for a container of this role.
    pub fn generated_file(self) -> Option<&'static str> {
        match self {
            Role::Entry => Some("Caddyfile"),
            Role::Login => Some("realm.json"),
            Role::Database => Some("init-databases.sh"),
            Role::ForwardAuth => None,
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Tls {
    pub acme_ca: String,
    pub acme_ca_root: String,
}

/// One of `data`, `file` or `root`.
#[derive(Debug, Clone, PartialEq, Eq, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Mount {
    /// Where, inside the container.
    pub at: String,
    #[serde(default)]
    pub read_only: bool,
    /// A directory under `<data_dir>/<service>/`.
    #[serde(default)]
    pub data: Option<String>,
    /// A rendered file: one of the container's `files`, or the one its role
    /// has the renderer write. Always read-only.
    #[serde(default)]
    pub file: Option<String>,
    /// The whole data or backup directory.
    #[serde(default)]
    pub root: Option<Root>,
    /// `uid:gid` the data directory must belong to.
    #[serde(default)]
    pub owner: Option<String>,
    /// For `data`: another service's data directory, read-only.
    #[serde(default)]
    pub service: Option<String>,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum Root {
    Data,
    Backup,
}

#[derive(Debug, Clone, PartialEq, Eq, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct DatabaseUse {
    pub name: String,
    pub password: String,
}

#[derive(Debug, Clone, PartialEq, Eq, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Oidc {
    pub client: String,
    pub secret: String,
    /// The path login sends the browser back to.
    pub callback: String,
    /// Whether this client's tokens name the realm groups the person is
    /// in, by name, in the claim `groups`.
    #[serde(default)]
    pub groups: bool,
}

#[derive(Debug, Clone, PartialEq, Eq, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Route {
    /// The first label of the public name: `wiki` is `wiki.<domain>`.
    pub host: String,
    /// One of the container's port names.
    pub port: String,
    pub login: Login,
    /// For an `own` login: what it is, in words.
    #[serde(default)]
    pub why: Option<String>,
    /// Where the entry sends a browser that asks for `/`, if not `/`.
    #[serde(default)]
    pub home: Option<String>,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum Login {
    /// The service signs people in itself, as a client of the login realm.
    Oidc,
    /// The entry lets no one through without a login session.
    ForwardAuth,
    /// Something else: the login itself, or requests signed by the apps.
    Own,
}

/// How it is told to stop, when the engine's way (SIGTERM, then killed ten
/// seconds later) does not suit it.
#[derive(Debug, Clone, PartialEq, Eq, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Stop {
    #[serde(default)]
    pub signal: Option<String>,
    /// How long it may take before it is killed: a database writes out what
    /// it holds first.
    #[serde(default)]
    pub grace: Option<String>,
}

#[derive(Debug, Clone, PartialEq, Eq, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Health {
    /// A command run in the container; it succeeds when the service is up.
    pub test: Vec<String>,
    #[serde(default = "default_interval")]
    pub interval: String,
    #[serde(default = "default_timeout")]
    pub timeout: String,
    #[serde(default = "default_retries")]
    pub retries: u32,
    #[serde(default = "default_start_period")]
    pub start_period: String,
}

fn default_interval() -> String {
    "10s".into()
}
fn default_timeout() -> String {
    "5s".into()
}
fn default_retries() -> u32 {
    5
}
fn default_start_period() -> String {
    "30s".into()
}

impl Mount {
    fn sources(&self) -> usize {
        usize::from(self.data.is_some())
            + usize::from(self.file.is_some())
            + usize::from(self.root.is_some())
    }
}

impl Container {
    /// `repository:tag`, or `repository:tag@digest` once mirrored.
    pub fn image_ref(&self) -> String {
        match &self.digest {
            Some(d) => format!("{}:{}@{d}", self.image, self.tag),
            None => format!("{}:{}", self.image, self.tag),
        }
    }

    /// Every secret it uses, by name.
    pub fn secrets(&self) -> impl Iterator<Item = &str> {
        self.secret_env
            .values()
            .map(String::as_str)
            .chain(self.database.iter().map(|d| d.password.as_str()))
            .chain(self.oidc.iter().map(|o| o.secret.as_str()))
    }

    /// Every string a placeholder may be in.
    fn templated(&self) -> impl Iterator<Item = &str> {
        self.env
            .values()
            .chain(self.files.values())
            .chain(self.entrypoint.iter().flatten())
            .chain(self.command.iter().flatten())
            .map(String::as_str)
    }
}

impl Service {
    /// Whether the answers keep this service.
    pub fn wanted(&self, answers: &Answers) -> bool {
        match self.when {
            None => true,
            Some(When::Office) => answers.office,
            Some(When::ModelProvider) => answers.model_provider != Provider::None,
            Some(When::Search) => answers.search,
        }
    }

    /// Whether it keeps data of its own under `<data_dir>/<name>`.
    pub fn keeps_data(&self) -> bool {
        self.containers.iter().any(|c| {
            c.mounts
                .iter()
                .any(|m| m.data.is_some() && m.service.is_none())
        })
    }

    /// Whether the answers can drop `other` while keeping this one.
    fn may_outlive(&self, other: &Service) -> bool {
        other.when.is_some() && other.when != self.when
    }
}

/// What the placeholders stand for.
pub struct Context {
    pub domain: String,
    pub admin_group: String,
    /// Public URL by route host.
    pub urls: BTreeMap<String, String>,
    pub issuer: String,
    pub realm_internal: String,
    pub realm_via_entry: String,
}

impl Manifest {
    pub fn from_yaml(text: &str) -> Result<Manifest, String> {
        let m: Manifest = serde_norway::from_str(text).map_err(|e| format!("manifest: {e}"))?;
        m.validate()?;
        Ok(m)
    }

    /// The base tier's manifest as built in. It is checked by the tests, so
    /// this does not fail in a released installer.
    pub fn base() -> Manifest {
        Manifest::from_yaml(BASE).expect("the built-in manifest is valid")
    }

    pub fn containers(&self) -> impl Iterator<Item = (&Service, &Container)> {
        self.services
            .iter()
            .flat_map(|s| s.containers.iter().map(move |c| (s, c)))
    }

    pub fn container(&self, name: &str) -> Option<(&Service, &Container)> {
        self.containers().find(|(_, c)| c.name == name)
    }

    pub fn with_role(&self, role: Role) -> Option<(&Service, &Container)> {
        self.containers().find(|(_, c)| c.role == Some(role))
    }

    /// The services the answers keep, and their containers.
    pub fn wanted<'a>(
        &'a self,
        answers: &'a Answers,
    ) -> impl Iterator<Item = (&'a Service, &'a Container)> {
        self.containers().filter(|(s, _)| s.wanted(answers))
    }

    pub fn secret(&self, name: &str) -> Option<&Secret> {
        self.secrets.iter().find(|s| s.name == name)
    }

    /// The placeholders' values for these answers.
    pub fn context(&self, answers: &Answers) -> Context {
        let urls: BTreeMap<String, String> = self
            .containers()
            .filter_map(|(_, c)| c.route.as_ref())
            .map(|r| (r.host.clone(), answers.public_url(&r.host)))
            .collect();
        let (issuer, realm_internal, realm_via_entry) = match self.with_role(Role::Login) {
            Some((_, c)) => {
                let route = c.route.as_ref();
                let host = route.map(|r| r.host.as_str()).unwrap_or_default();
                let public = route
                    .and_then(|r| urls.get(&r.host))
                    .cloned()
                    .unwrap_or_default();
                let port = route
                    .and_then(|r| c.ports.get(&r.port))
                    .copied()
                    .unwrap_or_default();
                (
                    format!("{public}/realms/{}", self.realm),
                    format!("http://{}:{port}/realms/{}", c.name, self.realm),
                    format!(
                        "https://{host}.{}/realms/{}",
                        answers.portal_domain, self.realm
                    ),
                )
            }
            None => (String::new(), String::new(), String::new()),
        };
        Context {
            domain: answers.portal_domain.clone(),
            admin_group: self.admin_group.clone(),
            urls,
            issuer,
            realm_internal,
            realm_via_entry,
        }
    }

    /// Everything a manifest must be before anything is made from it. All
    /// the faults are reported, not only the first.
    pub fn validate(&self) -> Result<(), String> {
        let mut e = Vec::new();
        if self.version != MANIFEST_VERSION {
            e.push(format!(
                "version {} is not {MANIFEST_VERSION}, the one this installer reads",
                self.version
            ));
        }
        if !label(&self.realm) {
            e.push(format!("realm {:?} is not a plain name", self.realm));
        }
        // It is written into other services' settings, some of which
        // quote it: a plain name needs no escaping in any of them.
        if !label(&self.admin_group) {
            e.push(format!(
                "admin_group {:?} is not a plain name",
                self.admin_group
            ));
        }

        // Names.
        let mut services = BTreeSet::new();
        for s in &self.services {
            if !label(&s.name) {
                e.push(format!("service {:?} is not a plain name", s.name));
            }
            if !services.insert(s.name.as_str()) {
                e.push(format!("service {} is named twice", s.name));
            }
            if s.containers.is_empty() {
                e.push(format!("service {} has no containers", s.name));
            }
        }
        let mut containers = BTreeMap::new();
        for (s, c) in self.containers() {
            if !label(&c.name) {
                e.push(format!("container {:?} is not a plain name", c.name));
            }
            if RESERVED.contains(&c.name.as_str()) {
                e.push(format!(
                    "container {} has a name the renderer keeps",
                    c.name
                ));
            }
            if containers.insert(c.name.as_str(), s).is_some() {
                e.push(format!("container {} is named twice", c.name));
            }
        }
        let mut secrets = BTreeSet::new();
        for s in &self.secrets {
            if !label(&s.name) {
                e.push(format!("secret {:?} is not a plain name", s.name));
            }
            if !secrets.insert(s.name.as_str()) {
                e.push(format!("secret {} is named twice", s.name));
            }
            match (s.format, s.length) {
                (SecretFormat::Alnum, Some(n)) if (16..=128).contains(&n) => {}
                (SecretFormat::Alnum, _) => e.push(format!(
                    "secret {}: alnum needs a length from 16 to 128",
                    s.name
                )),
                (SecretFormat::LaravelKey, None) => {}
                (SecretFormat::LaravelKey, Some(_)) => {
                    e.push(format!("secret {}: laravel-key has no length", s.name))
                }
            }
        }

        // Roles: one entry, one login, and the others when something needs them.
        for role in [Role::Entry, Role::Login] {
            let n = self
                .containers()
                .filter(|(_, c)| c.role == Some(role))
                .count();
            if n != 1 {
                e.push(format!("{n} containers have the role {role:?}; one must"));
            }
        }
        for role in [Role::ForwardAuth, Role::Database] {
            if self
                .containers()
                .filter(|(_, c)| c.role == Some(role))
                .count()
                > 1
            {
                e.push(format!("more than one container has the role {role:?}"));
            }
        }
        // What the others lean on is always there: a role is never in a
        // service the answers may leave out.
        for (s, c) in self.containers() {
            if let (Some(role), Some(_)) = (c.role, s.when) {
                e.push(format!(
                    "{}: has the role {role:?}, but {} may be left out by the answers",
                    c.name, s.name
                ));
            }
            if c.role == Some(Role::ForwardAuth) && !c.ports.contains_key("http") {
                e.push(format!(
                    "{}: forward_auth needs a port named http for the entry to ask",
                    c.name
                ));
            }
        }
        match containers.get(self.helper.as_str()) {
            None => e.push(format!("helper {} is not a container", self.helper)),
            Some(s) if s.when.is_some() => e.push(format!(
                "helper {} is in {}, which the answers may leave out",
                self.helper, s.name
            )),
            Some(_) => {}
        }

        let mut used = BTreeSet::new();
        let mut hosts = BTreeSet::new();
        let mut clients = BTreeSet::new();
        let mut databases = BTreeSet::new();
        for (s, c) in self.containers() {
            let at = |what: String| format!("{}: {what}", c.name);

            // The image.
            if c.image.is_empty()
                || c.image.contains('@')
                || c.image.rsplit('/').next().is_some_and(|l| l.contains(':'))
                || !c.image.contains('/')
            {
                e.push(at(format!(
                    "image {:?} must be a repository with its registry, without tag or digest",
                    c.image
                )));
            }
            if c.tag.is_empty() || c.tag == "latest" || c.tag.starts_with("latest-") {
                e.push(at(format!(
                    "tag {:?}: an exact version, never latest",
                    c.tag
                )));
            }
            if c.tag.contains(':') || c.tag.contains('@') {
                e.push(at(format!("tag {:?} is not a plain tag", c.tag)));
            }
            if (c.image.to_ascii_lowercase() + &c.tag.to_ascii_lowercase()).contains("enterprise") {
                e.push(at(format!(
                    "{}:{} is an enterprise build; the open edition ships open-source ones",
                    c.image, c.tag
                )));
            }
            if let Some(d) = &c.digest {
                let hex = d.strip_prefix("sha256:").unwrap_or("");
                if hex.len() != 64 || !hex.chars().all(|x| matches!(x, '0'..='9' | 'a'..='f')) {
                    e.push(at(format!("digest {d:?} is not sha256:<64 hex>")));
                }
            }
            if c.licence.trim().is_empty() {
                e.push(at("no licence".into()));
            }
            if !memory(&c.memory) {
                e.push(at(format!("memory {:?} is not like 512m or 2g", c.memory)));
            }
            if let Some(stop) = &c.stop {
                if stop.signal.as_deref().is_some_and(|s| !signal(s)) {
                    e.push(at(format!(
                        "stop signal {:?} is not like SIGINT",
                        stop.signal
                    )));
                }
                if stop.grace.as_deref().is_some_and(|g| !duration(g)) {
                    e.push(at(format!(
                        "stop grace {:?} is not a duration like 10s or 2m",
                        stop.grace
                    )));
                }
            }

            // Dependencies.
            for d in &c.depends_on {
                match containers.get(d.as_str()) {
                    None => e.push(at(format!("depends on {d}, which is not a container"))),
                    Some(_) if d == &c.name => e.push(at("depends on itself".into())),
                    Some(ds) if s.may_outlive(ds) => e.push(at(format!(
                        "depends on {d}, in {}, which the answers may leave out",
                        ds.name
                    ))),
                    Some(_) => {}
                }
            }

            // Ports.
            for (name, port) in &c.ports {
                if *port == 0 {
                    e.push(at(format!("port {name} is 0")));
                }
            }
            if !c.publish.is_empty() && c.role != Some(Role::Entry) {
                e.push(at(
                    "publishes ports; only the entry publishes ports on the machine".into(),
                ));
            }
            for p in &c.publish {
                if !matches!(p.as_str(), "http" | "https") || !c.ports.contains_key(p) {
                    e.push(at(format!(
                        "publishes {p}; the entry publishes its http and https ports"
                    )));
                }
            }
            if let Some(tls) = &c.tls {
                if c.role != Some(Role::Entry) {
                    e.push(at("tls is the entry's".into()));
                }
                // Both are written into the Caddyfile as they stand.
                let url = tls.acme_ca.strip_prefix("https://").unwrap_or("");
                if url.is_empty() || !url_chars(url) {
                    e.push(at(format!(
                        "tls acme_ca {:?} is not an https URL",
                        tls.acme_ca
                    )));
                }
                if !tls.acme_ca_root.starts_with('/') || !url_chars(&tls.acme_ca_root) {
                    e.push(at(format!(
                        "tls acme_ca_root {:?} is not an absolute path",
                        tls.acme_ca_root
                    )));
                }
            }

            // Secrets.
            for name in c.secrets() {
                used.insert(name);
                if !secrets.contains(name) {
                    e.push(at(format!("secret {name} is not in the secrets list")));
                }
            }
            for var in c.secret_env.keys() {
                if c.env.contains_key(var) {
                    e.push(at(format!("{var} is both a plain and a secret variable")));
                }
            }
            for var in c.env.keys().chain(c.secret_env.keys()) {
                if !env_name(var) {
                    e.push(at(format!("{var:?} is not a variable name")));
                }
            }

            // Mounts.
            for m in &c.mounts {
                if m.sources() != 1 {
                    e.push(at(format!(
                        "mount at {} needs exactly one of data, file, root",
                        m.at
                    )));
                }
                if !m.at.starts_with('/') {
                    e.push(at(format!("mount at {:?} is not an absolute path", m.at)));
                }
                if let Some(d) = &m.data {
                    if !d.split('/').all(label) {
                        e.push(at(format!("data {d:?} is not a plain relative path")));
                    }
                }
                if let Some(other) = &m.service {
                    match self.services.iter().find(|x| &x.name == other) {
                        None => e.push(at(format!(
                            "mounts data of {other}, which is not a service"
                        ))),
                        Some(o) if s.may_outlive(o) => e.push(at(format!(
                            "mounts data of {other}, which the answers may leave out"
                        ))),
                        Some(_) => {}
                    }
                    if m.data.is_none() || !m.read_only || m.owner.is_some() {
                        e.push(at(format!(
                            "another service's data ({other}) is mounted read-only, as data, with no owner"
                        )));
                    }
                }
                if let Some(f) = &m.file {
                    let generated = c.role.and_then(Role::generated_file);
                    if !c.files.contains_key(f) && generated != Some(f.as_str()) {
                        e.push(at(format!("file {f} is not one of its files")));
                    }
                }
                if let Some(o) = &m.owner {
                    let ok = m.data.is_some()
                        && o.split_once(':').is_some_and(|(u, g)| {
                            u.parse::<u32>().is_ok() && g.parse::<u32>().is_ok()
                        });
                    if !ok {
                        e.push(at(format!("owner {o:?} must be uid:gid, on a data mount")));
                    }
                }
            }
            for f in c.files.keys() {
                if !file_name(f) || Some(f.as_str()) == c.role.and_then(Role::generated_file) {
                    e.push(at(format!("file name {f:?} is not allowed")));
                }
            }

            // Logins and routes.
            if let Some(d) = &c.database {
                if !label(&d.name) || d.name.contains('-') {
                    e.push(at(format!("database {:?} is not a plain name", d.name)));
                }
                if !databases.insert(d.name.as_str()) {
                    e.push(at(format!("database {} is used twice", d.name)));
                }
                if self.with_role(Role::Database).is_none() {
                    e.push(at("uses a database, but no container has that role".into()));
                }
            }
            if let Some(o) = &c.oidc {
                if !label(&o.client) {
                    e.push(at(format!("client {:?} is not a plain name", o.client)));
                }
                if !clients.insert(o.client.as_str()) {
                    e.push(at(format!("client {} is used twice", o.client)));
                }
                if !o.callback.starts_with('/') {
                    e.push(at(format!("callback {:?} is not a path", o.callback)));
                }
                let routed = matches!(c.route.as_ref().map(|r| &r.login), Some(Login::Oidc));
                if !routed && c.role != Some(Role::ForwardAuth) {
                    e.push(at(
                        "has a login client but no route that logs in with it".into()
                    ));
                }
            }
            if let Some(r) = &c.route {
                if !label(&r.host) {
                    e.push(at(format!("route host {:?} is not a plain name", r.host)));
                }
                if !hosts.insert(r.host.as_str()) {
                    e.push(at(format!("route host {} is used twice", r.host)));
                }
                if !c.ports.contains_key(&r.port) {
                    e.push(at(format!("route port {} is not one of its ports", r.port)));
                }
                if c.kind == Kind::Job {
                    e.push(at("a job has no route".into()));
                }
                if let Some(h) = &r.home {
                    if !h.starts_with('/') || !url_chars(h) {
                        e.push(at(format!("route home {h:?} is not a path")));
                    }
                }
                let why = r.why.as_deref().is_some_and(|w| !w.trim().is_empty());
                if (r.login == Login::Own) != why {
                    e.push(at("an own login, and only that, says why in words".into()));
                }
                match &r.login {
                    Login::Oidc if c.oidc.is_none() => {
                        e.push(at("logs in with oidc but has no login client".into()))
                    }
                    Login::ForwardAuth if self.with_role(Role::ForwardAuth).is_none() => e.push(
                        at("is behind forward_auth, but no container has that role".into()),
                    ),
                    _ => {}
                }
            }
            if c.role == Some(Role::Login) && c.route.is_none() {
                e.push(at("the login needs a route".into()));
            }

            // Health.
            match (c.kind, &c.health) {
                (Kind::Service, None) => e.push(at("no health check".into())),
                (Kind::Job, Some(_)) => e.push(at("a job has no health check".into())),
                (_, Some(h)) => {
                    if h.test.is_empty() {
                        e.push(at("an empty health check".into()));
                    }
                    for d in [&h.interval, &h.timeout, &h.start_period] {
                        if !duration(d) {
                            e.push(at(format!("{d:?} is not a duration like 10s or 2m")));
                        }
                    }
                }
                (Kind::Job, None) => {}
            }
        }
        if let Some(cycle) = self.dependency_cycle() {
            e.push(format!("depends_on goes round: {}", cycle.join(" -> ")));
        }
        for s in &self.secrets {
            if !used.contains(s.name.as_str()) {
                e.push(format!("secret {} is never used", s.name));
            }
        }

        // Placeholders, filled as for the default answers.
        let ctx = self.context(&Answers::default());
        for (_, c) in self.containers() {
            for text in c.templated() {
                if let Err(why) = expand(text, &ctx) {
                    e.push(format!("{}: {why}", c.name));
                }
            }
        }

        if e.is_empty() {
            Ok(())
        } else {
            Err(format!("manifest:\n  {}", e.join("\n  ")))
        }
    }
}

impl Manifest {
    /// A ring in the containers' `depends_on`, if there is one: nothing in
    /// it could ever start.
    fn dependency_cycle(&self) -> Option<Vec<String>> {
        let deps: BTreeMap<&str, &[String]> = self
            .containers()
            .map(|(_, c)| (c.name.as_str(), c.depends_on.as_slice()))
            .collect();
        // 0 not seen, 1 on the current path, 2 done.
        let mut state: BTreeMap<&str, u8> = BTreeMap::new();
        let mut path: Vec<&str> = Vec::new();
        fn visit<'a>(
            n: &'a str,
            deps: &BTreeMap<&'a str, &'a [String]>,
            state: &mut BTreeMap<&'a str, u8>,
            path: &mut Vec<&'a str>,
        ) -> Option<Vec<String>> {
            match state.get(n) {
                Some(2) => return None,
                Some(1) => {
                    let from = path.iter().position(|p| *p == n).unwrap_or(0);
                    let mut ring: Vec<String> =
                        path[from..].iter().map(|p| p.to_string()).collect();
                    ring.push(n.to_string());
                    return Some(ring);
                }
                _ => {}
            }
            state.insert(n, 1);
            path.push(n);
            for d in deps.get(n).copied().unwrap_or_default() {
                if deps.contains_key(d.as_str()) {
                    if let Some(ring) = visit(d, deps, state, path) {
                        return Some(ring);
                    }
                }
            }
            path.pop();
            state.insert(n, 2);
            None
        }
        let names: Vec<&str> = deps.keys().copied().collect();
        names
            .into_iter()
            .find_map(|n| visit(n, &deps, &mut state, &mut path))
    }
}

/// Fills `{{…}}` placeholders. An unknown one is an error, never left in.
pub fn expand(text: &str, ctx: &Context) -> Result<String, String> {
    let mut out = String::with_capacity(text.len());
    let mut rest = text;
    while let Some(start) = rest.find("{{") {
        out.push_str(&rest[..start]);
        let after = &rest[start + 2..];
        let end = after
            .find("}}")
            .ok_or_else(|| format!("unclosed placeholder in {text:?}"))?;
        let name = after[..end].trim();
        let value = match name.split_once(':') {
            None if name == "domain" => ctx.domain.clone(),
            None if name == "admin_group" => ctx.admin_group.clone(),
            None if name == "issuer" => ctx.issuer.clone(),
            None if name == "realm_internal" => ctx.realm_internal.clone(),
            None if name == "realm_via_entry" => ctx.realm_via_entry.clone(),
            Some(("url", host)) => ctx
                .urls
                .get(host)
                .cloned()
                .ok_or_else(|| format!("{{{{url:{host}}}}}: no route has that host"))?,
            _ => return Err(format!("unknown placeholder {{{{{name}}}}}")),
        };
        out.push_str(&value);
        rest = &after[end + 2..];
    }
    out.push_str(rest);
    Ok(out)
}

/// A lowercase DNS label: letters, digits and inner hyphens.
fn label(s: &str) -> bool {
    !s.is_empty()
        && s.len() <= 63
        && !s.starts_with('-')
        && !s.ends_with('-')
        && s.chars()
            .all(|c| c.is_ascii_lowercase() || c.is_ascii_digit() || c == '-')
}

/// What a URL or path may hold when it is written into the Caddyfile as a
/// bare token: no space, quote, brace, `#` or `;`, which Caddy reads as
/// syntax, and nothing outside printable ASCII.
fn url_chars(s: &str) -> bool {
    s.chars()
        .all(|c| c.is_ascii_alphanumeric() || "-._~:/?&=%+@,!*()[]".contains(c))
}

fn env_name(s: &str) -> bool {
    !s.is_empty()
        && !s.starts_with(|c: char| c.is_ascii_digit())
        && s.chars().all(|c| c.is_ascii_alphanumeric() || c == '_')
}

fn file_name(s: &str) -> bool {
    !s.is_empty()
        && !s.starts_with('.')
        && s.chars()
            .all(|c| c.is_ascii_alphanumeric() || matches!(c, '.' | '-' | '_'))
}

fn memory(s: &str) -> bool {
    let digits = s.trim_end_matches(['m', 'g']);
    digits.len() + 1 == s.len() && digits.parse::<u32>().is_ok_and(|n| n > 0)
}

fn signal(s: &str) -> bool {
    s.strip_prefix("SIG")
        .is_some_and(|n| !n.is_empty() && n.chars().all(|c| c.is_ascii_uppercase()))
}

fn duration(s: &str) -> bool {
    let digits = s.trim_end_matches(['s', 'm', 'h']);
    !digits.is_empty() && digits.len() + 1 == s.len() && digits.chars().all(|c| c.is_ascii_digit())
}

#[cfg(test)]
mod tests {
    use super::*;

    fn base() -> Manifest {
        serde_norway::from_str(BASE).unwrap()
    }

    /// The fault `edit` makes is found, and named by `expect`.
    fn fails(edit: impl FnOnce(&mut Manifest), expect: &str) {
        let mut m = base();
        edit(&mut m);
        let err = m.validate().expect_err(expect);
        assert!(err.contains(expect), "{expect:?} not in:\n{err}");
    }

    fn c<'a>(m: &'a mut Manifest, name: &str) -> &'a mut Container {
        m.services
            .iter_mut()
            .flat_map(|s| s.containers.iter_mut())
            .find(|c| c.name == name)
            .unwrap()
    }

    #[test]
    fn the_base_manifest_is_valid() {
        base().validate().unwrap();
        assert_eq!(Manifest::base(), base());
    }

    #[test]
    fn unknown_fields_are_refused() {
        let text = BASE.replace("realm: zerg\n", "realm: zerg\nadmin_password: x\n");
        assert!(Manifest::from_yaml(&text).is_err());
        let text = BASE.replace("licence: MIT\n", "licence: MIT\n        restart: always\n");
        assert!(Manifest::from_yaml(&text).is_err());
    }

    #[test]
    fn strings_for_the_caddyfile_are_urls_and_paths() {
        fn tls(m: &mut Manifest) -> &mut Tls {
            c(m, "caddy").tls.as_mut().unwrap()
        }
        for bad in [
            "https://step-ca:9000/acme {\n}",
            "https://x/\"y",
            "https://x/#y",
            "http://step-ca:9000/acme/acme/directory",
            "https://",
        ] {
            fails(|m| tls(m).acme_ca = bad.into(), "is not an https URL");
        }
        for bad in ["ca-certs/root_ca.crt", "/ca certs/root_ca.crt", "/x}\n{"] {
            fails(
                |m| tls(m).acme_ca_root = bad.into(),
                "is not an absolute path",
            );
        }
        fails(
            |m| c(m, "rustfs").route.as_mut().unwrap().home = Some("/a;b".into()),
            "is not a path",
        );
        assert!(base().validate().is_ok());
    }

    #[test]
    fn service_names_are_unique() {
        fails(
            |m| m.services[1].name = m.services[0].name.clone(),
            "named twice",
        );
    }

    #[test]
    fn container_names_are_unique() {
        fails(
            |m| c(m, "valkey").name = "postgres".into(),
            "container postgres is named twice",
        );
    }

    #[test]
    fn reserved_names_are_refused() {
        fails(|m| c(m, "valkey").name = "prepare".into(), "renderer keeps");
    }

    #[test]
    fn every_container_has_a_memory_limit() {
        for bad in ["", "512", "0m", "lots", "1.5g", "512k"] {
            fails(|m| c(m, "valkey").memory = bad.into(), "is not like 512m");
        }
        let without = BASE.replacen("        memory: 512m\n", "", 1);
        assert_ne!(without, BASE);
        assert!(Manifest::from_yaml(&without)
            .unwrap_err()
            .contains("memory"));
    }

    #[test]
    fn a_stop_is_a_signal_and_a_duration() {
        let stop = |signal: &str, grace: &str| Stop {
            signal: Some(signal.into()),
            grace: Some(grace.into()),
        };
        fails(
            |m| c(m, "valkey").stop = Some(stop("INT", "10s")),
            "is not like SIGINT",
        );
        fails(
            |m| c(m, "valkey").stop = Some(stop("SIGINT", "ten")),
            "is not a duration",
        );
        let mut m = base();
        c(&mut m, "valkey").stop = Some(stop("SIGINT", "10s"));
        m.validate().unwrap();
    }

    #[test]
    fn dependencies_exist() {
        fails(
            |m| c(m, "grafana").depends_on.push("influxdb".into()),
            "depends on influxdb, which is not a container",
        );
    }

    #[test]
    fn nothing_kept_depends_on_what_may_be_left_out() {
        fails(
            |m| c(m, "grafana").depends_on.push("onlyoffice".into()),
            "which the answers may leave out",
        );
    }

    #[test]
    fn only_the_entry_publishes() {
        fails(
            |m| {
                let r = c(m, "rustfs");
                r.ports.insert("http".into(), 9000);
                r.publish.push("http".into());
            },
            "only the entry publishes",
        );
    }

    #[test]
    fn secrets_referenced_exist() {
        fails(
            |m| {
                c(m, "grafana")
                    .secret_env
                    .insert("GF_X".into(), "no-such-secret".into());
            },
            "secret no-such-secret is not in the secrets list",
        );
        fails(
            |m| c(m, "keycloak").database.as_mut().unwrap().password = "nope".into(),
            "secret nope is not in the secrets list",
        );
    }

    #[test]
    fn secrets_declared_are_used() {
        fails(
            |m| {
                m.secrets.push(Secret {
                    name: "spare".into(),
                    format: SecretFormat::Alnum,
                    length: Some(32),
                })
            },
            "secret spare is never used",
        );
    }

    #[test]
    fn latest_is_refused() {
        fails(|m| c(m, "valkey").tag = "latest".into(), "never latest");
        fails(|m| c(m, "valkey").tag = String::new(), "never latest");
        fails(
            |m| c(m, "valkey").image = "docker.io/valkey/valkey:latest".into(),
            "without tag or digest",
        );
    }

    #[test]
    fn enterprise_builds_are_refused() {
        fails(
            |m| c(m, "meilisearch").image = "docker.io/getmeili/meilisearch-enterprise".into(),
            "enterprise build",
        );
        fails(
            |m| c(m, "victoriametrics").tag = "v1.158.0-enterprise".into(),
            "enterprise build",
        );
    }

    #[test]
    fn digests_are_sha256() {
        fails(
            |m| c(m, "valkey").digest = Some("sha256:abc".into()),
            "is not sha256",
        );
        let mut m = base();
        c(&mut m, "valkey").digest = Some(format!("sha256:{}", "a".repeat(64)));
        m.validate().unwrap();
    }

    #[test]
    fn a_mount_has_one_source() {
        fails(
            |m| c(m, "valkey").mounts[0].file = Some("x".into()),
            "exactly one of data, file, root",
        );
    }

    #[test]
    fn a_mounted_file_exists() {
        fails(
            |m| c(m, "grafana").mounts[1].file = Some("missing.yaml".into()),
            "file missing.yaml is not one of its files",
        );
    }

    #[test]
    fn services_have_health_checks() {
        fails(|m| c(m, "valkey").health = None, "no health check");
    }

    #[test]
    fn routes_are_unique_and_on_a_port() {
        fails(
            |m| c(m, "grafana").route.as_mut().unwrap().host = "wiki".into(),
            "route host wiki is used twice",
        );
        fails(
            |m| c(m, "grafana").route.as_mut().unwrap().port = "nope".into(),
            "route port nope",
        );
    }

    #[test]
    fn an_oidc_route_has_a_client() {
        fails(|m| c(m, "grafana").oidc = None, "has no login client");
    }

    #[test]
    fn another_services_data_is_read_only_and_kept() {
        fails(
            |m| c(m, "bookstack").mounts[2].read_only = false,
            "is mounted read-only",
        );
        fails(
            |m| c(m, "bookstack").mounts[2].service = Some("office".into()),
            "mounts data of office, which the answers may leave out",
        );
        fails(
            |m| c(m, "bookstack").mounts[2].service = Some("nowhere".into()),
            "which is not a service",
        );
    }

    #[test]
    fn a_mount_never_outlives_the_data_it_reads() {
        // Both optional, on different answers: the gateway may stay while
        // office goes.
        fails(
            |m| {
                let gw = c(m, "higress");
                gw.mounts.push(Mount {
                    at: "/docs".into(),
                    read_only: true,
                    data: Some("files".into()),
                    file: None,
                    root: None,
                    owner: None,
                    service: Some("office".into()),
                });
            },
            "mounts data of office, which the answers may leave out",
        );
    }

    #[test]
    fn data_read_from_another_service_is_not_its_own() {
        let m = base();
        let wiki = m.services.iter().find(|s| s.name == "wiki").unwrap();
        assert!(wiki.keeps_data());
        let mut only_borrowed = wiki.clone();
        for c in &mut only_borrowed.containers {
            c.mounts.retain(|mt| mt.service.is_some());
        }
        assert!(only_borrowed
            .containers
            .iter()
            .any(|c| !c.mounts.is_empty()));
        assert!(!only_borrowed.keeps_data());
    }

    #[test]
    fn dependency_rings_are_refused() {
        fails(
            |m| c(m, "postgres").depends_on.push("grafana".into()),
            "depends_on goes round: postgres -> grafana -> postgres",
        );
        fails(
            |m| {
                c(m, "valkey").depends_on.push("caddy".into());
            },
            "depends_on goes round",
        );
        assert_eq!(base().dependency_cycle(), None);
    }

    #[test]
    fn an_own_login_says_why() {
        fails(
            |m| c(m, "keycloak").route.as_mut().unwrap().why = None,
            "says why",
        );
    }

    #[test]
    fn roles_are_in_services_always_kept() {
        for (container, role) in [
            ("keycloak", "Login"),
            ("postgres", "Database"),
            ("caddy", "Entry"),
            ("oauth2-proxy", "ForwardAuth"),
        ] {
            fails(
                |m| {
                    let s = m
                        .services
                        .iter_mut()
                        .find(|s| s.containers.iter().any(|c| c.name == container))
                        .unwrap();
                    s.when = Some(When::Office);
                },
                &format!("has the role {role}, but"),
            );
        }
    }

    #[test]
    fn forward_auth_has_an_http_port() {
        fails(
            |m| {
                let p = c(m, "oauth2-proxy").ports.remove("http").unwrap();
                c(m, "oauth2-proxy").ports.insert("web".into(), p);
            },
            "forward_auth needs a port named http",
        );
    }

    #[test]
    fn the_admin_group_is_a_plain_name() {
        for bad in ["", "Admins", "admins'", "admins group", "a{{b}}"] {
            fails(|m| m.admin_group = bad.into(), "admin_group");
        }
        assert!(base().validate().is_ok());
    }

    #[test]
    fn one_entry_and_one_login() {
        fails(|m| c(m, "keycloak").role = None, "role Login");
    }

    #[test]
    fn placeholders_are_known() {
        fails(
            |m| {
                c(m, "grafana")
                    .env
                    .insert("X".into(), "{{password}}".into());
            },
            "unknown placeholder {{password}}",
        );
        fails(
            |m| {
                c(m, "grafana")
                    .env
                    .insert("X".into(), "{{url:nowhere}}".into());
            },
            "no route has that host",
        );
    }

    #[test]
    fn placeholders_are_filled() {
        let m = base();
        let ctx = m.context(&Answers::default());
        assert_eq!(
            expand("{{issuer}}/x", &ctx).unwrap(),
            "https://login.zerg.internal/realms/zerg/x"
        );
        assert_eq!(
            expand("{{realm_internal}}", &ctx).unwrap(),
            "http://keycloak:8080/realms/zerg"
        );
        assert_eq!(
            expand("{{realm_via_entry}}", &ctx).unwrap(),
            "https://login.zerg.internal/realms/zerg"
        );
        assert_eq!(expand("a{{ domain }}b", &ctx).unwrap(), "azerg.internalb");
        assert_eq!(expand("{{admin_group}}", &ctx).unwrap(), "admins");
        assert!(expand("{{domain", &ctx).is_err());
    }

    #[test]
    fn optional_services_follow_the_answers() {
        let m = base();
        let mut a = Answers::default();
        let names = |a: &Answers| -> Vec<String> {
            m.services
                .iter()
                .filter(|s| s.wanted(a))
                .map(|s| s.name.clone())
                .collect()
        };
        for optional in ["office", "gateway", "search"] {
            assert!(!names(&a).contains(&optional.to_string()), "{optional}");
        }
        a.office = true;
        a.model_provider = Provider::Kimi;
        a.search = true;
        for optional in ["office", "gateway", "search"] {
            assert!(names(&a).contains(&optional.to_string()), "{optional}");
        }
    }
}
