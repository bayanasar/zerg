// SPDX-License-Identifier: BSD-3-Clause

//! The stack manifest: every service of a tier, the containers each is made
//! of, and what they need, in a format of Zerg's own (not Compose), so that
//! one manifest feeds every renderer. `stack/base.yaml` is the base tier's;
//! it is built into the installer, and `plan` and `render` both read it.
//!
//! A manifest is checked whole before anything is made from it: see
//! [`Manifest::validate`].

use std::collections::{BTreeMap, BTreeSet};
use std::net::{IpAddr, Ipv4Addr};

use serde::{Deserialize, Serialize};

use crate::answers::{normal_absolute, Answers, Meetings, Provider, Tier};
use crate::network::Subnet;

pub const MANIFEST_VERSION: u32 = 1;

/// The base tier's manifest, as shipped.
pub const BASE: &str = include_str!("../../stack/base.yaml");
/// The home tier's.
pub const HOME: &str = include_str!("../../stack/home.yaml");

/// The login's setting that names the file of its master key.
pub const LOGIN_KEY_FILE: &str = "LAIR_KEY_FILE";

/// Names the renderer gives to things it makes itself.
pub const RESERVED: [&str; 1] = ["prepare"];

#[derive(Debug, Clone, PartialEq, Eq, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Manifest {
    pub version: u32,
    pub tier: String,
    /// What the machine must have.
    #[serde(default)]
    pub machine: Machine,
    /// The container whose image runs jobs the renderer makes itself.
    pub helper: String,
    pub secrets: Vec<Secret>,
    pub services: Vec<Service>,
}

/// The size of machine a tier runs on, as a company's services need it
/// unless its manifest says otherwise.
#[derive(Debug, Clone, PartialEq, Eq, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Machine {
    /// GiB, as on the box.
    pub memory: Size,
    pub processors: Size,
    /// GiB free on the disk of the data.
    pub disk: Size,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Size {
    /// With less it does not run: refused.
    pub least: u32,
    /// With less it runs, but tight: a warning.
    pub good: u32,
}

impl Default for Machine {
    fn default() -> Machine {
        let size = |least, good| Size { least, good };
        Machine {
            memory: size(16, 32),
            processors: size(4, 8),
            disk: size(100, 200),
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
pub struct Secret {
    pub name: String,
    pub format: SecretFormat,
    /// Characters, for `alnum`.
    #[serde(default)]
    pub length: Option<usize>,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Deserialize, Serialize)]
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
    /// What is left out of its data in a backup: paths under its data
    /// directory that it makes again by itself, or whose copy, taken while
    /// it runs, would not be whole.
    #[serde(default)]
    pub not_backed_up: Vec<String>,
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
    /// Only if `meetings` is answered.
    Meetings,
    /// Only if a machine with a model is named in the own network.
    ModelsInside,
    /// Only if a most is set for what is kept in files.
    FilesLimit,
    /// Only if the certificates are the install's own.
    OwnCertificates,
    /// Only if whoever has one of its names answers for it by itself.
    LocalNames,
    /// Only if the household's files are on this machine.
    FilesHere,
    /// Only if this machine sees any of them: it has them, or a share does.
    FilesSeen,
}

impl When {
    /// Whether it is so with these answers.
    fn so(self, answers: &Answers) -> bool {
        match self {
            When::Office => answers.office,
            When::ModelProvider => answers.model_provider != Provider::None,
            When::Search => answers.search,
            When::Meetings => answers.meetings.is_some(),
            When::ModelsInside => !answers.models_at.is_empty(),
            When::FilesLimit => answers.files_gib.is_some(),
            When::OwnCertificates => answers.own_certificates(),
            When::LocalNames => answers.local_names(),
            When::FilesHere => answers.files_here(),
            When::FilesSeen => answers.files_seen(),
        }
    }
}

/// Variables a container has with some answers only.
#[derive(Debug, Clone, PartialEq, Eq, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Setting {
    pub when: When,
    #[serde(default)]
    pub env: BTreeMap<String, String>,
    #[serde(default)]
    pub secret_env: BTreeMap<String, String>,
}

/// Ports people's computers reach without the entry between, by the same
/// number on the machine.
#[derive(Debug, Clone, PartialEq, Eq, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Direct {
    /// Which of its ports, by name.
    #[serde(default)]
    pub tcp: Vec<String>,
    #[serde(default)]
    pub udp: Vec<String>,
    /// Why the entry cannot carry it, in words.
    pub why: String,
}

/// A path of another container's route that the entry sends here.
#[derive(Debug, Clone, PartialEq, Eq, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Beneath {
    /// The host of that route.
    pub host: String,
    /// The path, and with it all that is below. Nothing else comes here.
    pub path: String,
    /// One of the container's port names.
    pub port: String,
    /// A path within, and the status this container answers someone with
    /// who asks for it with nothing to show: how it is told from the other.
    pub asked: String,
    pub answers: u16,
}

/// The port a home's gateway is reached at from another machine, as its
/// manifest has it.
pub const LINK_PORT: u16 = 4455;

/// How a home's gateway is reached by a program on another machine.
#[derive(Debug, Clone, PartialEq, Eq, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct FromOutside {
    /// Which of its ports, by name. It is published as it is, for UDP.
    pub port: String,
    /// The option that tells it at which address and port it is found.
    pub option: String,
}

/// An image that a release's bundle brought to this machine, as its list has
/// it. Docker does not always know one that was loaded, and not fetched, by
/// its digest.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Bundled {
    /// The name it was loaded under. Another image may have it by now.
    pub named: String,
    /// The one this program gives it: that, with the start of its digest.
    pub name: String,
    /// The ids Docker may have for it: the digest of its manifest, or in an
    /// older image store that of its config.
    pub ids: Vec<String>,
}

#[derive(Debug, Clone, PartialEq, Eq, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Container {
    pub name: String,
    #[serde(default)]
    pub kind: Kind,
    #[serde(default)]
    pub role: Option<Role>,
    /// The repository, with its registry: `docker.io/library/caddy`. With
    /// neither this nor `image_of`, only the answers can name the image:
    /// so it is with the login's, but for a release's manifest.
    #[serde(default)]
    pub image: Option<String>,
    /// An exact version tag; never `latest`.
    #[serde(default)]
    pub tag: Option<String>,
    /// Another container, whose image this one runs too.
    #[serde(default)]
    pub image_of: Option<String>,
    /// `sha256:…`: the image is this one, whatever its tag points to by
    /// now. A release fills it in.
    #[serde(default)]
    pub digest: Option<String>,
    /// Which image it is when a bundle brought it. The bundle says so, not
    /// the manifest (`release.rs`).
    #[serde(skip)]
    pub bundled: Option<Bundled>,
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
    /// Those of both kinds that it has with some answers only.
    #[serde(default)]
    pub settings: Vec<Setting>,
    /// The ports it listens on, inside the internal network, by name.
    #[serde(default)]
    pub ports: BTreeMap<String, u16>,
    /// Ports published on the machine, by name. The entry's alone.
    #[serde(default)]
    pub publish: Vec<String>,
    /// Ports published as they are, for what the entry cannot carry.
    #[serde(default)]
    pub direct: Option<Direct>,
    /// The gateway's alone, and only where the household's files are on
    /// another machine.
    #[serde(default)]
    pub from_outside: Option<FromOutside>,
    /// Whether it may reach outside the machine.
    #[serde(default)]
    pub egress: bool,
    /// Set for what is on the machine's own network and not on the
    /// internal one, and why. It has no ports of its own there.
    #[serde(default)]
    pub on_the_machines_network: Option<String>,
    /// Certificates for the entry.
    #[serde(default)]
    pub tls: Option<Tls>,
    #[serde(default)]
    pub mounts: Vec<Mount>,
    /// Directories kept in memory only, as `/run/x`, or with what mount
    /// takes after a colon: `/run/x:mode=700`.
    #[serde(default)]
    pub tmpfs: Vec<String>,
    /// Files rendered from the manifest (placeholders filled), by name.
    #[serde(default)]
    pub files: BTreeMap<String, String>,
    /// A PostgreSQL database of its own, made by the database container.
    #[serde(default)]
    pub database: Option<DatabaseUse>,
    /// An OpenID Connect client of its own at the login.
    #[serde(default)]
    pub oidc: Option<Oidc>,
    /// How people reach it through the entry, and how they log in.
    #[serde(default)]
    pub route: Option<Route>,
    /// The same, at a path of another container's route.
    #[serde(default)]
    pub beneath: Option<Beneath>,
    /// Pages the entry serves itself, from files. The entry's alone.
    #[serde(default)]
    pub sites: Vec<Site>,
    #[serde(default)]
    pub health: Option<Health>,
    /// A command the installer runs in it once it is healthy, and again at
    /// every run, so it does only what is not done yet. In a container that
    /// is no client of the login, before the login is set up.
    #[serde(default)]
    pub setup: Option<Vec<String>>,
    /// The most memory it may take, as `512m` or `2g`. Past it the
    /// container is stopped and started again, not the machine.
    pub memory: String,
    #[serde(default)]
    pub stop: Option<Stop>,
    #[serde(default)]
    pub depends_on: Vec<String>,
    /// Services it runs without where the answers leave them out: it then
    /// has none of their data, and does not wait for them.
    #[serde(default)]
    pub does_without: Vec<String>,
    /// The tickets that pair it with the home's gateway.
    #[serde(default)]
    pub pairs: Vec<Pairs>,
}

/// A ticket of the home's gateway, which a container is given once. It
/// pairs with it, removes it, and keeps where the gateway is.
#[derive(Debug, Clone, PartialEq, Eq, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Pairs {
    /// What the gateway is asked for, in the words of its `pair` command.
    #[serde(rename = "as")]
    pub words: Vec<String>,
    /// Where the container looks for the ticket.
    pub ticket: String,
    /// What it keeps once it has paired.
    pub kept: String,
    /// Whether setup pairs it the first time, when it adds the service.
    #[serde(default)]
    pub by_setup: bool,
}

#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum Kind {
    /// Runs all the time.
    #[default]
    Service,
    /// Runs once to the end; what depends on it waits for it to succeed.
    Job,
    /// Runs only when the installer runs it, and what it prints is for the
    /// installer: the engine keeps none of it.
    Task,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum Role {
    /// The reverse proxy; the renderer writes its `Caddyfile`.
    Entry,
    /// The identity provider. It keeps `LAIR_KEY_FILE`, without which its
    /// database opens nothing.
    Login,
    /// The task that sets the login up: it reads what the installer gives
    /// it on standard input, and answers on standard output.
    LoginSetup,
    /// What the entry asks before routes marked `forward_auth`.
    ForwardAuth,
    /// PostgreSQL; the renderer writes its `databases.sh`.
    Database,
    /// It takes the backups; the renderer writes the list of what is left
    /// out of them.
    Backup,
    /// The home's gateway, `kuri-link-gateway`, which every device and
    /// every service of the household reaches the others through.
    Gateway,
    /// The home's setup, `kuri-pub-setup`: who is in the household, their
    /// devices, and what each may use.
    HomeSetup,
}

impl Role {
    /// The files the renderer writes for a container of this role.
    pub fn generated_files(self) -> &'static [&'static str] {
        match self {
            Role::Entry => &["Caddyfile", "index.html"],
            Role::Database => &["databases.sh"],
            Role::Backup => &["not-backed-up"],
            Role::Login
            | Role::LoginSetup
            | Role::ForwardAuth
            | Role::Gateway
            | Role::HomeSetup => &[],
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
    /// The directory of the install itself: its answers and its secrets.
    Install,
    /// The folder of a household's own files, which its owner chose. It is
    /// not in the backups.
    Folder,
}

#[derive(Debug, Clone, PartialEq, Eq, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct DatabaseUse {
    pub name: String,
    pub password: String,
}

/// A client of the login. The login makes its id and its secret when the
/// installer registers it, and the container gets both.
#[derive(Debug, Clone, PartialEq, Eq, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Oidc {
    /// The installer's own name for it at the login. It never changes: a
    /// new one is a new client.
    pub key: String,
    /// What people read at the login; administrators may change it there.
    pub name: String,
    /// What the login knows it as; it can tell some when a person stops.
    #[serde(default)]
    pub kind: ClientKind,
    /// The path login sends the browser back to.
    pub callback: String,
    /// Paths login may send the browser to once it is signed out.
    #[serde(default)]
    pub after_logout: Vec<String>,
    /// The variables the container reads its id and its secret from.
    pub id_env: String,
    pub secret_env: String,
    #[serde(default)]
    pub hook: Option<Hook>,
}

#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Deserialize, Serialize)]
#[serde(rename_all = "lowercase")]
pub enum ClientKind {
    Forgejo,
    Kavita,
    Bookstack,
    /// Signs people in, and learns that one stopped when it next refreshes.
    #[default]
    Generic,
}

/// How the login tells a service that keeps sessions of its own that a
/// person stopped.
#[derive(Debug, Clone, PartialEq, Eq, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Hook {
    /// Where the login reaches it, inside.
    pub url: String,
    /// Run in the container once it is up, and printed there as JSON:
    /// `token`, with which the login may manage its users, and for Forgejo
    /// `source_id`, the login's number among its own sources.
    pub command: Vec<String>,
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
    /// How the start page names it; one without is not on it.
    #[serde(default)]
    pub page: Option<Page>,
}

/// A page the entry serves itself, at a name of its own.
#[derive(Debug, Clone, PartialEq, Eq, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Site {
    /// The first label of its public name, as a route's.
    pub host: String,
    /// The directory of its files, in the entry.
    pub files: String,
    /// The Content-Security-Policy every answer carries. `{{styles}}` in it
    /// stands for the hashes that the page's own `index.html` names in its
    /// policy's `style-src`, and for nothing else from there: which inline
    /// styles a page has changes with what it was built with.
    pub policy: String,
    /// What the entry says itself, by path: no version of the page's files
    /// can say it differently.
    #[serde(default)]
    pub says: BTreeMap<String, Says>,
    /// How the start page names it; one without is not on it.
    #[serde(default)]
    pub page: Option<Page>,
}

/// What a page is told at a path: one of the two.
#[derive(Debug, Clone, PartialEq, Eq, Deserialize)]
#[serde(try_from = "Told")]
pub enum Says {
    /// This text, which is JSON.
    Json(String),
    /// This file of the entry's, which is JSON.
    File(String),
}

/// The same as it is written.
#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Told {
    json: Option<String>,
    file: Option<String>,
}

impl TryFrom<Told> for Says {
    type Error = &'static str;

    fn try_from(told: Told) -> Result<Says, Self::Error> {
        match (told.json, told.file) {
            (Some(text), None) => Ok(Says::Json(text)),
            (None, Some(path)) => Ok(Says::File(path)),
            _ => Err("exactly one of json and file"),
        }
    }
}

/// What stands in a site's policy for the hashes of the page's styles.
pub const STYLES: &str = "{{styles}}";

#[derive(Debug, Clone, PartialEq, Eq, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Page {
    pub title: String,
    pub about: String,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum Login {
    /// The service signs people in itself, as a client of the login.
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
    /// Every secret of the manifest's it uses, by name, whatever the answers.
    fn secrets(&self) -> impl Iterator<Item = &str> {
        let some = self.settings.iter().flat_map(|s| s.secret_env.values());
        let all = self.secret_env.values().chain(some);
        all.chain(self.database.iter().map(|d| &d.password))
            .map(String::as_str)
    }

    fn settings<'a>(&'a self, answers: &'a Answers) -> impl Iterator<Item = &'a Setting> {
        self.settings.iter().filter(|s| s.when.so(answers))
    }

    /// Its variables with these answers.
    pub fn env_with<'a>(
        &'a self,
        answers: &'a Answers,
    ) -> impl Iterator<Item = (&'a String, &'a String)> {
        let some = self.settings(answers).flat_map(|s| &s.env);
        self.env.iter().chain(some)
    }

    /// Its secret variables with these answers, by the secret each holds.
    pub fn secret_env_with<'a>(
        &'a self,
        answers: &'a Answers,
    ) -> impl Iterator<Item = (&'a String, &'a String)> {
        let some = self.settings(answers).flat_map(|s| &s.secret_env);
        self.secret_env.iter().chain(some)
    }

    /// The secrets it needs with these answers, by name.
    pub fn secrets_with<'a>(&'a self, answers: &'a Answers) -> impl Iterator<Item = &'a str> {
        self.secret_env_with(answers)
            .map(|(_, secret)| secret)
            .chain(self.database.iter().map(|d| &d.password))
            .map(String::as_str)
    }

    /// The ports it opens on the machine beside the entry's, for TCP and
    /// for UDP.
    pub fn direct_ports(&self) -> impl Iterator<Item = (&'static str, u16)> + '_ {
        self.direct.iter().flat_map(|d| {
            let of = |kind, names: &'_ [String]| -> Vec<(&'static str, u16)> {
                names.iter().map(|p| (kind, self.ports[p])).collect()
            };
            [of("tcp", &d.tcp), of("udp", &d.udp)].concat()
        })
    }

    /// Every string a placeholder may be in.
    fn templated(&self) -> impl Iterator<Item = &str> {
        let owners = self.mounts.iter().filter_map(|m| m.owner.as_ref());
        let some = self.settings.iter().flat_map(|s| s.env.values());
        self.env
            .values()
            .chain(some)
            .chain(self.files.values())
            .chain(self.entrypoint.iter().flatten())
            .chain(self.command.iter().flatten())
            .chain(self.user.iter())
            .chain(owners)
            .map(String::as_str)
    }

    /// The first label of each public name it has at the entry.
    pub fn hosts(&self) -> impl Iterator<Item = &str> {
        let sites = self.sites.iter().map(|s| s.host.as_str());
        self.route.iter().map(|r| r.host.as_str()).chain(sites)
    }
}

impl Service {
    /// Whether the answers keep this service.
    pub fn wanted(&self, answers: &Answers) -> bool {
        self.when.is_none_or(|when| when.so(answers))
    }

    /// Its own data directories, as its containers mount them.
    fn data(&self) -> impl Iterator<Item = &str> {
        self.containers
            .iter()
            .flat_map(|c| &c.mounts)
            .filter(|m| m.service.is_none())
            .filter_map(|m| m.data.as_deref())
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
    /// Public URL by route host.
    pub urls: BTreeMap<String, String>,
    /// Where the login is, for browsers and inside. None in a tier without
    /// one.
    pub issuer: Option<String>,
    pub login_internal: Option<String>,
    /// `uid:gid` of whoever a household's folders are. None in a company.
    pub files_user: Option<String>,
    /// The folder of them this machine sees, by its name where they are.
    pub files_there: Option<String>,
    /// Every public name, with a space between each two, and the port they
    /// are served on.
    pub names: String,
    pub https_port: u16,
    pub entry_address: String,
    /// The internal network.
    pub network: String,
    /// Where people reach this machine for meetings, if there are any.
    pub meetings_address: Option<String>,
    /// The machines with a model, with a comma between each two.
    pub models_at: Option<String>,
    pub files_gib: Option<String>,
}

impl Manifest {
    /// What a person who only agrees would have answered.
    pub fn default_answers(&self) -> Answers {
        let tier = Tier::ALL.into_iter().find(|t| t.name() == self.tier);
        Answers::of(tier.unwrap_or(Tier::Base))
    }

    /// Answers that leave no placeholder without a value, to check with.
    fn full_answers(&self) -> Answers {
        let mut a = self.default_answers();
        if a.home.is_none() {
            // Addresses kept for examples, by RFC 5737.
            let of = |last| Ipv4Addr::new(192, 0, 2, last);
            a.meetings = Some(Meetings { address: of(1) });
            a.models_at = vec![of(2).into()];
            a.files_gib = Some(100);
        }
        a
    }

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

    /// The home tier's, in the same way.
    pub fn home() -> Manifest {
        Manifest::from_yaml(HOME).expect("the built-in manifest is valid")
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

    /// The ports the services the answers keep open on the machine beside
    /// the entry's: the service, `tcp` or `udp`, and the number.
    pub fn direct_ports<'a>(
        &'a self,
        answers: &'a Answers,
    ) -> impl Iterator<Item = (&'a str, &'static str, u16)> {
        self.wanted(answers).flat_map(|(s, c)| {
            c.direct_ports()
                .map(|(kind, port)| (s.name.as_str(), kind, port))
        })
    }

    pub fn secret(&self, name: &str) -> Option<&Secret> {
        self.secrets.iter().find(|s| s.name == name)
    }

    /// The image a container runs: what the answers name for it, or the
    /// manifest's. None when neither names one: the answers must.
    pub fn image(&self, c: &Container, answers: &Answers) -> Option<String> {
        let c = match &c.image_of {
            Some(other) => self.container(other)?.1,
            None => c,
        };
        if let Some(named) = answers.images.get(&c.name) {
            return Some(named.clone());
        }
        if let Some(bundled) = &c.bundled {
            return Some(bundled.name.clone());
        }
        let (image, tag) = (c.image.as_ref()?, c.tag.as_ref()?);
        Some(match &c.digest {
            Some(d) => format!("{image}:{tag}@{d}"),
            None => format!("{image}:{tag}"),
        })
    }

    /// The containers the answers keep whose image no one has named.
    pub fn images_missing<'a>(&'a self, answers: &'a Answers) -> impl Iterator<Item = &'a str> {
        self.wanted(answers)
            .filter(|(_, c)| c.image_of.is_none() && self.image(c, answers).is_none())
            .map(|(_, c)| c.name.as_str())
    }

    /// The placeholders' values for these answers, on this network.
    pub fn context(&self, answers: &Answers, network: Subnet) -> Context {
        let urls: BTreeMap<String, String> = self
            .containers()
            .flat_map(|(_, c)| c.hosts())
            .map(|host| (host.to_string(), answers.public_url(host)))
            .collect();
        let login = self.with_role(Role::Login).map(|(_, c)| c);
        let route = login.and_then(|c| c.route.as_ref());
        Context {
            domain: answers.portal_domain.clone(),
            // The login names itself by the address browsers reach it at.
            issuer: route.and_then(|r| urls.get(&r.host)).cloned(),
            login_internal: login
                .zip(route)
                .and_then(|(c, r)| Some(format!("http://{}:{}", c.name, c.ports.get(&r.port)?))),
            entry_address: network.entry().to_string(),
            files_user: answers.home.as_ref().map(|h| h.files_user.clone()),
            files_there: answers.home.as_ref().map(|h| h.folder_there().into()),
            names: self.names(answers).join(" "),
            https_port: answers.entry.https_port,
            network: network.to_string(),
            meetings_address: answers.meetings.as_ref().map(|m| m.address.to_string()),
            models_at: (!answers.models_at.is_empty()).then(|| {
                let all: Vec<String> = answers.models_at.iter().map(IpAddr::to_string).collect();
                all.join(",")
            }),
            files_gib: answers.files_gib.map(|n| n.to_string()),
            urls,
        }
    }

    /// Every public name of what the answers keep: the start page's, and
    /// each service's.
    pub fn names(&self, answers: &Answers) -> Vec<String> {
        let mut hosts: Vec<&str> = self.wanted(answers).flat_map(|(_, c)| c.hosts()).collect();
        hosts.sort_unstable();
        std::iter::once(answers.portal_domain.clone())
            .chain(hosts.into_iter().map(|h| answers.name_of(h)))
            .collect()
    }

    /// Whether `c` is given what is in another service, or waits for it,
    /// with these answers.
    fn has(&self, c: &Container, other: &Service, answers: &Answers) -> bool {
        other.wanted(answers) || !c.does_without.contains(&other.name)
    }

    /// What it waits for before it starts, of what the answers keep.
    pub fn waits_for<'a>(
        &'a self,
        c: &'a Container,
        answers: &'a Answers,
    ) -> impl Iterator<Item = &'a Container> {
        c.depends_on
            .iter()
            .filter_map(|d| self.container(d))
            .filter(|(s, _)| self.has(c, s, answers))
            .map(|(_, d)| d)
    }

    /// What is mounted in it, but for the data of what the answers leave
    /// out.
    pub fn mounts<'a>(
        &'a self,
        c: &'a Container,
        answers: &'a Answers,
    ) -> impl Iterator<Item = &'a Mount> {
        c.mounts.iter().filter(|m| {
            let other = m.service.as_ref();
            let other = other.and_then(|o| self.services.iter().find(|s| s.name == *o));
            other.is_none_or(|o| self.has(c, o, answers))
        })
    }

    /// Where the entry's certificates come from, if not from a public
    /// authority.
    pub fn own_authority<'a>(&'a self, answers: &Answers) -> Option<&'a Tls> {
        let (_, entry) = self.with_role(Role::Entry)?;
        entry.tls.as_ref().filter(|_| answers.own_certificates())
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

        let machine = &self.machine;
        for (what, size) in [
            ("memory", machine.memory),
            ("processors", machine.processors),
            ("disk", machine.disk),
        ] {
            if size.least == 0 || size.good < size.least {
                e.push(format!(
                    "machine {what}: what is good is at least what is least, and that is not 0"
                ));
            }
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
            for path in &s.not_backed_up {
                let kept = s.data().any(|d| under(path, d));
                if !path.split('/').all(file_name) || !kept {
                    e.push(format!(
                        "service {}: not_backed_up {path:?} is not in its data",
                        s.name
                    ));
                }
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

        // Roles: one entry, one backup, and the others when something needs
        // them. A tier with a login has the task that sets it up too.
        let having = |role: Role| {
            self.containers()
                .filter(|(_, c)| c.role == Some(role))
                .count()
        };
        let mut one = vec![Role::Entry, Role::Backup];
        if having(Role::Login) + having(Role::LoginSetup) > 0 {
            one.extend([Role::Login, Role::LoginSetup]);
        }
        for role in one {
            let n = having(role);
            if n != 1 {
                e.push(format!("{n} containers have the role {role:?}; one must"));
            }
        }
        let paired = self.containers().any(|(_, c)| !c.pairs.is_empty());
        if paired || having(Role::Gateway) + having(Role::HomeSetup) > 0 {
            for role in [Role::Gateway, Role::HomeSetup] {
                let n = having(role);
                if n != 1 {
                    e.push(format!(
                        "{n} containers have the role {role:?}; a home has one"
                    ));
                }
            }
        }
        for role in [Role::ForwardAuth, Role::Database] {
            if having(role) > 1 {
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

        let full = self.full_answers();
        let ctx = self.context(&full, Subnet::DEFAULT);
        let mut used = BTreeSet::new();
        let mut opened = BTreeSet::new();
        let mut paths = BTreeSet::new();
        let mut hosts = BTreeSet::new();
        let mut clients = BTreeSet::new();
        let mut databases = BTreeSet::new();
        for (s, c) in self.containers() {
            let at = |what: String| format!("{}: {what}", c.name);

            // The image.
            match (&c.image, &c.tag, &c.image_of) {
                (Some(image), Some(tag), None) => {
                    if image.is_empty()
                        || image.contains('@')
                        || image.rsplit('/').next().is_some_and(|l| l.contains(':'))
                        || !image.contains('/')
                    {
                        e.push(at(format!(
                            "image {image:?} must be a repository with its registry, without tag or digest"
                        )));
                    }
                    if tag.is_empty() || tag == "latest" || tag.starts_with("latest-") {
                        e.push(at(format!("tag {tag:?}: an exact version, never latest")));
                    }
                    if tag.contains(':') || tag.contains('@') {
                        e.push(at(format!("tag {tag:?} is not a plain tag")));
                    }
                    if (image.to_ascii_lowercase() + &tag.to_ascii_lowercase())
                        .contains("enterprise")
                    {
                        e.push(at(format!(
                            "{image}:{tag} is an enterprise build; the open edition ships open-source ones"
                        )));
                    }
                }
                // Only the answers can name it.
                (None, None, None) if c.digest.is_none() => {}
                (None, None, Some(other)) if c.digest.is_none() => match self.container(other) {
                    Some((os, o)) if o.image_of.is_none() && !s.may_outlive(os) => {}
                    _ => e.push(at(format!(
                        "image_of {other}, which is not a container kept with it that has an image of its own"
                    ))),
                },
                _ => e.push(at(
                    "an image has a tag, and one given by image_of or by the answers has neither"
                        .into(),
                )),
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
            for other in &c.does_without {
                let known = self.services.iter().find(|x| &x.name == other);
                if !known.is_some_and(|o| s.may_outlive(o)) {
                    e.push(at(format!(
                        "does without {other}, which is not a service the answers may leave out"
                    )));
                }
            }
            let outlives = |o: &Service| s.may_outlive(o) && !c.does_without.contains(&o.name);
            for d in &c.depends_on {
                match containers.get(d.as_str()) {
                    None => e.push(at(format!("depends on {d}, which is not a container"))),
                    Some(_) if d == &c.name => e.push(at("depends on itself".into())),
                    Some(ds) if outlives(ds) => e.push(at(format!(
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
            if let Some(d) = &c.direct {
                let known = |p: &String| c.ports.get(p).is_some_and(|n| *n >= 1024);
                let all = || d.tcp.iter().chain(&d.udp);
                let apart = c.role.is_none() && c.kind == Kind::Service && !d.why.trim().is_empty();
                if !apart || all().next().is_none() || !all().all(known) {
                    e.push(at(
                        "what is reached without the entry is a service of its own, says why, and names ports of its own from 1024 on"
                            .into(),
                    ));
                } else {
                    for port in c.direct_ports() {
                        if !opened.insert(port) {
                            e.push(at(format!(
                                "opens {} {}, which another does",
                                port.0, port.1
                            )));
                        }
                    }
                }
            }
            if let Some(b) = &c.beneath {
                let mut routed = self
                    .containers()
                    .filter_map(|(o, x)| Some((o, x.route.as_ref()?)));
                let over = routed.find(|(_, r)| r.host == b.host);
                // Behind forward_auth it would be let past the check.
                if !over.is_some_and(|(o, r)| !s.may_outlive(o) && r.login != Login::ForwardAuth) {
                    e.push(at(format!(
                        "is beneath {}, which is no route kept with it that answers for itself",
                        b.host
                    )));
                }
                let plain = |p: &str| {
                    p.starts_with('/') && !p.ends_with('/') && url_chars(p) && !p.contains('*')
                };
                if !plain(&b.path) || !plain(&b.asked) || !under(&b.asked, &b.path) {
                    e.push(at(format!(
                        "beneath: {:?} and {:?} are not a plain path and one within it",
                        b.path, b.asked
                    )));
                }
                if !c.ports.contains_key(&b.port) || c.kind != Kind::Service {
                    e.push(at(format!(
                        "beneath: {} is no port of what runs all the time",
                        b.port
                    )));
                }
                if !paths.insert((b.host.as_str(), b.path.as_str())) {
                    e.push(at(format!("beneath: {}{} is used twice", b.host, b.path)));
                }
            }
            if let Some(out) = &c.from_outside {
                if c.role != Some(Role::Gateway) || !c.ports.contains_key(&out.port) {
                    e.push(at(
                        "only the gateway is reached from outside, on one of its ports".into(),
                    ));
                }
            }
            if let Some(why) = &c.on_the_machines_network {
                let apart = c.role.is_none()
                    && c.ports.is_empty()
                    && c.route.is_none()
                    && c.depends_on.is_empty();
                if why.trim().is_empty() || !apart {
                    e.push(at(
                        "what is on the machine's network says why, and nothing here reaches it"
                            .into(),
                    ));
                }
            }
            for p in &c.pairs {
                let own = |path: &str| {
                    c.mounts.iter().any(|m| {
                        let written = m.data.is_some() && m.service.is_none() && !m.read_only;
                        written && under(path, &m.at) && url_chars(path)
                    })
                };
                let words = p.words.iter().all(|w| !w.is_empty() && url_chars(w));
                if !own(&p.ticket) || !own(&p.kept) || p.words.is_empty() || !words {
                    e.push(at(
                        "a ticket is asked for in plain words, and left and kept in its own data"
                            .into(),
                    ));
                }
                if c.kind != Kind::Service {
                    e.push(at("only what runs all the time is paired".into()));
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
            let of_client = c.oidc.iter().flat_map(|o| [&o.id_env, &o.secret_env]);
            let mut vars = BTreeSet::new();
            let some = c.settings.iter();
            let some = some.flat_map(|s| s.env.keys().chain(s.secret_env.keys()));
            let always = c.env.keys().chain(c.secret_env.keys());
            for var in always.chain(some).chain(of_client) {
                if !vars.insert(var) {
                    e.push(at(format!("{var} is set twice")));
                }
                if !env_name(var) {
                    e.push(at(format!("{var:?} is not a variable name")));
                }
            }

            // Mounts.
            let generated = c.role.map_or(&[][..], Role::generated_files);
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
                        Some(o) if outlives(o) => e.push(at(format!(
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
                    if !c.files.contains_key(f) && !generated.contains(&f.as_str()) {
                        e.push(at(format!("file {f} is not one of its files")));
                    }
                }
                // The secrets of every service are in it.
                if m.root == Some(Root::Install) && !(m.read_only && c.role == Some(Role::Backup)) {
                    e.push(at(
                        "only the backup mounts the install, and only to read it".into(),
                    ));
                }
                if m.root == Some(Root::Folder) && ctx.files_user.is_none() {
                    e.push(at("mounts a folder that only a home chooses".into()));
                }
                if let Some(o) = &m.owner {
                    let o = expand(o, &ctx).unwrap_or_default();
                    let ok = m.data.is_some()
                        && o.split_once(':').is_some_and(|(u, g)| {
                            u.parse::<u32>().is_ok() && g.parse::<u32>().is_ok()
                        });
                    if !ok {
                        e.push(at(format!("owner {o:?} must be uid:gid, on a data mount")));
                    }
                }
            }
            for t in &c.tmpfs {
                if !t.starts_with('/') {
                    e.push(at(format!("tmpfs {t:?} is not an absolute path")));
                }
            }
            for f in c.files.keys() {
                if !file_name(f) || generated.contains(&f.as_str()) {
                    e.push(at(format!("file name {f:?} is not allowed")));
                }
            }
            if c.setup.as_ref().is_some_and(Vec::is_empty)
                || (c.setup.is_some() && c.kind != Kind::Service)
            {
                e.push(at(
                    "setup is a command, run in what runs all the time".into()
                ));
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
            if c.oidc.is_some() && self.with_role(Role::Login).is_none() {
                e.push(at(
                    "is a client of the login, but no container has that role".into(),
                ));
            }
            if let Some(o) = &c.oidc {
                if !label(&o.key) || o.key.len() > 32 {
                    e.push(at(format!(
                        "client {:?} is not a plain name of 32 letters or fewer",
                        o.key
                    )));
                }
                if !clients.insert(o.key.as_str()) {
                    e.push(at(format!("client {} is used twice", o.key)));
                }
                if o.name.trim().is_empty() {
                    e.push(at("the login has no name to show for it".into()));
                }
                for path in o.after_logout.iter().chain([&o.callback]) {
                    if !path.starts_with('/') || !url_chars(path) {
                        e.push(at(format!("callback {path:?} is not a path")));
                    }
                }
                let routed = matches!(c.route.as_ref().map(|r| &r.login), Some(Login::Oidc));
                if !routed && c.role != Some(Role::ForwardAuth) {
                    e.push(at(
                        "has a login client but no route that logs in with it".into()
                    ));
                }
                if let Some(h) = &o.hook {
                    if o.kind == ClientKind::Generic {
                        e.push(at("the login has no hook for a generic service".into()));
                    }
                    if !(h.url.starts_with("http://") && url_chars(&h.url)) || h.command.is_empty()
                    {
                        e.push(at(
                            "a hook has an http URL inside, and a command that prints its token"
                                .into(),
                        ));
                    }
                }
            }
            for host in c.hosts() {
                if !label(host) {
                    e.push(at(format!("route host {host:?} is not a plain name")));
                }
                if !hosts.insert(host) {
                    e.push(at(format!("route host {host} is used twice")));
                }
            }
            if !c.sites.is_empty() && c.role != Some(Role::Entry) {
                e.push(at("serves pages; only the entry does that".into()));
            }
            for site in &c.sites {
                for wrong in self.site_faults(c, site) {
                    e.push(at(format!("page {}: {wrong}", site.host)));
                }
            }
            if let Some(r) = &c.route {
                if !c.ports.contains_key(&r.port) {
                    e.push(at(format!("route port {} is not one of its ports", r.port)));
                }
                if c.kind != Kind::Service {
                    e.push(at("only what runs all the time has a route".into()));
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
            if c.role == Some(Role::Login) {
                if c.route.is_none() {
                    e.push(at("the login needs a route".into()));
                }
                if self.login_key_file().is_none() {
                    e.push(at(format!(
                        "{LOGIN_KEY_FILE} must be in one of its data directories, and in the backup"
                    )));
                }
            }
            if (c.role == Some(Role::LoginSetup)) != (c.kind == Kind::Task) {
                e.push(at("the login's setup, and only that, is a task".into()));
            }
            // It makes the master key, for the login to read.
            if c.role == Some(Role::LoginSetup) {
                let place = |c: &Container| -> BTreeSet<(Option<String>, String)> {
                    let own = c.mounts.iter().filter(|m| m.data.is_some());
                    own.map(|m| (m.data.clone(), m.at.clone())).collect()
                };
                let login = self.with_role(Role::Login);
                if login.is_some_and(|(_, l)| !place(l).is_subset(&place(c))) {
                    e.push(at(
                        "the login's setup must mount the login's data where the login does".into(),
                    ));
                }
            }

            // Health.
            match (c.kind, &c.health) {
                (Kind::Service, None) => e.push(at("no health check".into())),
                (Kind::Job | Kind::Task, Some(_)) => {
                    e.push(at("what runs to its end has no health check".into()))
                }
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
                (Kind::Job | Kind::Task, None) => {}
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
    /// What is wrong with a page the entry serves. All of it goes into the
    /// Caddyfile, and a policy that is not what it looks like protects no
    /// one.
    fn site_faults(&self, c: &Container, site: &Site) -> Vec<String> {
        let mut e = Vec::new();
        let ctx = self.context(&self.full_answers(), Subnet::DEFAULT);
        let kept = |path: &str| {
            let mut data = c.mounts.iter().filter(|m| m.data.is_some());
            normal_absolute(path) && url_chars(path) && data.any(|m| under(path, &m.at))
        };
        if !kept(&site.files) {
            e.push(format!(
                "files {:?} is not in what the entry has",
                site.files
            ));
        }
        match expand(&site.policy.replace(STYLES, ""), &ctx) {
            Err(why) => e.push(why),
            Ok(policy) => {
                let plain = |c: char| c.is_ascii_alphanumeric() || " ;'-./:".contains(c);
                if !policy.chars().all(plain) {
                    e.push(format!("policy {policy:?} is not a plain one"));
                }
                // With either, whatever gets into the page runs in it.
                for bad in ["'unsafe-inline'", "'unsafe-eval'"] {
                    if policy.contains(bad) {
                        e.push(format!("its policy allows {bad}"));
                    }
                }
                // Neither follows from default-src, so both have to be said.
                for need in ["default-src ", "frame-ancestors ", "base-uri "] {
                    if !policy.split(';').any(|d| d.trim().starts_with(need)) {
                        e.push(format!("its policy has no {}", need.trim()));
                    }
                }
            }
        }
        for (path, says) in &site.says {
            if !path.starts_with('/') || !url_chars(path) {
                e.push(format!("{path:?} is not a path"));
            }
            match says {
                Says::File(f) if !kept(f) => {
                    e.push(format!("file {f:?} is not in what the entry has"));
                }
                Says::File(_) => {}
                Says::Json(text) => match expand(text, &ctx) {
                    Err(why) => e.push(why),
                    Ok(text) => {
                        let json = serde_json::from_str::<serde_json::Value>(&text).is_ok();
                        if !json || text.contains('`') {
                            e.push(format!("what it says at {path} is not JSON"));
                        }
                    }
                },
            }
        }
        e
    }

    /// The login's master key: the file its settings name, if that is in a
    /// data directory of its own, where it is kept and backed up.
    pub fn login_key_file(&self) -> Option<&str> {
        let (s, c) = self.with_role(Role::Login)?;
        let file = c.env.get(LOGIN_KEY_FILE)?;
        c.mounts
            .iter()
            .filter(|m| m.service.is_none() && !m.read_only)
            .filter_map(|m| {
                let inside = file.strip_prefix(&m.at)?.strip_prefix('/')?;
                Some(format!("{}/{inside}", m.data.as_ref()?))
            })
            .any(|kept| !s.not_backed_up.iter().any(|out| under(&kept, out)))
            .then_some(file.as_str())
    }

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
        let of_login = |value: &Option<String>| {
            let none = || format!("{{{{{name}}}}}: there is no login to name");
            value.clone().ok_or_else(none)
        };
        let answered = |value: &Option<String>| {
            let none = || format!("{{{{{name}}}}}: the answers do not say");
            value.clone().ok_or_else(none)
        };
        let value = match name.split_once(':') {
            None if name == "domain" => ctx.domain.clone(),
            None if name == "issuer" => of_login(&ctx.issuer)?,
            None if name == "login_internal" => of_login(&ctx.login_internal)?,
            None if name == "entry_address" => ctx.entry_address.clone(),
            None if name == "network" => ctx.network.clone(),
            None if name == "meetings_address" => answered(&ctx.meetings_address)?,
            None if name == "models_at" => answered(&ctx.models_at)?,
            None if name == "files_gib" => answered(&ctx.files_gib)?,
            None if name == "names" => ctx.names.clone(),
            None if name == "https_port" => ctx.https_port.to_string(),
            None if name == "files_user" => ctx
                .files_user
                .clone()
                .ok_or("{{files_user}}: only a home has one")?,
            None if name == "files_there" => ctx
                .files_there
                .clone()
                .ok_or("{{files_there}}: only a home has files")?,
            Some(("url", host)) => ctx
                .urls
                .get(host)
                .cloned()
                .ok_or_else(|| format!("{{{{url:{host}}}}}: no route has that host"))?,
            // The same for a WebSocket, which a page's policy names apart.
            Some(("wss", host)) => ctx
                .urls
                .get(host)
                .map(|url| url.replacen("https:", "wss:", 1))
                .ok_or_else(|| format!("{{{{wss:{host}}}}}: no route has that host"))?,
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

/// Whether `path` is `dir`, or in it.
fn under(path: &str, dir: &str) -> bool {
    path.strip_prefix(dir)
        .is_some_and(|rest| rest.is_empty() || rest.starts_with('/'))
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
        let text = BASE.replace("\ntier: base\n", "\ntier: base\nadmin_password: x\n");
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
    fn what_is_reached_without_the_entry_stands_by_itself_and_says_why() {
        const FAULT: &str = "what is reached without the entry is a service of its own";
        fn direct(m: &mut Manifest) -> &mut Direct {
            c(m, "livekit").direct.as_mut().unwrap()
        }
        fails(|m| direct(m).why = " ".into(), FAULT);
        fails(|m| direct(m).udp = vec!["pictures".into()], FAULT);
        fails(
            |m| (direct(m).tcp, direct(m).udp) = Default::default(),
            FAULT,
        );
        fails(
            |m| c(m, "livekit").ports.extend([("media".into(), 443)]),
            FAULT,
        );
        // Nothing the others lean on is opened so.
        fails(
            |m| c(m, "postgres").direct = c(m, "livekit").direct.clone(),
            FAULT,
        );
        fails(
            |m| {
                let (direct, ports) = (
                    c(m, "livekit").direct.clone(),
                    c(m, "livekit").ports.clone(),
                );
                c(m, "meilisearch").direct = direct;
                c(m, "meilisearch").ports.extend(ports);
            },
            "opens tcp 7881, which another does",
        );
    }

    #[test]
    fn a_path_of_another_route_is_plain_and_the_route_is_there() {
        fn beneath(m: &mut Manifest) -> &mut Beneath {
            c(m, "livekit").beneath.as_mut().unwrap()
        }
        fails(|m| beneath(m).host = "meet".into(), "is beneath meet");
        // Its service may be left out while this one stays.
        fails(|m| beneath(m).host = "office".into(), "is beneath office");
        // The entry asks there who it is, and would not ask here.
        fails(|m| beneath(m).host = "objects".into(), "is beneath objects");
        for path in ["rtc", "/", "/rtc/", "/rtc/*", "/rtc {", ""] {
            fails(|m| beneath(m).path = path.into(), "are not a plain path");
        }
        fails(
            |m| beneath(m).asked = "/rtcx".into(),
            "are not a plain path",
        );
        fails(
            |m| beneath(m).port = "http".into(),
            "beneath: http is no port",
        );
        fails(
            |m| {
                let same = c(m, "livekit").beneath.clone();
                c(m, "bookstack").beneath = same;
                let ports = c(m, "livekit").ports.clone();
                c(m, "bookstack").ports.extend(ports);
            },
            "beneath: login/rtc is used twice",
        );
    }

    #[test]
    fn a_setting_for_some_answers_is_checked_like_the_others() {
        fails(
            |m| {
                let twice = ("LAIR_LISTEN".to_string(), "x".to_string());
                c(m, "lair").settings[0].env.extend([twice]);
            },
            "LAIR_LISTEN is set twice",
        );
        fails(
            |m| {
                let unknown = ("X".to_string(), "nobodys-secret".to_string());
                c(m, "lair").settings[0].secret_env.extend([unknown]);
            },
            "secret nobodys-secret is not in the secrets list",
        );
        fails(
            |m| {
                let unknown = ("X".to_string(), "{{meeting}}".to_string());
                c(m, "lair").settings[0].env.extend([unknown]);
            },
            "unknown placeholder {{meeting}}",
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
            |m| c(m, "lair").database.as_mut().unwrap().password = "nope".into(),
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
        fails(
            |m| c(m, "valkey").tag = Some("latest".into()),
            "never latest",
        );
        fails(|m| c(m, "valkey").tag = Some(String::new()), "never latest");
        fails(
            |m| c(m, "valkey").image = Some("docker.io/valkey/valkey:latest".into()),
            "without tag or digest",
        );
    }

    #[test]
    fn an_image_is_the_manifests_or_anothers_or_the_answers() {
        fails(|m| c(m, "valkey").tag = None, "an image has a tag");
        fails(|m| c(m, "valkey").image = None, "an image has a tag");
        fails(
            |m| c(m, "lair-migrate").image_of = Some("nothing".into()),
            "image_of nothing, which is not",
        );
        // Not through a third, nor of one the answers may leave out.
        fails(
            |m| c(m, "lair-migrate").image_of = Some("lair-apply".into()),
            "image_of lair-apply, which is not",
        );
        fails(
            |m| c(m, "lair-migrate").image_of = Some("meilisearch".into()),
            "image_of meilisearch, which is not",
        );

        let m = base();
        let image = |a: &Answers, name: &str| m.image(m.container(name).unwrap().1, a);
        let mut a = Answers::default();
        assert_eq!(image(&a, "lair"), None);
        assert_eq!(image(&a, "lair-migrate"), None);
        // Asked for once, for the container itself.
        assert_eq!(m.images_missing(&a).collect::<Vec<_>>(), ["lair"]);
        a.images
            .insert("lair".into(), "x.example.com/lair:1".into());
        assert_eq!(m.images_missing(&a).count(), 0);
        assert_eq!(
            image(&a, "lair-migrate").as_deref(),
            Some("x.example.com/lair:1")
        );
        assert!(image(&a, "postgres-dump")
            .unwrap()
            .starts_with("docker.io/library/postgres:"));
    }

    #[test]
    fn setup_is_a_command_in_what_runs_all_the_time() {
        fails(|m| c(m, "postgres").setup = Some(Vec::new()), "setup is a");
        fails(
            |m| c(m, "lair-migrate").setup = Some(vec!["true".into()]),
            "setup is a command",
        );
    }

    #[test]
    fn a_task_is_the_logins_setup_and_nothing_else() {
        fails(
            |m| c(m, "lair-migrate").kind = Kind::Task,
            "the login's setup, and only that, is a task",
        );
        fails(
            |m| c(m, "lair-apply").kind = Kind::Job,
            "the login's setup, and only that, is a task",
        );
    }

    #[test]
    fn the_logins_setup_makes_the_key_the_login_reads() {
        fails(
            |m| c(m, "lair-apply").mounts[0].at = "/var/lib/other".into(),
            "must mount the login's data where the login does",
        );
    }

    #[test]
    fn the_master_key_is_kept_and_backed_up() {
        assert_eq!(base().login_key_file(), Some("/var/lib/lair/master.key"));
        let key = |m: &mut Manifest, file: &str| {
            c(m, "lair").env.insert(LOGIN_KEY_FILE.into(), file.into());
        };
        fails(|m| key(m, "/run/master.key"), "must be in one of its data");
        fails(|m| key(m, "/var/lib/lair"), "must be in one of its data");
        for left_out in ["lair", "lair/master.key"] {
            fails(
                |m| {
                    let s = m.services.iter_mut().find(|s| s.name == "login").unwrap();
                    s.not_backed_up.push(left_out.into());
                },
                "and in the backup",
            );
        }
    }

    #[test]
    fn what_a_backup_leaves_out_is_the_services_own_data() {
        let leave_out = |path: &'static str| {
            move |m: &mut Manifest| m.services[0].not_backed_up.push(path.into())
        };
        for bad in ["nothing", "caddyfile", "caddy/../ca", "ca/*", "/caddy", ""] {
            fails(leave_out(bad), "is not in its data");
        }
        let mut m = base();
        leave_out("caddy/caddy/locks")(&mut m);
        m.validate().unwrap();
    }

    #[test]
    fn the_backup_alone_reads_the_install() {
        let mount = || Mount {
            at: "/install".into(),
            read_only: true,
            data: None,
            file: None,
            root: Some(Root::Install),
            owner: None,
            service: None,
        };
        fails(
            |m| c(m, "grafana").mounts.push(mount()),
            "only the backup mounts the install",
        );
        fails(
            |m| {
                let mounts = &mut c(m, "restic").mounts;
                mounts
                    .iter_mut()
                    .find(|x| x.root == Some(Root::Install))
                    .unwrap()
                    .read_only = false;
            },
            "only the backup mounts the install",
        );
    }

    #[test]
    fn a_client_of_the_login_is_what_the_login_takes() {
        fn oidc<'a>(m: &'a mut Manifest, name: &str) -> &'a mut Oidc {
            c(m, name).oidc.as_mut().unwrap()
        }
        fails(|m| oidc(m, "grafana").key = "wiki".into(), "is used twice");
        fails(|m| oidc(m, "grafana").key = "Grafana".into(), "plain name");
        fails(|m| oidc(m, "grafana").key = "g".repeat(33), "plain name");
        fails(|m| oidc(m, "grafana").name = " ".into(), "no name to show");
        fails(
            |m| oidc(m, "grafana").callback = "x".into(),
            "is not a path",
        );
        fails(
            |m| oidc(m, "grafana").after_logout = vec!["https://x/".into()],
            "is not a path",
        );
        fails(
            |m| oidc(m, "grafana").secret_env = "GF_DATABASE_PASSWORD".into(),
            "GF_DATABASE_PASSWORD is set twice",
        );
        fails(
            |m| oidc(m, "bookstack").kind = ClientKind::Generic,
            "no hook for a generic service",
        );
        fails(
            |m| oidc(m, "bookstack").hook.as_mut().unwrap().url = "bookstack".into(),
            "a hook has an http URL",
        );
        fails(
            |m| c(m, "valkey").oidc = Some(c(m, "grafana").oidc.clone().unwrap()),
            "has a login client but no route",
        );
    }

    #[test]
    fn enterprise_builds_are_refused() {
        fails(
            |m| {
                c(m, "meilisearch").image =
                    Some("docker.io/getmeili/meilisearch-enterprise".into());
            },
            "enterprise build",
        );
        fails(
            |m| c(m, "victoriametrics").tag = Some("v1.158.0-enterprise".into()),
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
            "depends_on goes round: grafana -> postgres -> grafana",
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
            |m| c(m, "lair").route.as_mut().unwrap().why = None,
            "says why",
        );
    }

    #[test]
    fn roles_are_in_services_always_kept() {
        for (container, role) in [
            ("lair", "Login"),
            ("restic", "Backup"),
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
    fn one_entry_one_login_and_one_backup() {
        for (container, role) in [
            ("caddy", "Entry"),
            ("lair", "Login"),
            ("lair-apply", "LoginSetup"),
            ("restic", "Backup"),
        ] {
            fails(|m| c(m, container).role = None, &format!("role {role}"));
        }
    }

    /// A tier may have no login, but then nothing in it may need one, and
    /// what sets one up is never there alone.
    #[test]
    fn a_login_is_the_manifests_to_have() {
        let small = || Manifest::from_yaml(crate::fake::SMALL).unwrap();
        assert!(small().with_role(Role::Login).is_none());
        let fails = |edit: &dyn Fn(&mut Container), expect: &str| {
            let mut m = small();
            edit(c(&mut m, "page"));
            let err = m.validate().expect_err("it should not be valid");
            assert!(err.contains(expect), "{expect:?} not in:\n{err}");
        };
        let oidc = base().container("bookstack").unwrap().1.oidc.clone();
        fails(
            &|page| {
                page.oidc = oidc.clone();
                let route = page.route.as_mut().unwrap();
                (route.login, route.why) = (Login::Oidc, None);
            },
            "is a client of the login, but no container has that role",
        );
        for name in ["issuer", "login_internal"] {
            let text = format!("{{{{{name}}}}}");
            fails(
                &|page| {
                    page.env.insert("LOGIN".into(), text.clone());
                },
                "there is no login to name",
            );
        }
        for role in [Role::Login, Role::LoginSetup] {
            fails(&|page| page.role = Some(role), "one must");
        }
    }

    /// The small tier with a change to its text, which has to be one.
    fn small_with(old: &str, new: &str) -> Result<Manifest, String> {
        let text = crate::fake::SMALL.replacen(old, new, 1);
        assert_ne!(text, crate::fake::SMALL, "the manifest has {old:?}");
        Manifest::from_yaml(&text)
    }

    #[test]
    fn a_page_the_entry_serves_is_in_its_data_and_has_a_policy() {
        let with = |files: &str, policy: &str| {
            let at = "        mounts:\n";
            let site = format!("{{ host: own, files: {files}, policy: \"{policy}\" }}");
            let mount = "{ data: own, at: /own }";
            let own = format!("        sites:\n          - {site}\n{at}          - {mount}\n");
            small_with(at, &own)
        };
        let rest = "frame-ancestors 'none'; base-uri 'none'";
        let policy = format!("default-src 'none'; style-src 'self'{{{{styles}}}}; {rest}");
        with("/own/now", &policy).unwrap();
        for files in ["/etc/caddy", "/own/../etc", "own", "/own//now"] {
            let e = with(files, &policy).unwrap_err();
            assert!(e.contains("not in what the entry has"), "{files}: {e}");
        }
        for (policy, why) in [
            (rest.to_string(), "no default-src"),
            ("default-src 'none'; base-uri 'none'".into(), "no frame-anc"),
            (format!("default-src *; {rest}"), "not a plain one"),
            (
                format!("default-src 'unsafe-inline'; {rest}"),
                "allows 'unsafe-inline'",
            ),
            (
                format!("default-src 'unsafe-eval'; {rest}"),
                "allows 'unsafe-eval'",
            ),
        ] {
            let e = with("/own/now", &policy).unwrap_err();
            assert!(e.contains(why), "{policy}: {e}");
        }
    }

    #[test]
    fn a_service_says_what_it_can_do_without() {
        let at = "        health: { test: [caddy, version] }\n";
        let optional = crate::fake::SMALL.replacen(
            "    component: a page\n",
            "    component: a page\n    when: office\n",
            1,
        );
        let with =
            |new: &str| Manifest::from_yaml(&optional.replacen(at, &format!("{at}{new}"), 1));
        let e = with("        depends_on: [page]\n").unwrap_err();
        assert!(e.contains("the answers may leave out"), "{e}");
        let e = with("        does_without: [backup]\n").unwrap_err();
        assert!(e.contains("not a service the answers may leave out"), "{e}");
        let m = with("        depends_on: [page]\n        does_without: [page]\n").unwrap();
        let (_, caddy) = m.container("caddy").unwrap();
        for office in [true, false] {
            let a = Answers {
                office,
                ..Answers::default()
            };
            assert_eq!(m.waits_for(caddy, &a).count(), usize::from(office));
        }
    }

    #[test]
    fn what_is_on_the_machines_network_says_why_and_is_reached_by_nothing() {
        let at = "        health: { test: [page, up] }\n";
        let on = |why: &str| format!("{at}        on_the_machines_network: {why}\n");
        let e = small_with(at, &on("it asks who is near")).unwrap_err();
        assert!(e.contains("nothing here reaches it"), "{e}");
        let alone = crate::fake::SMALL.replacen(
            "  - name: backup\n",
            "  - name: near\n    component: near\n    containers:\n      - name: near\n        image: registry.example/near\n        tag: \"1\"\n        licence: MIT\n        health: { test: [near] }\n        memory: 64m\n        on_the_machines_network: WHY\n  - name: backup\n",
            1,
        );
        Manifest::from_yaml(&alone.replace("WHY", "it asks who is near")).unwrap();
        let e = Manifest::from_yaml(&alone.replace("WHY", "\" \"")).unwrap_err();
        assert!(e.contains("says why"), "{e}");
    }

    #[test]
    fn a_tier_says_what_machine_it_needs() {
        assert_eq!(base().machine, Machine::default());
        fails(|m| m.machine.disk.least = 0, "machine disk");
        fails(|m| m.machine.memory.good = 1, "machine memory");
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
        let ctx = m.context(&Answers::default(), Subnet::DEFAULT);
        let filled = |text: &str| expand(text, &ctx).unwrap();
        assert_eq!(filled("{{issuer}}/x"), "https://login.zerg.internal/x");
        assert_eq!(filled("{{login_internal}}"), "http://lair:8640");
        assert_eq!(filled("{{entry_address}}"), "172.31.250.10");
        assert_eq!(filled("{{url:wiki}}"), "https://wiki.zerg.internal");
        assert_eq!(filled("a{{ domain }}b"), "azerg.internalb");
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
        for optional in ["office", "gateway", "meetings", "search"] {
            assert!(!names(&a).contains(&optional.to_string()), "{optional}");
        }
        a.office = true;
        a.meetings = m.full_answers().meetings;
        a.model_provider = Provider::Kimi;
        a.search = true;
        for optional in ["office", "gateway", "meetings", "search"] {
            assert!(names(&a).contains(&optional.to_string()), "{optional}");
        }
    }

    /// The home tier's manifest with a change, which has to be one.
    fn home_with(old: &str, new: &str) -> Result<Manifest, String> {
        assert!(HOME.contains(old), "the manifest has {old:?}");
        Manifest::from_yaml(&HOME.replacen(old, new, 1))
    }

    #[test]
    fn a_page_of_the_entrys_is_held_to_its_policy() {
        Manifest::home();
        let wrong = [
            (
                "frame-ancestors 'none'",
                "form-action 'self'",
                "frame-ancestors",
            ),
            ("base-uri 'self';", "", "base-uri"),
            ("default-src 'none'; script", "script", "default-src"),
            (
                "'self'{{styles}}",
                "'self' 'unsafe-inline'",
                "'unsafe-inline'",
            ),
            ("'wasm-unsafe-eval'", "'unsafe-eval'", "'unsafe-eval'"),
            ("connect-src 'self'", "connect-src *", "not a plain one"),
            ("{{wss:relay}}", "{{wss:relais}}", "no route has that host"),
            (
                "files: /setup-page/now",
                "files: /etc/caddy",
                "not in what the entry has",
            ),
            (
                "file: /pages/stable.json",
                "file: /data/x/../y",
                "not in what",
            ),
            ("\"elsewhere\":{}}'", "\"elsewhere\":{}'", "is not JSON"),
            ("- host: setup\n", "- host: pub\n", "used twice"),
        ];
        for (old, new, why) in wrong {
            let e = home_with(old, new).unwrap_err();
            assert!(e.contains(why), "{new:?}: {e}");
        }
        let sites = "        sites:\n          - { host: pub, files: /state/x, policy: x }\n";
        let at = "        role: gateway\n";
        let e = home_with(at, &format!("{at}{sites}")).unwrap_err();
        assert!(e.contains("only the entry does that"), "{e}");
    }

    #[test]
    fn what_is_paired_has_a_gateway_to_pair_with() {
        for role in ["gateway", "home_setup"] {
            let e = home_with(&format!("        role: {role}\n"), "").unwrap_err();
            assert!(e.contains("a home has one"), "{role}: {e}");
        }
        for (old, new) in [
            (
                "ticket: /state/own/home.ticket",
                "ticket: /zerg/home.ticket",
            ),
            ("kept: /data/state/gateway", "kept: /dumps/gateway"),
            ("as: [back-end]", "as: [\"back end\"]"),
        ] {
            let e = home_with(old, new).unwrap_err();
            assert!(e.contains("left and kept in its own data"), "{new}: {e}");
        }
    }

    #[test]
    fn what_a_home_can_do_without_is_said() {
        let e = home_with("        does_without: [certificates]\n", "").unwrap_err();
        assert!(e.contains("may leave out"), "{e}");
        let e = home_with("does_without: [certificates]", "does_without: [household]");
        assert!(e
            .unwrap_err()
            .contains("not a service the answers may leave out"));
        let m = Manifest::home();
        let (_, caddy) = m.container("caddy").unwrap();
        let mut a = m.default_answers();
        assert_eq!(m.waits_for(caddy, &a).count(), 2);
        let mounts = m.mounts(caddy, &a).count();
        a.home.as_mut().unwrap().reach = crate::answers::Reach::Anywhere;
        a.portal_domain = "home.example.com".into();
        assert_eq!(m.waits_for(caddy, &a).count(), 1);
        assert_eq!(m.mounts(caddy, &a).count(), mounts - 1);
        assert!(m.own_authority(&a).is_none());
        let names = m.names(&a);
        assert_eq!(names[0], "home.example.com");
        assert!(names.contains(&"relay.home.example.com".to_string()));
        assert!(!names.iter().any(|n| n.starts_with("preview")), "{names:?}");
    }

    #[test]
    fn the_folder_is_a_homes_alone() {
        let y = BASE.replacen("{ root: data, at: /data,", "{ root: folder, at: /data,", 1);
        assert_ne!(y, BASE);
        let e = Manifest::from_yaml(&y).unwrap_err();
        assert!(e.contains("only a home chooses"), "{e}");
    }

    #[test]
    fn a_home_backs_up_as_a_company_does() {
        // One script in two manifests, but for what is dumped and how.
        let script = |m: &Manifest| m.container("restic").unwrap().1.files["backup.sh"].clone();
        let (base, home) = (script(&Manifest::base()), script(&Manifest::home()));
        let same = base
            .replace("databases=\"postgres mariadb\"", "databases=\"household library\"")
            .replace("/dumps/*/*.sql\n", "/dumps/*/*.sqlite\n")
            .replace(
                "keeps its secrets, and with them what the\n# login has in its database, from changing halfway through.",
                "keeps its secrets from changing halfway\n# through.",
            );
        assert_ne!(same, base);
        assert_eq!(home, same);
    }
}
