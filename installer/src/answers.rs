// SPDX-License-Identifier: BSD-3-Clause

//! The answers an install needs. Interactive setup asks these questions and
//! writes the answers file; `--answers FILE` reads the same file. The two
//! roads meet here, so they cannot give different plans.
//!
//! The file holds no secret. A licence is named by the path of its file, and
//! passwords are made at install time, never asked for.

use std::collections::BTreeMap;
use std::io::{BufRead, Write};
use std::net::{IpAddr, Ipv4Addr};

use serde::{Deserialize, Serialize};

pub const ANSWERS_VERSION: u32 = 1;

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Answers {
    pub version: u32,
    /// Which edition it is: `base` for a company, `home` for a household.
    /// The cluster and private-model tiers come later.
    pub tier: Tier,
    /// The name people use to reach the portal inside the company, or the
    /// home.
    pub portal_domain: String,
    /// What the organisation is called. The login shows it.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub organisation: Option<String>,
    /// The first person who can sign in, and who lets in everyone else.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub first_admin: Option<FirstAdmin>,
    /// What only a home has to say.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub home: Option<Home>,
    /// Where every service keeps its data, inside the Linux that runs them.
    pub data_dir: String,
    /// Where backups go: another disk, not `data_dir`'s.
    pub backup_dir: String,
    /// The model provider behind the gateway.
    pub model_provider: Provider,
    /// Online co-editing of Office documents. Off unless asked for: no
    /// service of the base tier opens documents in it yet.
    pub office: bool,
    /// Calls and meetings (LiveKit). Off unless asked for: its picture and
    /// sound come in by ports of their own.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub meetings: Option<Meetings>,
    /// Machines of the company's own network that have a language model: the
    /// login may ask what an administrator names on them, and nothing else
    /// that is inside. Not asked by setup.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub models_at: Vec<IpAddr>,
    /// The most that mail, chat and documents keep in files, in GiB. Setup
    /// works it out from the disk; without it the login has its own limit.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub files_gib: Option<u32>,
    /// Full-text search (Meilisearch). Off unless the file says
    /// `search: true`; not asked by setup, since no service of the base
    /// tier searches with it yet.
    #[serde(default, skip_serializing_if = "std::ops::Not::not")]
    pub search: bool,
    /// On Windows: where the Linux that runs the services lives.
    pub windows_landing: Landing,
    /// The path of a licence file, for paid parts. None for the open edition.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub license_file: Option<String>,
    /// Where the entry listens on the machine. Not asked by setup: the
    /// default, every address on ports 80 and 443, is what an install
    /// wants; a trial on a busy machine may move it.
    #[serde(default, skip_serializing_if = "Entry::is_default")]
    pub entry: Entry,
    /// Images to run instead of the manifest's, by container: the login's,
    /// which no public registry has, and copies kept in a registry of the
    /// organisation's own.
    #[serde(default, skip_serializing_if = "BTreeMap::is_empty")]
    pub images: BTreeMap<String, String>,
    /// The Compose project's name: containers are `<project>-<name>-1`. Not
    /// asked by setup; another one lets a trial stand beside an install.
    #[serde(
        default = "default_project",
        skip_serializing_if = "is_default_project"
    )]
    pub project: String,
}

/// A person: the login makes them its first administrator.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct FirstAdmin {
    pub name: String,
    /// `name@domain`. Everyone's address is in the same domain, until the
    /// administrators add another.
    pub address: String,
}

/// What meetings need to know.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Meetings {
    /// Where people's computers reach this machine: picture and sound go
    /// there straight, and not by a name through the entry.
    pub address: Ipv4Addr,
}

/// A household, and where its files are.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Home {
    /// Who has the say in it, and is given the first way in.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub owner: Option<Owner>,
    /// From where it is reached.
    pub reach: Reach,
    /// Where pub keeps the household's files: what it is given, in
    /// `store`, and what a PC is to take from it, in `delivered`. It is the
    /// household's own, and not in the backups.
    pub folder: String,
    /// `uid:gid` of whoever the folder is that is mounted from this machine.
    pub files_user: String,
    /// Set where the files are on another machine, a file server: `folder`
    /// is there then, and what changes files runs there.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub elsewhere: Option<Elsewhere>,
}

/// What this machine has to do with files that are on another.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Elsewhere {
    /// This machine's address, as the file server reaches it.
    pub address: IpAddr,
    /// A folder of the file server's that this machine sees. Books are read
    /// through it, and without one there is no library.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub share: Option<Share>,
}

impl Default for Elsewhere {
    /// One whose file server nobody spoke to yet.
    fn default() -> Elsewhere {
        Elsewhere {
            address: Ipv4Addr::UNSPECIFIED.into(),
            share: None,
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Share {
    /// Where it is mounted here, and which folder it is there.
    pub here: String,
    pub there: String,
}

impl Home {
    /// The folder of this machine that has the files, or some of them: what
    /// is mounted in containers.
    pub fn folder_here(&self) -> Option<&str> {
        match &self.elsewhere {
            None => Some(&self.folder),
            Some(e) => e.share.as_ref().map(|s| s.here.as_str()),
        }
    }

    /// The same folder by the name it has where the drive runs: in its
    /// container, or on the file server.
    pub fn folder_there(&self) -> &str {
        match self.elsewhere.as_ref().and_then(|e| e.share.as_ref()) {
            None => "/files",
            Some(share) => &share.there,
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Owner {
    /// Their name in the household, which never changes and is never given
    /// to another: small letters, digits and `-`.
    pub name: String,
    /// What they are called.
    pub called: String,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum Reach {
    /// On the home's own network, by certificates of the install's own.
    Home,
    /// From anywhere, by a domain of the owner's and public certificates.
    Anywhere,
}

/// The names of a home's own network end in this. No server keeps them:
/// whoever has one answers for it when it is asked (RFC 6762).
const LOCAL: &str = ".local";

impl Default for Home {
    fn default() -> Home {
        Home {
            owner: None,
            reach: Reach::Home,
            folder: "/srv/pub".into(),
            files_user: "1000:1000".into(),
            elsewhere: None,
        }
    }
}

pub const DEFAULT_PROJECT: &str = "zerg";

fn default_project() -> String {
    DEFAULT_PROJECT.into()
}

fn is_default_project(p: &str) -> bool {
    p == DEFAULT_PROJECT
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Entry {
    /// The address the entry's ports are published on.
    pub bind: String,
    pub http_port: u16,
    pub https_port: u16,
}

impl Default for Entry {
    fn default() -> Self {
        Entry {
            bind: "0.0.0.0".into(),
            http_port: 80,
            https_port: 443,
        }
    }
}

impl Entry {
    fn is_default(&self) -> bool {
        *self == Entry::default()
    }

    /// Whether only this machine can reach the entry.
    pub fn loopback(&self) -> bool {
        self.bind
            .parse::<std::net::IpAddr>()
            .is_ok_and(|ip| ip.is_loopback())
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum Tier {
    Base,
    Home,
}

impl Tier {
    pub const ALL: [Tier; 2] = [Tier::Base, Tier::Home];

    /// As a manifest names it.
    pub fn name(self) -> &'static str {
        match self {
            Tier::Base => "base",
            Tier::Home => "home",
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum Provider {
    Kimi,
    Minimax,
    None,
}

impl Provider {
    /// The `host:port` the model gateway sends this provider's requests to.
    pub fn endpoint(self) -> Option<&'static str> {
        match self {
            Provider::Kimi => Some("api.moonshot.cn:443"),
            Provider::Minimax => Some("api.minimaxi.com:443"),
            Provider::None => None,
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum Landing {
    /// Chosen from preflight's facts (see `plan::landing`).
    Auto,
    Wsl2,
    Hyperv,
}

impl Default for Answers {
    fn default() -> Self {
        Answers {
            version: ANSWERS_VERSION,
            tier: Tier::Base,
            portal_domain: "zerg.internal".into(),
            organisation: None,
            first_admin: None,
            home: None,
            data_dir: "/srv/zerg".into(),
            backup_dir: "/srv/zerg-backup".into(),
            model_provider: Provider::None,
            office: false,
            meetings: None,
            models_at: Vec::new(),
            files_gib: None,
            search: false,
            windows_landing: Landing::Auto,
            license_file: None,
            entry: Entry::default(),
            images: BTreeMap::new(),
            project: default_project(),
        }
    }
}

impl Answers {
    /// What is so until something else is answered.
    pub fn of(tier: Tier) -> Answers {
        let base = Answers::default();
        match tier {
            Tier::Base => base,
            Tier::Home => Answers {
                tier,
                portal_domain: "home.local".into(),
                home: Some(Home::default()),
                ..base
            },
        }
    }

    /// Whether the entry's certificates are the install's own, which a
    /// computer trusts only once it was told to.
    pub fn own_certificates(&self) -> bool {
        !matches!(&self.home, Some(h) if h.reach == Reach::Anywhere)
    }

    /// Whether its names are the kind that whoever has one answers for,
    /// and there are others to answer.
    pub fn local_names(&self) -> bool {
        self.home.is_some() && self.portal_domain.ends_with(LOCAL) && !self.entry.loopback()
    }

    /// Whether the household's files are on this machine.
    pub fn files_here(&self) -> bool {
        matches!(&self.home, Some(h) if h.elsewhere.is_none())
    }

    /// Whether this machine sees any of them.
    pub fn files_seen(&self) -> bool {
        matches!(&self.home, Some(h) if h.folder_here().is_some())
    }

    pub fn from_yaml(text: &str) -> Result<Answers, String> {
        let a: Answers = serde_norway::from_str(text).map_err(|e| format!("answers: {e}"))?;
        a.check()?;
        Ok(a)
    }

    pub fn to_yaml(&self) -> String {
        serde_norway::to_string(self).expect("answers serialise")
    }

    /// What no plan can be made from.
    pub fn check(&self) -> Result<(), String> {
        if self.version != ANSWERS_VERSION {
            return Err(format!(
                "answers: version {} is not {ANSWERS_VERSION}, the one this installer reads",
                self.version
            ));
        }
        // In small letters: browsers write it so, and the login compares
        // the addresses it sends people back to letter by letter.
        let d = &self.portal_domain;
        if !valid_domain(d) || *d != d.to_ascii_lowercase() {
            return Err(format!(
                "answers: portal_domain {d:?} is not a DNS name in small letters"
            ));
        }
        if self
            .organisation
            .as_deref()
            .is_some_and(|o| !person_text(o))
        {
            return Err(format!("answers: organisation must be {PERSON_TEXT}"));
        }
        if let Some(admin) = &self.first_admin {
            if !person_text(&admin.name) {
                return Err(format!("answers: first_admin's name must be {PERSON_TEXT}"));
            }
            if address(&admin.address).as_deref() != Ok(admin.address.as_str()) {
                return Err(format!(
                    "answers: first_admin's address {:?} must be {ADDRESS}",
                    admin.address
                ));
            }
        }
        self.check_home()?;
        self.check_company()?;
        for (container, image) in &self.images {
            if !valid_image(image) {
                return Err(format!(
                    "answers: images: {container}: {image:?} must be {IMAGE}"
                ));
            }
        }
        if !valid_project(&self.project) {
            return Err(format!(
                "answers: project {:?} must be lowercase letters, digits, `-` and `_`, starting with a letter or digit",
                self.project
            ));
        }
        for (name, dir) in [
            ("data_dir", &self.data_dir),
            ("backup_dir", &self.backup_dir),
        ] {
            if !normal_absolute(dir) {
                return Err(format!(
                    "answers: {name} {dir:?} must be an absolute Linux path, written plainly (no `.`, `..`, `//` or trailing `/`)"
                ));
            }
            if !composable(dir) {
                return Err(format!(
                    "answers: {name} {dir:?} must not hold `:`, `$` or spaces"
                ));
            }
        }
        if under(&self.backup_dir, &self.data_dir) || under(&self.data_dir, &self.backup_dir) {
            return Err("answers: backup_dir and data_dir must not contain each other".into());
        }
        let e = &self.entry;
        if e.bind.parse::<std::net::IpAddr>().is_err() {
            return Err(format!(
                "answers: entry.bind {:?} is not an IP address",
                e.bind
            ));
        }
        if e.http_port == 0 || e.https_port == 0 || e.http_port == e.https_port {
            return Err("answers: entry's http_port and https_port must be two ports".into());
        }
        Ok(())
    }

    /// What only a company answers.
    fn check_company(&self) -> Result<(), String> {
        let asked = self.meetings.is_some() || !self.models_at.is_empty();
        if self.home.is_some() && (asked || self.files_gib.is_some()) {
            return Err(
                "answers: `meetings`, `models_at` and `files_gib` are for tier base alone".into(),
            );
        }
        if let Some(Meetings { address: at }) = &self.meetings {
            // Only this machine reaches what is at a loopback address.
            let nowhere = at.is_unspecified() || at.is_multicast() || at.is_broadcast();
            if nowhere || (at.is_loopback() && !self.entry.loopback()) {
                return Err(format!(
                    "answers: meetings: {at} is no address people's computers reach this machine at"
                ));
            }
        }
        for at in &self.models_at {
            if at.is_unspecified() || at.is_multicast() {
                return Err(format!("answers: models_at: {at} is no machine's address"));
            }
        }
        if self.files_gib.is_some_and(|n| !FILES_GIB.contains(&n)) {
            return Err(format!(
                "answers: files_gib must be from {} to {}",
                FILES_GIB.start(),
                FILES_GIB.end()
            ));
        }
        Ok(())
    }

    /// What only a home answers, and has to.
    fn check_home(&self) -> Result<(), String> {
        let wrong = |what: String| Err(format!("answers: {what}"));
        let h = match (&self.home, self.tier) {
            (None, Tier::Base) => return Ok(()),
            (Some(h), Tier::Home) => h,
            (None, _) => return wrong("tier home needs `home`".into()),
            (Some(_), _) => return wrong("`home` is for tier home alone".into()),
        };
        if let Some(o) = &h.owner {
            if !household_name(&o.name) {
                return wrong(format!("the owner's name {:?} must be {NAME}", o.name));
            }
            if !person_text(&o.called) {
                return wrong(format!("what the owner is called must be {PERSON_TEXT}"));
            }
        }
        if let Err(why) = home_domain(&self.portal_domain, h.reach) {
            return wrong(format!(
                "portal_domain {:?} must be {why}",
                self.portal_domain
            ));
        }
        if !normal_absolute(&h.folder) || !composable(&h.folder) {
            return wrong(format!("home's folder {:?} must be {PATH}", h.folder));
        }
        if let Some(e) = &h.elsewhere {
            if e.address.is_unspecified() || e.address.is_multicast() {
                return wrong(format!(
                    "home's elsewhere: {} is no address the file server can reach this machine at",
                    e.address
                ));
            }
            for path in e.share.iter().flat_map(|s| [&s.here, &s.there]) {
                if let Err(why) = plain(path) {
                    return wrong(format!("home's share {path:?} must be {why}"));
                }
            }
        }
        for kept in [&self.data_dir, &self.backup_dir] {
            let mine = h.folder_here();
            if let Some(f) = mine.filter(|f| under(f, kept) || under(kept, f)) {
                return wrong(format!(
                    "home's folder {f:?} must be apart from data_dir and backup_dir"
                ));
            }
        }
        let ids = h.files_user.split_once(':');
        if !ids.is_some_and(|(u, g)| u.parse::<u32>().is_ok() && g.parse::<u32>().is_ok()) {
            return wrong(format!(
                "home's files_user {:?} must be uid:gid",
                h.files_user
            ));
        }
        Ok(())
    }

    /// The public name of the route `host`.
    pub fn name_of(&self, host: &str) -> String {
        match self.portal_domain.strip_suffix(LOCAL) {
            // What looks such names up on many systems takes no name of
            // more than two parts for one of them.
            Some(home) if self.home.is_some() => format!("{host}-{home}{LOCAL}"),
            _ => format!("{host}.{}", self.portal_domain),
        }
    }

    /// What a browser opens to reach the route `host`.
    pub fn public_url(&self, host: &str) -> String {
        self.public_url_of(&self.name_of(host))
    }

    /// The same, by the whole name.
    pub fn public_url_of(&self, name: &str) -> String {
        match self.entry.https_port {
            443 => format!("https://{name}"),
            port => format!("https://{name}:{port}"),
        }
    }

    /// The start page, as a computer that does not trust the install's
    /// certificates yet can open it.
    pub fn start_url(&self) -> String {
        match self.entry.http_port {
            80 => format!("http://{}", self.portal_domain),
            port => format!("http://{}:{port}", self.portal_domain),
        }
    }
}

/// What the login takes for the most it keeps in files.
const FILES_GIB: std::ops::RangeInclusive<u32> = 1..=1 << 20;

/// Holds nothing Compose would read as a separator or a variable.
fn composable(p: &str) -> bool {
    !p.contains([':', '$']) && !p.contains(char::is_whitespace)
}

/// An absolute path in its one plain spelling: so a string comparison of
/// two such paths is a comparison of the places they name (symbolic links
/// aside, which only the machine can resolve, at apply).
pub fn normal_absolute(p: &str) -> bool {
    p.len() > 1
        && p.starts_with('/')
        && !p.ends_with('/')
        && p[1..]
            .split('/')
            .all(|c| !c.is_empty() && c != "." && c != "..")
}

pub fn under(a: &str, b: &str) -> bool {
    a == b || a.starts_with(&format!("{b}/"))
}

fn valid_domain(d: &str) -> bool {
    !d.is_empty()
        && d.len() <= 253
        && d.split('.').all(|label| {
            !label.is_empty()
                && label.len() <= 63
                && !label.starts_with('-')
                && !label.ends_with('-')
                && label.chars().all(|c| c.is_ascii_alphanumeric() || c == '-')
        })
}

const PERSON_TEXT: &str = "1 to 100 characters on one line";
pub const PATH: &str = "an absolute Linux path, written plainly, without `:`, `$` or spaces";
const NAME: &str = "1 to 64 small letters, digits and `-`, and not begin with `-`";

/// A name in the household, as its log and its gateway take one.
fn household_name(s: &str) -> bool {
    (1..=64).contains(&s.len())
        && !s.starts_with('-')
        && s.chars()
            .all(|c| c.is_ascii_lowercase() || c.is_ascii_digit() || c == '-')
}

/// Whether a home reached from there can have this name.
fn home_domain(d: &str, reach: Reach) -> Result<(), &'static str> {
    // The names under it are made of it, with a word more.
    const ROOM: usize = 63 - "preview-".len();
    let local = d.strip_suffix(LOCAL);
    match (reach, local) {
        (Reach::Home, Some(home)) if home.contains('.') || home.len() > ROOM => {
            Err("one word before .local, like home.local")
        }
        (Reach::Home, _) => Ok(()),
        // No authority gives certificates for a name that anyone could have.
        (Reach::Anywhere, None) if d.contains('.') && !d.ends_with(".internal") => Ok(()),
        (Reach::Anywhere, _) => Err("a domain of your own, like home.example.com"),
    }
}

/// A name a person reads: the organisation's, or a person's.
fn person_text(s: &str) -> bool {
    !s.trim().is_empty() && s.chars().count() <= 100 && !s.contains(char::is_control)
}

const ADDRESS: &str = "like wang.fang@acme.com: small letters, digits, `.`, `_` and `-` before the @, and after it a domain of two parts or more";

/// A sign-in address as the login takes it, in small letters: the plain
/// part of what a mail address may be, since it is one.
fn address(s: &str) -> Result<String, &'static str> {
    let s = s.trim().to_ascii_lowercase();
    let ok = s.len() <= 254
        && s.split_once('@').is_some_and(|(local, domain)| {
            (1..=64).contains(&local.len())
                && local
                    .chars()
                    .all(|c| matches!(c, 'a'..='z' | '0'..='9' | '.' | '_' | '-'))
                && !local.starts_with('.')
                && !local.ends_with('.')
                && !local.contains("..")
                && domain.contains('.')
                && valid_domain(domain)
        });
    ok.then_some(s).ok_or(ADDRESS)
}

const IMAGE: &str = "an image with its exact version, like registry.example.com/lair:1.0";

/// An image's name with a tag that says which one it is, or a digest.
fn valid_image(s: &str) -> bool {
    let plain = !s.is_empty()
        && s.len() <= 512
        && !s.starts_with('-')
        && s.chars()
            .all(|c| c.is_ascii_alphanumeric() || "-._/:@".contains(c));
    let (name, digest) = match s.split_once('@') {
        Some((n, d)) => (n, Some(d)),
        None => (s, None),
    };
    plain
        && !name.is_empty()
        && match (tag(s), digest) {
            (_, Some(d)) => d.strip_prefix("sha256:").is_some_and(|h| h.len() == 64),
            (Some(t), None) => !t.is_empty() && t != "latest",
            (None, None) => false,
        }
}

/// The version in an image's name, if it has one.
pub fn tag(image: &str) -> Option<&str> {
    let name = image.split('@').next()?;
    let last = name.rsplit('/').next()?;
    last.split_once(':').map(|(_, tag)| tag)
}

fn valid_project(p: &str) -> bool {
    p.len() <= 50
        && p.starts_with(|c: char| c.is_ascii_lowercase() || c.is_ascii_digit())
        && p.chars()
            .all(|c| c.is_ascii_lowercase() || c.is_ascii_digit() || c == '-' || c == '_')
}

/// What the questions depend on.
#[derive(Debug, Clone, Default)]
pub struct Asking {
    pub windows: bool,
    /// TCP ports other programs listen on.
    pub taken: Vec<u16>,
    /// The container whose image only the person can name, if there is one.
    pub image_of: Option<String>,
    /// Where others most likely reach this machine.
    pub address: Option<Ipv4Addr>,
}

/// Asks which edition it is to be.
pub fn ask_tier(input: &mut impl BufRead, output: &mut impl Write) -> std::io::Result<Tier> {
    writeln!(
        output,
        "\nThere are two editions:\n  \
         home     your household's own pub: files, chat, calendars, notes, and who may use what\n  \
         company  a team's workplace: chat, meetings, a wiki, files, and one login for all"
    )?;
    ask_until(input, output, "Which one: home or company", "home", edition)
}

/// An edition by the word a person has for it.
pub fn edition(s: &str) -> Result<Tier, &'static str> {
    match s {
        "home" => Ok(Tier::Home),
        "company" | "base" => Ok(Tier::Base),
        _ => Err("home or company"),
    }
}

/// Asks what a home has to answer. Whoever answers may never have run a
/// server: each question is one they know the answer to, and what follows
/// from it is worked out.
fn ask_home(
    input: &mut impl BufRead,
    output: &mut impl Write,
    about: &Asking,
    before: Answers,
) -> std::io::Result<Answers> {
    let d = before;
    let mut a = d.clone();
    let mut home = d.home.clone().unwrap_or_default();
    let text = |s: &str| person_text(s).then(|| s.to_string()).ok_or(PERSON_TEXT);
    let owner = home.owner.clone();
    let called = ask_until(
        input,
        output,
        "\nYour name, as the others at home know it",
        owner.as_ref().map_or("", |o| o.called.as_str()),
        text,
    )?;
    let name = match owner.map(|o| o.name).or_else(|| in_small_letters(&called)) {
        Some(name) => name,
        None => ask_until(
            input,
            output,
            "The same in the letters a to z, for the home's own records",
            "",
            |s| household_name(s).then(|| s.to_string()).ok_or(NAME),
        )?,
    };
    home.owner = Some(Owner { name, called });

    writeln!(
        output,
        "\nWhere are your files to be?\n  \
         here  in a folder of this machine\n  \
         nas   on another machine of your home that has the disks, as a NAS. You need an\n        \
         account there, and SSH switched on in its settings."
    )?;
    let on_nas = ask_until(
        input,
        output,
        "here or nas",
        match home.elsewhere {
            None => "here",
            Some(_) => "nas",
        },
        |s| match s {
            "here" => Ok(false),
            "nas" => Ok(true),
            _ => Err("here or nas"),
        },
    )?;
    if on_nas {
        // The rest is asked once the machine was signed in to.
        home.elsewhere.get_or_insert_default();
    } else {
        // What it was called there is nothing here.
        if home.elsewhere.take().is_some() {
            home.folder = Home::default().folder;
        }
        writeln!(
            output,
            "\npub keeps what you give it in one folder, best on a disk with room to grow. It\n\
             sees nothing else of what is here."
        )?;
        home.folder = ask_until(
            input,
            output,
            "Folder for your files",
            &home.folder,
            absolute,
        )?;
    }

    writeln!(
        output,
        "\nWhere do you want to use it?\n  \
         home      on your home's own WiFi. Nothing else is needed.\n  \
         anywhere  on the way as well. It takes a name of your own on the internet, like\n            \
         home.example.com, which costs a few dollars a year."
    )?;
    let reach = ask_until(
        input,
        output,
        "home or anywhere",
        match home.reach {
            Reach::Home => "home",
            Reach::Anywhere => "anywhere",
        },
        |s| match s {
            "home" => Ok(Reach::Home),
            "anywhere" => Ok(Reach::Anywhere),
            _ => Err("home or anywhere"),
        },
    )?;
    let kept = (reach == home.reach).then_some(d.portal_domain.as_str());
    home.reach = reach;
    a.portal_domain = match reach {
        Reach::Home => kept.unwrap_or("home.local").to_string(),
        Reach::Anywhere => ask_until(
            input,
            output,
            "Your name on the internet",
            kept.unwrap_or_default(),
            |s| match valid_domain(s) {
                true => {
                    home_domain(&s.to_ascii_lowercase(), reach).map(|()| s.to_ascii_lowercase())
                }
                false => Err("a name like home.example.com"),
            },
        )?,
    };
    a.home = Some(home);

    writeln!(
        output,
        "\nEvery day it copies who is in the household, their devices, chat, calendars, notes\n\
         and every setting. Best on another disk, so that not both are lost at once.\n\
         Your own files are not copied: they are yours to back up."
    )?;
    a.backup_dir = ask_until(
        input,
        output,
        "Folder for the copies",
        &d.backup_dir,
        absolute,
    )?;
    ask_image(
        input,
        output,
        about,
        &d,
        &mut a,
        "The image of pub that you built (images/pub/README.md says how)",
    )?;
    ask_ports(input, output, about, &d, &mut a)?;
    checked(output, a)
}

/// A name as the household's records take it, from what someone is called;
/// none if that is not written in the letters a to z.
fn in_small_letters(called: &str) -> Option<String> {
    if !called.is_ascii() {
        return None;
    }
    let words = called.split(|c: char| !c.is_ascii_alphanumeric());
    let words: Vec<&str> = words.filter(|w| !w.is_empty()).collect();
    let name = words.join("-").to_ascii_lowercase();
    household_name(&name).then_some(name)
}

/// The image only the person can name, if there is one.
fn ask_image(
    input: &mut impl BufRead,
    output: &mut impl Write,
    about: &Asking,
    before: &Answers,
    a: &mut Answers,
    question: &str,
) -> std::io::Result<()> {
    if let Some(container) = &about.image_of {
        let image = ask_until(
            input,
            output,
            question,
            before.images.get(container).map_or("", String::as_str),
            |s| valid_image(s).then(|| s.to_string()).ok_or(IMAGE),
        )?;
        a.images.insert(container.clone(), image);
    }
    Ok(())
}

fn ask_ports(
    input: &mut impl BufRead,
    output: &mut impl Write,
    about: &Asking,
    before: &Answers,
    a: &mut Answers,
) -> std::io::Result<()> {
    let d = &before.entry;
    a.entry.https_port = ask_port(input, output, "https", d.https_port, about, &[])?;
    let not = [a.entry.https_port];
    a.entry.http_port = ask_port(input, output, "http", d.http_port, about, &not)?;
    Ok(())
}

/// The answers, if they go together. What the file server still has to say is
/// looked at once it did, by whoever asks it.
fn checked(output: &mut impl Write, a: Answers) -> std::io::Result<Answers> {
    let mut so_far = a.clone();
    if let Some(home) = &mut so_far.home {
        home.elsewhere.take_if(|e| e.address.is_unspecified());
    }
    if let Err(e) = so_far.check() {
        writeln!(output, "{e}")?;
        return Err(std::io::Error::new(std::io::ErrorKind::InvalidInput, e));
    }
    Ok(a)
}

/// Asks each question on `output`, reading answers from `input`. An empty
/// line keeps the answer shown in brackets: the default, or on another run
/// what was answered before. A wrong answer is asked again.
pub fn ask(
    input: &mut impl BufRead,
    output: &mut impl Write,
    about: &Asking,
    before: Answers,
) -> std::io::Result<Answers> {
    if before.tier == Tier::Home {
        return ask_home(input, output, about, before);
    }
    let d = before;
    let mut a = d.clone();
    a.portal_domain = ask_until(
        input,
        output,
        "Portal name inside the company",
        &d.portal_domain,
        |s| {
            valid_domain(s)
                .then(|| s.to_ascii_lowercase())
                .ok_or("a DNS name, like zerg.internal")
        },
    )?;
    let text = |s: &str| person_text(s).then(|| s.to_string()).ok_or(PERSON_TEXT);
    a.organisation = Some(ask_until(
        input,
        output,
        "Your organisation's name",
        d.organisation.as_deref().unwrap_or_default(),
        text,
    )?);
    let admin = d.first_admin.clone().unwrap_or(FirstAdmin {
        name: String::new(),
        address: format!("admin@{}", a.portal_domain),
    });
    a.first_admin = Some(FirstAdmin {
        name: ask_until(
            input,
            output,
            "The first administrator's name",
            &admin.name,
            text,
        )?,
        address: ask_until(
            input,
            output,
            "The address they sign in with (everyone's ends in the same domain)",
            &admin.address,
            address,
        )?,
    });
    a.data_dir = ask_until(input, output, "Data directory", &d.data_dir, absolute)?;
    a.backup_dir = ask_until(
        input,
        output,
        "Backup directory (another disk)",
        &d.backup_dir,
        absolute,
    )?;
    a.model_provider = ask_until(
        input,
        output,
        "Model provider: kimi, minimax or none",
        match d.model_provider {
            Provider::Kimi => "kimi",
            Provider::Minimax => "minimax",
            Provider::None => "none",
        },
        |s| match s {
            "kimi" => Ok(Provider::Kimi),
            "minimax" => Ok(Provider::Minimax),
            "none" => Ok(Provider::None),
            _ => Err("kimi, minimax or none"),
        },
    )?;
    a.office = ask_until(
        input,
        output,
        "Online Office co-editing: yes or no",
        if d.office { "yes" } else { "no" },
        yes_no,
    )?;
    // Someone who answers for the first time is offered them.
    let wanted = d.meetings.is_some() || d.first_admin.is_none();
    let meetings = ask_until(
        input,
        output,
        "Calls and meetings: yes or no",
        if wanted { "yes" } else { "no" },
        yes_no,
    )?;
    a.meetings = match meetings {
        false => None,
        true => {
            let known = d.meetings.as_ref().map(|m| m.address).or(about.address);
            Some(Meetings {
                address: ask_until(
                    input,
                    output,
                    "The address of this machine that people's computers reach, for picture and sound",
                    &known.map(|a| a.to_string()).unwrap_or_default(),
                    |s| s.parse().map_err(|_| "an IPv4 address, like 192.168.1.10"),
                )?,
            })
        }
    };
    if about.windows {
        a.windows_landing = ask_until(
            input,
            output,
            "Where Linux runs: auto, wsl2 or hyperv",
            match d.windows_landing {
                Landing::Auto => "auto",
                Landing::Wsl2 => "wsl2",
                Landing::Hyperv => "hyperv",
            },
            |s| match s {
                "auto" => Ok(Landing::Auto),
                "wsl2" => Ok(Landing::Wsl2),
                "hyperv" => Ok(Landing::Hyperv),
                _ => Err("auto, wsl2 or hyperv"),
            },
        )?;
    }
    ask_image(
        input,
        output,
        about,
        &d,
        &mut a,
        "The login's image, with its exact version (like registry.example.com/lair:1.0)",
    )?;
    ask_ports(input, output, about, &d, &mut a)?;
    a.license_file = ask_until(
        input,
        output,
        "Licence file (empty for the open edition)",
        d.license_file.as_deref().unwrap_or_default(),
        |s| Ok::<_, &str>((!s.is_empty()).then(|| s.to_string())),
    )?;
    checked(output, a)
}

/// The entry's port, asked only when another program holds the one wanted.
fn ask_port(
    input: &mut impl BufRead,
    output: &mut impl Write,
    name: &str,
    wanted: u16,
    about: &Asking,
    not: &[u16],
) -> std::io::Result<u16> {
    let free = |p: u16| p != 0 && !about.taken.contains(&p) && !not.contains(&p);
    if free(wanted) {
        return Ok(wanted);
    }
    writeln!(
        output,
        "Another program on this machine uses port {wanted}. To have it for this install, stop that program\n\
         and run setup again. {}",
        if name == "https" {
            "With another port, people type it at the end of every address, as in\n\
             https://wiki.example.com:8443."
        } else {
            "Another port will do: it holds the start page, and leads browsers on\n\
             to https."
        }
    )?;
    // 8443 for 443 and 8080 for 80, as is usual, or the next free one.
    let usual = if name == "https" { 8443 } else { 8080 };
    let offer = (usual..=u16::MAX).find(|p| free(*p)).unwrap_or(usual);
    ask_until(
        input,
        output,
        &format!("Port for {name}"),
        &offer.to_string(),
        |s| match s.parse::<u16>() {
            Ok(p) if free(p) => Ok(p),
            Ok(p) if p != 0 => Err("a port no program uses"),
            _ => Err("a number from 1 to 65535"),
        },
    )
}

/// The same test as `Answers::check`, so a path is refused when asked,
/// not after every other question.
pub fn absolute(s: &str) -> Result<String, &'static str> {
    (normal_absolute(s) && composable(s))
        .then(|| s.to_string())
        .ok_or(PATH)
}

/// Asks a question whose answer is yes unless it is no.
pub fn yes(
    input: &mut impl BufRead,
    output: &mut impl Write,
    question: &str,
) -> std::io::Result<bool> {
    ask_until(input, output, question, "yes", yes_no)
}

/// A path that is written into a shell script, a unit of systemd's and a
/// TOML file, and means itself in each.
pub fn plain(s: &str) -> Result<String, &'static str> {
    let path = absolute(s)?;
    let plain = |c: char| c.is_alphanumeric() || "/._-+@".contains(c);
    match path.chars().all(plain) {
        true => Ok(path),
        false => Err(PATH),
    }
}

fn yes_no(s: &str) -> Result<bool, &'static str> {
    match s {
        "yes" | "y" => Ok(true),
        "no" | "n" => Ok(false),
        _ => Err("yes or no"),
    }
}

pub fn ask_until<T>(
    input: &mut impl BufRead,
    output: &mut impl Write,
    question: &str,
    default: &str,
    parse: impl Fn(&str) -> Result<T, &'static str>,
) -> std::io::Result<T> {
    loop {
        // With no default there is nothing to show, and nothing to keep.
        match default {
            "" => write!(output, "{question}: ")?,
            _ => write!(output, "{question} [{default}]: ")?,
        }
        output.flush()?;
        let mut line = String::new();
        if input.read_line(&mut line)? == 0 {
            return Err(std::io::Error::new(
                std::io::ErrorKind::UnexpectedEof,
                "no more answers",
            ));
        }
        let line = line.trim();
        let given = if line.is_empty() { default } else { line };
        match parse(given) {
            Ok(v) => return Ok(v),
            Err(why) => writeln!(output, "  that must be {why}")?,
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn defaults_round_trip_through_yaml() {
        let a = Answers::default();
        assert_eq!(Answers::from_yaml(&a.to_yaml()).unwrap(), a);
    }

    #[test]
    fn unknown_fields_are_refused() {
        let y = Answers::default().to_yaml() + "admin_password: hunter2\n";
        assert!(Answers::from_yaml(&y).is_err());
    }

    #[test]
    fn nested_directories_are_refused() {
        let mut a = Answers {
            backup_dir: "/srv/zerg/backup".into(),
            ..Answers::default()
        };
        assert!(a.check().is_err());
        a.backup_dir = "/srv/zerg-backup".into();
        assert!(a.check().is_ok());
    }

    #[test]
    fn paths_are_taken_in_one_spelling_only() {
        for p in [
            "/srv/./zerg",
            "/srv//zerg",
            "/srv/zerg/",
            "/srv/../zerg",
            "srv/zerg",
            "/",
        ] {
            assert!(!normal_absolute(p), "{p}");
        }
        assert!(normal_absolute("/srv/zerg"));
        for d in ["/srv/my data", "/srv/a:b", "/srv/$HOME"] {
            let a = Answers {
                data_dir: d.into(),
                ..Answers::default()
            };
            assert!(a.check().is_err(), "{d}");
        }
        let a = Answers {
            backup_dir: "/srv/./zerg/backup".into(),
            ..Answers::default()
        };
        assert!(a.check().is_err());
    }

    #[test]
    fn the_entry_is_on_80_and_443_unless_moved() {
        let a = Answers::default();
        assert!(!a.to_yaml().contains("entry"));
        assert_eq!(a.public_url("wiki"), "https://wiki.zerg.internal");
        let moved = |bind: &str, http: u16| {
            format!(
                "{}entry:\n  bind: {bind}\n  http_port: {http}\n  https_port: 18443\n",
                a.to_yaml()
            )
        };
        let b = Answers::from_yaml(&moved("127.0.0.1", 18080)).unwrap();
        assert!(b.entry.loopback());
        assert_eq!(b.public_url("wiki"), "https://wiki.zerg.internal:18443");
        assert_eq!(Answers::from_yaml(&b.to_yaml()).unwrap(), b);
        assert!(Answers::from_yaml(&moved("localhost", 18080)).is_err());
        assert!(Answers::from_yaml(&moved("127.0.0.1", 18443)).is_err());
    }

    #[test]
    fn bad_domains_are_refused() {
        for d in ["", "a..b", "-a.b", "a_b.c", "a b"] {
            assert!(!valid_domain(d), "{d}");
        }
        assert!(valid_domain("portal.corp.example"));
        let a = Answers {
            portal_domain: "Portal.corp.example".into(),
            ..Answers::default()
        };
        assert!(a.check().unwrap_err().contains("small letters"));
    }

    /// The answers to give, one a line, to every question setup asks on
    /// Linux with ports 80 and 443 free.
    fn lines(portal: &str, data: &str, provider: &str, office: &str) -> String {
        format!("{portal}\nAcme\nWang Fang\n\n{data}\n\n{provider}\n{office}\nno\n\n")
    }

    /// The same, with `ports` before the last question, the licence.
    fn with_ports(ports: &[&str]) -> String {
        format!("\nAcme\nWang Fang\n\n\n\n\n\nno\n{}\n\n", ports.join("\n"))
    }

    fn asked(input: &str, about: &Asking, before: Answers) -> (Answers, String) {
        let mut out = Vec::new();
        let a = ask(&mut input.as_bytes(), &mut out, about, before).unwrap();
        (a, String::from_utf8(out).unwrap())
    }

    #[test]
    fn empty_answers_give_the_defaults_and_who_it_is_for_is_asked() {
        let (a, out) = asked(
            &lines("", "", "", ""),
            &Asking::default(),
            Answers::default(),
        );
        assert_eq!(
            a,
            Answers {
                organisation: Some("Acme".into()),
                first_admin: Some(FirstAdmin {
                    name: "Wang Fang".into(),
                    address: "admin@zerg.internal".into(),
                }),
                ..Answers::default()
            }
        );
        assert!(out.contains("Your organisation's name: "), "{out}");
        // Nothing is asked that the machine or the manifest has settled.
        assert!(!out.contains("Port for"), "{out}");
        assert!(!out.contains("image"), "{out}");
    }

    #[test]
    fn a_name_is_not_left_out() {
        let input = "\n\n\nAcme\n\nWang Fang\n\n\n\n\n\nno\n\n";
        let (a, out) = asked(input, &Asking::default(), Answers::default());
        assert_eq!(a.organisation.as_deref(), Some("Acme"));
        assert_eq!(out.matches("that must be 1 to 100 characters").count(), 3);
    }

    #[test]
    fn the_first_administrators_address_follows_the_portal_and_is_checked() {
        let input =
            "Portal.Acme.com\nAcme\nWang Fang\nwang fang\nWang.Fang@Acme.com\n\n\n\n\nno\n\n";
        let (a, out) = asked(input, &Asking::default(), Answers::default());
        assert!(out.contains("[admin@portal.acme.com]"), "{out}");
        assert!(
            out.contains("that must be like wang.fang@acme.com"),
            "{out}"
        );
        let admin = a.first_admin.unwrap();
        assert_eq!(admin.address, "wang.fang@acme.com");
    }

    #[test]
    fn addresses_are_what_the_login_takes() {
        assert_eq!(
            address(" Wang.Fang@Acme.com "),
            Ok("wang.fang@acme.com".into())
        );
        for bad in [
            "",
            "wang",
            "@acme.com",
            "wang@acme",
            "wang@",
            ".wang@acme.com",
            "wang.@acme.com",
            "wa..ng@acme.com",
            "wang+x@acme.com",
            "wang@-acme.com",
            "王芳@acme.com",
        ] {
            assert_eq!(address(bad), Err(ADDRESS), "{bad}");
        }
        // The file is held to the one spelling, as the login keeps it.
        let a = |address: &str| Answers {
            first_admin: Some(FirstAdmin {
                name: "Wang Fang".into(),
                address: address.into(),
            }),
            ..Answers::default()
        };
        assert!(a("wang@acme.com").check().is_ok());
        assert!(a("Wang@Acme.com").check().is_err());
    }

    #[test]
    fn a_taken_port_is_asked_for_and_nothing_else_is_edited() {
        let about = Asking {
            taken: vec![80, 443, 8443],
            ..Asking::default()
        };
        // 443 is refused, being taken; then the port offered is kept.
        let (a, out) = asked(&with_ports(&["443", "", ""]), &about, Answers::default());
        assert_eq!((a.entry.https_port, a.entry.http_port), (8444, 8080));
        assert_eq!(a.entry.bind, "0.0.0.0");
        assert!(
            out.contains("Another program on this machine uses port 443."),
            "{out}"
        );
        assert!(out.contains("that must be a port no program uses"), "{out}");
        assert!(out.contains("Port for https [8444]: "), "{out}");
        assert!(a.public_url("wiki").ends_with(":8444"));
    }

    #[test]
    fn a_port_that_was_moved_before_moves_to_the_usual_one() {
        let about = Asking {
            taken: vec![18080, 18443],
            ..Asking::default()
        };
        let mut before = Answers::default();
        before.entry.http_port = 18080;
        before.entry.https_port = 18443;
        let (a, _) = asked(&with_ports(&["", ""]), &about, before);
        assert_eq!((a.entry.https_port, a.entry.http_port), (8443, 8080));
    }

    #[test]
    fn the_two_ports_are_never_the_same() {
        let about = Asking {
            taken: vec![80, 443],
            ..Asking::default()
        };
        let input = with_ports(&["8080", "8080", ""]);
        let (a, _) = asked(&input, &about, Answers::default());
        assert_eq!((a.entry.https_port, a.entry.http_port), (8080, 8081));
    }

    #[test]
    fn an_image_only_the_person_has_is_asked_for() {
        let about = Asking {
            image_of: Some("lair".into()),
            ..Asking::default()
        };
        let input =
            "\nAcme\nWang Fang\n\n\n\n\n\nno\nlair:latest\nregistry.acme.com:5000/lair:1.0\n\n";
        let (a, out) = asked(input, &about, Answers::default());
        assert_eq!(a.images["lair"], "registry.acme.com:5000/lair:1.0");
        assert!(
            out.contains("that must be an image with its exact version"),
            "{out}"
        );
    }

    #[test]
    fn images_are_named_with_their_exact_version() {
        let digest = format!("lair@sha256:{}", "a".repeat(64));
        for ok in ["lair:1.0", "localhost:5000/lair:1.0", digest.as_str()] {
            assert!(valid_image(ok), "{ok}");
        }
        for bad in [
            "",
            "lair",
            "lair:latest",
            "localhost:5000/lair",
            "lair:1.0 --privileged",
            "--privileged:1",
            "lair@sha256:abc",
            "lair:$X",
        ] {
            assert!(!valid_image(bad), "{bad}");
        }
        let mut a = Answers::default();
        a.images.insert("lair".into(), "lair".into());
        assert!(a.check().unwrap_err().contains("images: lair"));
    }

    #[test]
    fn another_run_offers_what_was_answered_before() {
        let (first, _) = asked(
            &lines("portal.acme.com", "/data/zerg", "kimi", "yes"),
            &Asking::default(),
            Answers::default(),
        );
        let (again, out) = asked(&"\n".repeat(10), &Asking::default(), first.clone());
        assert_eq!(again, first);
        for kept in [
            "[portal.acme.com]",
            "[Acme]",
            "[Wang Fang]",
            "[/data/zerg]",
            "[kimi]",
            "[yes]",
        ] {
            assert!(out.contains(kept), "{kept} not in {out}");
        }
    }

    #[test]
    fn meetings_are_offered_to_who_answers_first_and_ask_where_people_reach_them() {
        let about = Asking {
            address: Some(Ipv4Addr::new(192, 168, 1, 10)),
            ..Asking::default()
        };
        let to_office = "\nAcme\nWang Fang\n\n\n\n\n\n";
        // Twice what was offered: yes, and this machine's own address.
        let (a, out) = asked(&format!("{to_office}\n\n\n"), &about, Answers::default());
        let at = |s: &str| Meetings {
            address: s.parse().unwrap(),
        };
        assert_eq!(a.meetings, Some(at("192.168.1.10")), "{out}");
        assert!(a.check().is_ok());

        // Not known, and not taken when it is no address.
        let input = format!("{to_office}\n\nserver.acme.com\n10.0.0.7\n\n");
        let (a, out) = asked(&input, &Asking::default(), Answers::default());
        assert_eq!(a.meetings, Some(at("10.0.0.7")), "{out}");
        // Another run keeps it, whatever the machine has by now.
        let (again, _) = asked(&"\n".repeat(11), &about, a.clone());
        assert_eq!(again.meetings, a.meetings);

        // Who has an install without them is not given them by an empty line.
        let (first, _) = asked(&lines("", "", "", ""), &about, Answers::default());
        let (again, _) = asked(&"\n".repeat(10), &about, first);
        assert_eq!(again.meetings, None);
    }

    #[test]
    fn what_a_company_answers_is_checked_and_no_homes() {
        let with = |yaml: &str| {
            let plain = Answers::default().to_yaml();
            Answers::from_yaml(&format!("{plain}{yaml}"))
        };
        for ok in [
            "meetings: { address: 192.168.1.10 }",
            "models_at: [10.0.0.7, fd00::7]",
            "files_gib: 500",
        ] {
            assert!(with(ok).is_ok(), "{ok}");
        }
        for bad in [
            "meetings: { address: 0.0.0.0 }",
            "meetings: { address: 224.0.0.1 }",
            "meetings: { address: 255.255.255.255 }",
            // Others would be told to look for it on their own computer.
            "meetings: { address: 127.0.0.1 }",
            "meetings: { address: meet.acme.com }",
            "models_at: [0.0.0.0]",
            // A machine, and not a network.
            "models_at: [10.0.0.0/8]",
            "files_gib: 0",
            "files_gib: 1048577",
        ] {
            assert!(with(bad).is_err(), "{bad}");
        }
        // A trial that only this machine reaches is another matter.
        let mut a = with("meetings: { address: 127.0.0.1 }\nentry: { bind: 127.0.0.1, http_port: 18080, https_port: 18443 }");
        assert!(a.is_ok(), "{a:?}");
        a = with("files_gib: 1");
        assert!(a.is_ok());

        let mut home = Answers::of(Tier::Home);
        assert!(home.check().is_ok());
        home.files_gib = Some(100);
        assert!(home.check().unwrap_err().contains("tier base alone"));
    }

    #[test]
    fn projects_are_what_compose_takes() {
        for ok in ["zerg", "zerg-trial", "2nd_zerg"] {
            assert!(valid_project(ok), "{ok}");
        }
        for bad in ["", "-zerg", "Zerg", "zerg trial", "zerg.trial"] {
            assert!(!valid_project(bad), "{bad}");
        }
        // The default is not written out; another is.
        let a = Answers::default();
        assert!(!a.to_yaml().contains("project"));
        let b = Answers {
            project: "zerg-trial".into(),
            ..a
        };
        assert_eq!(Answers::from_yaml(&b.to_yaml()).unwrap(), b);
    }

    #[test]
    fn office_is_off_unless_asked_for() {
        assert!(!Answers::default().office);
        let (a, out) = asked(
            &lines("", "", "", "yes"),
            &Asking::default(),
            Answers::default(),
        );
        assert!(a.office);
        assert!(out.contains("Online Office co-editing: yes or no [no]"));
    }

    #[test]
    fn search_is_off_unless_the_file_turns_it_on() {
        let a = Answers::default();
        assert!(!a.search);
        assert!(!a.to_yaml().contains("search"));
        let on = Answers::from_yaml(&(a.to_yaml() + "search: true\n")).unwrap();
        assert!(on.search);
        assert_eq!(Answers::from_yaml(&on.to_yaml()).unwrap(), on);
    }

    #[test]
    fn a_path_compose_cannot_take_is_asked_again() {
        let (a, out) = asked(
            &lines("", "/srv/my data\n/srv/a:b\n/srv/zerg", "", ""),
            &Asking::default(),
            Answers::default(),
        );
        assert_eq!(a.data_dir, "/srv/zerg");
        assert_eq!(out.matches("without `:`, `$` or spaces").count(), 2);
    }

    #[test]
    fn a_wrong_answer_is_asked_again() {
        let (a, out) = asked(
            &lines("", "", "openai\nkimi", "no"),
            &Asking::default(),
            Answers::default(),
        );
        assert_eq!(a.model_provider, Provider::Kimi);
        assert!(!a.office);
        assert!(out.contains("that must be kimi, minimax or none"));
    }

    fn at_home() -> Answers {
        Answers::of(Tier::Home)
    }

    #[test]
    fn a_home_takes_a_name_and_yes_to_the_rest() {
        let (a, out) = asked("Ana Maria\n\n\n\n\n", &Asking::default(), at_home());
        let home = a.home.clone().unwrap();
        assert_eq!(
            home.owner,
            Some(Owner {
                name: "ana-maria".into(),
                called: "Ana Maria".into()
            })
        );
        assert_eq!(home.reach, Reach::Home);
        assert_eq!(home.folder, "/srv/pub");
        assert_eq!(a.public_url("pub"), "https://pub-home.local");
        // In the words of someone who never ran a server.
        for word in [
            "DNS",
            "domain",
            "port",
            "TCP",
            "certificate",
            "container",
            "IP ",
        ] {
            assert!(!out.contains(word), "{word}: {out}");
        }
        // Asked again, it keeps what was answered.
        let again = asked("\n\n\n\n\n", &Asking::default(), a.clone()).0;
        assert_eq!(again, a);
        // Their name in the records stays, whatever they are called now.
        let called = asked("Mia\n\n\n\n\n", &Asking::default(), a).0;
        assert_eq!(called.home.unwrap().owner.unwrap().name, "ana-maria");
    }

    #[test]
    fn a_name_in_other_letters_is_asked_for_in_these() {
        let (a, out) = asked("娜娜\nNana\nnana\n\n\n\n\n", &Asking::default(), at_home());
        assert_eq!(a.home.unwrap().owner.unwrap().name, "nana");
        assert!(out.contains("that must be 1 to 64 small letters"), "{out}");
    }

    #[test]
    fn a_home_reached_from_anywhere_needs_a_name_of_its_own() {
        let lines = "Ana\n\n\nanywhere\nhome.local\nhome\nHome.example.com\n\n";
        let (a, out) = asked(lines, &Asking::default(), at_home());
        assert_eq!(a.public_url("setup"), "https://setup.home.example.com");
        assert_eq!(out.matches("that must be a").count(), 2, "{out}");
        assert!(!a.own_certificates() && !a.local_names());
        // Back at home, it has the name that needs nothing.
        let back = asked("\n\n\nhome\n\n", &Asking::default(), a).0;
        assert_eq!(back.portal_domain, "home.local");
        assert!(back.own_certificates() && back.local_names());
    }

    #[test]
    fn a_homes_files_may_be_on_another_machine() {
        // Its folder is not asked here: that machine is looked at first.
        let (a, out) = asked("Ana\nnas\n\n\n", &Asking::default(), at_home());
        assert!(!out.contains("Folder for your files"), "{out}");
        assert!(!a.files_here() && !a.files_seen());
        assert!(a.check().unwrap_err().contains("is no address"));
        let mut far = a;
        let home = far.home.as_mut().unwrap();
        home.folder = "/volume1/pub".into();
        let elsewhere = home.elsewhere.as_mut().unwrap();
        elsewhere.address = "192.168.1.10".parse().unwrap();
        // What is there by the name of a directory here is not that.
        far.home.as_mut().unwrap().folder = "/srv/zerg/pub".into();
        assert_eq!(far.check(), Ok(()));
        let share = |here: &str, there: &str| {
            let mut a = far.clone();
            let elsewhere = a.home.as_mut().unwrap().elsewhere.as_mut();
            elsewhere.unwrap().share = Some(Share {
                here: here.into(),
                there: there.into(),
            });
            a
        };
        let seen = share("/mnt/nas", "/volume1");
        assert_eq!(seen.check(), Ok(()));
        assert!(seen.files_seen() && !seen.files_here());
        assert_eq!(Answers::from_yaml(&seen.to_yaml()), Ok(seen.clone()));
        assert!(share("/srv/zerg/nas", "/volume1").check().is_err());
        assert!(share("/mnt/nas", "/volume1\"\nx = \"").check().is_err());
        // Asked again, it still is; and brought back here, it begins with a
        // folder of this machine's.
        let (again, _) = asked("\n\n\n\n", &Asking::default(), seen.clone());
        assert_eq!(again.home, seen.home);
        let (back, _) = asked("\nhere\n\n\n\n", &Asking::default(), seen);
        assert!(back.files_here());
        assert_eq!(back.home.unwrap().folder, "/srv/pub");
    }

    #[test]
    fn what_a_home_answers_goes_together() {
        type Change = fn(&mut Answers);
        let wrong: [(&str, Change); 9] = [
            ("needs `home`", |a| a.home = None),
            ("for tier home alone", |a| a.tier = Tier::Base),
            ("must be apart", |a| {
                a.home.as_mut().unwrap().folder = "/srv/zerg/files".into()
            }),
            ("must be apart", |a| {
                a.backup_dir = "/srv/pub/backup".into();
            }),
            ("must be an absolute", |a| {
                a.home.as_mut().unwrap().folder = "/srv/my files".into()
            }),
            ("uid:gid", |a| {
                a.home.as_mut().unwrap().files_user = "ana".into()
            }),
            ("one word before .local", |a| {
                a.portal_domain = "our.home.local".into()
            }),
            ("a domain of your own", |a| {
                a.home.as_mut().unwrap().reach = Reach::Anywhere
            }),
            ("owner's name", |a| {
                a.home.as_mut().unwrap().owner = Some(Owner {
                    name: "Ana".into(),
                    called: "Ana".into(),
                })
            }),
        ];
        at_home().check().unwrap();
        for (why, change) in wrong {
            let mut a = at_home();
            change(&mut a);
            let e = a.check().unwrap_err();
            assert!(e.contains(why), "{why}: {e}");
        }
        assert_eq!(Answers::from_yaml(&at_home().to_yaml()).unwrap(), at_home());
        // A company's have no word of it.
        assert!(!Answers::default().to_yaml().contains("home"));
    }

    #[test]
    fn a_home_only_this_machine_reaches_answers_for_no_names() {
        let mut a = at_home();
        assert!(a.local_names());
        a.entry.bind = "127.0.0.1".into();
        assert!(!a.local_names());
    }
}
