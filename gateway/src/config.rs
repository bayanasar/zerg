// SPDX-License-Identifier: BSD-3-Clause

//! `gateway.yaml`: the suppliers, the aliases, the quotas and what the audit
//! keeps. An administrator edits it while the gateway runs.
//!
//! The file, and the key files it names, are read again every second. A
//! change takes effect when two reads in a row agree, so a file still being
//! written is not taken, and only whole: a file with a mistake in it changes
//! nothing, and the mistake is logged and shown to administrators.

use std::collections::BTreeMap;
use std::fmt;
use std::fs;
use std::os::unix::fs::PermissionsExt;
use std::path::{Path, PathBuf};
use std::sync::{Arc, RwLock};
use std::time::Duration;

use aws_lc_rs::digest;
use jiff::civil::Date;
use jiff::tz::TimeZone;
use jiff::Timestamp;
use serde::de::{self, Deserializer, Visitor};
use serde::Deserialize;
use url::Url;

use crate::log;
use crate::secret::Secret;

const EVERY: Duration = Duration::from_secs(1);

/// A key shorter than this is not one, and taking it out of what suppliers
/// answer would take out ordinary words.
const SHORTEST_KEY: usize = 8;

/// The file as it is written.
#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct File {
    suppliers: BTreeMap<String, SupplierEntry>,
    aliases: BTreeMap<String, AliasEntry>,
    quotas: QuotasEntry,
    #[serde(default)]
    keys: KeysEntry,
    #[serde(default)]
    audit: Audit,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct SupplierEntry {
    key_file: Option<PathBuf>,
    openai: Option<String>,
    anthropic: Option<String>,
    #[serde(default)]
    plain_http: bool,
    quiet_seconds: Option<u64>,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct AliasEntry {
    supplier: String,
    model: String,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct QuotasEntry {
    time_zone: Option<String>,
    default: Limit,
    #[serde(default)]
    departments: BTreeMap<String, Department>,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields, default)]
struct KeysEntry {
    days: u32,
}

impl Default for KeysEntry {
    fn default() -> Self {
        KeysEntry { days: 90 }
    }
}

/// What the audit keeps, and for how long.
#[derive(Clone, Debug, Deserialize)]
#[serde(deny_unknown_fields, default)]
pub struct Audit {
    pub keep_days: u32,
    pub keep_content: bool,
    pub keep_content_days: u32,
}

impl Default for Audit {
    fn default() -> Self {
        Audit {
            keep_days: 365,
            keep_content: false,
            keep_content_days: 30,
        }
    }
}

/// Tokens a month, or no limit, which has to be said in so many words.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Limit {
    Tokens(i64),
    Unlimited,
}

impl<'de> Deserialize<'de> for Limit {
    fn deserialize<D: Deserializer<'de>>(d: D) -> Result<Limit, D::Error> {
        struct Reader;
        impl Visitor<'_> for Reader {
            type Value = Limit;
            fn expecting(&self, f: &mut fmt::Formatter) -> fmt::Result {
                f.write_str("a number of tokens a month, or the word unlimited")
            }
            fn visit_u64<E: de::Error>(self, n: u64) -> Result<Limit, E> {
                i64::try_from(n)
                    .map(Limit::Tokens)
                    .map_err(|_| E::invalid_value(de::Unexpected::Unsigned(n), &self))
            }
            fn visit_str<E: de::Error>(self, s: &str) -> Result<Limit, E> {
                match s {
                    "unlimited" => Ok(Limit::Unlimited),
                    _ => Err(E::invalid_value(de::Unexpected::Str(s), &self)),
                }
            }
        }
        d.deserialize_any(Reader)
    }
}

#[derive(Clone, Debug, Deserialize)]
#[serde(deny_unknown_fields)]
struct Department {
    /// What people call it, when the login knows it by an id.
    name: Option<String>,
    tokens: Limit,
}

/// The file, checked, with the keys it names.
#[derive(Debug)]
pub struct Config {
    pub aliases: BTreeMap<String, Alias>,
    pub quotas: Quotas,
    pub key_days: u32,
    pub audit: Audit,
}

#[derive(Debug)]
pub struct Alias {
    pub supplier: Arc<Supplier>,
    pub model: String,
}

#[derive(Debug)]
pub struct Supplier {
    pub name: String,
    pub key: Option<Secret>,
    /// Where each protocol starts, without a slash at the end.
    pub openai: Option<String>,
    pub anthropic: Option<String>,
    /// How long it may send nothing before a call is given up.
    pub quiet: Duration,
}

#[derive(Debug)]
pub struct Quotas {
    /// Where the month begins at midnight.
    pub zone: TimeZone,
    default: Limit,
    departments: BTreeMap<String, Department>,
}

impl Quotas {
    /// What the department without a name is shown as.
    pub const NONE: &str = "no department";

    /// The department a person's calls count for: the first of the
    /// person's with a quota of its own here, else the first. A person in
    /// none counts for the department without a name.
    pub fn department<'a>(&self, of: &'a [String]) -> &'a str {
        of.iter()
            .find(|d| self.departments.contains_key(*d))
            .or(of.first())
            .map_or("", String::as_str)
    }

    pub fn limit(&self, department: &str) -> Limit {
        self.departments
            .get(department)
            .map_or(self.default, |d| d.tokens)
    }

    pub fn name<'a>(&'a self, department: &'a str) -> &'a str {
        match self.departments.get(department) {
            Some(Department { name: Some(n), .. }) => n,
            _ if department.is_empty() => Quotas::NONE,
            _ => department,
        }
    }

    /// The first day of the month `at` is in.
    pub fn month(&self, at: Timestamp) -> Date {
        at.to_zoned_datetime(self.zone.clone())
            .date()
            .first_of_month()
    }

    pub fn named(&self) -> impl Iterator<Item = &str> {
        self.departments.keys().map(String::as_str)
    }
}

impl Config {
    /// One line for the log: which alias is which model.
    fn summary(&self) -> String {
        let aliases: Vec<String> = self
            .aliases
            .iter()
            .map(|(name, a)| format!("{name} is {} {}", a.supplier.name, a.model))
            .collect();
        format!("configuration read: {}", aliases.join(", "))
    }
}

/// One reading of the file and the key files it names.
struct Reading {
    config: Result<Config, String>,
    warnings: Vec<String>,
    /// Changes when anything read does.
    print: Vec<u8>,
}

fn read(path: &Path) -> Reading {
    let mut print = digest::Context::new(&digest::SHA256);
    let mut warnings = Vec::new();
    let config = fs::read_to_string(path)
        .map_err(|e| format!("it cannot be read: {e}"))
        .and_then(|text| {
            print.update(text.as_bytes());
            let dir = path.parent().unwrap_or(Path::new(""));
            build(parse(&text)?, dir, &mut print, &mut warnings)
        });
    if let Err(e) = &config {
        print.update(e.as_bytes());
    }
    Reading {
        config,
        warnings,
        print: print.finish().as_ref().to_vec(),
    }
}

fn parse(text: &str) -> Result<File, String> {
    // The map types below take the last of two entries with one name; this
    // refuses them.
    serde_norway::from_str::<serde_norway::Value>(text)
        .and_then(|_| serde_norway::from_str(text))
        .map_err(|e| quiet(&e.to_string()))
}

/// An error of the YAML reader without long words from the file: a key
/// pasted into it by mistake would be one, and this goes to the log.
fn quiet(message: &str) -> String {
    let in_word = |c: char| c.is_alphanumeric() || "-_.+/=".contains(c);
    let mut out = String::new();
    let mut rest = message;
    while let Some(start) = rest.find(in_word) {
        let (before, from) = rest.split_at(start);
        let (word, after) = from.split_at(from.find(|c| !in_word(c)).unwrap_or(from.len()));
        out.push_str(before);
        out.push_str(if word.len() > 24 { "..." } else { word });
        rest = after;
    }
    out + rest
}

fn build(
    file: File,
    dir: &Path,
    print: &mut digest::Context,
    warnings: &mut Vec<String>,
) -> Result<Config, String> {
    let mut suppliers = BTreeMap::new();
    for (name, entry) in file.suppliers {
        named("supplier", &name)?;
        let supplier =
            supplier(&name, entry, dir, warnings).map_err(|e| format!("suppliers.{name}{e}"))?;
        if let Some(key) = &supplier.key {
            print.update(key.expose().as_bytes());
        }
        suppliers.insert(name, Arc::new(supplier));
    }
    let mut aliases = BTreeMap::new();
    for (name, entry) in file.aliases {
        named("alias", &name)?;
        let supplier = suppliers.get(&entry.supplier).ok_or(format!(
            "aliases.{name}.supplier: there is no such supplier under suppliers"
        ))?;
        if entry.model.is_empty() {
            return Err(format!("aliases.{name}.model: it is empty"));
        }
        let alias = Alias {
            supplier: supplier.clone(),
            model: entry.model,
        };
        aliases.insert(name, alias);
    }
    if aliases.is_empty() {
        return Err("aliases: there is none, so no program could call anything".into());
    }
    let zone = file.quotas.time_zone.as_deref().unwrap_or("UTC");
    let quotas = Quotas {
        zone: TimeZone::get(zone).map_err(|_| {
            "quotas.time_zone: no such time zone; write one like Asia/Shanghai or UTC"
        })?,
        default: file.quotas.default,
        departments: file.quotas.departments,
    };
    for (what, days) in [
        ("keys.days", file.keys.days),
        ("audit.keep_days", file.audit.keep_days),
        ("audit.keep_content_days", file.audit.keep_content_days),
    ] {
        if !(1..=36_500).contains(&days) {
            return Err(format!("{what}: write a number of days from 1 to 36500"));
        }
    }
    Ok(Config {
        aliases,
        quotas,
        key_days: file.keys.days,
        audit: file.audit,
    })
}

/// Names go into addresses, logs and pages, so they are plain.
fn named(what: &str, name: &str) -> Result<(), String> {
    let plain = |c: char| c.is_ascii_alphanumeric() || "-_.:/".contains(c);
    if (1..=64).contains(&name.len()) && name.chars().all(plain) {
        return Ok(());
    }
    Err(format!(
        "the name of a {what} is made of letters, digits and - _ . : /, 64 at most"
    ))
}

fn supplier(
    name: &str,
    entry: SupplierEntry,
    dir: &Path,
    warnings: &mut Vec<String>,
) -> Result<Supplier, String> {
    let key = match &entry.key_file {
        Some(file) => {
            let file = dir.join(file);
            let key = Secret::read(&file).map_err(|e| format!(".key_file: {e}"))?;
            let fits = |c: char| c.is_ascii_graphic();
            if key.expose().len() < SHORTEST_KEY || !key.expose().chars().all(fits) {
                return Err(format!(
                    ".key_file: the file it names holds something else than a key: a key is \
                     one word of at least {SHORTEST_KEY} letters, digits and signs"
                ));
            }
            let mode = fs::metadata(&file).map_or(0, |m| m.permissions().mode());
            if mode & 0o044 != 0 {
                warnings.push(format!(
                    "suppliers.{name}.key_file: others on this machine can read that file; \
                     make it readable by its owner only (chmod 400)"
                ));
            }
            Some(key)
        }
        None => None,
    };
    let start = |field: &str, url: &Option<String>| match url {
        Some(url) => address(url, key.is_some() && !entry.plain_http)
            .map(Some)
            .map_err(|e| format!(".{field}: {e}")),
        None => Ok(None),
    };
    // A call may run for two hours; its supplier may not be silent for most
    // of them.
    let quiet = entry.quiet_seconds.unwrap_or(900);
    if !(1..=3600).contains(&quiet) {
        return Err(".quiet_seconds: write a number of seconds from 1 to 3600".into());
    }
    let supplier = Supplier {
        name: name.to_string(),
        openai: start("openai", &entry.openai)?,
        anthropic: start("anthropic", &entry.anthropic)?,
        key,
        quiet: Duration::from_secs(quiet),
    };
    if supplier.openai.is_none() && supplier.anthropic.is_none() {
        return Err(": it has neither an openai nor an anthropic address".into());
    }
    Ok(supplier)
}

fn address(text: &str, encrypted: bool) -> Result<String, String> {
    let url = Url::parse(text).map_err(|e| format!("not an address: {e}"))?;
    if !matches!(url.scheme(), "https" | "http") || url.host_str().is_none() {
        return Err("write an address that starts with https://".into());
    }
    if !url.username().is_empty() || url.password().is_some() {
        return Err("an address holds no password; put the key in key_file".into());
    }
    if url.query().is_some() || url.fragment().is_some() {
        return Err("write the address without ? or #; the path of each call is added".into());
    }
    if encrypted && url.scheme() == "http" {
        return Err(
            "over http:// the key could be read on the way; use https://, or write \
             plain_http: true if this address is inside your own network"
                .into(),
        );
    }
    Ok(url.as_str().trim_end_matches('/').to_string())
}

/// What `check` says of a file: what would be used, or what is wrong.
pub fn check(path: &Path) -> Result<String, String> {
    let reading = read(path);
    let config = reading.config?;
    let mut out = String::new();
    for (name, alias) in &config.aliases {
        let s = &alias.supplier;
        out += &format!("alias {name}: {} {}\n", s.name, alias.model);
        let key = if s.key.is_some() { "a key" } else { "no key" };
        for (protocol, at) in [("openai", &s.openai), ("anthropic", &s.anthropic)] {
            match at {
                Some(at) => out += &format!("  {protocol}: {at}, with {key}\n"),
                None => out += &format!("  {protocol}: not offered\n"),
            }
        }
    }
    let tokens = |limit| match limit {
        Limit::Tokens(n) => format!("{n} tokens a month"),
        Limit::Unlimited => "unlimited".to_string(),
    };
    for department in config.quotas.named() {
        let (name, limit) = (
            config.quotas.name(department),
            config.quotas.limit(department),
        );
        out += &format!("department {name}: {}\n", tokens(limit));
    }
    out += &format!("any other department: {}\n", tokens(config.quotas.default));
    for warning in reading.warnings {
        out += &format!("warning: {warning}\n");
    }
    Ok(out)
}

/// The configuration in use, and how its file stands.
pub struct Live {
    path: PathBuf,
    state: RwLock<State>,
}

#[derive(Clone)]
pub struct State {
    /// None until a file without mistakes was read.
    pub config: Option<Arc<Config>>,
    pub read_at: Timestamp,
    /// What is wrong with the file as it is now. The configuration in use
    /// is then the last one that was right.
    pub problem: Option<String>,
    print: Vec<u8>,
}

impl Live {
    pub fn open(path: PathBuf) -> Live {
        let live = Live {
            state: RwLock::new(State {
                config: None,
                read_at: Timestamp::now(),
                problem: None,
                print: Vec::new(),
            }),
            path,
        };
        live.take(read(&live.path));
        live
    }

    pub fn state(&self) -> State {
        self.state.read().expect("no reader panics").clone()
    }

    pub fn config(&self) -> Option<Arc<Config>> {
        self.state().config
    }

    /// Reads the file again and again, for as long as the gateway runs.
    pub async fn watch(self: Arc<Self>) {
        let mut before = self.state().print;
        loop {
            tokio::time::sleep(EVERY).await;
            let path = self.path.clone();
            let Ok(now) = tokio::task::spawn_blocking(move || read(&path)).await else {
                continue;
            };
            let settled = now.print == before;
            before.clone_from(&now.print);
            if settled && now.print != self.state().print {
                self.take(now);
            }
        }
    }

    fn take(&self, reading: Reading) {
        let mut state = self.state.write().expect("no writer panics");
        state.print = reading.print;
        match reading.config {
            Ok(config) => {
                log::info(config.summary());
                for warning in reading.warnings {
                    log::warn(warning);
                }
                state.config = Some(Arc::new(config));
                state.read_at = Timestamp::now();
                state.problem = None;
            }
            Err(e) => {
                let then = match state.config {
                    Some(_) => "the configuration read before stays in use",
                    None => "no call can be served until it is right",
                };
                log::error(format!("{}: {e}; {then}", self.path.display()));
                state.problem = Some(e);
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    const GOOD: &str = "
suppliers:
  one: { key_file: one.key, openai: https://one.example/v1/, anthropic: https://one.example/anthropic }
  house: { openai: http://models.internal:8000/v1 }
aliases:
  default: { supplier: one, model: big }
  cheap: { supplier: house, model: small }
quotas:
  time_zone: Asia/Shanghai
  default: 1000
  departments:
    dep_1: { name: Research, tokens: 5000 }
    dep_2: { tokens: unlimited }
";
    const KEY: &str = "sk-one-0123456789abcdef0123456789";

    /// A directory of the test's own, with a key file in it.
    fn dir(name: &str) -> PathBuf {
        let dir =
            std::env::temp_dir().join(format!("zerg-gateway-config-{name}-{}", std::process::id()));
        fs::create_dir_all(&dir).unwrap();
        write(&dir.join("one.key"), KEY);
        dir
    }

    fn write(path: &Path, text: &str) {
        fs::write(path, text).unwrap();
        fs::set_permissions(path, fs::Permissions::from_mode(0o400)).unwrap();
    }

    fn load(name: &str, yaml: &str) -> Result<Config, String> {
        let dir = dir(name);
        let mut print = digest::Context::new(&digest::SHA256);
        let result = parse(yaml).and_then(|f| build(f, &dir, &mut print, &mut Vec::new()));
        fs::remove_dir_all(&dir).unwrap();
        result
    }

    #[test]
    fn a_file_without_mistakes() {
        let c = load("good", GOOD).unwrap();
        let default = &c.aliases["default"];
        assert_eq!(default.model, "big");
        assert_eq!(default.supplier.key.as_ref().unwrap().expose(), KEY);
        assert_eq!(
            default.supplier.openai.as_deref(),
            Some("https://one.example/v1")
        );
        assert!(c.aliases["cheap"].supplier.key.is_none());
        assert_eq!(c.key_days, 90);
        assert!(!c.audit.keep_content, "content is kept only when asked for");
        assert!(!format!("{c:?}").contains(KEY));
    }

    #[test]
    fn the_example_is_right() {
        let dir = dir("example");
        fs::create_dir_all(dir.join("keys")).unwrap();
        for supplier in ["kimi", "minimax"] {
            write(&dir.join("keys").join(supplier), KEY);
        }
        let path = dir.join("gateway.yaml");
        write(&path, include_str!("../gateway.example.yaml"));
        let says = check(&path).unwrap();
        for name in ["default", "code", "cheap"] {
            assert!(says.contains(&format!("alias {name}: ")), "{says}");
        }
        assert!(!says.contains("not offered") && !says.contains("warning"));
        fs::remove_dir_all(&dir).unwrap();
    }

    #[test]
    fn the_example_has_every_field() {
        let example = include_str!("../gateway.example.yaml");
        for unknown in [
            "x: 1",
            "suppliers: { a: { x: 1 } }",
            "aliases: { a: { x: 1 } }",
            "quotas: { x: 1 }",
            "quotas: { departments: { a: { x: 1 } } }",
            "keys: { x: 1 }",
            "audit: { x: 1 }",
        ] {
            // unknown field `x`, expected one of `key_file`, `openai`, ...
            let e = parse(unknown).err().expect("x is no field");
            let fields: Vec<&str> = e.split('`').skip(3).step_by(2).collect();
            assert!(!fields.is_empty(), "{e}");
            for field in fields {
                assert!(example.contains(&format!("{field}:")), "{field}");
            }
        }
    }

    #[test]
    fn mistakes_are_named_by_where_they_are() {
        let change = |from: &str, to: &str| {
            assert!(GOOD.contains(from), "{from}");
            GOOD.replacen(from, to, 1)
        };
        for (yaml, says) in [
            (change("one.key", "two.key"), "suppliers.one.key_file"),
            (change("https://one", "http://one"), "suppliers.one.openai"),
            (
                change("https://one", "https://me:pw@one"),
                "suppliers.one.openai",
            ),
            (change("supplier: one", "supplier: two"), "aliases.default"),
            (change("model: big", "model: ''"), "aliases.default.model"),
            (change("model: big", "modle: big"), "unknown field `modle`"),
            (change("Asia/Shanghai", "Shanghai"), "quotas.time_zone"),
            (
                change("default: 1000", "default: lots"),
                "a number of tokens",
            ),
            (change("default: 1000", "default: -1"), "a number of tokens"),
            (
                change("  default: 1000\n", ""),
                "quotas: missing field `default`",
            ),
            (change("cheap:", "default:"), "duplicate entry"),
            (
                change("{ openai: http://models.internal:8000/v1 }", "{}"),
                "suppliers.house",
            ),
            (format!("{GOOD}keys: {{ days: 0 }}\n"), "keys.days"),
            (
                change("key_file:", "quiet_seconds: 0, key_file:"),
                "suppliers.one.quiet_seconds",
            ),
            (
                "suppliers: {}\naliases: {}\nquotas: { default: unlimited }".into(),
                "aliases",
            ),
        ] {
            let e = load("mistakes", &yaml).unwrap_err();
            assert!(e.contains(says), "{e:?} does not say {says:?}");
        }
    }

    #[test]
    fn a_key_pasted_into_the_file_is_not_repeated() {
        for yaml in [
            GOOD.replacen("one.key", KEY, 1),
            GOOD.replacen("key_file: one.key", &format!("key: {KEY}"), 1),
            GOOD.replacen("key_file: one.key", &format!("{KEY}: x"), 1),
            GOOD.replacen("{ openai: http://models.internal:8000/v1 }", KEY, 1),
            GOOD.replacen("house: {", &format!("'{KEY} ': {{"), 1),
            GOOD.replacen("default: 1000", &format!("default: {KEY}"), 1),
            GOOD.replacen("Asia/Shanghai", KEY, 1),
            GOOD.replacen("supplier: one", &format!("supplier: {KEY}"), 1),
            GOOD.replacen("https://one.example/v1/", KEY, 1),
        ] {
            let e = load("pasted", &yaml).unwrap_err();
            assert!(!e.contains(&KEY[..20]), "{e}");
        }
    }

    #[test]
    fn a_key_goes_in_the_clear_only_when_told_to() {
        let plain = GOOD.replacen("https://one.example/v1/", "http://one.example/v1", 1);
        assert!(load("plain", &plain).unwrap_err().contains("plain_http"));
        let told = plain.replacen("key_file:", "plain_http: true, key_file:", 1);
        load("plain", &told).unwrap();
    }

    #[test]
    fn a_persons_department() {
        let q = load("department", GOOD).unwrap().quotas;
        let of = |list: &[&str]| {
            let list: Vec<String> = list.iter().map(|s| s.to_string()).collect();
            q.department(&list).to_string()
        };
        assert_eq!(of(&["admins", "dep_2", "dep_1"]), "dep_2");
        assert_eq!(of(&["admins", "dep_9"]), "admins");
        assert_eq!(of(&[]), "");
        assert_eq!(q.limit("dep_1"), Limit::Tokens(5000));
        assert_eq!(q.limit("dep_2"), Limit::Unlimited);
        assert_eq!(q.limit("admins"), Limit::Tokens(1000));
        assert_eq!(q.name("dep_1"), "Research");
        assert_eq!(q.name(""), "no department");
    }

    #[test]
    fn a_month_begins_at_midnight_in_its_zone() {
        let q = load("month", GOOD).unwrap().quotas;
        let month = |t: &str| q.month(t.parse().unwrap()).to_string();
        assert_eq!(month("2026-12-31T15:59:59Z"), "2026-12-01");
        assert_eq!(month("2026-12-31T16:00:00Z"), "2027-01-01");
    }

    #[tokio::test(start_paused = true)]
    async fn a_changed_file_is_taken_and_a_wrong_one_is_not() {
        let dir = dir("live");
        let path = dir.join("gateway.yaml");
        let put = |text: &str| {
            let _ = fs::remove_file(&path);
            write(&path, text);
        };
        put(GOOD);
        let live = Arc::new(Live::open(path.clone()));
        let watch = tokio::spawn(live.clone().watch());
        let model = || live.config().unwrap().aliases["default"].model.clone();
        let key = || {
            let config = live.config().unwrap();
            let key = config.aliases["default"].supplier.key.clone();
            key.unwrap().expose().to_string()
        };
        let pass = || tokio::time::sleep(EVERY * 4);
        assert_eq!(model(), "big");

        put(&GOOD.replacen("model: big", "model: bigger", 1));
        pass().await;
        assert_eq!(model(), "bigger");

        put("suppliers: [");
        pass().await;
        assert_eq!(model(), "bigger", "a wrong file changes nothing");
        assert!(live.state().problem.is_some());

        put(GOOD);
        pass().await;
        assert_eq!(model(), "big");
        assert!(live.state().problem.is_none());

        fs::remove_file(dir.join("one.key")).unwrap();
        write(&dir.join("one.key"), "sk-another-key");
        pass().await;
        assert_eq!(key(), "sk-another-key");

        watch.abort();
        fs::remove_dir_all(&dir).unwrap();
    }
}
