// SPDX-License-Identifier: BSD-3-Clause

//! The answers an install needs. Interactive setup asks these questions and
//! writes the answers file; `--answers FILE` reads the same file. The two
//! roads meet here, so they cannot give different plans.
//!
//! The file holds no secret. A licence is named by the path of its file, and
//! passwords are made at install time, never asked for.

use std::io::{BufRead, Write};

use serde::{Deserialize, Serialize};

pub const ANSWERS_VERSION: u32 = 1;

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Answers {
    pub version: u32,
    /// Only `base` in v0; the cluster and private-model tiers come later.
    pub tier: Tier,
    /// The name people use to reach the portal inside the company.
    pub portal_domain: String,
    /// Where every service keeps its data, inside the Linux that runs them.
    pub data_dir: String,
    /// Where backups go: another disk, not `data_dir`'s.
    pub backup_dir: String,
    /// The model provider behind the gateway.
    pub model_provider: Provider,
    /// Online co-editing of Office documents. Off unless asked for: no
    /// service of the base tier opens documents in it yet.
    pub office: bool,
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
            data_dir: "/srv/zerg".into(),
            backup_dir: "/srv/zerg-backup".into(),
            model_provider: Provider::None,
            office: false,
            search: false,
            windows_landing: Landing::Auto,
            license_file: None,
            entry: Entry::default(),
        }
    }
}

impl Answers {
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
        if !valid_domain(&self.portal_domain) {
            return Err(format!(
                "answers: portal_domain {:?} is not a DNS name",
                self.portal_domain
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

    /// What a browser opens to reach the route `host`.
    pub fn public_url(&self, host: &str) -> String {
        match self.entry.https_port {
            443 => format!("https://{host}.{}", self.portal_domain),
            port => format!("https://{host}.{}:{port}", self.portal_domain),
        }
    }
}

/// An absolute path in its one plain spelling: so a string comparison of
/// two such paths is a comparison of the places they name (symbolic links
/// aside, which only the machine can resolve, at apply).
/// Holds nothing Compose would read as a separator or a variable.
fn composable(p: &str) -> bool {
    !p.contains([':', '$']) && !p.contains(char::is_whitespace)
}

pub fn normal_absolute(p: &str) -> bool {
    p.len() > 1
        && p.starts_with('/')
        && !p.ends_with('/')
        && p[1..]
            .split('/')
            .all(|c| !c.is_empty() && c != "." && c != "..")
}

fn under(a: &str, b: &str) -> bool {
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

/// Asks each question on `output`, reading answers from `input`. An empty
/// line keeps the default shown in brackets. A wrong answer is asked again.
pub fn ask(
    input: &mut impl BufRead,
    output: &mut impl Write,
    windows: bool,
) -> std::io::Result<Answers> {
    let d = Answers::default();
    let mut a = d.clone();
    a.portal_domain = ask_until(
        input,
        output,
        "Portal name inside the company",
        &d.portal_domain,
        |s| {
            valid_domain(s)
                .then(|| s.to_string())
                .ok_or("not a DNS name")
        },
    )?;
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
        "none",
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
        "no",
        yes_no,
    )?;
    if windows {
        a.windows_landing = ask_until(
            input,
            output,
            "Where Linux runs: auto, wsl2 or hyperv",
            "auto",
            |s| match s {
                "auto" => Ok(Landing::Auto),
                "wsl2" => Ok(Landing::Wsl2),
                "hyperv" => Ok(Landing::Hyperv),
                _ => Err("auto, wsl2 or hyperv"),
            },
        )?;
    }
    a.license_file = ask_until(
        input,
        output,
        "Licence file (empty for the open edition)",
        "",
        |s| Ok::<_, &str>((!s.is_empty()).then(|| s.to_string())),
    )?;
    if let Err(e) = a.check() {
        writeln!(output, "{e}")?;
        return Err(std::io::Error::new(std::io::ErrorKind::InvalidInput, e));
    }
    Ok(a)
}

/// The same test as `Answers::check`, so a path is refused when asked,
/// not after every other question.
fn absolute(s: &str) -> Result<String, &'static str> {
    (normal_absolute(s) && composable(s))
        .then(|| s.to_string())
        .ok_or("an absolute Linux path, written plainly, without `:`, `$` or spaces")
}

fn yes_no(s: &str) -> Result<bool, &'static str> {
    match s {
        "yes" | "y" => Ok(true),
        "no" | "n" => Ok(false),
        _ => Err("yes or no"),
    }
}

fn ask_until<T>(
    input: &mut impl BufRead,
    output: &mut impl Write,
    question: &str,
    default: &str,
    parse: impl Fn(&str) -> Result<T, &'static str>,
) -> std::io::Result<T> {
    loop {
        write!(output, "{question} [{default}]: ")?;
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
            Err(why) => writeln!(output, "  expected {why}")?,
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
    }

    #[test]
    fn empty_answers_give_the_defaults() {
        let mut input = "\n\n\n\n\n\n".as_bytes();
        let mut out = Vec::new();
        let a = ask(&mut input, &mut out, false).unwrap();
        assert_eq!(a, Answers::default());
    }

    #[test]
    fn office_is_off_unless_asked_for() {
        assert!(!Answers::default().office);
        let mut input = "\n\n\n\nyes\n\n".as_bytes();
        let mut out = Vec::new();
        assert!(ask(&mut input, &mut out, false).unwrap().office);
        assert!(String::from_utf8(out)
            .unwrap()
            .contains("Online Office co-editing: yes or no [no]"));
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
        let mut input = "\n/srv/my data\n/srv/a:b\n/srv/zerg\n\n\n\n\n".as_bytes();
        let mut out = Vec::new();
        let a = ask(&mut input, &mut out, false).unwrap();
        assert_eq!(a.data_dir, "/srv/zerg");
        let out = String::from_utf8(out).unwrap();
        assert_eq!(out.matches("without `:`, `$` or spaces").count(), 2);
    }

    #[test]
    fn a_wrong_answer_is_asked_again() {
        let mut input = "\n\n\nopenai\nkimi\nno\n\n".as_bytes();
        let mut out = Vec::new();
        let a = ask(&mut input, &mut out, false).unwrap();
        assert_eq!(a.model_provider, Provider::Kimi);
        assert!(!a.office);
        assert!(String::from_utf8(out)
            .unwrap()
            .contains("expected kimi, minimax or none"));
    }
}
