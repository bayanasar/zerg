// SPDX-License-Identifier: BSD-3-Clause

//! `zerg verify`: whether an install works as the people who use it find
//! it, and not only whether its containers run. It changes nothing.

use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};
use std::path::{Path, PathBuf};

use serde::Deserialize;

use crate::answers::Answers;
use crate::backup;
use crate::blueprint::{Beneath, Blueprint};
use crate::engine::Engine;
use crate::files::others_may;
use crate::home::Home;
use crate::install::open_to_others;
use crate::secrets::{client_id, client_secret, Secrets};

/// What the entry answered.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Page {
    pub status: u16,
    pub location: Option<String>,
    pub text: String,
}

/// The way to the entry, as a browser on this machine has it.
pub trait Web {
    /// The addresses a name leads to.
    fn look_up(&self, name: &str) -> Vec<IpAddr>;
    /// Asks the entry at `at` for `url`, by POST if there is a form. A
    /// redirect is answered as it is, not followed.
    fn ask(&self, at: IpAddr, url: &str, form: Option<&[(&str, &str)]>) -> Result<Page, String>;
    /// The SHA-256 fingerprint of the certificate it believes, as each
    /// system shows it to a person. None if it believes the public ones.
    fn fingerprint(&self) -> Option<String>;
}

/// One thing that was looked at.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Check {
    pub what: String,
    /// Why it is not so, and what to do about it.
    pub wrong: Option<String>,
}

impl Check {
    fn new(what: impl Into<String>, result: Result<(), String>) -> Check {
        Check {
            what: what.into(),
            wrong: result.err(),
        }
    }
}

pub struct Verify<'a> {
    /// The install's directory.
    pub dir: &'a Path,
    pub engine: &'a dyn Engine,
    pub blueprint: &'a Blueprint,
    pub web: &'a dyn Web,
    /// The certificate browsers are told to trust, as PEM, if there is one.
    pub ca: Option<&'a str>,
}

/// The public certificate of the install's own authority, if it has one.
pub fn ca(engine: &dyn Engine, b: &Blueprint) -> Result<Option<String>, String> {
    let Some(path) = &b.entry.ca else {
        return Ok(None);
    };
    let out = engine.exec(&b.entry.container, &["cat", path], b"")?;
    match out.ok() {
        true => Ok(Some(out.stdout)),
        false => Err(format!(
            "the install's certificate could not be read: {}",
            out.stderr.trim()
        )),
    }
}

/// Where this machine reaches the entry without looking up a name.
pub fn entry_address(a: &Answers) -> IpAddr {
    match a.entry.bind.parse() {
        Ok(IpAddr::V4(ip)) if ip.is_unspecified() => IpAddr::V4(Ipv4Addr::LOCALHOST),
        Ok(IpAddr::V6(ip)) if ip.is_unspecified() => IpAddr::V6(Ipv6Addr::LOCALHOST),
        Ok(ip) => ip,
        Err(_) => IpAddr::V4(Ipv4Addr::LOCALHOST),
    }
}

impl Verify<'_> {
    /// Every check but the one of the names.
    pub fn all(&self, secrets: &Secrets) -> Vec<Check> {
        let mut checks = vec![self.services(), self.closed()];
        checks.extend(self.pages());
        checks.push(self.start_page());
        if self.blueprint.lair.is_some() {
            checks.push(self.login());
            checks.push(self.known(secrets));
        }
        for b in &self.blueprint.beneath {
            checks.push(self.beneath(b));
        }
        if let Some(home) = &self.blueprint.home {
            checks.push(self.household(home));
        }
        checks.extend(self.backups());
        checks
    }

    /// What people cannot do without: that the pages answer and the login
    /// signs in. It is what `zerg apply` waits for.
    pub fn pages(&self) -> Vec<Check> {
        self.blueprint
            .routes
            .iter()
            .map(|r| match r.console {
                true => Check::new(
                    format!("{} lets in no one who has not signed in", r.url),
                    self.asks_to_sign_in(&r.url),
                ),
                false => Check::new(format!("{} answers", r.url), self.answers(&r.url)),
            })
            .collect()
    }

    fn services(&self) -> Check {
        let b = self.blueprint;
        let what = format!("the {} services run", b.services.len());
        let seen = match self.engine.seen() {
            Ok(seen) => seen,
            Err(e) => return Check::new(what, Err(e)),
        };
        let mut wrong = Vec::new();
        for name in b.services.iter().chain(&b.jobs) {
            let job = b.jobs.contains(name);
            match seen.iter().find(|s| s.name == *name) {
                None => wrong.push(format!("{name} is not there")),
                Some(s) if job && s.state == "exited" && s.exit_code == 0 => {}
                Some(_) if job => wrong.push(format!("{name} did not end well")),
                Some(s) if s.state != "running" => wrong.push(format!("{name} is {}", s.state)),
                // The backups are looked at by themselves.
                Some(s) if !matches!(s.health.as_str(), "" | "healthy") && *name != b.backup => {
                    wrong.push(format!("{name} is {}", s.health));
                }
                Some(_) => {}
            }
        }
        Check::new(
            what,
            match wrong.is_empty() {
                true => Ok(()),
                false => Err(format!(
                    "{}: `zerg apply` starts what is not up, and says why it is not",
                    wrong.join(", ")
                )),
            },
        )
    }

    /// Nothing secret is another user's of this machine to read.
    fn closed(&self) -> Check {
        let mut open = open_to_others(self.dir);
        let data = PathBuf::from(&self.blueprint.answers.data_dir);
        if others_may(&data) {
            open.push(data);
        }
        Check::new(
            "secrets and data are closed to this machine's other users",
            match open.first() {
                None => Ok(()),
                Some(first) => Err(format!(
                    "{} of them are open, the first {}: `zerg apply` closes them",
                    open.len(),
                    first.display()
                )),
            },
        )
    }

    fn ask(&self, url: &str, form: Option<&[(&str, &str)]>) -> Result<Page, String> {
        self.web
            .ask(entry_address(&self.blueprint.answers), url, form)
    }

    /// What a person sees at `url`. The first answer may be the entry's own,
    /// and only lead to where the service has its pages.
    fn open(&self, url: &str) -> Result<Page, String> {
        let page = self.ask(url, None)?;
        match &page.location {
            Some(l) if page.status == 302 && l.starts_with('/') && !signs_in(l) => {
                self.ask(&format!("{url}{l}"), None)
            }
            _ => Ok(page),
        }
    }

    fn answers(&self, url: &str) -> Result<(), String> {
        match self.open(url)?.status {
            200..=399 | 401 => Ok(()),
            s => Err(format!("it answers with the error {s}")),
        }
    }

    fn asks_to_sign_in(&self, url: &str) -> Result<(), String> {
        let page = self.open(url)?;
        match (page.status, &page.location) {
            (302, Some(l)) if signs_in(l) => Ok(()),
            (200..=299, _) => Err(
                "it lets anyone in: stop it now with `docker compose stop`, in the install's directory"
                    .into(),
            ),
            (s, _) => Err(format!("it answers {s}, and does not lead to the login")),
        }
    }

    /// The entry sends a path to the service that is to have it: with
    /// nothing to show, that answers as only it does.
    fn beneath(&self, b: &Beneath) -> Check {
        let look = || match self.ask(&b.url, None)?.status {
            s if s == b.answers => Ok(()),
            s => Err(format!(
                "{} answers {s}, and not as {} does: `zerg apply` sets the entry right",
                b.url, b.container
            )),
        };
        Check::new(format!("the entry leads to the {}", b.service), look())
    }

    /// What a computer that knows nothing of the install yet starts from.
    fn start_page(&self) -> Check {
        let a = &self.blueprint.answers;
        let start = a.start_url();
        let same = |x: &str, y: &str| x.split_whitespace().eq(y.split_whitespace());
        let look = || {
            let page = self.ask(&start, None)?;
            if page.status != 200 {
                return Err(format!("it answers with the error {}", page.status));
            }
            let Some(own) = self.ca else {
                return Ok(());
            };
            let ca = self.ask(&format!("{start}/ca.crt"), None)?;
            if ca.status != 200 || !same(&ca.text, own) {
                return Err("the certificate it gives is not this install's".into());
            }
            Ok(())
        };
        let what = match self.ca {
            Some(_) => format!("{start} gives the certificate to trust"),
            None => format!("{start} answers"),
        };
        Check::new(what, look())
    }

    /// The login names itself as the services know it, and has keys.
    fn login(&self) -> Check {
        #[derive(Deserialize)]
        struct Discovery {
            issuer: String,
            jwks_uri: String,
        }
        #[derive(Deserialize)]
        struct Keys {
            keys: Vec<serde_json::Value>,
        }
        let look = || {
            let issuer = self.issuer()?;
            let page = self.ask(&format!("{issuer}/.well-known/openid-configuration"), None)?;
            let unread = |_| "what it says of itself could not be read".to_string();
            let d: Discovery = serde_json::from_str(&page.text).map_err(unread)?;
            if d.issuer != issuer {
                return Err(format!(
                    "it calls itself {}, and the services know it as {issuer}",
                    d.issuer
                ));
            }
            let keys: Keys =
                serde_json::from_str(&self.ask(&d.jwks_uri, None)?.text).map_err(unread)?;
            match keys.keys.is_empty() {
                true => Err("it has no key to sign with".into()),
                false => Ok(()),
            }
        };
        Check::new("the login is ready to sign people in", look())
    }

    fn issuer(&self) -> Result<&str, String> {
        self.blueprint
            .routes
            .iter()
            .find(|r| r.login)
            .map(|r| r.url.as_str())
            .ok_or_else(|| "the login has no address".into())
    }

    fn known(&self, secrets: &Secrets) -> Check {
        Check::new(
            "the login knows each service",
            match self.refused(secrets) {
                Ok(refused) if refused.is_empty() => Ok(()),
                Ok(refused) => Err(format!(
                    "it does not take the secret of {}: `zerg apply` gives a new one",
                    refused.join(", ")
                )),
                Err(e) => Err(e),
            },
        )
    }

    /// The services whose id and secret the login does not take. Each asks
    /// it for a token with a code that was never given: a service it knows
    /// is told that the code is wrong. None where there is no login.
    pub fn refused(&self, secrets: &Secrets) -> Result<Vec<String>, String> {
        #[derive(Deserialize)]
        struct Refusal {
            error: String,
        }
        let Some(lair) = &self.blueprint.lair else {
            return Ok(Vec::new());
        };
        let url = format!("{}/api/oauth/token", self.issuer()?);
        let mut refused = Vec::new();
        for (key, redirect) in lair.redirects() {
            let (Some(id), Some(secret)) = (
                secrets.get(&client_id(key)),
                secrets.get(&client_secret(key)),
            ) else {
                refused.push(key.to_string());
                continue;
            };
            let page = self.ask(
                &url,
                Some(&[
                    ("grant_type", "authorization_code"),
                    ("code", "zerg-verify"),
                    ("redirect_uri", redirect),
                    (
                        "code_verifier",
                        "zerg-verify-zerg-verify-zerg-verify-zerg-verify",
                    ),
                    ("client_id", id),
                    ("client_secret", secret),
                ]),
            )?;
            match serde_json::from_str::<Refusal>(&page.text) {
                Ok(r) if r.error == "invalid_client" => refused.push(key.to_string()),
                Ok(r) if r.error == "invalid_grant" => {}
                _ => {
                    return Err(format!(
                        "the login answered {} to a question of {key}'s",
                        page.status
                    ))
                }
            }
        }
        Ok(refused)
    }

    /// Whether someone has the say in the home, and nothing is in the way
    /// of what they changed.
    fn household(&self, home: &Home) -> Check {
        let look = || {
            if home.owners(self.engine)?.is_empty() {
                return Err("it has no owner: `zerg apply` writes the first".into());
            }
            match home.trouble(self.engine)? {
                Some(why) => Err(format!("a change is not done everywhere yet: {why}")),
                None => Ok(()),
            }
        };
        Check::new(
            "the household has an owner, and is as it was changed",
            look(),
        )
    }

    pub fn backups(&self) -> Vec<Check> {
        let container = &self.blueprint.backup;
        let taken = || match backup::wrong(self.engine, container)? {
            Some(why) => Err(why),
            None if backup::taken(self.engine, container)? => Ok(()),
            None => Err("there is none yet: `zerg backup` takes one".into()),
        };
        let opens = || match backup::begun(self.engine, container)? {
            false => Err("there are none to open".into()),
            true if backup::has_passphrase(self.engine, container)? => Ok(()),
            true => Err("none is set: `zerg passphrase` sets one".into()),
        };
        vec![
            Check::new("there is a backup of the last day", taken()),
            Check::new("a recovery passphrase opens the backups", opens()),
        ]
    }

    /// Whether each name leads to this install, looked up as this machine
    /// looks up names. None for those that a home answers for itself: this
    /// machine may not know how to ask for them, though others do, and the
    /// container that answers looks after itself.
    pub fn names(&self) -> Option<Check> {
        let a = &self.blueprint.answers;
        if a.local_names() {
            return None;
        }
        let mut wrong = Vec::new();
        for name in self.blueprint.names() {
            let found = self.web.look_up(&name);
            if found.is_empty() {
                wrong.push(format!("{name} is not known"));
                continue;
            }
            let url = a.public_url_of(&name);
            for at in found {
                if let Err(e) = self.web.ask(at, &url, None) {
                    wrong.push(format!("{name} leads to {at}, and there {e}"));
                }
            }
        }
        Some(Check::new(
            "every name leads here",
            match wrong.is_empty() {
                true => Ok(()),
                false => Err(format!(
                    "{}.\n{}",
                    wrong.join("; "),
                    records(self.blueprint)
                )),
            },
        ))
    }
}

fn signs_in(location: &str) -> bool {
    location.starts_with("/oauth2/") || location.contains("/api/oauth/authorize")
}

/// What to write where names are kept, so that the install's lead here.
pub fn records(b: &Blueprint) -> String {
    let a = &b.answers;
    if a.entry.loopback() {
        return format!(
            "Only this machine reaches the install, since its entry is on {}. Add this line to /etc/hosts here:\n  {} {}",
            a.entry.bind,
            a.entry.bind,
            b.names().join(" ")
        );
    }
    let address = match a.entry.bind.parse::<IpAddr>() {
        Ok(ip) if !ip.is_unspecified() => Some(ip),
        _ => own_address(),
    };
    let (kind, address) = match address {
        Some(IpAddr::V6(ip)) => ("AAAA", ip.to_string()),
        Some(IpAddr::V4(ip)) => ("A", ip.to_string()),
        None => ("A", "<this machine's address>".into()),
    };
    let wide = format!("*.{}", a.portal_domain);
    let width = wide.len();
    format!(
        "Where the names of your network are kept (its DNS), add:\n  {:<width$}  {kind}  {address}\n  {wide:<width$}  {kind}  {address}",
        a.portal_domain
    )
}

/// The address other computers most likely reach this machine at: the one
/// it would itself send from. Nothing is sent to find it.
pub fn own_address() -> Option<IpAddr> {
    let s = std::net::UdpSocket::bind((Ipv4Addr::UNSPECIFIED, 0)).ok()?;
    // An address kept for examples, by RFC 5737.
    s.connect((Ipv4Addr::new(192, 0, 2, 1), 9)).ok()?;
    Some(s.local_addr().ok()?.ip())
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::engine::Seen;
    use crate::fake::{answers, blueprint, elsewhere, here, page, Entry, Fake, CA};
    use crate::files::Scratch;
    use std::rc::Rc;

    struct Install {
        dir: Scratch,
        blueprint: Blueprint,
        engine: Rc<Fake>,
        secrets: Secrets,
        entry: Entry,
    }

    /// One where everything works.
    fn install(name: &str) -> Install {
        let dir = Scratch::new(&format!("verify-{name}"));
        let mut a = answers();
        a.data_dir = dir.join("data").to_string_lossy().into_owned();
        a.backup_dir = dir.join("backup").to_string_lossy().into_owned();
        let blueprint = blueprint(&a);
        let engine = Rc::new(Fake::new(&blueprint));
        crate::files::make_private_dir(&dir.join("data")).unwrap();
        let (mut secrets, _) = Secrets::open(&dir.join("secrets"), &[]).unwrap();
        let lair = blueprint.lair.as_ref().unwrap();
        lair.register(&engine, &mut secrets, &[], &mut None)
            .unwrap();
        engine.up(&[]).unwrap();
        engine.world().backup = true;
        engine.world().backups = true;
        engine.world().keys = vec![
            ("one".into(), "root".into()),
            ("two".into(), "recovery".into()),
        ];
        Install {
            entry: Entry::new(&blueprint, engine.clone()),
            dir,
            blueprint,
            engine,
            secrets,
        }
    }

    impl Install {
        fn verify(&self) -> Verify<'_> {
            Verify {
                dir: &self.dir,
                engine: &self.engine,
                blueprint: &self.blueprint,
                web: &self.entry,
                ca: Some(CA),
            }
        }

        /// What does not pass.
        fn wrong(&self) -> Vec<(String, String)> {
            let v = self.verify();
            v.all(&self.secrets)
                .into_iter()
                .chain(v.names())
                .filter_map(|c| Some((c.what, c.wrong?)))
                .collect()
        }

        /// The one thing that does not pass.
        fn only(&self) -> (String, String) {
            let mut wrong = self.wrong();
            assert_eq!(wrong.len(), 1, "{wrong:#?}");
            wrong.remove(0)
        }

        fn answers_with(&self, url: &str, p: Page) {
            self.engine.world().pages.insert(url.into(), p);
        }
    }

    #[test]
    fn an_install_that_works_passes() {
        let i = install("works");
        assert_eq!(i.wrong(), Vec::new());
        // Every page was asked of the entry itself.
        assert!(i.entry.asked.borrow().iter().all(|(at, _)| *at == here()));
        assert!(i.verify().all(&i.secrets).len() >= 10);
    }

    #[test]
    fn a_console_that_lets_people_in_does_not_pass() {
        let i = install("console");
        let console = "https://objects.zerg.internal/console/";
        i.answers_with(console, page(200, None, "buckets"));
        let (what, why) = i.only();
        assert!(what.contains("lets in no one"), "{what}");
        assert!(why.contains("it lets anyone in"), "{why}");
        // Nor one that is broken, or leads somewhere else.
        i.answers_with(console, page(502, None, ""));
        assert!(i.only().1.contains("502"));
        i.answers_with(console, page(302, Some("https://elsewhere.example/"), ""));
        assert!(i.only().1.contains("does not lead to the login"));
    }

    #[test]
    fn a_service_that_does_not_answer_is_named() {
        let i = install("answer");
        i.answers_with("https://wiki.zerg.internal", page(502, None, ""));
        let (what, why) = i.only();
        assert_eq!(what, "https://wiki.zerg.internal answers");
        assert_eq!(why, "it answers with the error 502");
    }

    #[test]
    fn the_entrys_own_answer_is_not_taken_for_the_services() {
        // The entry leads to where the pages are, whoever is behind it.
        let i = install("behind");
        i.answers_with("https://login.zerg.internal/login", page(404, None, ""));
        let (what, why) = i.only();
        assert_eq!(what, "https://login.zerg.internal answers");
        assert_eq!(why, "it answers with the error 404");
    }

    #[test]
    fn meetings_whose_path_leads_elsewhere_do_not_pass() {
        let mut i = install("meetings");
        i.blueprint.beneath = vec![Beneath {
            service: "meetings".into(),
            container: "livekit".into(),
            url: "https://login.zerg.example.com/rtc/validate".into(),
            answers: 401,
        }];
        let url = i.blueprint.beneath[0].url.clone();
        i.answers_with(&url, page(401, None, ""));
        assert!(i.wrong().is_empty());
        // The login's own answer to a path it does not have.
        i.answers_with(&url, page(404, None, ""));
        let (what, why) = i.only();
        assert_eq!(what, "the entry leads to the meetings");
        assert!(
            why.contains("answers 404, and not as livekit does"),
            "{why}"
        );
    }

    #[test]
    fn a_container_that_is_down_is_named() {
        let i = install("down");
        i.engine.world().seen.remove("valkey");
        for (name, state, health, exit_code) in [
            ("grafana", "running", "unhealthy", 0),
            ("mariadb", "exited", "", 137),
            ("lair-migrate", "exited", "", 1),
        ] {
            let s = Seen {
                name: name.into(),
                state: state.into(),
                health: health.into(),
                exit_code,
                ports: Vec::new(),
                dir: String::new(),
            };
            i.engine.world().seen.insert(name.into(), s);
        }
        let (_, why) = i.only();
        for part in [
            "valkey is not there",
            "grafana is unhealthy",
            "mariadb is exited",
            "lair-migrate did not end well",
        ] {
            assert!(why.contains(part), "{part}: {why}");
        }
    }

    #[test]
    fn a_login_the_services_know_by_another_name_does_not_pass() {
        let i = install("issuer");
        i.answers_with(
            "https://login.zerg.internal/.well-known/openid-configuration",
            page(
                200,
                None,
                "{\"issuer\": \"https://login.other\", \"jwks_uri\": \"x\"}",
            ),
        );
        assert!(i.only().1.contains("https://login.other"));
    }

    #[test]
    fn a_service_whose_secret_the_login_does_not_take_is_named() {
        let mut i = install("refused");
        assert_eq!(i.verify().refused(&i.secrets), Ok(Vec::new()));
        i.secrets
            .keep(&client_secret("metrics"), "of another day")
            .unwrap();
        assert_eq!(
            i.verify().refused(&i.secrets),
            Ok(vec!["metrics".to_string()])
        );
        let (_, why) = i.only();
        assert!(why.contains("metrics"), "{why}");
        assert!(!why.contains("of another day"), "{why}");
    }

    #[test]
    fn a_certificate_of_another_install_does_not_pass() {
        let i = install("ca");
        let another = CA.replace("MIIB", "MIIC");
        i.answers_with("http://zerg.internal/ca.crt", page(200, None, &another));
        assert!(i.only().1.contains("not this install's"));
    }

    #[test]
    fn a_backup_that_is_late_or_that_no_one_can_open_does_not_pass() {
        let i = install("late");
        i.engine.world().trouble = Some("its disk is not connected".into());
        assert!(i.only().1.contains("not connected"));
        i.engine.world().trouble = None;
        i.engine.world().backup = false;
        assert!(i.only().1.contains("none yet"));
        i.engine.world().backup = true;
        i.engine.world().keys.pop();
        assert!(i.only().1.contains("zerg passphrase"));
    }

    #[test]
    fn a_name_that_leads_elsewhere_is_told_with_the_record_to_make() {
        let mut i = install("names");
        i.entry.names.remove("wiki.zerg.internal");
        i.entry
            .names
            .insert("login.zerg.internal".into(), vec![here(), elsewhere()]);
        let (_, why) = i.only();
        assert!(why.contains("wiki.zerg.internal is not known"), "{why}");
        assert!(why.contains("login.zerg.internal leads to 192.0.2.7, and there it answers"));
        assert!(why.contains("  *.zerg.internal  A  "), "{why}");

        let mut a = i.blueprint.answers.clone();
        a.entry.bind = "127.0.0.1".into();
        let r = records(&blueprint(&a));
        assert!(
            r.contains("  127.0.0.1 zerg.internal login.zerg.internal "),
            "{r}"
        );
        a.entry.bind = "10.1.2.3".into();
        assert!(records(&blueprint(&a)).contains("  A  10.1.2.3"));
    }

    #[cfg(unix)]
    #[test]
    fn a_secret_others_may_read_does_not_pass() {
        use std::os::unix::fs::PermissionsExt;
        let i = install("modes");
        let file = i.dir.join("secrets").join(client_secret("wiki"));
        let mode = |p: &Path, m| {
            std::fs::set_permissions(p, std::fs::Permissions::from_mode(m)).unwrap();
        };
        mode(&file, 0o640);
        let (_, why) = i.only();
        assert!(why.contains("login-client-wiki-secret"), "{why}");
        mode(&file, 0o600);
        mode(&i.dir.join("data"), 0o755);
        assert!(i.only().1.contains("data"));
    }
}
