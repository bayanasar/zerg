// SPDX-License-Identifier: BSD-3-Clause

//! A home, once its gateway runs: letting each program in with a ticket of
//! the gateway's, adding what the household runs, writing its first owner,
//! and the link that lets their first device in. Each step looks at what is
//! so before it changes anything, so that a run that was stopped is
//! finished by the next.
//!
//! A ticket lets whoever has it in. One goes from the gateway to the
//! program it is for, through this program's memory, and nowhere else.

use std::net::IpAddr;
use std::time::{Duration, Instant};

use serde::{Deserialize, Serialize};
use serde_json::json;

use crate::answers::Owner;
use crate::engine::Engine;
use crate::facts::scrub;
use crate::manifest::{Manifest, Role};
use crate::network::Subnet;

/// How the gateway and setup are asked, in their containers.
const GATEWAY: [&str; 3] = ["kuri-link-gateway", "--dir", "/state/gateway"];
const SETUP: [&str; 2] = ["kuri-pub-setup", "/zerg/setup.toml"];
/// What a home runs from the start, as setup calls it. An owner can add
/// more on the setup page, and take these away.
const FIRST: [&str; 2] = ["pub", "chat"];
/// What the device is for that the first link lets in.
const FOR_SETUP: &str = "setup";
/// How long a program may take from its ticket until it is in: the one
/// beside the files first puts the page of the release there.
const LET_IN: Duration = Duration::from_secs(if cfg!(test) { 0 } else { 5 * 60 });
const LOOK: Duration = Duration::from_millis(if cfg!(test) { 1 } else { 1000 });

/// Leaves what comes on standard input in the file $1, for its owner alone,
/// and not a part of it.
const LEAVE: &str = r#"set -eu
umask 077
mkdir -p "${1%/*}"
cat > "$1.part"
[ -s "$1.part" ]
mv "$1.part" "$1""#;

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Home {
    /// The containers of the gateway and of setup.
    pub gateway: String,
    pub setup: String,
    /// The image of the gateway, which has the program for a file server.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub image: Option<String>,
    /// Who is let in by the gateway, and as what.
    pub paired: Vec<Paired>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Paired {
    pub container: String,
    /// What the gateway is asked for.
    #[serde(rename = "as")]
    pub words: Vec<String>,
    /// Where the container looks for the ticket, and what it keeps then.
    pub ticket: String,
    pub kept: String,
    /// Whether setup lets it in the first time.
    pub by_setup: bool,
}

/// What is remembered of a home from one run to the next.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct Remembered {
    /// The network the gateway was in when it let the programs in: they
    /// look for it there.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub network: Option<Subnet>,
    /// What was added here once. What an owner took away since is not
    /// added again.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub added: Vec<String>,
    /// The file server, once what runs there was let in.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub file_server: Option<Settled>,
}

/// A file server that is as it should be.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Settled {
    /// Where the programs there look for the gateway.
    pub address: IpAddr,
    /// Everything it was brought to, as a digest. As long as that is the
    /// same, nobody has to sign in there again.
    pub as_of: String,
    /// What a person has to do there so that it starts with that machine.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub at_boot: Option<String>,
}

/// The household, as far as it is read here.
#[derive(Debug, Deserialize)]
struct Household {
    persons: Vec<Person>,
    services: Vec<Service>,
    /// What setup waits for, or cannot do.
    #[serde(default)]
    trouble: Option<serde_json::Value>,
}

#[derive(Debug, Deserialize)]
struct Person {
    person: String,
    #[serde(default)]
    display: Option<String>,
    owner: bool,
    #[serde(default)]
    devices: Vec<Device>,
    #[serde(default)]
    tickets: Vec<Ticket>,
}

#[derive(Debug, Deserialize)]
struct Device {
    role: String,
}

#[derive(Debug, Deserialize)]
struct Ticket {
    ticket: String,
    role: String,
}

#[derive(Debug, Deserialize)]
struct Service {
    service: String,
    added: bool,
}

/// A link that lets one browser in, once.
pub struct Link {
    pub url: String,
    pub name: String,
}

impl Home {
    pub fn new(m: &Manifest, answers: &crate::answers::Answers) -> Option<Home> {
        let of = |role| m.with_role(role).map(|(_, c)| c.name.clone());
        Some(Home {
            gateway: of(Role::Gateway)?,
            setup: of(Role::HomeSetup)?,
            image: m
                .with_role(Role::Gateway)
                .and_then(|(_, c)| m.image(c, answers)),
            paired: m
                .wanted(answers)
                .flat_map(|(_, c)| {
                    c.pairs.iter().map(|p| Paired {
                        container: c.name.clone(),
                        words: p.words.clone(),
                        ticket: p.ticket.clone(),
                        kept: p.kept.clone(),
                        by_setup: p.by_setup,
                    })
                })
                .collect(),
        })
    }

    /// The gateway, and every container that waits for a ticket of its.
    pub fn first(&self) -> Vec<&str> {
        let mut all = vec![self.gateway.as_str()];
        for p in &self.paired {
            if !all.contains(&p.container.as_str()) {
                all.push(&p.container);
            }
        }
        all
    }

    /// Lets in each program that is not in yet, or that was when the
    /// gateway was in another network, `before`.
    pub fn let_in(
        &self,
        engine: &dyn Engine,
        now: Subnet,
        before: Option<Subnet>,
        say: &dyn Fn(&str),
    ) -> Result<(), String> {
        let moved = before.is_some_and(|b| b != now);
        let mut again: Vec<&str> = Vec::new();
        let mut waiting = Vec::new();
        for p in &self.paired {
            let c = p.container.as_str();
            let is_in = there(engine, c, &p.kept)?;
            // Setup's to let in the first time.
            let needs = if is_in { moved } else { !p.by_setup };
            if needs {
                self.leave_ticket(engine, p)?;
                waiting.push(p);
                if is_in && !again.contains(&c) {
                    again.push(c);
                }
            }
        }
        // It looks for a ticket when it starts.
        for c in again {
            let out = engine.restart(c)?;
            if !out.ok() {
                return Err(format!(
                    "{c} could not be started again: {}",
                    scrub(out.stderr.trim())
                ));
            }
        }
        let start = Instant::now();
        let mut told = false;
        for p in waiting {
            let c = p.container.as_str();
            // It removes the ticket once it is in, and has kept the rest.
            while there(engine, c, &p.ticket)? || !there(engine, c, &p.kept)? {
                if start.elapsed() > LET_IN {
                    return Err(format!(
                        "the gateway did not let {c} in. The last it said:\n{}\nWhat to do: run this again; it goes on from here",
                        scrub(engine.logs(c, 8).trim())
                    ));
                }
                if !told && start.elapsed() > Duration::from_secs(10) {
                    told = true;
                    say(&format!("Waiting for {c} to be let in"));
                }
                std::thread::sleep(LOOK);
            }
        }
        Ok(())
    }

    /// Asks the gateway for a ticket for `who`, in the words of its `pair`
    /// command.
    pub fn ticket(&self, engine: &dyn Engine, words: &[&str], who: &str) -> Result<String, String> {
        let ask = [&GATEWAY[..], &["pair"], words].concat();
        let out = engine.exec(&self.gateway, &ask, b"")?;
        let ticket = out.stdout.trim();
        // What it printed is not shown: it may be the ticket.
        if !out.ok() || ticket.is_empty() {
            return Err(format!(
                "the gateway gave no ticket for {who}: {}",
                scrub(out.stderr.trim())
            ));
        }
        Ok(ticket.to_string())
    }

    fn leave_ticket(&self, engine: &dyn Engine, p: &Paired) -> Result<(), String> {
        let words: Vec<&str> = p.words.iter().map(String::as_str).collect();
        let ticket = self.ticket(engine, &words, &p.container)?;
        let command = ["sh", "-c", LEAVE, "leave", &p.ticket];
        let left = engine.exec(&p.container, &command, ticket.as_bytes())?;
        match left.ok() {
            true => Ok(()),
            false => Err(format!(
                "{} could not be given its ticket: {}",
                p.container,
                scrub(left.stderr.trim())
            )),
        }
    }

    /// Asks setup, as the one program that may without being anyone.
    fn ask(
        &self,
        engine: &dyn Engine,
        method: &str,
        args: &serde_json::Value,
    ) -> Result<String, String> {
        let args = args.to_string();
        let mut command = SETUP.to_vec();
        command.push(method);
        if args != "null" {
            command.push(&args);
        }
        let out = engine.exec(&self.setup, &command, b"")?;
        match out.ok() {
            true => Ok(out.stdout),
            false => Err(said(&out.stderr)),
        }
    }

    fn household(&self, engine: &dyn Engine) -> Result<Household, String> {
        let text = self
            .ask(engine, "household", &serde_json::Value::Null)
            .map_err(|e| format!("setup did not say who is in the household: {e}"))?;
        serde_json::from_str(&text)
            .map_err(|e| format!("what setup says of the household could not be read: {e}"))
    }

    /// Adds what a home runs from the start, but for what was added before.
    /// `keep` remembers each at once.
    pub fn add_services(
        &self,
        engine: &dyn Engine,
        remembered: &mut Remembered,
        keep: &mut dyn FnMut(&Remembered) -> Result<(), String>,
    ) -> Result<(), String> {
        for name in FIRST {
            if remembered.added.iter().any(|a| a == name) {
                continue;
            }
            let there = |h: &Household| h.services.iter().any(|s| s.service == name && s.added);
            if !there(&self.household(engine)?) {
                let args = json!({ "service": name });
                self.ask(engine, "add_service", &args)
                    .map_err(|e| format!("{name} could not be added to the home: {e}"))?;
            }
            remembered.added.push(name.into());
            keep(remembered)?;
        }
        Ok(())
    }

    /// Writes the first owner into the household, if it has none.
    pub fn first_owner(&self, engine: &dyn Engine, owner: Option<&Owner>) -> Result<(), String> {
        let household = self.household(engine)?;
        let written = household.persons.iter().find(|p| p.owner);
        let Some(owner) = owner else {
            return match written {
                Some(_) => Ok(()),
                None => Err("nobody has the say in this home: `zerg setup` asks who does".into()),
            };
        };
        match written {
            None => {
                let args = json!({ "person": owner.name, "minor": false, "owner": true });
                self.ask(engine, "add_person", &args)
                    .map_err(|e| format!("{} could not be made the owner: {e}", owner.called))?;
            }
            // Another owner has the say by now, or this one what they are
            // called.
            Some(p) if p.person != owner.name || p.display.is_some() => return Ok(()),
            Some(_) => {}
        }
        let args = json!({ "name": owner.name, "display": owner.called });
        self.ask(engine, "set_display", &args)
            .map_err(|e| format!("what {} is called could not be written: {e}", owner.name))?;
        Ok(())
    }

    /// The owners, and whether each has a device that opens the setup page.
    pub fn owners(&self, engine: &dyn Engine) -> Result<Vec<(String, bool)>, String> {
        let household = self.household(engine)?;
        let owners = household.persons.into_iter().filter(|p| p.owner);
        Ok(owners
            .map(|p| {
                let can = p
                    .devices
                    .iter()
                    .any(|d| d.role == FOR_SETUP || d.role == "app");
                (p.person, can)
            })
            .collect())
    }

    /// A new link that opens the setup page for `person`. One that they did
    /// not use stops working.
    pub fn link(&self, engine: &dyn Engine, person: &str) -> Result<Link, String> {
        #[derive(Deserialize)]
        struct Answer {
            link: Option<String>,
            name: String,
        }
        let household = self.household(engine)?;
        let Some(p) = household.persons.iter().find(|p| p.person == person) else {
            return Err(format!("{person} is not in this household"));
        };
        if !p.owner {
            return Err(format!(
                "{person} is not an owner of this home: an owner lets others in, on the setup page"
            ));
        }
        for old in p.tickets.iter().filter(|t| t.role == FOR_SETUP) {
            self.ask(engine, "withdraw", &json!({ "ticket": old.ticket }))
                .map_err(|e| format!("the link before this one could not be withdrawn: {e}"))?;
        }
        let args = json!({ "person": person, "role": FOR_SETUP });
        let text = self
            .ask(engine, "pair", &args)
            .map_err(|e| format!("setup gave no link: {e}"))?;
        let wrong = "setup's answer to a request for a link could not be read";
        let answer: Answer = serde_json::from_str(&text).map_err(|_| wrong.to_string())?;
        Ok(Link {
            url: answer.link.ok_or(wrong)?,
            name: answer.name,
        })
    }

    /// Whether the link that a ticket of this name is in was used, or is
    /// no good any more. Nothing if neither.
    pub fn used(
        &self,
        engine: &dyn Engine,
        person: &str,
        name: &str,
    ) -> Result<Option<bool>, String> {
        let household = self.household(engine)?;
        let Some(p) = household.persons.iter().find(|p| p.person == person) else {
            return Ok(Some(false));
        };
        if p.tickets.iter().any(|t| t.ticket == name) {
            return Ok(None);
        }
        Ok(Some(p.devices.iter().any(|d| d.role == FOR_SETUP)))
    }

    /// What setup cannot do now, if there is something.
    pub fn trouble(&self, engine: &dyn Engine) -> Result<Option<String>, String> {
        Ok(self.household(engine)?.trouble.map(|t| match t {
            serde_json::Value::String(s) => s,
            other => other.to_string(),
        }))
    }
}

/// What a program said when it failed, without its own name.
fn said(stderr: &str) -> String {
    let last = stderr.trim();
    scrub(last.strip_prefix("kuri-pub-setup: ").unwrap_or(last))
}

/// Whether a file is there, and not empty.
fn there(engine: &dyn Engine, container: &str, path: &str) -> Result<bool, String> {
    Ok(engine.exec(container, &["test", "-s", path], b"")?.ok())
}

/// `text` as a code to scan, black on white whatever the terminal's own
/// colours are, so that a camera reads it the right way round.
pub fn code(text: &str) -> Option<String> {
    let code = qrcode::QrCode::with_error_correction_level(text, qrcode::EcLevel::L).ok()?;
    let drawn = code.render::<qrcode::render::unicode::Dense1x2>().build();
    let lines = drawn.lines().map(|l| format!("\x1b[30;107m{l}\x1b[0m\n"));
    Some(lines.collect())
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::fake::{self, Fake};
    use crate::network::Block;
    use serde_json::Value;

    fn quiet(_: &str) {}

    fn begun() -> (Fake, Home) {
        let b = fake::home();
        (Fake::new(&b), b.home.unwrap())
    }

    fn elsewhere() -> Subnet {
        let taken = [Block::parse("172.31.0.0/16").unwrap()];
        Subnet::pick(&taken).unwrap()
    }

    /// The lines of the log that say who a ticket was left for.
    fn left(log: &[String]) -> Vec<String> {
        log.iter()
            .filter(|l| l.contains(" leave "))
            .map(|l| {
                let who = l.split(' ').nth(1).unwrap();
                format!("{who} {}", l.rsplit(' ').next().unwrap())
            })
            .collect()
    }

    #[test]
    fn the_manifest_runs_what_is_asked_here() {
        let m = Manifest::home();
        let runs = |c: &str| {
            let c = m.container(c).unwrap().1;
            let words = c.entrypoint.iter().chain(&c.command).flatten();
            words.cloned().collect::<Vec<_>>()
        };
        assert!(runs("gateway").starts_with(&GATEWAY.map(String::from)));
        assert_eq!(runs("setup"), SETUP.map(String::from));
        assert_eq!(
            begun().1.first(),
            ["gateway", "dot", "files", "library", "follower"],
            "and nothing else waits for a ticket"
        );
    }

    #[test]
    fn each_program_is_let_in_once() {
        let (engine, home) = begun();
        home.let_in(&engine, Subnet::DEFAULT, None, &quiet).unwrap();
        let log = engine.log();
        assert_eq!(
            left(&log),
            [
                "dot /data/state/gateway.ticket",
                "files /data/state/own/gateway.ticket",
                "library /state/gateway.ticket",
                "follower /state/own/home.ticket"
            ]
        );
        assert!(
            log[6].ends_with("pair service follower --app pub/on_channel --app pub/channels --app pub/versions --app pub/manifest --app pub/get"),
            "{log:#?}"
        );
        assert!(!log.iter().any(|l| l.contains("secret")), "{log:#?}");
        let again = home.let_in(&engine, Subnet::DEFAULT, Some(Subnet::DEFAULT), &quiet);
        assert_eq!(again, Ok(()));
        assert_eq!(engine.log(), [""; 0]);
        // One that is not in, though the others are.
        let kept = ("dot".to_string(), "/data/state/gateway".to_string());
        engine.world().home.files.remove(&kept);
        home.let_in(&engine, Subnet::DEFAULT, Some(Subnet::DEFAULT), &quiet)
            .unwrap();
        assert_eq!(left(&engine.log()), ["dot /data/state/gateway.ticket"]);
    }

    #[test]
    fn they_are_let_in_again_where_the_gateway_is_elsewhere() {
        let (engine, home) = begun();
        home.let_in(&engine, Subnet::DEFAULT, None, &quiet).unwrap();
        // What setup did when the depot was added, and the drive was not.
        let depot = ("files".to_string(), "/data/state/depot/gateway".to_string());
        engine.world().home.files.insert(depot);
        engine.log();
        home.let_in(&engine, elsewhere(), Some(Subnet::DEFAULT), &quiet)
            .unwrap();
        let log = engine.log();
        assert_eq!(left(&log).len(), 5, "{log:#?}");
        assert!(left(&log).contains(&"files /data/state/depot/gateway.ticket".into()));
        // They look for a ticket when they start.
        let restarted: Vec<_> = log.iter().filter(|l| l.starts_with("restart ")).collect();
        assert_eq!(
            restarted,
            [
                "restart dot",
                "restart files",
                "restart library",
                "restart follower"
            ]
        );
    }

    #[test]
    fn one_that_is_not_let_in_is_said_and_its_ticket_is_not() {
        let (engine, home) = begun();
        engine.world().home.deaf = true;
        let e = home
            .let_in(&engine, Subnet::DEFAULT, None, &quiet)
            .unwrap_err();
        assert!(e.contains("did not let dot in"), "{e}");
        assert!(!e.contains("secret"), "{e}");
        let (engine, home) = begun();
        let ask = "exec gateway kuri-link-gateway";
        engine
            .world()
            .broken
            .insert(ask.into(), "it is full".into());
        let e = home
            .let_in(&engine, Subnet::DEFAULT, None, &quiet)
            .unwrap_err();
        assert!(e.contains("no ticket for dot: it is full"), "{e}");
    }

    #[test]
    fn what_an_owner_took_away_is_not_added_again() {
        let (engine, home) = begun();
        let mut remembered = Remembered::default();
        let mut kept = 0;
        let mut keep = |_: &Remembered| {
            kept += 1;
            Ok(())
        };
        home.add_services(&engine, &mut remembered, &mut keep)
            .unwrap();
        assert_eq!(remembered.added, FIRST);
        assert!(engine.world().home.services.contains("pub"));
        engine.world().home.services.clear();
        home.add_services(&engine, &mut remembered, &mut keep)
            .unwrap();
        assert!(engine.world().home.services.is_empty());
        assert_eq!(kept, 2, "each is remembered once it is done");
    }

    #[test]
    fn a_home_has_one_first_owner_and_a_stopped_run_is_finished() {
        let (engine, home) = begun();
        let owner = fake::home_answers().home.unwrap().owner;
        home.first_owner(&engine, owner.as_ref()).unwrap();
        let ana = engine.world().home.person("ana").clone();
        assert_eq!(
            (&ana["owner"], &ana["minor"], &ana["display"]),
            (&json!(true), &json!(false), &json!("Ana"))
        );
        engine.log();
        home.first_owner(&engine, owner.as_ref()).unwrap();
        assert_eq!(engine.log(), [""; 0]);
        // It was stopped between the two.
        engine.world().home.person("ana")["display"] = Value::Null;
        home.first_owner(&engine, owner.as_ref()).unwrap();
        assert_eq!(engine.log().len(), 1);
        // The household is its owners': another by now has the say.
        engine.world().home.person("ana")["person"] = json!("bo");
        home.first_owner(&engine, owner.as_ref()).unwrap();
        assert_eq!(engine.log(), [""; 0]);
        engine.world().home.persons.clear();
        let e = home.first_owner(&engine, None).unwrap_err();
        assert!(e.contains("nobody has the say"), "{e}");
    }

    #[test]
    fn a_new_link_takes_the_place_of_one_not_used() {
        let (engine, home) = begun();
        let owner = fake::home_answers().home.unwrap().owner;
        home.first_owner(&engine, owner.as_ref()).unwrap();
        assert_eq!(home.owners(&engine), Ok(vec![("ana".into(), false)]));
        let first = home.link(&engine, "ana").unwrap();
        assert_eq!(home.used(&engine, "ana", &first.name), Ok(None));
        let second = home.link(&engine, "ana").unwrap();
        assert_ne!(first.url, second.url);
        assert_eq!(home.used(&engine, "ana", &first.name), Ok(Some(false)));
        // Its ticket goes, and the device is there.
        let device = json!({"tickets": [], "devices": [{"device": "k", "role": "setup"}]});
        for (k, v) in device.as_object().unwrap() {
            engine.world().home.person("ana")[k] = v.clone();
        }
        assert_eq!(home.used(&engine, "ana", &second.name), Ok(Some(true)));
        assert_eq!(home.owners(&engine), Ok(vec![("ana".into(), true)]));
        // Only an owner opens the setup page.
        engine.world().home.person("ana")["owner"] = json!(false);
        assert!(home.link(&engine, "ana").is_err());
        assert!(home.link(&engine, "eve").is_err());
    }

    #[test]
    fn a_code_is_dark_on_light() {
        let drawn = code("https://setup-home.local/#kurilink-x").unwrap();
        let lines: Vec<&str> = drawn.lines().collect();
        // Four modules of quiet, and then a corner's square.
        assert!(lines[0].starts_with("\u{1b}[30;107m     "), "{drawn}");
        let corner = "\u{1b}[30;107m    \u{2588}\u{2580}\u{2580}\u{2580}\u{2580}\u{2580}\u{2588}";
        assert!(lines[2].starts_with(corner), "{drawn}");
        assert!(lines.iter().all(|l| l.ends_with("\u{1b}[0m")));
    }
}
