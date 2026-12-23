// SPDX-License-Identifier: BSD-3-Clause

//! Bringing an install up, or in line with its answers: the images, the
//! databases, the login, and then every service. Each step does only what is
//! not done yet, so a run that failed halfway is mended by running it
//! again, and one with nothing to do changes nothing.

use std::collections::BTreeMap;
use std::net::IpAddr;
use std::path::Path;
use std::time::{Duration, Instant};

use crate::blueprint::Blueprint;
use crate::engine::{Engine, Seen};
use crate::facts::scrub;
use crate::file_server::{self, FileServer, Known, Reached};
use crate::home::{Home, Remembered, Settled};
use crate::install::{self, Install, State};
use crate::lair::Lair;
use crate::manifest::Bundled;
use crate::network::{Block, Subnet};
use crate::render::PREPARE;
use crate::secrets::{new_id, Secrets};

/// How long all of the containers may take to come up, how long one may be
/// down before it is said to have failed, and how often to look.
const COME_UP: Duration = Duration::from_secs(if cfg!(test) { 1 } else { 15 * 60 });
const STAY_DOWN: Duration = Duration::from_secs(if cfg!(test) { 0 } else { 60 });
const LOOK: Duration = Duration::from_millis(if cfg!(test) { 1 } else { 2000 });
/// How often to say what is being waited for.
pub const TELL: Duration = Duration::from_secs(20);
/// How much of a failed container's messages to show.
const LAST_MESSAGES: u32 = 15;

pub struct Apply<'a> {
    pub install: &'a Install,
    pub engine: &'a dyn Engine,
    pub blueprint: &'a Blueprint,
    pub secrets: Secrets,
    pub state: State,
    /// Tells the person what is being done.
    pub say: &'a dyn Fn(&str),
    /// Signs in to the home's file server.
    pub reach: &'a file_server::Reach,
}

impl Apply<'_> {
    /// Brings everything up, and waits until it is. `renew` names clients of
    /// the login that must have a new secret. Returns the first
    /// administrator's link, if the login made them one now. Should a later
    /// step fail, it is not lost: the state says that no one has had it, and
    /// the login can make another.
    pub fn bring_up(&mut self, renew: &[String]) -> Result<Option<String>, String> {
        let b = self.blueprint;
        self.fetch()?;
        self.back_up_before_new_versions()?;
        self.write()?;
        self.claim()?;
        self.install.keep_current(b)?;

        if !b.first.is_empty() {
            let first: Vec<&str> = b.first.keys().map(String::as_str).collect();
            (self.say)(&format!("Starting {}", first.join(" and ")));
            self.start(&first)?;
            self.run_in(&b.first)?;
        }

        let mut link = None;
        let mut without_hook = Vec::new();
        if let Some(lair) = &b.lair {
            (link, without_hook) = self.sign_in(lair, renew)?;
        }
        if let Some(home) = &b.home {
            self.move_in(home)?;
        }

        (self.say)("Starting every service; the first time takes a few minutes");
        self.start(&[])?;
        self.run_in(&b.then)?;
        if let (Some(lair), false) = (&b.lair, without_hook.is_empty()) {
            lair.hook(self.engine, &self.secrets, &without_hook)?;
        }
        Ok(link)
    }

    /// Sets the login up, and has it know every service. Returns the first
    /// administrator's link, if there is one now, and the services that it
    /// has yet to be told how to reach.
    fn sign_in(
        &mut self,
        lair: &Lair,
        renew: &[String],
    ) -> Result<(Option<String>, Vec<String>), String> {
        (self.say)("Setting up the login");
        self.start(&lair.needs.iter().map(String::as_str).collect::<Vec<_>>())?;
        let mut admin = None;
        let registered = lair.register(self.engine, &mut self.secrets, renew, &mut admin);
        let mut link = None;
        if let Some(a) = admin {
            self.state.first_admin = Some(install::FirstAdmin {
                member: a.member,
                link_shown: a.setup_link.is_none(),
            });
            link = a.setup_link;
            self.install.keep_state(&self.state)?;
        }
        let without_hook = registered?;
        self.write()?;
        Ok((link, without_hook))
    }

    /// Has the home's gateway let every program in, and the household have
    /// an owner. None of them is up before it was let in.
    fn move_in(&mut self, home: &Home) -> Result<(), String> {
        let b = self.blueprint;
        let mut remembered = self.state.home.clone().unwrap_or_default();
        (self.say)("Starting the home's gateway");
        // The engine makes no container whose folder is not there.
        let made = self.engine.task(PREPARE, &[], b"")?;
        if !made.ok() {
            let said = self.secrets.hide(&scrub_lines(&made.stderr));
            return Err(format!("the folder for your files is not ready: {said}"));
        }
        let first = home.first();
        self.up(&first)?;
        home.let_in(self.engine, b.network, remembered.network, self.say)?;
        remembered.network = Some(b.network);
        self.remember(&remembered)?;
        self.wait(&first)?;
        let elsewhere = b.answers.home.as_ref().and_then(|h| h.elsewhere.as_ref());
        match elsewhere {
            Some(e) => self.file_server(home, e.address, &mut remembered)?,
            // If they are put on one again, it is let in again.
            None => remembered.file_server = None,
        }
        self.remember(&remembered)?;
        (self.say)("Setting up the household");
        self.start(&[&home.setup])?;
        let engine = self.engine;
        let mut keep = |r: &Remembered| self.remember(r);
        home.add_services(engine, &mut remembered, &mut keep)?;
        let owner = b.answers.home.as_ref().and_then(|h| h.owner.as_ref());
        home.first_owner(engine, owner)
    }

    /// Has the file server run what the household's files need, and find the
    /// gateway at `address`. Nobody signs in there if nothing is new.
    fn file_server(
        &self,
        home: &Home,
        address: IpAddr,
        remembered: &mut Remembered,
    ) -> Result<(), String> {
        const ASK: &str = "`zerg install` asks about the file server";
        let server = FileServer::read(self.install.dir())?;
        let server = server.ok_or_else(|| format!("nothing is known of it here: {ASK}"))?;
        let agreed = server.agreed.as_ref();
        let agreed = agreed.ok_or_else(|| format!("nothing was agreed for it yet: {ASK}"))?;
        let image = home.image.as_deref().unwrap_or_default();
        let id = self.engine.image_id(image)?;
        let id = id.ok_or_else(|| format!("{image} is not on this machine"))?;
        let as_of = server.as_of(&id);
        let before = remembered.file_server.as_ref();
        if before.is_some_and(|b| b.address == address && b.as_of == as_of) {
            return Ok(());
        }
        let known = match before {
            None => Known::Never,
            Some(b) if b.address != address => Known::Elsewhere,
            Some(_) => Known::Yes,
        };
        (self.say)("Setting up the file server");
        let Reached { there, machine } = (self.reach)(&server)?;
        let held = format!("{id} {}", machine.processor);
        let work = self.install.dir().join(".file-server");
        let release =
            || file_server::release(self.engine, image, machine.processor, held.clone(), &work);
        file_server::put_up(&*there, &machine, agreed, &held, release, self.say)?;
        let ticket = |_: &str| home.ticket(self.engine, &["back-end"], "the file server");
        file_server::let_in(&*there, &machine, agreed, known, &ticket, self.say)?;
        remembered.file_server = Some(Settled {
            address,
            as_of,
            at_boot: file_server::at_boot(&machine, agreed),
        });
        Ok(())
    }

    fn remember(&mut self, home: &Remembered) -> Result<(), String> {
        self.state.home = Some(home.clone());
        self.install.keep_state(&self.state)
    }

    /// Gets the images that are not on this machine yet. Those of a bundle
    /// must be: whatever else could be had under their names is not what the
    /// release was signed with.
    fn fetch(&self) -> Result<(), String> {
        let b = self.blueprint;
        let mut others = Vec::new();
        for bundled in &b.bundled {
            others.extend(find(self.engine, bundled)?);
        }
        if !others.is_empty() {
            return Err(with_hint(
                &format!("not the images of this release:\n{}", others.join("\n")),
                Some(LOAD.into()),
            ));
        }
        let mut missing = Vec::new();
        for image in &b.images {
            if self.engine.image_id(image)?.is_none() {
                missing.push(image);
            }
        }
        for (n, image) in missing.iter().enumerate() {
            (self.say)(&format!(
                "Fetching {image} ({} of {})",
                n + 1,
                missing.len()
            ));
            let out = self.engine.pull(image)?;
            if !out.ok() {
                let mut text = format!(
                    "the image {image} could not be fetched: {}",
                    scrub(out.stderr.trim())
                );
                if let Some((name, digest)) = image.split_once('@') {
                    if let Some(id) = self.engine.image_id(name)? {
                        text += &format!(
                            "\nThe image that is {name} on this machine was not taken for it: its id is {id}, and Docker does not know it as {digest}"
                        );
                    }
                }
                return Err(with_hint(&text, pull_hint(image, &out.stderr)));
            }
        }
        Ok(())
    }

    /// Newer versions change what they keep, and an older one may not read
    /// it after: the way back is a backup from just before.
    fn back_up_before_new_versions(&self) -> Result<(), String> {
        let Some(good) = self.install.applied(install::Which::Good)? else {
            return Ok(());
        };
        if good.images == self.blueprint.images {
            return Ok(());
        }
        let up = |s: &Seen| s.name == good.backup && s.state == "running";
        if !self.engine.seen()?.iter().any(up) {
            return Ok(());
        }
        (self.say)("Backing up, before other versions are started");
        crate::backup::now(self.engine, &self.secrets, &good.backup).map_err(|e| {
            format!("{e}\nNothing was changed: the way back from other versions is a backup from before them.")
        })
    }

    /// Sees to it that the data directory is this install's, before anything
    /// is written there: not another's, nor one with a person's own files,
    /// nor the empty place where a disk is not connected.
    fn claim(&mut self) -> Result<(), String> {
        let id = match &self.state.id {
            Some(id) => id.clone(),
            None => {
                let id = new_id()?;
                self.state.id = Some(id.clone());
                self.install.keep_state(&self.state)?;
                id
            }
        };
        let dir = &self.blueprint.answers.data_dir;
        let before = self.state.data_dir.clone();
        let known = if before.is_some() { "known" } else { "new" };
        let input = format!("{id}\n");
        let out = self
            .engine
            .task(PREPARE, &["claim", known], input.as_bytes())?;
        match (out.code, before) {
            (Some(0), before) => {
                if before.as_ref() != Some(dir) {
                    self.state.data_dir = Some(dir.clone());
                    self.install.keep_state(&self.state)?;
                }
                Ok(())
            }
            (Some(3), _) => Err(format!(
                "{dir} has the data of another install, which opens only with that one's secrets. Choose another data directory with `zerg setup`; or run zerg in the directory of that install, or restore its last backup (`zerg restore`)"
            )),
            (Some(4), Some(before)) if before == *dir => Err(format!(
                "{dir} is empty, and this install had its data there. If it is on a disk of its own, connect that, and run this again. To begin anew, with nothing of it, copy {} to a new directory and run `zerg apply` there",
                install::ANSWERS
            )),
            (Some(4), Some(before)) => Err(install::to_move(self.install.dir(), &before, dir)),
            (Some(5), _) => Err(format!(
                "{dir} is not empty, and what is there is not Zerg's: choose another data directory with `zerg setup`"
            )),
            _ => {
                let said = self.secrets.hide(&scrub_lines(&out.stderr));
                Err(with_hint(
                    &format!("{dir} could not be made ready for the data: {said}"),
                    hint(&said),
                ))
            }
        }
    }

    /// Writes the files the containers run from, with the secrets there are
    /// by now.
    fn write(&self) -> Result<usize, String> {
        self.blueprint
            .rendered
            .write(self.install.dir(), &self.secrets)
    }

    /// Starts the containers named, or all, and waits until each is up, or
    /// has done what it is for.
    fn start(&self, containers: &[&str]) -> Result<(), String> {
        self.up(containers)?;
        self.wait(containers)
    }

    /// The same, without waiting.
    fn up(&self, containers: &[&str]) -> Result<(), String> {
        let out = self.engine.up(containers)?;
        if !out.ok() {
            // Compose says which container, and not why: that is in what the
            // container itself said.
            for s in self.engine.seen()? {
                let failed = match self.blueprint.jobs.contains(&s.name) {
                    true => s.state == "exited" && s.exit_code != 0,
                    false => s.health == "unhealthy" || down(&s),
                };
                if failed && out.stderr.contains(&s.name) {
                    return Err(self.explain(&s));
                }
            }
            let said = self.secrets.hide(&scrub_lines(&out.stderr));
            return Err(with_hint(
                &format!("the services could not be started: {said}"),
                hint(&said),
            ));
        }
        Ok(())
    }

    fn wait(&self, only: &[&str]) -> Result<(), String> {
        let b = self.blueprint;
        let wanted: Vec<&String> = b
            .services
            .iter()
            .chain(&b.jobs)
            .filter(|c| only.is_empty() || only.contains(&c.as_str()))
            .collect();
        let start = Instant::now();
        let mut told = start;
        let mut down_since: BTreeMap<String, Instant> = BTreeMap::new();
        loop {
            let seen = self.engine.seen()?;
            let mut waiting = Vec::new();
            for name in &wanted {
                let Some(s) = seen.iter().find(|s| s.name == **name) else {
                    return Err(format!("{name} is not there: another program removed it"));
                };
                if b.jobs.contains(*name) {
                    match (s.state.as_str(), s.exit_code) {
                        ("exited", 0) => {}
                        ("exited" | "dead", _) => return Err(self.explain(s)),
                        _ => waiting.push(s),
                    }
                } else if s.state == "running"
                    // What is wrong with the backups is mended and told once
                    // everything else runs.
                    && (matches!(s.health.as_str(), "" | "healthy") || **name == b.backup)
                {
                    down_since.remove(*name);
                } else {
                    // One that is starting may take its time; one that fell
                    // over may be started again, and get up.
                    if down(s) || s.health == "unhealthy" {
                        let since = *down_since
                            .entry((*name).clone())
                            .or_insert_with(Instant::now);
                        if since.elapsed() >= STAY_DOWN {
                            return Err(self.explain(s));
                        }
                    }
                    waiting.push(s);
                }
            }
            let Some(first) = waiting.first() else {
                return Ok(());
            };
            if start.elapsed() >= COME_UP {
                return Err(self.explain(first));
            }
            if told.elapsed() >= TELL {
                told = Instant::now();
                let names: Vec<&str> = waiting.iter().map(|s| s.name.as_str()).collect();
                (self.say)(&format!("Waiting for {}", names.join(", ")));
            }
            std::thread::sleep(LOOK);
        }
    }

    fn run_in(&self, commands: &BTreeMap<String, Vec<String>>) -> Result<(), String> {
        for (container, command) in commands {
            let command: Vec<&str> = command.iter().map(String::as_str).collect();
            let out = self.engine.exec(container, &command, b"")?;
            for line in out.stdout.lines().filter(|l| !l.trim().is_empty()) {
                (self.say)(&self.secrets.hide(line));
            }
            if !out.ok() {
                let said = self.secrets.hide(&scrub_lines(&out.stderr));
                return Err(with_hint(
                    &format!("{container} could not be set up:\n{said}"),
                    hint(&said),
                ));
            }
        }
        Ok(())
    }

    /// Why a container is not up, in words, with the last it said.
    fn explain(&self, s: &Seen) -> String {
        let name = &s.name;
        let what = if self.engine.out_of_memory(name) {
            format!("{name} was stopped: it needed more memory than it may take")
        } else {
            match (s.state.as_str(), s.health.as_str()) {
                ("running", "unhealthy") => {
                    format!("{name} runs, but does not answer as it should")
                }
                ("running", _) => format!("{name} did not become ready in time"),
                ("created", _) => format!("{name} was not started"),
                (_, _) => format!("{name} stopped, with exit code {}", s.exit_code),
            }
        };
        let said = self
            .secrets
            .hide(&scrub_lines(&self.engine.logs(name, LAST_MESSAGES)));
        let mut text = what;
        if !said.is_empty() {
            text += &format!("\nThe last it said:\n{}", indent(&said));
        }
        with_hint(&text, hint(&said))
    }
}

/// What a person can do when an image of the release's bundle is not there.
pub const LOAD: &str = "load the bundle it is from again, with `zerg-bundle load`";

/// Finds an image that a bundle brought, whatever has the name it came with
/// by now, and gives it one that no other image is given. Returns in words
/// what is there instead, if it is not.
pub fn find(engine: &dyn Engine, image: &Bundled) -> Result<Option<String>, String> {
    let is = |name: &str| -> Result<bool, String> {
        Ok(engine
            .image_id(name)?
            .is_some_and(|id| image.ids.contains(&id)))
    };
    if is(&image.name)? {
        return Ok(None);
    }
    for id in &image.ids {
        if is(id)? {
            let out = engine.tag(id, &image.name)?;
            return match out.ok() {
                true => Ok(None),
                false => Err(format!(
                    "{} could not be named {}: {}",
                    image.named,
                    image.name,
                    scrub(out.stderr.trim())
                )),
            };
        }
    }
    let there = match engine.image_id(&image.named)? {
        Some(id) => format!(
            "is another image here: its id is {id}, and not {}",
            image.ids.join(" or ")
        ),
        None => "is not on this machine".into(),
    };
    Ok(Some(format!("  {} {there}", image.named)))
}

fn down(s: &Seen) -> bool {
    matches!(
        s.state.as_str(),
        "exited" | "restarting" | "dead" | "paused" | "removing"
    )
}

fn indent(text: &str) -> String {
    text.lines()
        .map(|l| format!("  {l}"))
        .collect::<Vec<_>>()
        .join("\n")
}

/// Every line without the credentials a URL in it may have, and not too
/// long; empty lines go.
fn scrub_lines(text: &str) -> String {
    text.lines()
        .map(|l| scrub(l.trim_end()))
        .filter(|l| !l.is_empty())
        .collect::<Vec<_>>()
        .join("\n")
}

fn with_hint(text: &str, hint: Option<String>) -> String {
    match hint {
        Some(h) => format!("{text}\nWhat to do: {h}"),
        None => text.to_string(),
    }
}

/// What a person can do about a failure, by what was said of it.
fn hint(said: &str) -> Option<String> {
    let s = said.to_lowercase();
    let any = |words: &[&str]| words.iter().any(|w| s.contains(w));
    let hint = if any(&["no space left on device", "disk full", "not enough space"]) {
        "the disk is full: make room on the disk of the data directory, and of /var/lib/docker"
    } else if any(&[
        "port is already allocated",
        "address already in use",
        "bind: ",
    ]) {
        "another program uses a port the entry needs: stop it, or run `zerg setup` again, which asks for another port"
    } else if any(&["pool overlaps with other one", "invalid pool request"]) {
        "another network has the addresses of the internal one: put a free one in state.json, as in \"network\": \"192.168.77.0/24\""
    } else if any(&[
        "cannot connect to the docker daemon",
        "is the docker daemon running",
    ]) {
        "start Docker: `sudo systemctl enable --now docker`"
    } else if any(&["cannot allocate memory", "out of memory"]) {
        "this machine has too little free memory: stop other programs, or give it more"
    } else if any(&["read-only file system"]) {
        "a disk is mounted read-only: that of the data directory, or of the backup directory"
    } else if any(&["exec format error"]) {
        "an image is for another kind of processor than this machine's"
    } else {
        return None;
    };
    Some(hint.into())
}

/// What a person can do about an image that could not be fetched.
fn pull_hint(image: &str, said: &str) -> Option<String> {
    let s = said.to_lowercase();
    let any = |words: &[&str]| words.iter().any(|w| s.contains(w));
    let registry = registry(image);
    Some(if any(&["toomanyrequests", "rate limit"]) {
        format!("{registry} lets each address fetch so many images an hour: wait, or sign in with `docker login`")
    } else if any(&[
        "unauthorized",
        "denied",
        "authentication required",
        "no basic auth",
    ]) {
        format!("{registry} gives this image only to who signs in, or has none of that name: `docker login {registry}`, as the user who runs zerg, or correct the name with `zerg setup`")
    } else if any(&["manifest unknown", "not found", "manifest for"]) && !any(&["no such host"]) {
        "there is no image of that name and version: correct it with `zerg setup`".to_string()
    } else if any(&["no matching manifest"]) {
        "there is no such image for this machine's kind of processor".to_string()
    } else if any(&[
        "no such host",
        "timeout",
        "timed out",
        "connection refused",
        "network is unreachable",
        "tls:",
        "eof",
        "temporary failure",
    ]) {
        format!("this machine does not reach {registry}: check its connection to the Internet, and if it needs a proxy, that Docker knows of it (https://docs.docker.com/engine/daemon/proxy/)")
    } else {
        return hint(said);
    })
}

/// The registry an image is from: the part before the first `/`, if it is a
/// host.
fn registry(image: &str) -> &str {
    match image.split_once('/') {
        Some((host, _)) if host.contains(['.', ':']) || host == "localhost" => host,
        _ => "docker.io",
    }
}

/// The internal network of an install that has none yet: one that neither
/// this machine's routes nor Docker's other networks use.
pub fn pick_network(engine: &dyn Engine) -> Result<Subnet, String> {
    let mut taken = engine.networks()?;
    // Where there is no such file, Docker's own networks are all there is
    // to go by; it refuses one that overlaps another of its own.
    if let Ok(routes) = std::fs::read_to_string(Path::new("/proc/net/route")) {
        taken.extend(parse_routes(&routes));
    }
    Subnet::pick(&taken).ok_or_else(|| {
        "no free network was found for the services: put a private one in state.json, as in \"network\": \"192.168.77.0/24\"".into()
    })
}

/// The networks in `/proc/net/route`, but for the default route, which is
/// everything.
fn parse_routes(table: &str) -> Vec<Block> {
    table
        .lines()
        .skip(1)
        .filter_map(|line| {
            let columns: Vec<&str> = line.split_whitespace().collect();
            // The address as it is in memory, read as one of this machine's
            // numbers.
            let hex = |s: &str| u32::from_str_radix(s, 16).ok().map(u32::from_be);
            let (address, mask) = (hex(columns.get(1)?)?, hex(columns.get(7)?)?);
            let prefix = mask.leading_ones();
            (prefix > 0)
                .then(|| Block::parse(&format!("{}/{prefix}", std::net::Ipv4Addr::from(address))))
                .flatten()
        })
        .collect()
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::answers::{Answers, Provider};
    use crate::fake::{answers, blueprint, small, Fake};
    use crate::files::Scratch;
    use crate::install::Which;
    use crate::manifest::Manifest;
    use crate::release::tests::{id, of_a_release};

    struct Dir(Scratch);

    impl Dir {
        fn new(name: &str) -> Dir {
            Dir(Scratch::new(&format!("apply-{name}")))
        }

        /// One run, as `zerg apply` makes it, and what it told the person.
        fn run(&self, engine: &Fake, b: &Blueprint) -> (Result<Option<String>, String>, State) {
            let install = Install::open(&self.0, || panic!("no other run")).unwrap();
            let needed: Vec<_> = b.secrets.iter().collect();
            let (secrets, _) = Secrets::open(&self.0.join("secrets"), &needed).unwrap();
            let mut apply = Apply {
                install: &install,
                engine,
                blueprint: b,
                secrets,
                state: install.state().unwrap(),
                say: &|_| {},
                reach: &|_| Err("there is no file server here".into()),
            };
            let done = apply.bring_up(&[]);
            if done.is_ok() {
                install.keep_good(b).unwrap();
            }
            assert_eq!(install.state().unwrap(), apply.state, "it is kept");
            (done, apply.state)
        }

        fn env(&self, container: &str) -> String {
            std::fs::read_to_string(self.0.join(format!("env/{container}.env"))).unwrap()
        }
    }

    fn at(log: &[String], line: &str) -> usize {
        log.iter()
            .position(|l| l.starts_with(line))
            .unwrap_or_else(|| panic!("no {line:?} in {log:#?}"))
    }

    #[test]
    fn a_tier_with_no_login_starts_without_one() {
        let dir = Dir::new("small");
        let b = small();
        let engine = Fake::new(&b);
        let (done, state) = dir.run(&engine, &b);
        assert_eq!(done, Ok(None));
        assert_eq!(state.first_admin, None);
        let log = engine.log();
        let ups: Vec<_> = log.iter().filter(|l| l.starts_with("up")).collect();
        assert_eq!(ups, ["up "], "one start, of everything: {log:#?}");
    }

    #[test]
    fn the_databases_come_first_then_the_login_then_the_rest() {
        let dir = Dir::new("order");
        let b = blueprint(&answers());
        let engine = Fake::new(&b);
        let (done, state) = dir.run(&engine, &b);
        assert!(done.unwrap().unwrap().starts_with("https://"));
        let admin = state.first_admin.unwrap();
        assert_eq!(admin.member, "mem_1");
        assert!(!admin.link_shown);

        let log = engine.log();
        let order = [
            "pull ",
            "task prepare claim",
            "up mariadb postgres",
            "exec postgres sh /zerg/databases.sh",
            "up postgres lair-migrate prepare",
            "task lair-apply",
            "up ",
            "exec bookstack s6-setuidgid abc php /zerg/zerg.php setup",
            "exec bookstack s6-setuidgid abc php /zerg/zerg.php token",
        ];
        // Each after the one before; the last `up` is the one of everything.
        let mut from = 0;
        for line in order {
            let found = log[from..]
                .iter()
                .position(|l| {
                    if line == "up " {
                        l == line
                    } else {
                        l.starts_with(line)
                    }
                })
                .unwrap_or_else(|| panic!("no {line:?} after {from} in {log:#?}"));
            from += found + 1;
        }
        assert_eq!(
            log.iter().filter(|l| l.starts_with("pull ")).count(),
            b.images.len()
        );
        assert!(at(&log, "exec mariadb sh /zerg/restore.sh") < at(&log, "task lair-apply"));

        // Every client has what the login made for it.
        let clients = engine.world().login.clients.clone();
        for (container, key) in [
            ("grafana", "metrics"),
            ("bookstack", "wiki"),
            ("oauth2-proxy", "entry"),
        ] {
            let env = dir.env(container);
            assert!(env.contains(&clients[key].id), "{container}");
            assert!(env.contains(&clients[key].secret), "{container}");
        }
    }

    #[test]
    fn a_run_with_nothing_to_do_changes_nothing() {
        let dir = Dir::new("again");
        let b = blueprint(&answers());
        let engine = Fake::new(&b);
        dir.run(&engine, &b).0.unwrap();
        engine.log();
        let files = |dir: &Path| -> BTreeMap<_, _> {
            crate::files::walk(dir)
                .into_iter()
                .map(|p| {
                    (
                        p.clone(),
                        (
                            std::fs::read(&p).unwrap(),
                            std::fs::metadata(&p).unwrap().modified().unwrap(),
                        ),
                    )
                })
                .collect()
        };
        let before = files(&dir.0);
        let (done, _) = dir.run(&engine, &b);
        assert_eq!(done, Ok(None), "the link is given once");
        let log = engine.log();
        assert!(
            !log.iter().any(|l| l.contains("pull")
                || l.contains("--rotate")
                || l.contains("token")
                || l.contains("backup")),
            "{log:#?}"
        );
        let after = files(&dir.0);
        let changed: Vec<_> = after
            .iter()
            .filter(|(p, f)| before.get(*p) != Some(f))
            .map(|(p, _)| p.strip_prefix(&*dir.0).unwrap().display().to_string())
            .filter(|p| p != ".lock")
            .collect();
        assert_eq!(changed, Vec::<String>::new());
        assert_eq!(before.len(), after.len());
    }

    #[test]
    fn an_image_that_cannot_be_fetched_changes_nothing_and_says_what_to_do() {
        let dir = Dir::new("pull");
        let b = blueprint(&answers());
        let engine = Fake::new(&b);
        engine.world().broken.insert(
            "pull registry.example/lair:1.0".into(),
            "Error response from daemon: pull access denied for lair".into(),
        );
        let (done, _) = dir.run(&engine, &b);
        let e = done.unwrap_err();
        assert!(e.contains("registry.example/lair:1.0"), "{e}");
        assert!(e.contains("docker login registry.example"), "{e}");
        assert!(!engine.log().iter().any(|l| l.starts_with("up")));
        assert!(!dir.0.join("compose.yaml").exists());
        assert!(!dir.0.join("history").exists());
    }

    /// What an install from a release's bundle is made of, and an engine
    /// with the images it brought.
    fn bundled(name: &str) -> (Blueprint, Fake) {
        let mut a = answers();
        a.images.clear();
        let b = Blueprint::new(&of_a_release(name), &a, Subnet::DEFAULT).unwrap();
        assert_eq!(b.bundled.len(), b.images.len());
        let engine = Fake::new(&b);
        for i in &b.bundled {
            // As Docker's older image store knows it.
            let id = i.ids[1].clone();
            engine.world().images.insert(i.named.clone(), id);
        }
        (b, engine)
    }

    #[test]
    fn a_bundles_images_are_never_fetched() {
        let dir = Dir::new("bundled");
        let (b, engine) = bundled("apply-bundled");
        dir.run(&engine, &b).0.unwrap();
        let log = engine.log();
        assert!(!log.iter().any(|l| l.starts_with("pull")), "{log:#?}");
        // What runs is named for its content, so that another image under
        // the old name is not started in its place, now or later.
        let compose = std::fs::read_to_string(dir.0.join("compose.yaml")).unwrap();
        for i in &b.bundled {
            assert!(compose.contains(&format!("{}\n", i.name)), "{}", i.name);
            assert!(!compose.contains(&format!("{}\n", i.named)), "{}", i.named);
            let other = "sha256:other".to_string();
            engine.world().images.insert(i.named.clone(), other);
        }
        dir.run(&engine, &b).0.unwrap();
        let log = engine.log();
        assert!(!log.iter().any(|l| l.starts_with("tag")), "{log:#?}");
    }

    #[test]
    fn an_image_that_is_not_the_one_the_release_names_is_refused() {
        let dir = Dir::new("other-image");
        let (b, engine) = bundled("apply-other-image");
        let caddy = b.bundled.iter().find(|i| i.named.contains("caddy"));
        let lair = b.bundled.iter().find(|i| i.named.contains("lair"));
        let (caddy, lair) = (caddy.unwrap(), lair.unwrap());
        {
            let mut w = engine.world();
            let other = "sha256:other".to_string();
            w.images.insert(caddy.named.clone(), other.clone());
            // Nor under the name it is given here.
            w.images.insert(caddy.name.clone(), other);
            w.images.remove(&lair.named);
        }
        let e = dir.run(&engine, &b).0.unwrap_err();
        let line = format!(
            "{} is another image here: its id is sha256:other, and not {} or {}",
            caddy.named, caddy.ids[0], caddy.ids[1]
        );
        assert!(e.contains(&line), "{e}");
        assert!(e.contains(&format!("{} is not on this machine", lair.named)));
        assert!(e.contains("zerg-bundle load"), "{e}");
        let log = engine.log();
        let started = |l: &String| l.starts_with("up") || l.starts_with("pull");
        assert!(!log.iter().any(started), "{log:#?}");
        assert!(!dir.0.join("compose.yaml").exists());
        assert!(!dir.0.join("history").exists());

        // As containerd's image store knows them; and one whose name went to
        // another image is found all the same.
        {
            let mut w = engine.world();
            w.images.insert(lair.named.clone(), lair.ids[0].clone());
            w.images.insert("elsewhere".into(), caddy.ids[0].clone());
        }
        dir.run(&engine, &b).0.unwrap();
        assert_eq!(engine.world().images[&caddy.name], caddy.ids[0]);
    }

    #[test]
    fn a_pinned_image_is_fetched_by_its_digest_whatever_has_its_tag() {
        let dir = Dir::new("pinned");
        let digest = id("the one");
        let mut m = Manifest::base();
        let mut containers = m.services.iter_mut().flat_map(|s| &mut s.containers);
        let caddy = containers.find(|c| c.name == "caddy").unwrap();
        caddy.digest = Some(digest.clone());
        let by_tag = format!(
            "{}:{}",
            caddy.image.as_ref().unwrap(),
            caddy.tag.as_ref().unwrap()
        );
        let pinned = format!("{by_tag}@{digest}");
        let b = Blueprint::new(&m, &answers(), Subnet::DEFAULT).unwrap();
        let engine = Fake::new(&b);
        engine
            .world()
            .images
            .insert(by_tag.clone(), "sha256:other".into());
        let pull = format!("pull {pinned}");
        engine.world().broken.insert(
            pull.clone(),
            "dial tcp: lookup docker.io: no such host".into(),
        );
        let e = dir.run(&engine, &b).0.unwrap_err();
        let line = format!(
            "The image that is {by_tag} on this machine was not taken for it: its id is sha256:other, and Docker does not know it as {digest}"
        );
        assert!(e.contains(&line), "{e}");
        assert!(!dir.0.join("compose.yaml").exists());

        engine.world().broken.clear();
        engine.log();
        dir.run(&engine, &b).0.unwrap();
        assert!(engine.log().contains(&pull));
        let compose = std::fs::read_to_string(dir.0.join("compose.yaml")).unwrap();
        assert!(compose.contains(&pinned));
        assert!(!compose.contains(&format!("{by_tag}\n")));
    }

    #[test]
    fn a_service_that_does_not_come_up_is_named_with_the_last_it_said() {
        let dir = Dir::new("sick");
        let b = blueprint(&answers());
        let engine = Fake::new(&b);
        let sick = |state: &str, health: &str, exit_code| Seen {
            name: "grafana".into(),
            state: state.into(),
            health: health.into(),
            exit_code,
            ports: Vec::new(),
            dir: String::new(),
        };
        let password = {
            dir.run(&engine, &b).0.unwrap();
            std::fs::read_to_string(dir.0.join("secrets/grafana-db-password")).unwrap()
        };
        {
            let mut w = engine.world();
            w.sick.insert("grafana".into(), sick("restarting", "", 1));
            w.messages.insert(
                "grafana".into(),
                format!("starting\n\nno space left on device, with {password}\n"),
            );
        }
        let e = dir.run(&engine, &b).0.unwrap_err();
        assert!(e.starts_with("grafana stopped, with exit code 1\n"), "{e}");
        assert!(
            e.contains("  no space left on device, with [hidden]"),
            "{e}"
        );
        assert!(e.contains("What to do: the disk is full"), "{e}");

        engine
            .world()
            .sick
            .insert("grafana".into(), sick("running", "unhealthy", 0));
        engine
            .world()
            .messages
            .insert("grafana".into(), "killed for memory".into());
        let e = dir.run(&engine, &b).0.unwrap_err();
        assert!(e.contains("more memory than it may take"), "{e}");

        // It may take its time, but not for ever.
        engine
            .world()
            .sick
            .insert("grafana".into(), sick("running", "starting", 0));
        engine.world().messages.clear();
        let e = dir.run(&engine, &b).0.unwrap_err();
        assert_eq!(e, "grafana did not become ready in time");
    }

    #[test]
    fn a_job_that_fails_is_not_waited_for() {
        let dir = Dir::new("job");
        let b = blueprint(&answers());
        let engine = Fake::new(&b);
        engine.world().sick.insert(
            "lair-migrate".into(),
            Seen {
                name: "lair-migrate".into(),
                state: "exited".into(),
                health: String::new(),
                exit_code: 1,
                ports: Vec::new(),
                dir: String::new(),
            },
        );
        let e = dir.run(&engine, &b).0.unwrap_err();
        assert!(e.contains("lair-migrate stopped, with exit code 1"), "{e}");
        assert!(!engine
            .log()
            .iter()
            .any(|l| l.starts_with("task lair-apply")));
    }

    #[test]
    fn a_data_directory_that_is_not_its_own_is_left_as_it_is() {
        let dir = Dir::new("claim");
        let mut a = answers();
        let engine = Fake::new(&blueprint(&a));
        let refused = |a: &Answers| {
            engine.log();
            let e = dir.run(&engine, &blueprint(a)).0.unwrap_err();
            assert!(!engine.log().iter().any(|l| l.starts_with("up")), "{e}");
            e
        };
        engine.world().others_files = true;
        assert!(refused(&a).contains("/srv/zerg is not empty"));
        engine.world().others_files = false;
        engine.world().mark = Some("another".into());
        assert!(refused(&a).contains("the data of another install"));
        // Nothing was installed there: `zerg rollback` has nothing to say
        // of the directory.
        assert!(!dir.0.join("history").exists());

        engine.world().mark = None;
        let (done, state) = dir.run(&engine, &blueprint(&a));
        done.unwrap();
        assert_eq!(engine.world().mark, state.id);
        assert_eq!(state.data_dir.as_deref(), Some("/srv/zerg"));

        // Its disk is not connected, or it was not moved.
        let mark = engine.world().mark.take();
        assert!(refused(&a).contains("connect that"));
        a.data_dir = "/mnt/new".into();
        let e = refused(&a);
        assert!(
            e.contains("/srv/zerg") && e.contains("/mnt/new") && e.contains("To move it"),
            "{e}"
        );
        engine.world().mark = mark;
        let (done, state) = dir.run(&engine, &blueprint(&a));
        done.unwrap();
        assert_eq!(state.data_dir.as_deref(), Some("/mnt/new"));
    }

    #[test]
    fn a_run_that_failed_is_mended_by_another() {
        let dir = Dir::new("mended");
        let b = blueprint(&answers());
        let engine = Fake::new(&b);
        let broken = ("exec bookstack".into(), "no".into());
        engine.world().broken.extend([broken]);
        let (done, state) = dir.run(&engine, &b);
        assert!(done.unwrap_err().contains("bookstack could not be set up"));
        // The login made them its administrator, and no one has the link.
        assert!(!state.first_admin.unwrap().link_shown);
        let install = Install::open(&dir.0, || {}).unwrap();
        assert_eq!(install.applied(Which::Current).unwrap().as_ref(), Some(&b));
        assert_eq!(install.applied(Which::Good).unwrap(), None);
        drop(install);

        engine.world().broken.clear();
        engine.log();
        let (done, state) = dir.run(&engine, &b);
        assert_eq!(done, Ok(None));
        assert!(!state.first_admin.unwrap().link_shown, "still to be given");
        assert!(!engine.log().iter().any(|l| l.contains("--rotate")));
        let install = Install::open(&dir.0, || {}).unwrap();
        assert_eq!(install.applied(Which::Good).unwrap(), Some(b));
    }

    #[test]
    fn a_backup_comes_before_other_versions() {
        let dir = Dir::new("versions");
        let mut a: Answers = answers();
        let old = blueprint(&a);
        let engine = Fake::new(&old);
        dir.run(&engine, &old).0.unwrap();
        engine.log();
        a.images
            .insert("lair".into(), "registry.example/lair:1.1".into());
        let new = blueprint(&a);

        // One that fails keeps the old version running, with its files.
        let compose = || std::fs::read_to_string(dir.0.join("compose.yaml")).unwrap();
        engine
            .world()
            .broken
            .insert("exec restic".into(), "the disk is gone".into());
        let e = dir.run(&engine, &new).0.unwrap_err();
        assert!(
            e.contains("the disk is gone") && e.contains("Nothing was changed"),
            "{e}"
        );
        assert!(compose().contains("lair:1.0") && !compose().contains("lair:1.1"));

        engine.world().broken.clear();
        engine.log();
        dir.run(&engine, &new).0.unwrap();
        let log = engine.log();
        assert!(at(&log, "exec restic sh /zerg/backup.sh now locked") < at(&log, "up "));
        assert!(compose().contains("lair:1.1"));

        // Another answer with the same versions takes none.
        a.organisation = Some("Acme and Sons".into());
        dir.run(&engine, &blueprint(&a)).0.unwrap();
        assert!(!engine.log().iter().any(|l| l.contains("backup.sh")));
    }

    #[test]
    fn a_service_the_answers_drop_leaves_no_file() {
        let dir = Dir::new("drop");
        let mut a = answers();
        a.office = true;
        a.model_provider = Provider::Kimi;
        let b = blueprint(&a);
        let engine = Fake::new(&b);
        dir.run(&engine, &b).0.unwrap();
        assert!(dir.0.join("env/onlyoffice.env").exists());
        a.office = false;
        dir.run(&engine, &blueprint(&a)).0.unwrap();
        assert!(!dir.0.join("env/onlyoffice.env").exists());
    }

    #[test]
    fn failures_come_with_what_to_do() {
        for (said, does) in [
            ("write /var/lib/x: no space left on device", "disk is full"),
            (
                "Bind for 0.0.0.0:443 failed: port is already allocated",
                "zerg setup",
            ),
            (
                "Pool overlaps with other one on this address space",
                "state.json",
            ),
            ("exec /usr/bin/lair: exec format error", "processor"),
        ] {
            assert!(hint(said).unwrap().contains(does), "{said}");
        }
        assert_eq!(hint("something no one has seen before"), None);
        for (image, said, does) in [
            (
                "docker.io/library/caddy:2",
                "toomanyrequests: You have reached your pull rate limit",
                "docker.io lets each",
            ),
            (
                "registry.example:5000/lair:1",
                "unauthorized: authentication required",
                "docker login registry.example:5000",
            ),
            (
                "quay.io/x/y:1",
                "manifest unknown: manifest unknown",
                "no image of that name",
            ),
            (
                "quay.io/x/y:1",
                "dial tcp: lookup quay.io: no such host",
                "does not reach quay.io",
            ),
            (
                "lair:1",
                "net/http: TLS handshake timeout",
                "does not reach docker.io",
            ),
        ] {
            let h = pull_hint(image, said).unwrap();
            assert!(h.contains(does), "{said}: {h}");
        }
    }

    #[test]
    fn the_machines_routes_are_read() {
        // As a little-endian machine writes 192.168.1.0/24 and 10.0.0.0/8.
        let table = "Iface\tDestination\tGateway\tFlags\tRefCnt\tUse\tMetric\tMask\n\
                     eth0\t00000000\t0101A8C0\t0003\t0\t0\t0\t00000000\t0\t0\t0\n\
                     eth0\t0001A8C0\t00000000\t0001\t0\t0\t0\t00FFFFFF\t0\t0\t0\n\
                     tun0\t0000000A\t00000000\t0001\t0\t0\t0\t000000FF\t0\t0\t0\n";
        if cfg!(target_endian = "little") {
            assert_eq!(
                parse_routes(table),
                [
                    Block::parse("192.168.1.0/24").unwrap(),
                    Block::parse("10.0.0.0/8").unwrap()
                ]
            );
        }
        assert!(parse_routes("").is_empty());
    }
}
