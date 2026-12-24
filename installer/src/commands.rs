// SPDX-License-Identifier: BSD-3-Clause

//! What each command does from its beginning to its end, for a person at a
//! terminal. How it is done is in the other modules; here is the order, and
//! the words.

use std::cell::RefCell;
use std::collections::BTreeSet;
use std::fs;
use std::io::{self, IsTerminal};
use std::net::IpAddr;
use std::path::{Path, PathBuf};
use std::time::{Duration, Instant};

use crate::answers::{self, Answers, Asking, Tier};
use crate::apply::{pick_network, Apply, TELL};
use crate::backup::{self, Restore};
use crate::blueprint::Blueprint;
use crate::browser::Browser;
use crate::engine::{Docker, Engine};
use crate::facts::Facts;
use crate::file_server::{self, FileServer, Machine, Reached};
use crate::files::{self, Mode};
use crate::home::{self, Home};
use crate::install::{self, Install, State, Which};
use crate::manifest::Manifest;
use crate::plan;
use crate::probe;
use crate::release;
use crate::render::unix_only;
use crate::secrets::Secrets;
use crate::ssh::{self, Refused, Session};
use crate::verify::{self, Check, Verify, Web};
use crate::{BLOCKED, FAILED};

/// How long the pages may take to answer once every service is up: the
/// entry gets its certificates in that time.
const ANSWER: Duration = Duration::from_secs(if cfg!(test) { 0 } else { 3 * 60 });

/// Where the first administrator's link goes when no one watches.
const LINK_FILE: &str = "first-admin-link.txt";
/// The same for a home's first owner.
const SETUP_LINK_FILE: &str = "setup-link.txt";
/// How long the gateway holds a link's ticket.
const LINK_LASTS: Duration = Duration::from_secs(if cfg!(test) { 0 } else { 10 * 60 });

/// What is told to the person goes to standard error; standard output is
/// left to what another program may read.
fn say(text: &str) {
    eprintln!("{text}");
}

/// The engine, on the project of that name.
type EngineOf = dyn Fn(&str) -> Box<dyn Engine>;
/// The way to the entry, believing the certificate given, or public ones.
type WebOf = dyn Fn(Option<&str>) -> Result<Box<dyn Web>, String>;

/// The world outside, as the commands that change an install need it. The
/// tests have one of their own.
struct Outside {
    engine: Box<EngineOf>,
    web: Box<WebOf>,
    say: Box<dyn Fn(&str)>,
    /// Signs in to the home's file server.
    reach: Box<file_server::Reach>,
    /// Whether what is said is seen by a person there, and kept nowhere.
    seen: bool,
}

impl Outside {
    /// The one there is, for the install in `dir`.
    /// Nobody signs in again to a file server that was `reached` already.
    fn real(dir: &Path, reached: Option<Reached>) -> Outside {
        let (dir, beside) = (dir.to_path_buf(), dir.to_path_buf());
        let reached = RefCell::new(reached);
        Outside {
            engine: Box::new(move |project| Box::new(Docker::new(&dir, project))),
            web: Box::new(|ca| Ok(Box::new(Browser::new(ca)?))),
            say: Box::new(say),
            reach: Box::new(move |server| match reached.take() {
                Some(r) => Ok(r),
                None => sign_in(server, &beside),
            }),
            seen: io::stderr().is_terminal(),
        }
    }
}

fn open(dir: &Path) -> Result<Install, String> {
    unix_only()?;
    Install::open(dir, || {
        say("Waiting for another run of zerg, or a backup, to end");
    })
}

// ----------------------------------------------------------- passphrase

/// Where a recovery passphrase comes from.
pub enum Passphrase {
    /// Asked for on the terminal.
    Ask,
    /// The first line of a file.
    File(PathBuf),
}

impl From<Option<PathBuf>> for Passphrase {
    fn from(file: Option<PathBuf>) -> Passphrase {
        file.map_or(Passphrase::Ask, Passphrase::File)
    }
}

impl Passphrase {
    /// One that was chosen before: asked once.
    fn known(&self) -> Result<String, String> {
        match self {
            Passphrase::Ask => prompt("Recovery passphrase: "),
            Passphrase::File(_) => self.file(),
        }
    }

    /// A new one: asked twice, and long enough.
    fn chosen(&self) -> Result<String, String> {
        if let Passphrase::File(_) = self {
            return backup::passphrase(&self.file()?)
                .map_err(|e| format!("the recovery passphrase: {e}"));
        }
        say(
            "\nThe backups are encrypted. Choose a recovery passphrase, of 12 characters or\n\
             more: with it and the backups, this install can be made again when the machine\n\
             is lost. It is kept nowhere on this machine. Write it down, and keep it\n\
             somewhere else.",
        );
        loop {
            let typed = match backup::passphrase(&prompt("Recovery passphrase: ")?) {
                Ok(p) => p,
                Err(e) => {
                    say(&format!("  {e}"));
                    continue;
                }
            };
            if prompt("The same again: ")?.trim() == typed {
                return Ok(typed);
            }
            say("  the two are not the same");
        }
    }

    fn file(&self) -> Result<String, String> {
        let Passphrase::File(path) = self else {
            unreachable!("asked for on the terminal")
        };
        let text = fs::read_to_string(path).map_err(|e| format!("{}: {e}", path.display()))?;
        Ok(text.lines().next().unwrap_or_default().trim().to_string())
    }
}

/// Asks on the terminal, without showing what is typed.
#[cfg(unix)]
fn prompt(question: &str) -> Result<String, String> {
    rpassword::prompt_password(question).map_err(|_| {
        "there is no terminal to ask for the recovery passphrase on: name a file that holds it with --recovery-passphrase-file".into()
    })
}

#[cfg(not(unix))]
fn prompt(_: &str) -> Result<String, String> {
    unix_only().map(|()| String::new())
}

// ---------------------------------------------------------------- setup

/// The ports of the machine that the install holds itself.
fn own_ports(engine: &dyn Engine) -> BTreeSet<u16> {
    engine
        .seen()
        .unwrap_or_default()
        .into_iter()
        .filter(|s| s.state == "running")
        .flat_map(|s| s.ports)
        .collect()
}

/// Reads the machine as the install needs it: what the install itself
/// already uses is not in its way.
fn look(
    answers: &Answers,
    manifest: &Manifest,
    engine: Option<&Docker>,
    egress: &[String],
) -> Facts {
    let mut facts = probe::preflight(egress);
    if let (Some(engine), Some(_), false) = (
        engine,
        &facts.containers.server_version,
        facts.containers.denied,
    ) {
        let own = own_ports(engine);
        // Another program may have a port of ours only while ours is not up.
        let mut ours = BTreeSet::from([answers.entry.http_port, answers.entry.https_port]);
        ours.extend(manifest.direct_ports(answers).map(|(_, _, port)| port));
        facts
            .listening_tcp
            .retain(|p| !(own.contains(p) && ours.contains(p)));
    }
    facts
}

/// What the questions depend on, here and with this manifest.
fn asking(facts: &Facts, manifest: &Manifest) -> Asking {
    Asking {
        windows: facts.os.family == "windows",
        taken: facts.listening_tcp.clone(),
        image_of: manifest
            .images_missing(&manifest.default_answers())
            .next()
            .map(str::to_string),
        address: verify::own_address().and_then(|a| match a {
            IpAddr::V4(ip) if !ip.is_loopback() => Some(ip),
            _ => None,
        }),
    }
}

/// Where an install is when nobody says: here, if one is here, and
/// otherwise where `zerg install` puts it, if one is there.
pub fn dir(given: Option<PathBuf>) -> PathBuf {
    let here = PathBuf::from(".");
    given.unwrap_or_else(|| {
        let usual = usual_dir();
        match !here.join(install::ANSWERS).exists() && usual.join(install::ANSWERS).exists() {
            true => usual,
            false => here,
        }
    })
}

/// Where an install's settings and secrets go if nobody says: where a
/// machine's own are, for who may write there.
fn usual_dir() -> PathBuf {
    match std::env::var_os("HOME") {
        Some(home) if !files::is_root() => Path::new(&home).join("zerg"),
        _ => "/etc/zerg".into(),
    }
}

/// `zerg install`: which edition, and then as [`setup`].
pub fn install(
    dir: Option<PathBuf>,
    tier: Option<Tier>,
    passphrase: &Passphrase,
) -> Result<u8, String> {
    unix_only()?;
    let dir = dir.unwrap_or_else(|| {
        let here = PathBuf::from(".");
        match here.join(install::ANSWERS).exists() {
            true => here,
            false => usual_dir(),
        }
    });
    let tier = match (tier, install::answers(&dir)?) {
        (Some(tier), _) => tier,
        (None, Some(before)) => before.tier,
        (None, None) => answers::ask_tier(&mut io::stdin().lock(), &mut io::stderr())
            .map_err(|e| format!("install: {e}"))?,
    };
    setup(&dir, Some(tier), passphrase)
}

pub fn setup(dir: &Path, tier: Option<Tier>, passphrase: &Passphrase) -> Result<u8, String> {
    let before = install::answers(dir)?;
    let known = before.is_some();
    let before = match (before, tier) {
        (Some(before), Some(tier)) if before.tier != tier => {
            return Err(format!(
                "{} has an install of the {} edition: name another directory with --dir",
                dir.display(),
                before.tier.name()
            ))
        }
        (Some(before), _) => before,
        (None, tier) => Answers::of(tier.unwrap_or(Tier::Base)),
    };
    let manifest = release::manifest(before.tier)?;
    let engine = |a: &Answers| Docker::new(dir, &a.project);
    // Nothing is tried on the network until the answers say what the
    // install needs to reach.
    let mut facts = look(
        &before,
        &manifest,
        known.then(|| engine(&before)).as_ref(),
        &[],
    );
    if before.home.is_none() {
        eprint!("{}", crate::facts_summary(&facts));
    }
    let first = before.first_admin.is_none();
    let mut answers = answers::ask(
        &mut io::stdin().lock(),
        &mut io::stderr(),
        &asking(&facts, &manifest),
        before,
    )
    .map_err(|e| format!("setup: {e}"))?;
    let mut reached = None;
    if let Some(home) = &mut answers.home {
        if home.elsewhere.is_some() {
            unix_only()?;
            files::make_dir(dir)?;
            reached = Some(ask_about_the_files(dir, home)?);
        }
        if let Some(folder) = home.folder_here() {
            home.files_user = files::whose(Path::new(folder));
        }
    }
    if first && answers.home.is_none() && answers.files_gib.is_none() {
        answers.files_gib = plan::files_gib(&facts, &answers.data_dir);
    }
    answers.check()?;
    if let Some(endpoint) = answers.model_provider.endpoint() {
        crate::announce(&[endpoint.to_string()]);
        facts
            .network
            .egress
            .insert(endpoint.to_string(), probe::reachable(endpoint));
    }
    look_up_names(&mut facts, &answers, &manifest);
    let plan = plan::plan(&facts, &answers, &manifest)?;
    files::make_dir(dir)?;
    for (name, text) in [
        (install::ANSWERS, answers.to_yaml()),
        ("facts.json", crate::facts_json(&facts)),
        ("plan.yaml", plan.to_yaml()),
    ] {
        files::write(&dir.join(name), &text, Mode::Private)?;
    }
    match &answers.home {
        Some(home) => {
            eprint!("{}", plan.summary_of_a_home(&answers, home));
            say(&format!("\nYour answers are kept in {}.", dir.display()));
        }
        None => {
            eprint!("{}", plan.summary());
            say(&format!(
                "Wrote answers.yaml, facts.json and plan.yaml in {}. The same plan again:\n  zerg plan --facts facts.json --answers answers.yaml",
                dir.display()
            ));
        }
    }
    let command = match answers.home {
        Some(_) => "zerg install",
        None => "zerg setup",
    };
    if !plan.ready {
        say(&format!(
            "Mend what blocks it, and run `{command}` or `zerg apply` again."
        ));
        return Ok(BLOCKED);
    }
    if unix_only().is_err() {
        return Ok(0);
    }
    let now = answers::yes(
        &mut io::stdin().lock(),
        &mut io::stderr(),
        "Install it now: yes or no",
    )
    .map_err(|e| format!("setup: {e}"))?;
    match now {
        true => apply_as(dir, passphrase, answers.home.is_some(), reached),
        false => {
            say(match answers.home {
                Some(_) => "Nothing is installed yet: `zerg install` goes on from here.",
                None => "Nothing is installed yet: `zerg apply` does it, from this directory.",
            });
            Ok(0)
        }
    }
}

/// Looks up the names that have to lead here before anything is started.
fn look_up_names(facts: &mut Facts, answers: &Answers, manifest: &Manifest) {
    for name in plan::names_to_look_up(answers, manifest) {
        let to = probe::look_up(&name);
        facts.network.names.insert(name, to);
    }
}

// ---------------------------------------------------------------- apply

pub fn apply(dir: &Path, passphrase: &Passphrase) -> Result<u8, String> {
    apply_as(dir, passphrase, false, None)
}

/// The same, where what there is to know before may have been `shown`, and
/// the file server may have been `reached`.
fn apply_as(
    dir: &Path,
    passphrase: &Passphrase,
    shown: bool,
    reached: Option<Reached>,
) -> Result<u8, String> {
    let install = open(dir)?;
    let answers = install.answers()?;
    let outside = Outside::real(install.dir(), reached);
    let engine = Docker::new(install.dir(), &answers.project);

    // The machine is looked at before anything on it is changed.
    say("Checking this machine");
    let egress: Vec<String> = answers
        .model_provider
        .endpoint()
        .map(str::to_string)
        .into_iter()
        .collect();
    let manifest = release::manifest(answers.tier)?;
    let mut facts = look(&answers, &manifest, Some(&engine), &egress);
    look_up_names(&mut facts, &answers, &manifest);
    let plan = plan::plan(&facts, &answers, &manifest)?;
    if !(shown && plan.ready) {
        eprint!("{}", plan.concerns());
    }
    if !plan.ready {
        say("Nothing was changed. Mend this, and run `zerg apply` again.");
        return Ok(BLOCKED);
    }
    outside.only_one(&install, &answers)?;
    if let Some(e) = answers.home.as_ref().and_then(|h| h.elsewhere.as_ref()) {
        let server = FileServer::read(install.dir())?;
        let now = server.and_then(|s| probe::address_towards(&s.login.address));
        if let Some(now) = now.filter(|now| *now != e.address && !now.is_loopback()) {
            say(&moved(e.address, now));
        }
        if let Some(why) = out_of_reach(&answers.entry.bind, e.address, probe::is_here) {
            return Err(why);
        }
    }

    let mut state = install.state()?;
    let passphrase = match state.opens(&answers.backup_dir) {
        true => None,
        false => Some(passphrase.chosen()?),
    };
    let network = match state.network {
        Some(n) => n,
        None => {
            let n = pick_network(&engine)?;
            state.network = Some(n);
            install.keep_state(&state)?;
            n
        }
    };
    let blueprint = Blueprint::new(&manifest, &answers, network)?;
    let had = install.applied(Which::Good)?;
    let done = outside.bring_up(&install, &blueprint, state, passphrase);
    if done.is_err() && had.is_some_and(|had| had != blueprint) {
        say("What ran before can be brought back with `zerg rollback`.");
    }
    done.map(|()| 0)
}

impl Outside {
    /// Sees to it that nothing else has this install's name or its data.
    fn only_one(&self, install: &Install, answers: &Answers) -> Result<(), String> {
        let seen = (self.engine)(&answers.project).seen()?;
        // One that was moved here has containers from where it was before.
        let elsewhere = seen
            .iter()
            .map(|s| Path::new(&s.dir))
            .find(|d| *d != install.dir() && d.join(install::ANSWERS).exists());
        if let Some(other) = elsewhere {
            return Err(format!(
                "an install named {} runs from {}: run zerg there, or give this one another name (`project: …` in {})",
                answers.project,
                other.display(),
                install::ANSWERS
            ));
        }
        let Some(last) = install.applied(Which::Current)? else {
            return Ok(());
        };
        let last = last.answers;
        // Under its old name it would go on, with the same data.
        let named_before = (self.engine)(&last.project);
        let mut there = !seen.is_empty();
        if last.project != answers.project && !named_before.seen()?.is_empty() {
            there = true;
            if last.data_dir == answers.data_dir {
                (self.say)(&format!("Stopping it under its old name, {}", last.project));
                let out = named_before.down()?;
                if !out.ok() {
                    return Err(format!(
                        "{} could not be stopped: {}",
                        last.project,
                        out.stderr.trim()
                    ));
                }
            }
        }
        if last.data_dir != answers.data_dir && there {
            return Err(install::to_move(
                install.dir(),
                &last.data_dir,
                &answers.data_dir,
            ));
        }
        Ok(())
    }

    /// Brings `blueprint` up, checks it as its users would, and says what is
    /// left for a person to do.
    fn bring_up(
        &self,
        install: &Install,
        blueprint: &Blueprint,
        state: State,
        passphrase: Option<String>,
    ) -> Result<(), String> {
        let engine = &*(self.engine)(&blueprint.answers.project);
        let say = &self.say;
        let needed: Vec<_> = blueprint.secrets.iter().collect();
        let (secrets, _) = Secrets::open(&install.dir().join("secrets"), &needed)?;
        install.close()?;
        let again = install.applied(Which::Good)?.as_ref() == Some(blueprint);
        let mut apply = Apply {
            install,
            engine,
            blueprint,
            secrets,
            state,
            say,
            reach: &*self.reach,
        };
        let mut link = apply.bring_up(&[])?;

        let ca = verify::ca(engine, blueprint)?;
        let web = (self.web)(ca.as_deref())?;
        let look = Verify {
            dir: install.dir(),
            engine,
            blueprint,
            web: &*web,
            ca: ca.as_deref(),
        };
        say("Checking that every page answers");
        let start = Instant::now();
        let mut told = start;
        loop {
            let wrong = wrong(&look.pages());
            if wrong.is_empty() {
                break;
            }
            if start.elapsed() > ANSWER {
                return Err(format!(
                    "every service runs, but not everything works:\n{wrong}"
                ));
            }
            if told.elapsed() > TELL {
                told = Instant::now();
                say(&format!("Not yet:\n{wrong}"));
            }
            std::thread::sleep(Duration::from_secs(3));
        }
        // The login has another secret for a service than is here when a run
        // was stopped at the wrong moment.
        let refused = look.refused(&apply.secrets)?;
        if !refused.is_empty() {
            say(&format!(
                "The login gives {} a new secret",
                refused.join(", ")
            ));
            link = apply.bring_up(&refused)?.or(link);
        }

        // A passphrase was asked for because these backups are new, or in
        // another directory than those before.
        let backups = &blueprint.backup;
        if passphrase.is_some() && !backup::begun(engine, backups)? {
            say("Taking the first backup");
            backup::begin(engine, &apply.secrets, backups)?;
        } else if !backup::taken(engine, backups)? {
            say("Taking a backup");
            backup::now(engine, &apply.secrets, backups)?;
        }
        if let Some(p) = passphrase {
            backup::set_passphrase(engine, backups, &p)?;
            apply.state.recovery = Some(blueprint.answers.backup_dir.clone());
            install.keep_state(&apply.state)?;
        }
        let wrong = wrong(&look.all(&apply.secrets));
        if !wrong.is_empty() {
            return Err(format!("not everything works:\n{wrong}"));
        }
        install.keep_good(blueprint)?;
        if let Some(home) = &blueprint.home {
            let names = look.names().and_then(|n| n.wrong);
            return self.moved_in(install, blueprint, home, engine, &*web, names);
        }

        say(&format!(
            "\nZerg is up at {}{}\n",
            blueprint
                .answers
                .public_url_of(&blueprint.answers.portal_domain),
            if again {
                ", as it was set up before"
            } else {
                ""
            }
        ));
        for r in blueprint.routes.iter() {
            if let Some(title) = &r.title {
                say(&format!("  {title:<16} {}", r.url));
            }
        }
        let names = look.names();
        let wants_link = apply
            .state
            .first_admin
            .as_ref()
            .is_some_and(|a| !a.link_shown);
        let lost = names.is_some_and(|n| n.wrong.is_some());
        if again && !lost && !wants_link {
            return Ok(());
        }
        let mut n = 0;
        let mut step = |title: &str, text: &str| {
            n += 1;
            say(&format!("\n{n}. {title}\n{}", indented(text)));
        };
        if lost {
            step(
                "Let the other computers find it.",
                &verify::records(blueprint),
            );
        }
        if !again {
            step(
                "Let them trust it. Each computer needs this install's certificate once.",
                &format!(
                    "Open {} on it: the page has the certificate, and the steps for\n\
                     each system. Its SHA-256 fingerprint is\n  {}",
                    blueprint.answers.start_url(),
                    web.fingerprint().unwrap_or_default()
                ),
            );
        }
        if let (true, Some(lair)) = (wants_link, &blueprint.lair) {
            let link = match link {
                Some(l) => l,
                None => {
                    let member = &apply.state.first_admin.as_ref().expect("just seen").member;
                    lair.link(engine, &apply.secrets, member)?
                }
            };
            let who = blueprint
                .answers
                .first_admin
                .as_ref()
                .map_or(String::new(), |a| format!("{} ({})", a.name, a.address));
            step(
                &format!("Sign in. {who} is the first administrator."),
                &give(install, &link, self.seen)?,
            );
            if let Some(a) = &mut apply.state.first_admin {
                a.link_shown = true;
            }
            install.keep_state(&apply.state)?;
        }
        say("\nWhether everything still works: `zerg verify`.");
        Ok(())
    }

    /// What is left for the owner of a home that is up: to have their first
    /// device trust it, and to open the link that lets it in.
    fn moved_in(
        &self,
        install: &Install,
        blueprint: &Blueprint,
        home: &Home,
        engine: &dyn Engine,
        web: &dyn Web,
        names: Option<String>,
    ) -> Result<(), String> {
        let say = &self.say;
        let a = &blueprint.answers;
        say(&format!("\nYour home's pub is up: {}", a.public_url("pub")));
        if names.is_some() {
            say(&format!(
                "\nNot every name leads here yet.\n{}",
                indented(&verify::records(blueprint))
            ));
        }
        let server = install.state()?.home.and_then(|h| h.file_server);
        if let Some(how) = server.and_then(|s| s.at_boot) {
            say(&format!(
                "\nIf you have not done it yet, one thing is yours to do, so that your files are\nthere again when the file server was switched off.\n\n{how}"
            ));
        }
        let owners = home.owners(engine)?;
        let Some((owner, false)) = owners
            .first()
            .filter(|_| !owners.iter().any(|(_, can)| *can))
        else {
            say("\nWhoever has the say in it lets others in on the setup page:");
            say(&format!("  {}", a.public_url("setup")));
            say("A new link to that page, if every device was lost: `zerg link`. Whether\neverything still works: `zerg verify`.");
            return Ok(());
        };
        if let Some(fingerprint) = web.fingerprint() {
            say(&self.trust(a, &fingerprint));
        }
        self.let_the_owner_in(install, home, engine, owner)
    }

    /// How a device comes to trust a home that has its own certificates.
    fn trust(&self, a: &Answers, fingerprint: &str) -> String {
        let url = a.start_url();
        format!(
            "\nFirst, once on each phone and computer: open this page on it, on the home's own\n\
             WiFi, and do what it says. The device then trusts your home's pages.\n\n  {url}\n\n{}\
             The page has you compare a long number. It is this one:\n  {fingerprint}",
            self.drawn(&url)
        )
    }

    /// `text` as a code to scan, for a person at a terminal.
    fn drawn(&self, text: &str) -> String {
        match self.seen {
            true => home::code(text).map_or(String::new(), |c| c + "\n"),
            false => String::new(),
        }
    }

    /// Shows the link that opens the setup page for `person`, and at a
    /// terminal waits until it was opened.
    fn let_the_owner_in(
        &self,
        install: &Install,
        home: &Home,
        engine: &dyn Engine,
        person: &str,
    ) -> Result<(), String> {
        let say = &self.say;
        const ONCE: &str = "It works once, for ten minutes, and has the say in your home: show it to no one.\nAnother, at any time: `zerg link`.";
        let link = home.link(engine, person)?;
        let path = install.dir().join(SETUP_LINK_FILE);
        if !self.seen {
            files::write(&path, &format!("{}\n", link.url), Mode::Private)?;
            say(&format!(
                "\nThe link that lets your first device in is in {}\n{ONCE}",
                path.display()
            ));
            return Ok(());
        }
        // One from before opens nothing any more.
        let _ = fs::remove_file(&path);
        say(&format!(
            "\nThen, on the device you want to look after your home with, open this link, or\n\
             scan the code:\n\n  {}\n\n{}{ONCE}\n\n\
             Waiting for it to be opened. You need not stay: press Ctrl-C to go.",
            link.url,
            self.drawn(&link.url)
        ));
        let start = Instant::now();
        while start.elapsed() < LINK_LASTS {
            match home.used(engine, person, &link.name)? {
                Some(true) => {
                    say("\nYour device is in. Everything else is on the page it shows now.");
                    return Ok(());
                }
                Some(false) => break,
                None => std::thread::sleep(Duration::from_secs(2)),
            }
        }
        say("\nNobody opened it, and it no longer works. `zerg link` gives another.");
        Ok(())
    }
}

/// What is said where this machine has another address than the file server
/// was told. It may be right all the same, as behind a router of its own.
fn moved(told: IpAddr, now: IpAddr) -> String {
    format!(
        "The file server looks for your home at {told}, and this machine's address is {now} now.\n\
         If your files are not there, run `zerg install` again: it is told the new one. To\n\
         keep the address from changing, have your router always give this machine the same."
    )
}

/// Why the file server could not reach the gateway: where the home is kept to
/// one address, its port is opened at the one the file server knows, and that
/// may be a router's before this machine.
fn out_of_reach(bind: &str, told: IpAddr, is_here: impl Fn(IpAddr) -> bool) -> Option<String> {
    let everywhere = bind.parse().is_ok_and(|b: IpAddr| b.is_unspecified());
    (!everywhere && !is_here(told)).then(|| {
        format!(
            "the file server reaches this machine at {told}, which is not an address of its own, as behind a router. Your home is kept to one address (`entry.bind: {bind}` in {}), so nothing can be opened there. Set it to 0.0.0.0, or put the two machines on one network and run `zerg install` again",
            install::ANSWERS
        )
    })
}

/// Signs in to a home's file server, as root there if the account may.
fn sign_in(server: &FileServer, dir: &Path) -> Result<Reached, String> {
    let login = &server.login;
    say(&format!(
        "\nSigning in as {} at {}. If that takes a password, `ssh` asks for it now, and\nit is kept nowhere.",
        login.account, login.address
    ));
    let mut there = Session::open(login, &server.host_key).map_err(|refused| match refused {
        Refused::OtherKey(e) => format!(
            "{e}.\nIf you set the file server up anew, remove {} and run `zerg install` again",
            dir.join(file_server::FILE).display()
        ),
        Refused::Not(e) => e,
    })?;
    let mut machine = file_server::about(&there)?;
    if !machine.root && machine.sudo {
        let question = format!(
            "Password of {} for sudo, or Enter to go on without: ",
            login.account
        );
        if there.as_root(|| password(&question))? {
            // Root is not told from where it was signed in to.
            let sees = machine.sees;
            machine = Machine {
                sees,
                ..file_server::about(&there)?
            };
        }
    }
    if !machine.root {
        say(&format!(
            "\nThis goes on as {}, without root. The files are then that account's, and so are\nthe program and its keys.",
            login.account
        ));
    }
    Ok(Reached {
        there: Box::new(there),
        machine,
    })
}

/// Asks about the file server, and signs in to it. What a person agreed to
/// is kept in `dir`, and said in `home`.
fn ask_about_the_files(dir: &Path, home: &mut answers::Home) -> Result<Reached, String> {
    let (mut input, mut output) = (io::stdin().lock(), io::stderr());
    let asking = |e: io::Error| format!("setup: {e}");
    let was = FileServer::read(dir)?;
    let agreed_before = was.as_ref().is_some_and(|s| s.agreed.is_some());
    let Some(mut server) =
        file_server::ask_where(&mut input, &mut output, was, ssh::Login::offered_key)?
    else {
        return Err("nothing was sent to it, and no password was asked for".into());
    };
    // So that its key is looked at once, however often the password is wrong.
    // A home that has a file server keeps to it until the new one is agreed.
    if !agreed_before {
        server.keep(dir)?;
    }
    let reached = sign_in(&server, dir)?;
    let agreed = file_server::agree(
        &mut input,
        &mut output,
        &*reached.there,
        &server,
        &reached.machine,
    )?;
    home.folder = agreed.folder.clone();
    home.elsewhere = Some(answers::Elsewhere {
        address: match reached.machine.sees {
            Some(address) => address,
            None => answers::ask_until(
                &mut input,
                &mut output,
                "This machine's address on your network, as the file server reaches it",
                "",
                |s| s.parse().map_err(|_| "an address, like 192.168.1.10"),
            )
            .map_err(asking)?,
        },
        share: agreed.share.clone(),
    });
    server.agreed = Some(agreed);
    server.keep(dir)?;
    Ok(reached)
}

/// Asks for a password that may not be needed: none if nothing is typed.
#[cfg(unix)]
fn password(question: &str) -> Result<Option<String>, String> {
    let typed = rpassword::prompt_password(question)
        .map_err(|_| "there is no terminal to ask for the password on".to_string())?;
    Ok(Some(typed).filter(|p| !p.is_empty()))
}

#[cfg(not(unix))]
fn password(_: &str) -> Result<Option<String>, String> {
    Ok(None)
}

/// A new link to the setup page, for an owner who lost every device, or did
/// not use the first.
pub fn link(dir: &Path, person: Option<String>) -> Result<u8, String> {
    let i = applied(dir)?;
    let Some(home) = &i.blueprint.home else {
        return Err(
            "this install is not a home: `zerg admin-link` lets its administrator in".into(),
        );
    };
    let owners = home.owners(&i.engine)?;
    let person = match (person, owners.as_slice()) {
        (Some(person), _) => person,
        (None, [(only, _)]) => only.clone(),
        (None, []) => return Err("the home has no owner yet: `zerg apply` writes them".into()),
        (None, all) => {
            let names: Vec<&str> = all.iter().map(|(p, _)| p.as_str()).collect();
            return Err(format!(
                "for which owner: {}? Say `zerg link NAME`",
                names.join(" or ")
            ));
        }
    };
    let outside = Outside::real(i.install.dir(), None);
    outside.let_the_owner_in(&i.install, home, &i.engine, &person)?;
    Ok(0)
}

/// What to tell of the first administrator's link: the link itself to a
/// person at a terminal, and otherwise, since what is printed may be kept
/// where others read it, the file that holds it.
fn give(install: &Install, link: &str, seen: bool) -> Result<String, String> {
    const ONCE: &str =
        "Whoever opens it first becomes that administrator, so give it to no one else. It\nworks once, for a day, and is not shown again; `zerg admin-link` makes another.";
    if seen {
        return Ok(format!(
            "They choose their password here:\n  {link}\n{ONCE}"
        ));
    }
    let path = install.dir().join(LINK_FILE);
    files::write(&path, &format!("{link}\n"), Mode::Private)?;
    Ok(format!(
        "The link to choose their password with is in {}\n{ONCE}\nRemove the file once it was used.",
        path.display()
    ))
}

fn indented(text: &str) -> String {
    text.lines()
        .map(|l| format!("   {l}"))
        .collect::<Vec<_>>()
        .join("\n")
}

/// What is not as it should be: what should be, and below it why it is not.
fn wrong(checks: &[Check]) -> String {
    checks
        .iter()
        .filter_map(|c| {
            let why = indented(c.wrong.as_ref()?);
            Some(format!("  {}\n  no: {}", c.what, why.trim_start()))
        })
        .collect::<Vec<_>>()
        .join("\n")
}

// ------------------------------------------------- once it is installed

/// An install that was applied: what most commands work on.
struct Applied {
    install: Install,
    engine: Docker,
    blueprint: Blueprint,
    secrets: Secrets,
}

impl Applied {
    /// Has the backups open with this recovery passphrase.
    fn opens_with(&self, passphrase: &str) -> Result<(), String> {
        backup::set_passphrase(&self.engine, &self.blueprint.backup, passphrase)?;
        self.install.keep_state(&State {
            recovery: Some(self.blueprint.answers.backup_dir.clone()),
            ..self.install.state()?
        })
    }
}

/// What was applied last.
fn current(install: &Install) -> Result<Blueprint, String> {
    install.applied(Which::Current)?.ok_or_else(|| {
        format!(
            "nothing is installed from {}: `zerg apply` does it, or name the directory with --dir",
            install.dir().display()
        )
    })
}

fn applied(dir: &Path) -> Result<Applied, String> {
    let install = open(dir)?;
    let blueprint = current(&install)?;
    let engine = Docker::new(install.dir(), &blueprint.answers.project);
    let (secrets, _) = Secrets::open(&install.dir().join("secrets"), &[])?;
    Ok(Applied {
        install,
        engine,
        blueprint,
        secrets,
    })
}

pub fn verify(dir: &Path, skip_names: bool) -> Result<u8, String> {
    let i = applied(dir)?;
    let ca = verify::ca(&i.engine, &i.blueprint).map_err(|e| {
        format!("the entry does not run, so nothing can be reached: {e}\n`zerg apply` starts it, and says why it does not start")
    })?;
    let browser = Browser::new(ca.as_deref())?;
    let v = Verify {
        dir: i.install.dir(),
        engine: &i.engine,
        blueprint: &i.blueprint,
        web: &browser,
        ca: ca.as_deref(),
    };
    let mut checks = v.all(&i.secrets);
    if !skip_names {
        checks.extend(v.names());
    }
    for c in &checks {
        say(&match &c.wrong {
            None => format!("  ok      {}", c.what),
            Some(why) => format!("  NOT SO  {}:\n{}", c.what, indented(&indented(why))),
        });
    }
    if let Some(fingerprint) = browser.fingerprint() {
        say(&format!(
            "The fingerprint (SHA-256) of the certificate each computer must trust:\n  {fingerprint}"
        ));
    }
    if i.install.answers()? != i.blueprint.answers {
        say("answers.yaml was changed since: `zerg apply` brings the install in line with it.");
    }
    let wrong = checks.iter().filter(|c| c.wrong.is_some()).count();
    if wrong == 0 {
        say(&format!("All {} checks pass.", checks.len()));
        return Ok(0);
    }
    say(&format!("{wrong} of {} checks do not pass.", checks.len()));
    Ok(FAILED)
}

pub fn rollback(dir: &Path) -> Result<u8, String> {
    let install = open(dir)?;
    Outside::real(install.dir(), None).rollback(&install)?;
    Ok(0)
}

impl Outside {
    fn rollback(&self, install: &Install) -> Result<(), String> {
        let current = current(install)?;
        let down = || -> Result<(), String> {
            let out = (self.engine)(&current.answers.project).down()?;
            match out.ok() {
                true => Ok(()),
                false => Err(format!(
                    "the services could not be stopped: {}",
                    out.stderr.trim()
                )),
            }
        };
        let to = match install.applied(Which::Good)? {
            // It never came up: there is nothing to go back to but nothing.
            None => {
                (self.say)("Stopping the services");
                down()?;
                (self.say)(&format!(
                    "This install never came up, so there is nothing before it to go back to. Its\n\
                     services are stopped and removed; `zerg apply` tries again. To be rid of it,\n\
                     remove these directories, with all that is in them:\n  {}\n  {}\n  {}",
                    current.answers.data_dir,
                    current.answers.backup_dir,
                    install.dir().display()
                ));
                return Ok(());
            }
            Some(good) if good != current => good,
            Some(_) => install.applied(Which::Before)?.ok_or(
                "what runs is the first that was installed: there is nothing before it to go back to",
            )?,
        };
        if to.answers.data_dir != current.answers.data_dir {
            return Err(format!(
                "what ran before kept its data in {}, and it is in {} now: move it back as it was moved, and run `zerg apply` with the old answers",
                to.answers.data_dir, current.answers.data_dir
            ));
        }
        if to.answers.project != current.answers.project {
            down()?;
        }
        if let Some(aside) = install.put_back(&to.answers)? {
            (self.say)(&format!(
                "The answers as they were until now are in {}",
                aside.display()
            ));
        }
        (self.say)("Bringing back what ran before");
        self.bring_up(install, &to, install.state()?, None)?;
        (self.say)(
            "The settings and the versions are those from before; the data is as it was a\n\
             moment ago. Should a service not read what a newer version wrote, there is a\n\
             backup from before that version: README.md, \"Restoring\".",
        );
        Ok(())
    }
}

pub fn backup(dir: &Path, new: bool, passphrase: &Passphrase) -> Result<u8, String> {
    let i = applied(dir)?;
    let container = &i.blueprint.backup;
    let passphrase = match new {
        true => Some(passphrase.chosen()?),
        false => None,
    };
    say(&format!("Backing up to {}", i.blueprint.answers.backup_dir));
    match passphrase {
        None => backup::now(&i.engine, &i.secrets, container)?,
        Some(p) => {
            backup::begin(&i.engine, &i.secrets, container)?;
            i.opens_with(&p)?;
        }
    }
    say("Backed up.");
    Ok(0)
}

pub fn passphrase(dir: &Path, passphrase: &Passphrase) -> Result<u8, String> {
    let i = applied(dir)?;
    i.opens_with(&passphrase.chosen()?)?;
    say("Every backup now opens with this passphrase, and with none before it.");
    Ok(0)
}

pub fn admin_link(dir: &Path) -> Result<u8, String> {
    let i = applied(dir)?;
    let Some(lair) = &i.blueprint.lair else {
        return Err("this install has no login, and so no administrator of one".into());
    };
    let mut state = i.install.state()?;
    let Some(admin) = &mut state.first_admin else {
        return Err("the login has no first administrator yet: `zerg apply` makes them one".into());
    };
    let link = lair.link(&i.engine, &i.secrets, &admin.member)?;
    say(&give(&i.install, &link, io::stderr().is_terminal())?);
    admin.link_shown = true;
    i.install.keep_state(&state)?;
    Ok(0)
}

/// What `zerg restore` was told.
pub struct RestoreArgs {
    pub from: PathBuf,
    pub list: bool,
    pub snapshot: String,
    pub dir: PathBuf,
    pub data_dir: Option<String>,
    pub backup_dir: Option<String>,
    pub project: Option<String>,
    pub image: Option<String>,
}

pub fn restore(args: RestoreArgs, passphrase: &Passphrase) -> Result<u8, String> {
    unix_only()?;
    if args.project.is_some() && args.backup_dir.is_none() {
        return Err(
            "with --project, name another directory for its backups with --backup-dir: two installs cannot keep them in one".into(),
        );
    }
    let restore = Restore {
        from: args.from,
        snapshot: args.snapshot,
        dir: args.dir,
        data_dir: args.data_dir,
        backup_dir: args.backup_dir,
        project: args.project,
        image: args.image,
        manifest: release::any()?,
    };
    let passphrase = passphrase.known()?;
    if args.list {
        print!("{}", restore.list(&passphrase)?);
        return Ok(0);
    }
    restore.restore(&passphrase, &say)?;
    say(&format!(
        "Restored. Nothing runs yet. In {}:\n\
         \x20 zerg apply     brings it up as it was\n\
         \x20 zerg setup     first, if this machine needs other answers: ports, directories\n\
         \x20 zerg verify    says whether everything works",
        restore.dir.display()
    ));
    Ok(0)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::engine::Seen;
    use crate::fake::{answers, blueprint, home_answers, output, page, Entry, Fake};
    use crate::files::Scratch;
    use crate::network::Subnet;
    use crate::process::Output;
    use std::rc::Rc;

    const PHRASE: &str = "correct horse battery";

    /// A machine with one install on it, or none yet.
    struct Machine {
        dir: Scratch,
        answers: Answers,
        engine: Rc<Fake>,
        /// The engine as it is under any other project's name.
        others: Rc<Fake>,
        said: Rc<RefCell<String>>,
        seen: bool,
        nas: Rc<RefCell<Nas>>,
    }

    /// A file server, as far as it is asked anything here.
    #[derive(Default)]
    struct Nas {
        /// How often it was signed in to, and what it was asked to do.
        signed_in: u32,
        asked: Vec<String>,
        held: String,
        up: bool,
        paired: BTreeSet<String>,
    }

    impl file_server::There for Rc<RefCell<Nas>> {
        fn run(&self, args: &[&str], _: &[u8], _: Duration) -> Result<Output, String> {
            let mut nas = self.borrow_mut();
            nas.asked.push(args[0].into());
            let said = match args {
                ["me"] => "name ana\n".into(),
                ["stand", _] => format!("held {}\n", nas.held),
                ["up", ..] if nas.up => "up yes\n".into(),
                ["paired", _] => nas.paired.iter().map(|n| format!("{n} in\n")).collect(),
                ["put", _, held] => {
                    nas.held = held.to_string();
                    nas.up = false;
                    String::new()
                }
                ["start", ..] | ["stop", ..] => {
                    nas.up = args[0] == "start";
                    String::new()
                }
                ["forget", _] => {
                    nas.paired.clear();
                    String::new()
                }
                ["ticket", _, name] => {
                    nas.paired.insert(name.to_string());
                    String::new()
                }
                _ => String::new(),
            };
            Ok(output(0, &said, ""))
        }
    }

    impl Machine {
        fn new(name: &str) -> Machine {
            Machine::with(name, answers())
        }

        fn with(name: &str, mut a: Answers) -> Machine {
            let dir = Scratch::new(&format!("commands-{name}"));
            a.data_dir = dir.join("data").to_string_lossy().into_owned();
            a.backup_dir = dir.join("backup").to_string_lossy().into_owned();
            files::make_private_dir(&dir.join("data")).unwrap();
            let b = blueprint(&a);
            Machine {
                dir,
                answers: a,
                engine: Rc::new(Fake::new(&b)),
                others: Rc::new(Fake::new(&b)),
                said: Rc::default(),
                seen: true,
                nas: Rc::default(),
            }
        }

        fn outside(&self) -> Outside {
            let (engine, others, said) =
                (self.engine.clone(), self.others.clone(), self.said.clone());
            let entry = (blueprint(&self.answers), self.engine.clone());
            let nas = self.nas.clone();
            Outside {
                engine: Box::new(move |project| {
                    Box::new(match project {
                        "zerg" => engine.clone(),
                        _ => others.clone(),
                    })
                }),
                web: Box::new(move |_| Ok(Box::new(Entry::new(&entry.0, entry.1.clone())))),
                say: Box::new(move |text| *said.borrow_mut() += &format!("{text}\n")),
                reach: Box::new(move |_| {
                    nas.borrow_mut().signed_in += 1;
                    Ok(Reached {
                        there: Box::new(nas.clone()),
                        machine: file_server::Machine {
                            processor: "armv7",
                            root: false,
                            home: "/home/ana".into(),
                            boot: file_server::Boot::Synology,
                            sudo: false,
                            sees: None,
                        },
                    })
                }),
                seen: self.seen,
            }
        }

        fn install(&self) -> Install {
            Install::open(&self.dir, || panic!("no other run")).unwrap()
        }

        /// `zerg apply`, from where the machine was looked at.
        fn apply(&self, passphrase: Option<&str>) -> Result<(), String> {
            self.install().keep_answers(&self.answers).unwrap();
            self.bring_up(passphrase)
        }

        /// The same with the answers file as it is.
        fn bring_up(&self, passphrase: Option<&str>) -> Result<(), String> {
            let install = self.install();
            let outside = self.outside();
            outside.only_one(&install, &self.answers)?;
            outside.bring_up(
                &install,
                &blueprint(&self.answers),
                install.state()?,
                passphrase.map(str::to_string),
            )
        }

        fn rollback(&self) -> Result<(), String> {
            self.outside().rollback(&self.install())
        }

        fn said(&self) -> String {
            std::mem::take(&mut *self.said.borrow_mut())
        }

        fn login_image(&self, tag: &str) -> String {
            let image = format!("registry.example/lair:{tag}");
            let compose = fs::read_to_string(self.dir.join("compose.yaml")).unwrap();
            assert!(compose.contains(&image), "{image} runs");
            image
        }

        fn use_image(&mut self, tag: &str) {
            self.answers
                .images
                .insert("lair".into(), format!("registry.example/lair:{tag}"));
        }
    }

    #[test]
    fn only_a_build_from_source_asks_for_the_logins_image() {
        let asks = |m: &Manifest| asking(&plan::tests::linux(), m).image_of;
        assert_eq!(asks(&Manifest::base()).as_deref(), Some("lair"));
        let manifest = release::tests::of_a_release("commands-release");
        assert_eq!(asks(&manifest), None);
        // And what is brought up then runs the release's own.
        let mut a = answers();
        a.images.clear();
        let b = Blueprint::new(&manifest, &a, Subnet::DEFAULT).unwrap();
        let lair = |i: &&String| i.starts_with(release::tests::LAIR);
        assert_eq!(b.images.iter().filter(lair).count(), 1);
    }

    #[test]
    fn the_link_is_shown_once_to_who_ran_it() {
        let m = Machine::new("link");
        m.apply(Some(PHRASE)).unwrap();
        let said = m.said();
        assert!(
            said.contains("https://login/login/setup#token=lst_1"),
            "{said}"
        );
        assert!(
            said.contains("Wang Fang (wang.fang@acme.example)"),
            "{said}"
        );
        assert!(said.contains("AA:BB"), "the fingerprint: {said}");
        assert!(
            said.contains("Zerg is up at https://zerg.internal\n"),
            "{said}"
        );
        assert!(!m.dir.join(LINK_FILE).exists());

        m.apply(None).unwrap();
        let said = m.said();
        assert!(!said.contains("#token="), "{said}");
        assert!(said.contains("as it was set up before"), "{said}");
    }

    #[test]
    fn a_link_no_one_would_see_goes_to_a_file() {
        let mut m = Machine::new("file");
        m.seen = false;
        m.apply(Some(PHRASE)).unwrap();
        let said = m.said();
        assert!(!said.contains("#token="), "{said}");
        assert!(said.contains(LINK_FILE), "{said}");
        let file = m.dir.join(LINK_FILE);
        assert!(fs::read_to_string(&file).unwrap().contains("#token=lst_1"));
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            let mode = fs::metadata(&file).unwrap().permissions().mode();
            assert_eq!(mode & 0o777, 0o600);
        }
    }

    #[test]
    fn a_link_a_failed_run_did_not_show_is_made_again() {
        let m = Machine::new("again");
        let wiki = "https://wiki.zerg.internal".to_string();
        let broken = (wiki, page(502, None, ""));
        m.engine.world().pages.extend([broken]);
        let e = m.apply(Some(PHRASE)).unwrap_err();
        assert!(e.contains("https://wiki.zerg.internal answers"), "{e}");
        assert!(!e.contains("#token=") && !m.said().contains("#token="));
        // It is not said to have come up, so there is no way back to it.
        assert_eq!(m.install().applied(Which::Good).unwrap(), None);

        m.engine.world().pages.clear();
        m.apply(Some(PHRASE)).unwrap();
        // The login makes another one for the same person.
        assert!(m.said().contains("#token=mem_1"));
    }

    #[test]
    fn the_first_run_takes_a_backup_the_passphrase_opens() {
        let m = Machine::new("backup");
        m.apply(Some(PHRASE)).unwrap();
        let log = m.engine.log();
        let backups = |log: &[String]| log.iter().filter(|l| l.contains("backup.sh")).count();
        assert_eq!(backups(&log), 1);
        assert!(!log.iter().any(|l| l.contains(PHRASE)), "it is no argument");
        assert!(m.install().state().unwrap().opens(&m.answers.backup_dir));
        for path in files::walk(&m.dir) {
            let text = fs::read(&path).unwrap();
            assert!(
                !String::from_utf8_lossy(&text).contains(PHRASE),
                "{} has the passphrase",
                path.display()
            );
        }
        m.apply(None).unwrap();
        assert_eq!(backups(&m.engine.log()), 0);
    }

    #[test]
    fn backups_begin_again_in_another_directory() {
        let mut m = Machine::new("other-disk");
        m.apply(Some(PHRASE)).unwrap();
        // The disk they were on is lost, and another takes its place.
        m.answers.backup_dir = m.dir.join("other-disk").to_string_lossy().into_owned();
        assert!(!m.install().state().unwrap().opens(&m.answers.backup_dir));
        {
            let mut w = m.engine.world();
            w.backups = false;
            w.keys.clear();
            w.trouble = Some("the backups are gone".into());
            // Its container runs, and says that something is wrong.
            w.seen.get_mut("restic").unwrap().health = "unhealthy".into();
            let sick = w.seen["restic"].clone();
            w.sick.insert("restic".into(), sick);
        }
        m.apply(Some("another one altogether")).unwrap();
        assert!(m.install().state().unwrap().opens(&m.answers.backup_dir));
        assert_eq!(m.engine.world().keys.len(), 2);
    }

    #[test]
    fn a_secret_the_login_does_not_take_is_mended() {
        let m = Machine::new("mend");
        m.apply(Some(PHRASE)).unwrap();
        let name = crate::secrets::client_secret("metrics");
        fs::write(m.dir.join("secrets").join(name), "of another day").unwrap();
        m.engine.log();
        m.apply(None).unwrap();
        let log = m.engine.log();
        assert!(log.contains(&"task lair-apply --rotate metrics".to_string()));
        let there = m.engine.world().login.clients["metrics"].secret.clone();
        let env = fs::read_to_string(m.dir.join("env/grafana.env")).unwrap();
        assert!(env.contains(&there));
    }

    #[test]
    #[cfg(unix)]
    fn what_was_left_open_to_others_is_closed() {
        use std::os::unix::fs::PermissionsExt;
        let m = Machine::new("closed");
        m.apply(Some(PHRASE)).unwrap();
        // As an editor, or a person with a copy, leaves them.
        for (name, mode) in [
            ("answers.yaml", 0o644),
            ("secrets/postgres-password", 0o640),
            ("history", 0o755),
        ] {
            fs::set_permissions(m.dir.join(name), fs::Permissions::from_mode(mode)).unwrap();
        }
        assert_eq!(crate::install::open_to_others(&m.dir).len(), 3);
        m.bring_up(None).unwrap();
        let open = crate::install::open_to_others(&m.dir);
        assert!(open.is_empty(), "{open:?}");
    }

    #[test]
    fn rolling_back_a_version_that_does_not_come_up() {
        let mut m = Machine::new("rollback");
        m.apply(Some(PHRASE)).unwrap();
        m.use_image("2.0");
        let sick = Seen {
            name: "lair".into(),
            state: "exited".into(),
            health: String::new(),
            exit_code: 1,
            ports: Vec::new(),
            dir: String::new(),
        };
        m.engine.world().sick.insert("lair".into(), sick);
        assert!(m.apply(None).unwrap_err().contains("lair stopped"));
        m.login_image("2.0");

        m.engine.world().sick.clear();
        m.rollback().unwrap();
        let image = m.login_image("1.0");
        // The next run does not go to the other version again by itself.
        assert_eq!(m.install().answers().unwrap().images["lair"], image);
        let aside = fs::read_to_string(m.dir.join("history/answers-set-aside.yaml")).unwrap();
        assert!(aside.contains("lair:2.0"));

        // The first that was installed has nothing before it.
        assert!(m.rollback().unwrap_err().contains("nothing before it"));
        m.login_image("1.0");
    }

    #[test]
    fn rolling_back_one_that_did_come_up_and_forth_again() {
        let mut m = Machine::new("forth");
        m.apply(Some(PHRASE)).unwrap();
        m.use_image("2.0");
        m.apply(None).unwrap();
        m.rollback().unwrap();
        m.login_image("1.0");
        m.rollback().unwrap();
        m.login_image("2.0");
    }

    #[test]
    fn rolling_back_one_that_never_came_up_stops_it() {
        let m = Machine::new("never");
        assert!(m.rollback().unwrap_err().contains("nothing is installed"));
        let broken = ("exec bookstack".into(), "no".into());
        m.engine.world().broken.extend([broken]);
        m.apply(Some(PHRASE)).unwrap_err();
        m.said();
        m.rollback().unwrap();
        assert!(m.engine.log().contains(&"down".to_string()));
        assert!(m.said().contains(&m.answers.data_dir));
        assert!(
            m.dir.join("data").exists(),
            "the data is left to the person"
        );
    }

    #[test]
    fn an_address_that_is_a_routers_is_said_where_the_home_keeps_to_one() {
        let told: IpAddr = "192.0.2.7".parse().unwrap();
        for (bind, here, fine) in [
            ("0.0.0.0", false, true),
            ("::", false, true),
            ("192.168.7.1", true, true),
            ("192.168.7.1", false, false),
            ("127.0.0.1", false, false),
        ] {
            let why = out_of_reach(bind, told, |a| {
                assert_eq!(a, told);
                here
            });
            assert_eq!(why.is_none(), fine, "{bind} {here}: {why:?}");
        }
        assert!(probe::is_here("127.0.0.1".parse().unwrap()));
        // Set aside for examples: no machine has it.
        assert!(!probe::is_here(told));
    }

    #[test]
    fn data_that_was_not_moved_is_not_left_behind() {
        let mut m = Machine::new("moved");
        m.apply(Some(PHRASE)).unwrap();
        let before = m.answers.data_dir.clone();
        m.answers.data_dir = m.dir.join("elsewhere").to_string_lossy().into_owned();
        m.engine.log();
        let e = m.apply(None).unwrap_err();
        assert!(
            e.contains(&before) && e.contains("docker compose down"),
            "{e}"
        );
        assert_eq!(m.engine.log(), Vec::<String>::new(), "nothing was started");

        // Stopped, and moved, it goes on; the way back does not lead to
        // where the data no longer is.
        m.engine.world().seen.clear();
        files::make_private_dir(&m.dir.join("elsewhere")).unwrap();
        m.apply(None).unwrap();
        let e = m.rollback().unwrap_err();
        assert!(e.contains("move it back"), "{e}");
    }

    #[test]
    fn one_under_a_new_name_does_not_run_beside_itself() {
        let mut m = Machine::new("renamed");
        m.apply(Some(PHRASE)).unwrap();
        m.answers.project = "other".into();
        m.engine.log();
        let install = m.install();
        m.outside().only_one(&install, &m.answers).unwrap();
        assert_eq!(m.engine.log(), ["down"], "stopped under its old name");
    }

    #[test]
    fn another_install_of_the_same_name_is_left_alone() {
        let m = Machine::new("same");
        let other = m.dir.join("other");
        fs::create_dir_all(&other).unwrap();
        let theirs = Seen {
            name: "postgres".into(),
            state: "running".into(),
            health: "healthy".into(),
            exit_code: 0,
            ports: Vec::new(),
            dir: other.to_string_lossy().into_owned(),
        };
        m.engine.world().seen.insert("postgres".into(), theirs);
        // Containers of a directory that is gone are this one's, moved.
        m.outside().only_one(&m.install(), &m.answers).unwrap();
        fs::write(other.join(install::ANSWERS), "x").unwrap();
        let e = m.apply(Some(PHRASE)).unwrap_err();
        assert!(e.contains("runs from") && e.contains("project"), "{e}");
        assert_eq!(m.engine.log(), Vec::<String>::new());
    }

    #[test]
    fn a_passphrase_from_a_file_is_its_first_line() {
        let m = Machine::new("phrase");
        let file = m.dir.join("phrase");
        fs::write(&file, format!("  {PHRASE}\r\nnot this\n")).unwrap();
        let p = Passphrase::from(Some(file.clone()));
        assert_eq!(p.chosen().as_deref(), Ok(PHRASE));
        assert_eq!(p.known().as_deref(), Ok(PHRASE));
        fs::write(&file, "short\n").unwrap();
        assert!(p.chosen().unwrap_err().contains("12 characters"));
    }

    /// The setup link in what was said, if there is one.
    fn setup_link(said: &str) -> Option<&str> {
        let mut lines = said.lines().map(str::trim);
        lines.find(|l| l.starts_with("https://setup-home.local/#"))
    }

    #[test]
    fn a_home_comes_up_and_its_owner_is_given_the_first_way_in() {
        let m = Machine::with("home", home_answers());
        m.apply(Some(PHRASE)).unwrap();
        let said = m.said();
        assert!(said.contains("Your home's pub is up: https://pub-home.local"));
        // First what makes a device trust it, and only then the link.
        let (trust, link) = (said.find("AA:BB").unwrap(), said.find("/#ticket-").unwrap());
        assert!(trust < link, "{said}");
        assert!(said.contains("http://home.local\n"), "{said}");
        assert!(said.contains("\u{2588}"), "a code to scan: {said}");
        let state = m.install().state().unwrap();
        assert_eq!(state.home.unwrap().added, ["pub", "chat"]);

        // Nobody used it: the next run gives another, and does nothing else.
        let first = setup_link(&said).unwrap().to_string();
        m.engine.log();
        m.apply(None).unwrap();
        let said = m.said();
        assert_ne!(setup_link(&said).unwrap(), first);
        let changed: Vec<String> = m.engine.log();
        let changes = |l: &&String| !l.starts_with("up ") && *l != "task prepare";
        let changed: Vec<&String> = changed.iter().filter(changes).collect();
        assert_eq!(changed.len(), 2, "{changed:#?}");
        assert!(changed[0].contains("withdraw") && changed[1].contains("pair"));

        // Once a device is in, a run has nothing to give.
        m.engine.world().home.person("ana")["devices"] =
            serde_json::json!([{"device": "k", "role": "setup"}]);
        m.engine.log();
        m.apply(None).unwrap();
        let said = m.said();
        assert_eq!(setup_link(&said), None, "{said}");
        assert!(said.contains("zerg link"), "{said}");
        let log = m.engine.log();
        let changes = |l: &String| !l.starts_with("up ") && l != "task prepare";
        assert!(!log.iter().any(changes), "{log:#?}");
    }

    #[test]
    fn a_home_with_a_file_server_signs_in_there_only_when_something_is_new() {
        let mut a = home_answers();
        let home = a.home.as_mut().unwrap();
        home.folder = "/volume1/pub".into();
        home.elsewhere = Some(answers::Elsewhere {
            address: "192.168.1.10".parse().unwrap(),
            share: None,
        });
        let mut m = Machine::with("home-nas", a);
        // Nobody agreed to anything there yet.
        let e = m.apply(Some("a long passphrase")).unwrap_err();
        assert!(e.contains("`zerg install` asks"), "{e}");
        let login = ssh::Login {
            address: "nas.local".into(),
            port: 22,
            account: "ana".into(),
        };
        let mut server = FileServer::of(login, "ssh-ed25519 AAAA".into());
        server.agreed = Some(file_server::Agreed {
            folder: "/volume1/pub".into(),
            user: None,
            program: "/home/ana/zerg-files".into(),
            share: None,
        });
        server.keep(&m.dir).unwrap();
        m.apply(Some("a long passphrase")).unwrap();
        assert!(m.said().contains("Task Scheduler"));
        let signed_in = |m: &Machine| m.nas.borrow().signed_in;
        let tickets = |m: &Machine| {
            let asked = std::mem::take(&mut m.nas.borrow_mut().asked);
            asked.iter().filter(|a| *a == "ticket").count()
        };
        assert_eq!((signed_in(&m), tickets(&m)), (1, 1));
        let state = m.install().state().unwrap().home.unwrap();
        assert_eq!(state.added, ["pub", "chat"]);
        assert!(state.file_server.is_some());
        m.apply(None).unwrap();
        assert_eq!(signed_in(&m), 1, "nothing is new");
        // Setup had it start the depot since. Its gateway moves.
        m.nas.borrow_mut().paired.insert("depot".into());
        let home = m.answers.home.as_mut().unwrap();
        home.elsewhere.as_mut().unwrap().address = "192.168.1.11".parse().unwrap();
        m.apply(None).unwrap();
        assert_eq!((signed_in(&m), tickets(&m)), (2, 2));
        // Another folder there: what runs is let in already.
        server.agreed.as_mut().unwrap().folder = "/volume2/pub".into();
        server.keep(&m.dir).unwrap();
        m.apply(None).unwrap();
        assert_eq!((signed_in(&m), tickets(&m)), (3, 0));
    }

    #[test]
    fn a_home_that_was_stopped_anywhere_is_finished_by_the_next_run() {
        // Each step in turn fails once, as when it is cut off there.
        let cut = [
            "task prepare",
            "up gateway",
            "exec gateway kuri-link-gateway --dir /state/gateway pair back-end",
            "exec dot sh -c",
            "exec gateway kuri-link-gateway --dir /state/gateway pair service",
            "up setup",
            "exec setup kuri-pub-setup /zerg/setup.toml add_service {\"service\":\"pub\"}",
            "exec setup kuri-pub-setup /zerg/setup.toml add_service {\"service\":\"chat\"}",
            "exec setup kuri-pub-setup /zerg/setup.toml add_person",
            "exec setup kuri-pub-setup /zerg/setup.toml set_display",
            "exec restic sh /zerg/backup.sh",
            "exec setup kuri-pub-setup /zerg/setup.toml pair",
        ];
        for (n, step) in cut.iter().enumerate() {
            let m = Machine::with(&format!("home-cut-{n}"), home_answers());
            m.engine
                .world()
                .broken
                .insert(step.to_string(), "cut off".into());
            assert!(m.apply(Some(PHRASE)).is_err(), "{step}");
            m.engine.world().broken.clear();
            m.said();
            let state = m.install().state().unwrap();
            let phrase = (!state.opens(&m.answers.backup_dir)).then_some(PHRASE);
            m.apply(phrase)
                .unwrap_or_else(|e| panic!("after {step}: {e}"));
            assert!(setup_link(&m.said()).is_some(), "after {step}");
            let mut w = m.engine.world();
            assert_eq!(w.home.persons.len(), 1, "after {step}");
            assert_eq!(w.home.person("ana")["display"], "Ana", "after {step}");
            assert_eq!(w.home.services.len(), 2, "after {step}");
        }
    }

    #[test]
    fn a_homes_folder_is_there_before_a_container_is_made_with_it() {
        let m = Machine::with("home-folder", home_answers());
        m.apply(Some(PHRASE)).unwrap();
        let log = m.engine.log();
        let first = |what: &str| log.iter().position(|l| l.starts_with(what)).unwrap();
        assert!(first("task prepare") < first("up "), "{log:#?}");
        // Its disk is not connected: nothing is started, and it says so.
        let mut w = m.engine.world();
        let gone = "/srv/pub is not there, and it was before: connect the disk it is on";
        w.broken.insert("task prepare".into(), gone.into());
        drop(w);
        let e = m.apply(None).unwrap_err();
        assert!(e.contains(gone), "{e}");
        assert!(!m.engine.log().iter().any(|l| l.starts_with("up ")));
    }

    #[test]
    fn a_homes_link_is_in_a_file_when_no_one_watches() {
        let mut m = Machine::with("home-unseen", home_answers());
        m.seen = false;
        m.apply(Some(PHRASE)).unwrap();
        let said = m.said();
        assert_eq!(setup_link(&said), None, "{said}");
        assert!(!said.contains("ticket-"), "{said}");
        let path = m.dir.join(SETUP_LINK_FILE);
        assert!(said.contains(&path.display().to_string()), "{said}");
        assert!(!files::others_may(&path));
        let link = fs::read_to_string(&path).unwrap();
        assert!(setup_link(&link).is_some(), "{link}");
        // The next one is shown to someone, and the old one is not left.
        m.seen = true;
        m.apply(None).unwrap();
        assert!(setup_link(&m.said()).is_some(), "{}", m.said());
        assert!(!path.exists());
    }

    #[test]
    fn a_home_with_public_certificates_has_nothing_to_trust() {
        let mut a = home_answers();
        a.portal_domain = "home.example.com".into();
        a.home.as_mut().unwrap().reach = answers::Reach::Anywhere;
        let m = Machine::with("home-anywhere", a);
        m.apply(Some(PHRASE)).unwrap();
        // The certificate of the tests' own web is not asked for.
        assert!(!m.engine.log().iter().any(|l| l.contains("root_ca")));
        assert!(m.said().contains("https://pub.home.example.com"));
    }
}
