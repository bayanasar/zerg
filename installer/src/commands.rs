// SPDX-License-Identifier: BSD-3-Clause

//! What each command does from its beginning to its end, for a person at a
//! terminal. How it is done is in the other modules; here is the order, and
//! the words.

use std::collections::BTreeSet;
use std::fs;
use std::io::{self, IsTerminal};
use std::path::Path;
use std::time::{Duration, Instant};

use crate::answers::{self, Answers, Asking};
use crate::apply::{pick_network, Apply, TELL};
use crate::blueprint::Blueprint;
use crate::browser::Browser;
use crate::engine::{Docker, Engine};
use crate::facts::Facts;
use crate::files::{self, Mode};
use crate::install::{self, Install, State, Which};
use crate::manifest::Manifest;
use crate::plan;
use crate::probe;
use crate::render::unix_only;
use crate::secrets::Secrets;
use crate::verify::{self, Check, Verify, Web};
use crate::{BLOCKED, FAILED};

/// How long the pages may take to answer once every service is up: the
/// entry gets its certificates in that time.
const ANSWER: Duration = Duration::from_secs(if cfg!(test) { 0 } else { 3 * 60 });

/// Where the first administrator's link goes when no one watches.
const LINK_FILE: &str = "first-admin-link.txt";

/// What is told to the person goes to standard error; standard output is
/// left to what another program may read.
fn say(text: &str) {
    eprintln!("{text}");
}

/// The engine, on the project of that name.
type EngineOf = dyn Fn(&str) -> Box<dyn Engine>;
/// The way to the entry, believing the certificate given.
type WebOf = dyn Fn(&str) -> Result<Box<dyn Web>, String>;

/// The world outside, as the commands that change an install need it. The
/// tests have one of their own.
struct Outside {
    engine: Box<EngineOf>,
    web: Box<WebOf>,
    say: Box<dyn Fn(&str)>,
    /// Whether what is said is seen by a person there, and kept nowhere.
    seen: bool,
}

impl Outside {
    /// The one there is, for the install in `dir`.
    fn real(dir: &Path) -> Outside {
        let dir = dir.to_path_buf();
        Outside {
            engine: Box::new(move |project| Box::new(Docker::new(&dir, project))),
            web: Box::new(|ca| Ok(Box::new(Browser::new(ca)?))),
            say: Box::new(say),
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
fn look(answers: &Answers, engine: Option<&Docker>, egress: &[String]) -> Facts {
    let mut facts = probe::preflight(egress);
    if let (Some(engine), Some(_), false) = (
        engine,
        &facts.containers.server_version,
        facts.containers.denied,
    ) {
        let own = own_ports(engine);
        // Another program may have a port of ours only while ours is not up.
        let entry = [answers.entry.http_port, answers.entry.https_port];
        facts
            .listening_tcp
            .retain(|p| !(own.contains(p) && entry.contains(p)));
    }
    facts
}

pub fn setup(dir: &Path) -> Result<u8, String> {
    let before = install::answers(dir)?;
    let known = before.is_some();
    let before = before.unwrap_or_default();
    let engine = |a: &Answers| Docker::new(dir, &a.project);
    // Nothing is tried on the network until the answers say what the
    // install needs to reach.
    let mut facts = look(&before, known.then(|| engine(&before)).as_ref(), &[]);
    eprint!("{}", crate::facts_summary(&facts));
    let manifest = Manifest::base();
    let answers = answers::ask(
        &mut io::stdin().lock(),
        &mut io::stderr(),
        &Asking {
            windows: facts.os.family == "windows",
            taken: facts.listening_tcp.clone(),
            image_of: manifest
                .images_missing(&Answers::default())
                .next()
                .map(str::to_string),
        },
        before,
    )
    .map_err(|e| format!("setup: {e}"))?;
    if let Some(endpoint) = answers.model_provider.endpoint() {
        crate::announce(&[endpoint.to_string()]);
        facts
            .network
            .egress
            .insert(endpoint.to_string(), probe::reachable(endpoint));
    }
    let plan = plan::plan(&facts, &answers)?;
    fs::create_dir_all(dir).map_err(|e| format!("{}: {e}", dir.display()))?;
    for (name, text) in [
        (install::ANSWERS, answers.to_yaml()),
        ("facts.json", crate::facts_json(&facts)),
        ("plan.yaml", plan.to_yaml()),
    ] {
        files::write(&dir.join(name), &text, Mode::Private)?;
    }
    eprint!("{}", plan.summary());
    say(&format!(
        "Wrote answers.yaml, facts.json and plan.yaml in {}. The same plan again:\n  zerg plan --facts facts.json --answers answers.yaml",
        dir.display()
    ));
    if !plan.ready {
        say("Mend what blocks it, and run `zerg setup` or `zerg apply` again.");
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
        true => apply(dir),
        false => {
            say("Nothing is installed yet: `zerg apply` does it, from this directory.");
            Ok(0)
        }
    }
}

// ---------------------------------------------------------------- apply

pub fn apply(dir: &Path) -> Result<u8, String> {
    let install = open(dir)?;
    let answers = install.answers()?;
    let outside = Outside::real(install.dir());
    let engine = Docker::new(install.dir(), &answers.project);

    // The machine is looked at before anything on it is changed.
    say("Checking this machine");
    let egress: Vec<String> = answers
        .model_provider
        .endpoint()
        .map(str::to_string)
        .into_iter()
        .collect();
    let plan = plan::plan(&look(&answers, Some(&engine), &egress), &answers)?;
    eprint!("{}", plan.concerns());
    if !plan.ready {
        say("Nothing was changed. Mend this, and run `zerg apply` again.");
        return Ok(BLOCKED);
    }
    outside.only_one(&install, &answers)?;

    let mut state = install.state()?;
    let network = match state.network {
        Some(n) => n,
        None => {
            let n = pick_network(&engine)?;
            state.network = Some(n);
            install.keep_state(&state)?;
            n
        }
    };
    let blueprint = Blueprint::new(&Manifest::base(), &answers, network)?;
    outside.bring_up(&install, &blueprint, state)?;
    Ok(0)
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
            return Err(format!(
                "the data is in {}, and the answers now say {}. To move it: stop the services with `docker compose down` in {}, move all of the directory there (as root, keeping owners), and run `zerg apply` again",
                last.data_dir,
                answers.data_dir,
                install.dir().display()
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
    ) -> Result<(), String> {
        let engine = &*(self.engine)(&blueprint.answers.project);
        let say = &self.say;
        let needed: Vec<_> = blueprint.secrets.iter().collect();
        let (secrets, _) = Secrets::open(&install.dir().join("secrets"), &needed)?;
        let again = install.applied(Which::Good)?.as_ref() == Some(blueprint);
        let mut apply = Apply {
            install,
            engine,
            blueprint,
            secrets,
            state,
            say,
        };
        let mut link = apply.bring_up(&[])?;

        let ca = verify::ca(engine, blueprint)?;
        let web = (self.web)(&ca)?;
        let look = Verify {
            dir: install.dir(),
            engine,
            blueprint,
            web: &*web,
            ca: &ca,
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

        let wrong = wrong(&look.all(&apply.secrets));
        if !wrong.is_empty() {
            return Err(format!("not everything works:\n{wrong}"));
        }
        install.keep_good(blueprint)?;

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
        if again && names.wrong.is_none() && !wants_link {
            return Ok(());
        }
        let mut n = 0;
        let mut step = |title: &str, text: &str| {
            n += 1;
            say(&format!("\n{n}. {title}\n{}", indented(text)));
        };
        if names.wrong.is_some() {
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
                    web.fingerprint()
                ),
            );
        }
        if wants_link {
            let link = match link {
                Some(l) => l,
                None => {
                    let member = &apply.state.first_admin.as_ref().expect("just seen").member;
                    blueprint.lair.link(engine, &apply.secrets, member)?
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
    let browser = Browser::new(&ca)?;
    let v = Verify {
        dir: i.install.dir(),
        engine: &i.engine,
        blueprint: &i.blueprint,
        web: &browser,
        ca: &ca,
    };
    let mut checks = v.all(&i.secrets);
    if !skip_names {
        checks.push(v.names());
    }
    for c in &checks {
        say(&match &c.wrong {
            None => format!("  ok      {}", c.what),
            Some(why) => format!("  NOT SO  {}:\n{}", c.what, indented(&indented(why))),
        });
    }
    say(&format!(
        "The fingerprint (SHA-256) of the certificate each computer must trust:\n  {}",
        browser.fingerprint()
    ));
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

pub fn admin_link(dir: &Path) -> Result<u8, String> {
    let i = applied(dir)?;
    let mut state = i.install.state()?;
    let Some(admin) = &mut state.first_admin else {
        return Err("the login has no first administrator yet: `zerg apply` makes them one".into());
    };
    let link = i
        .blueprint
        .lair
        .link(&i.engine, &i.secrets, &admin.member)?;
    say(&give(&i.install, &link, io::stderr().is_terminal())?);
    admin.link_shown = true;
    i.install.keep_state(&state)?;
    Ok(0)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::engine::Seen;
    use crate::fake::{answers, blueprint, page, Entry, Fake};
    use crate::files::Scratch;
    use std::cell::RefCell;
    use std::rc::Rc;

    /// A machine with one install on it, or none yet.
    struct Machine {
        dir: Scratch,
        answers: Answers,
        engine: Rc<Fake>,
        /// The engine as it is under any other project's name.
        others: Rc<Fake>,
        said: Rc<RefCell<String>>,
        seen: bool,
    }

    impl Machine {
        fn new(name: &str) -> Machine {
            let dir = Scratch::new(&format!("commands-{name}"));
            let mut a = answers();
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
            }
        }

        fn outside(&self) -> Outside {
            let (engine, others, said) =
                (self.engine.clone(), self.others.clone(), self.said.clone());
            let entry = (blueprint(&self.answers), self.engine.clone());
            Outside {
                engine: Box::new(move |project| {
                    Box::new(match project {
                        "zerg" => engine.clone(),
                        _ => others.clone(),
                    })
                }),
                web: Box::new(move |_| Ok(Box::new(Entry::new(&entry.0, entry.1.clone())))),
                say: Box::new(move |text| *said.borrow_mut() += &format!("{text}\n")),
                seen: self.seen,
            }
        }

        fn install(&self) -> Install {
            Install::open(&self.dir, || panic!("no other run")).unwrap()
        }

        /// `zerg apply`, from where the machine was looked at.
        fn apply(&self) -> Result<(), String> {
            let install = self.install();
            let answers = self.dir.join(install::ANSWERS);
            files::write(&answers, &self.answers.to_yaml(), Mode::Private).unwrap();
            let outside = self.outside();
            outside.only_one(&install, &self.answers)?;
            outside.bring_up(&install, &blueprint(&self.answers), install.state()?)
        }

        fn said(&self) -> String {
            std::mem::take(&mut *self.said.borrow_mut())
        }
    }

    #[test]
    fn the_link_is_shown_once_to_who_ran_it() {
        let m = Machine::new("link");
        m.apply().unwrap();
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

        m.apply().unwrap();
        let said = m.said();
        assert!(!said.contains("#token="), "{said}");
        assert!(said.contains("as it was set up before"), "{said}");
    }

    #[test]
    fn a_link_no_one_would_see_goes_to_a_file() {
        let mut m = Machine::new("file");
        m.seen = false;
        m.apply().unwrap();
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
        let e = m.apply().unwrap_err();
        assert!(e.contains("https://wiki.zerg.internal answers"), "{e}");
        assert!(!e.contains("#token=") && !m.said().contains("#token="));
        // It is not said to have come up.
        assert_eq!(m.install().applied(Which::Good).unwrap(), None);

        m.engine.world().pages.clear();
        m.apply().unwrap();
        // The login makes another one for the same person.
        assert!(m.said().contains("#token=mem_1"));
    }

    #[test]
    fn a_secret_the_login_does_not_take_is_mended() {
        let m = Machine::new("mend");
        m.apply().unwrap();
        let name = crate::secrets::client_secret("metrics");
        fs::write(m.dir.join("secrets").join(name), "of another day").unwrap();
        m.engine.log();
        m.apply().unwrap();
        let log = m.engine.log();
        assert!(log.contains(&"task lair-apply --rotate metrics".to_string()));
        let there = m.engine.world().login.clients["metrics"].secret.clone();
        let env = fs::read_to_string(m.dir.join("env/grafana.env")).unwrap();
        assert!(env.contains(&there));
    }

    #[test]
    fn data_that_was_not_moved_is_not_left_behind() {
        let mut m = Machine::new("moved");
        m.apply().unwrap();
        let before = m.answers.data_dir.clone();
        m.answers.data_dir = m.dir.join("elsewhere").to_string_lossy().into_owned();
        m.engine.log();
        let e = m.apply().unwrap_err();
        assert!(
            e.contains(&before) && e.contains("docker compose down"),
            "{e}"
        );
        assert_eq!(m.engine.log(), Vec::<String>::new(), "nothing was started");

        // Stopped, and moved, it goes on.
        m.engine.world().seen.clear();
        files::make_private_dir(&m.dir.join("elsewhere")).unwrap();
        m.apply().unwrap();
    }

    #[test]
    fn one_under_a_new_name_does_not_run_beside_itself() {
        let mut m = Machine::new("renamed");
        m.apply().unwrap();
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
        let e = m.apply().unwrap_err();
        assert!(e.contains("runs from") && e.contains("project"), "{e}");
        assert_eq!(m.engine.log(), Vec::<String>::new());
    }
}
