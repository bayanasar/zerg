// SPDX-License-Identifier: BSD-3-Clause

//! For the tests: an engine, and in it a login and a backup, that only
//! remember what they are asked, and an entry that answers as theirs would.
//! With them an install's order, and what it does when something fails, are
//! tested without starting anything.

use std::cell::{RefCell, RefMut};
use std::collections::{BTreeMap, BTreeSet, VecDeque};
use std::net::{IpAddr, Ipv4Addr};
use std::path::Path;
use std::rc::Rc;

use serde_json::{json, Value};

use crate::answers::{Answers, FirstAdmin, Owner, Tier};
use crate::blueprint::Blueprint;
use crate::engine::{Engine, Seen};
use crate::home::Home;
use crate::manifest::Manifest;
use crate::network::{Block, Subnet};
use crate::process::Output;
use crate::render::PREPARE;
use crate::verify::{Page, Web};

/// A certificate made for the tests, whose key was thrown away.
pub const CA: &str = include_str!("../tests/data/ca.crt");

/// Answers an install can be made from.
pub fn answers() -> Answers {
    Answers {
        organisation: Some("Acme".into()),
        first_admin: Some(FirstAdmin {
            name: "Wang Fang".into(),
            address: "wang.fang@acme.example".into(),
        }),
        images: BTreeMap::from([("lair".to_string(), "registry.example/lair:1.0".to_string())]),
        ..Answers::default()
    }
}

pub fn blueprint(a: &Answers) -> Blueprint {
    let manifest = match a.tier {
        Tier::Base => Manifest::base(),
        Tier::Home => Manifest::home(),
    };
    Blueprint::new(&manifest, a, Subnet::DEFAULT).unwrap()
}

/// A tier with no login: an entry, a page behind it, and the backup.
pub const SMALL: &str = r#"
version: 1
tier: small
machine:
  memory: { least: 1, good: 2 }
  processors: { least: 1, good: 2 }
  disk: { least: 5, good: 20 }
helper: backup
secrets:
  - { name: backup-key, format: alnum, length: 32 }
services:
  - name: entry
    component: caddy
    containers:
      - name: caddy
        role: entry
        image: registry.example/caddy
        tag: "2"
        licence: Apache-2.0
        ports: { http: 80, https: 443 }
        publish: [http, https]
        mounts:
          - { file: Caddyfile, at: /etc/caddy/Caddyfile }
          - { file: index.html, at: /srv/index.html }
        health: { test: [caddy, version] }
        memory: 64m
  - name: page
    component: a page
    containers:
      - name: page
        image: registry.example/page
        tag: "1"
        licence: Apache-2.0
        ports: { http: 8080 }
        route:
          host: page
          port: http
          login: own
          why: everyone may read it
          page: { title: The page, about: What there is to read. }
        health: { test: [page, up] }
        memory: 64m
  - name: backup
    component: restic
    containers:
      - name: backup
        role: backup
        image: registry.example/restic
        tag: "0"
        licence: BSD-2-Clause
        secret_env: { RESTIC_PASSWORD: backup-key }
        mounts:
          - { root: data, at: /data, read_only: true }
          - { root: backup, at: /backup }
          - { file: not-backed-up, at: /zerg/not-backed-up }
        health: { test: [restic, version] }
        memory: 64m
"#;

/// An install of it, by answers that say nothing of a login.
pub fn small() -> Blueprint {
    let m = Manifest::from_yaml(SMALL).unwrap();
    Blueprint::new(&m, &Answers::default(), Subnet::DEFAULT).unwrap()
}

/// Answers of a home, whose owner is Ana.
pub fn home_answers() -> Answers {
    let mut a = Answers::of(Tier::Home);
    a.home.as_mut().unwrap().owner = Some(Owner {
        name: "ana".into(),
        called: "Ana".into(),
    });
    a.images = BTreeMap::from([("gateway".into(), "registry.example/pub:1".into())]);
    a
}

pub fn home() -> Blueprint {
    blueprint(&home_answers())
}

/// What the gateway and setup of a home have.
#[derive(Default)]
pub struct HomeWorld {
    /// The files its programs have, by container: a ticket until it was
    /// taken, and what is kept then.
    pub files: BTreeSet<(String, String)>,
    /// Whether the gateway answers no one's ticket.
    pub deaf: bool,
    pub services: BTreeSet<String>,
    /// As setup says them.
    pub persons: Vec<Value>,
    pub trouble: Option<String>,
    made: u32,
}

impl HomeWorld {
    fn made(&mut self) -> u32 {
        self.made += 1;
        self.made
    }

    pub fn person(&mut self, name: &str) -> &mut Value {
        let mut all = self.persons.iter_mut();
        all.find(|p| p["person"] == name).expect("a person")
    }

    /// What `kuri-pub-setup` answers.
    fn setup(&mut self, method: &str, args: &Value) -> Output {
        let text = |k: &str| args[k].as_str().unwrap().to_string();
        match method {
            "household" => {
                let services: Vec<Value> = ["pub", "chat", "library"]
                    .iter()
                    .map(
                        |s| json!({"service": s, "added": self.services.contains(*s), "given": []}),
                    )
                    .collect();
                let all = json!({
                    "number": 1, "done": true, "persons": self.persons,
                    "services": services, "pages": {}, "waiting": [], "trouble": self.trouble,
                });
                return output(0, &all.to_string(), "");
            }
            "add_service" => {
                self.services.insert(text("service"));
            }
            "add_person" => self.persons.push(json!({
                "person": text("person"), "minor": args["minor"], "owner": args["owner"],
                "devices": [], "tickets": [],
            })),
            "set_display" => self.person(&text("name"))["display"] = args["display"].clone(),
            "withdraw" => {
                for p in &mut self.persons {
                    let tickets = p["tickets"].as_array_mut().unwrap();
                    tickets.retain(|t| t["ticket"] != args["ticket"]);
                }
            }
            "pair" => {
                let name = format!("ticket-{}", self.made());
                let role = args["role"].clone();
                let p = self.person(&text("person"));
                let tickets = p["tickets"].as_array_mut().unwrap();
                tickets.push(json!({"ticket": name, "role": role, "expires": 1}));
                let link = format!("https://setup-home.local/#{name}-secret");
                let answer = json!({"number": 1, "done": true, "ticket": "a secret", "link": link, "name": name, "expires": 1});
                return output(0, &answer.to_string(), "");
            }
            other => return output(1, "", &format!("kuri-pub-setup: no_method: {other}")),
        }
        output(0, "{\"number\":2,\"done\":true}\n", "")
    }
}

#[derive(Default)]
pub struct World {
    /// Everything it was asked to do, in order; not what it was only asked.
    pub log: Vec<String>,
    /// The images it has: by name, or by id for one that has none.
    pub images: BTreeMap<String, String>,
    pub seen: BTreeMap<String, Seen>,
    /// What is in the way of what: the start of a line of the log, and what
    /// is said on standard error then.
    pub broken: BTreeMap<String, String>,
    /// Containers that do not come up, as they are seen then.
    pub sick: BTreeMap<String, Seen>,
    pub messages: BTreeMap<String, String>,
    pub login: Login,
    /// Whether there are backups in the backup directory, whether this
    /// install took one, what is wrong with them, and who opens them.
    pub backups: bool,
    pub backup: bool,
    /// Whether their disk was connected after the container started.
    pub connected: bool,
    pub trouble: Option<String>,
    pub keys: Vec<(String, String)>,
    /// What the data directory is marked with, and whether files that are
    /// no install's are in it.
    pub mark: Option<String>,
    pub others_files: bool,
    /// Pages the entry answers with instead of those that work.
    pub pages: BTreeMap<String, Page>,
    pub home: HomeWorld,
}

/// What the login has in its database.
#[derive(Default)]
pub struct Login {
    pub clients: BTreeMap<String, Client>,
    pub admin: Option<String>,
    /// Exit codes it gives before it does what it is asked.
    pub codes: VecDeque<i32>,
    /// What it says instead of an answer.
    pub says: Option<String>,
    /// What it was told last, and the tokens that came with it.
    pub told: Value,
    pub tokens: Vec<String>,
    made: u32,
}

#[derive(Clone)]
pub struct Client {
    pub id: String,
    pub secret: String,
    pub hook: bool,
}

pub struct Fake {
    services: BTreeSet<String>,
    jobs: BTreeSet<String>,
    home: Option<Home>,
    world: RefCell<World>,
}

pub fn output(code: i32, stdout: &str, stderr: &str) -> Output {
    Output {
        code: Some(code),
        stdout: stdout.into(),
        stderr: stderr.into(),
    }
}

impl Fake {
    pub fn new(b: &Blueprint) -> Fake {
        Fake {
            services: b.services.clone(),
            jobs: b.jobs.clone(),
            home: b.home.clone(),
            world: RefCell::default(),
        }
    }

    pub fn world(&self) -> RefMut<'_, World> {
        self.world.borrow_mut()
    }

    /// The log since the last time.
    pub fn log(&self) -> Vec<String> {
        std::mem::take(&mut self.world().log)
    }

    fn act(&self, line: String) -> Result<(), Output> {
        let mut w = self.world();
        let broken = w
            .broken
            .iter()
            .find(|(what, _)| line.starts_with(what.as_str()))
            .map(|(_, why)| output(1, "", why));
        w.log.push(line);
        broken.map_or(Ok(()), Err)
    }
}

impl Login {
    fn apply(&mut self, rotate: &[&str], input: &str) -> Output {
        if let Some(code) = self.codes.pop_front() {
            return output(code, "", "lair: something is wrong\nlair: this is why\n");
        }
        if let Some(says) = &self.says {
            return output(0, says, "");
        }
        let mut lines = input.lines();
        self.told = serde_json::from_str(lines.next().unwrap()).unwrap();
        self.tokens = lines.map(str::to_string).collect();
        let first_admin = self.admin.is_none().then(|| {
            self.admin = Some("mem_1".into());
            json!({"member": "mem_1", "setup_link": "https://login/login/setup#token=lst_1"})
        });
        let services: Vec<Value> = self.told["services"]
            .as_array()
            .unwrap()
            .iter()
            .map(|s| {
                let key = s["key"].as_str().unwrap();
                let new = !self.clients.contains_key(key);
                if new || rotate.contains(&key) {
                    self.made += 1;
                    let id = match self.clients.get(key) {
                        Some(c) => c.id.clone(),
                        None => format!("svc_{key}_{}", self.made),
                    };
                    let hook = self.clients.get(key).is_some_and(|c| c.hook);
                    let secret = format!("secret-of-{key}-number-{}", self.made);
                    self.clients
                        .insert(key.to_string(), Client { id, secret, hook });
                }
                let c = self.clients.get_mut(key).unwrap();
                c.hook |= s.get("hook").is_some();
                json!({
                    "key": key,
                    "client_id": c.id,
                    "client_secret": (new || rotate.contains(&key)).then_some(&c.secret),
                    "hook": c.hook.then_some("unchanged"),
                })
            })
            .collect();
        output(
            0,
            &json!({"first_admin": first_admin, "services": services, "not_in_manifest": []})
                .to_string(),
            "",
        )
    }
}

impl Engine for Fake {
    fn seen(&self) -> Result<Vec<Seen>, String> {
        Ok(self.world().seen.values().cloned().collect())
    }

    fn networks(&self) -> Result<Vec<Block>, String> {
        Ok(vec![Block::parse("172.17.0.0/16").unwrap()])
    }

    fn image_id(&self, image: &str) -> Result<Option<String>, String> {
        let w = self.world();
        let of_that_id = w.images.values().find(|id| *id == image);
        Ok(w.images.get(image).or(of_that_id).cloned())
    }

    fn tag(&self, image: &str, name: &str) -> Result<Output, String> {
        if let Err(broken) = self.act(format!("tag {image} {name}")) {
            return Ok(broken);
        }
        let id = self.image_id(image)?.unwrap();
        self.world().images.insert(name.to_string(), id);
        Ok(output(0, "", ""))
    }

    fn pull(&self, image: &str) -> Result<Output, String> {
        if let Err(broken) = self.act(format!("pull {image}")) {
            return Ok(broken);
        }
        self.world()
            .images
            .insert(image.to_string(), format!("id of {image}"));
        Ok(output(0, "", ""))
    }

    fn up(&self, containers: &[&str]) -> Result<Output, String> {
        if let Err(broken) = self.act(format!("up {}", containers.join(" "))) {
            return Ok(broken);
        }
        let mut w = self.world();
        for (job, name) in self
            .services
            .iter()
            .map(|s| (false, s))
            .chain(self.jobs.iter().map(|j| (true, j)))
            .filter(|(_, n)| containers.is_empty() || containers.contains(&n.as_str()))
        {
            let seen = w.sick.get(name).cloned().unwrap_or(Seen {
                name: name.clone(),
                state: if job { "exited" } else { "running" }.into(),
                health: if job { "" } else { "healthy" }.into(),
                exit_code: 0,
                ports: Vec::new(),
                dir: String::new(),
            });
            w.seen.insert(name.clone(), seen);
        }
        Ok(output(0, "", ""))
    }

    fn restart(&self, container: &str) -> Result<Output, String> {
        if let Err(broken) = self.act(format!("restart {container}")) {
            return Ok(broken);
        }
        let mut w = self.world();
        // Only now does it see a disk that was connected since it started.
        w.backups |= std::mem::take(&mut w.connected);
        Ok(output(0, "", ""))
    }

    fn down(&self) -> Result<Output, String> {
        let _ = self.act("down".into());
        self.world().seen.clear();
        Ok(output(0, "", ""))
    }

    fn task(&self, container: &str, args: &[&str], input: &[u8]) -> Result<Output, String> {
        let input = std::str::from_utf8(input).unwrap();
        if let (PREPARE, ["claim", known]) = (container, args) {
            let mut w = self.world();
            let code = match (&w.mark, w.others_files) {
                (Some(mark), _) => 3 * i32::from(mark != input.trim()),
                (None, true) => 5,
                (None, false) if *known == "known" => 4,
                (None, false) => {
                    w.mark = Some(input.trim().into());
                    w.log.push("task prepare claim".into());
                    0
                }
            };
            return Ok(output(code, "", ""));
        }
        let line = [&["task", container], args].concat().join(" ");
        if let Err(broken) = self.act(line) {
            return Ok(broken);
        }
        if container == PREPARE {
            return Ok(output(0, "", ""));
        }
        let rotate: Vec<&str> = args.iter().copied().filter(|a| *a != "--rotate").collect();
        Ok(self.world().login.apply(&rotate, input))
    }

    fn exec(&self, container: &str, command: &[&str], input: &[u8]) -> Result<Output, String> {
        // What only asks is not in the log.
        let mut w = self.world();
        match command {
            ["cat", _] => return Ok(output(0, CA, "")),
            ["test", "-s", path] => {
                let file = (container.to_string(), path.to_string());
                return Ok(output(i32::from(!w.home.files.contains(&file)), "", ""));
            }
            ["kuri-pub-setup", _, "household"] => {
                return Ok(w.home.setup("household", &Value::Null))
            }
            ["test", "-e", path] => {
                let there = match *path {
                    "/state/last" => w.backup,
                    "/backup/restic/config" => w.backups,
                    other => panic!("{other} is not a file the fake knows"),
                };
                return Ok(output(i32::from(!there), "", ""));
            }
            ["sh", "/zerg/backup.sh", "health"] => {
                return Ok(match &w.trouble {
                    Some(why) => output(1, why, ""),
                    None => output(0, "", ""),
                })
            }
            ["restic", "key", "list", "--json"] => {
                let keys: Vec<Value> = w
                    .keys
                    .iter()
                    .map(|(id, user)| json!({"id": id, "userName": user, "hostName": "x"}))
                    .collect();
                return Ok(output(0, &json!(keys).to_string(), ""));
            }
            _ => {}
        }
        drop(w);
        if let Err(broken) = self.act(format!("exec {container} {}", command.join(" "))) {
            return Ok(broken);
        }
        w = self.world();
        Ok(match command {
            ["kuri-link-gateway", "--dir", _, "pair", ..] => {
                let ticket = format!("kurilink-secret-{}\n", w.home.made());
                output(0, &ticket, "the ticket above pairs one\n")
            }
            ["sh", "-c", _, "leave", path] => {
                assert!(input.starts_with(b"kurilink-secret-"));
                let of = |p: &str| (container.to_string(), p.to_string());
                w.home.files.insert(of(path));
                let home = self.home.as_ref().expect("a home");
                let paired = home.paired.iter().find(|p| p.ticket == *path).unwrap();
                if !w.home.deaf {
                    w.home.files.remove(&of(path));
                    w.home.files.insert(of(&paired.kept));
                }
                output(0, "", "")
            }
            ["kuri-pub-setup", _, method, args] => {
                w.home.setup(method, &serde_json::from_str(args).unwrap())
            }
            ["lair", "setup-link", member] => output(
                0,
                &format!("https://login/login/setup#token={member}\n"),
                "",
            ),
            [.., "/zerg/zerg.php", "token"] => output(0, "{\"token\": \"an-id:a-secret\"}\n", ""),
            ["sh", "/zerg/backup.sh", what, "locked"] => {
                if !w.backups && w.backup && *what == "now" {
                    return Ok(output(1, "", "the backups are gone"));
                }
                if !w.backups {
                    w.keys = vec![("key-0".into(), "root".into())];
                }
                w.backups = true;
                w.backup = true;
                w.trouble = None;
                output(0, "backed up\n", "")
            }
            ["restic", "key", "add", ..] => {
                assert!(!input.is_empty());
                let id = format!("key-{}", w.keys.len());
                w.keys.push((id, "recovery".into()));
                output(0, "", "")
            }
            ["restic", "key", "remove", id] => {
                w.keys.retain(|(k, _)| k != id);
                output(0, "", "")
            }
            _ => output(0, "", ""),
        })
    }

    fn copy_out(&self, image: &str, what: &[(&str, &Path)]) -> Result<Output, String> {
        let from: Vec<&str> = what.iter().map(|(from, _)| *from).collect();
        if let Err(broken) = self.act(format!("copy {image} {}", from.join(" "))) {
            return Ok(broken);
        }
        for (from, to) in what {
            std::fs::create_dir(to).unwrap();
            std::fs::write(to.join("from"), from).unwrap();
        }
        Ok(output(0, "", ""))
    }

    fn logs(&self, container: &str, _: u32) -> String {
        self.world()
            .messages
            .get(container)
            .cloned()
            .unwrap_or_default()
    }

    fn out_of_memory(&self, container: &str) -> bool {
        self.world()
            .messages
            .get(container)
            .is_some_and(|m| m == "killed for memory")
    }
}

impl Engine for Rc<Fake> {
    fn seen(&self) -> Result<Vec<Seen>, String> {
        (**self).seen()
    }
    fn networks(&self) -> Result<Vec<Block>, String> {
        (**self).networks()
    }
    fn image_id(&self, image: &str) -> Result<Option<String>, String> {
        (**self).image_id(image)
    }
    fn tag(&self, image: &str, name: &str) -> Result<Output, String> {
        (**self).tag(image, name)
    }
    fn pull(&self, image: &str) -> Result<Output, String> {
        (**self).pull(image)
    }
    fn up(&self, containers: &[&str]) -> Result<Output, String> {
        (**self).up(containers)
    }
    fn restart(&self, container: &str) -> Result<Output, String> {
        (**self).restart(container)
    }
    fn down(&self) -> Result<Output, String> {
        (**self).down()
    }
    fn task(&self, container: &str, args: &[&str], input: &[u8]) -> Result<Output, String> {
        (**self).task(container, args, input)
    }
    fn exec(&self, container: &str, command: &[&str], input: &[u8]) -> Result<Output, String> {
        (**self).exec(container, command, input)
    }
    fn copy_out(&self, image: &str, what: &[(&str, &Path)]) -> Result<Output, String> {
        (**self).copy_out(image, what)
    }
    fn logs(&self, container: &str, lines: u32) -> String {
        (**self).logs(container, lines)
    }
    fn out_of_memory(&self, container: &str) -> bool {
        (**self).out_of_memory(container)
    }
}

/// The entry of an install where everything works, but for the pages its
/// engine's [`World`] has instead.
pub struct Entry {
    pub engine: Rc<Fake>,
    pub names: BTreeMap<String, Vec<IpAddr>>,
    pub asked: RefCell<Vec<(IpAddr, String)>>,
    pages: BTreeMap<String, Page>,
}

pub fn page(status: u16, location: Option<&str>, text: &str) -> Page {
    Page {
        status,
        location: location.map(str::to_string),
        text: text.into(),
    }
}

pub fn here() -> IpAddr {
    IpAddr::V4(Ipv4Addr::LOCALHOST)
}

/// Another machine, whose certificate is its own.
pub fn elsewhere() -> IpAddr {
    IpAddr::V4(Ipv4Addr::new(192, 0, 2, 7))
}

impl Entry {
    pub fn new(b: &Blueprint, engine: Rc<Fake>) -> Entry {
        let a = &b.answers;
        let start = a.start_url();
        let mut pages = BTreeMap::from([
            (start.clone(), page(200, None, "<html>")),
            (format!("{start}/ca.crt"), page(200, None, CA)),
            (a.public_url_of(&a.portal_domain), page(200, None, "<html>")),
        ]);
        for x in &b.beneath {
            pages.insert(x.url.clone(), page(x.answers, None, ""));
        }
        for r in &b.routes {
            let url = &r.url;
            let sign_in = format!("{url}/login");
            if r.login {
                pages.insert(url.clone(), page(302, Some("/login"), ""));
                pages.insert(sign_in, page(200, None, "<html>"));
                let of_itself = json!({"issuer": url, "jwks_uri": format!("{url}/keys")});
                pages.insert(
                    format!("{url}/.well-known/openid-configuration"),
                    page(200, None, &of_itself.to_string()),
                );
                let keys = json!({"keys": [{"kid": "1"}]}).to_string();
                pages.insert(format!("{url}/keys"), page(200, None, &keys));
            } else if r.console {
                // First to where the console is, and there to the login.
                pages.insert(url.clone(), page(302, Some("/console/"), ""));
                let sign_in = format!("/oauth2/sign_in?rd={url}/console/");
                pages.insert(format!("{url}/console/"), page(302, Some(&sign_in), ""));
            } else {
                pages.insert(url.clone(), page(302, Some("/login"), ""));
                pages.insert(sign_in, page(200, None, "<html>"));
            }
        }
        Entry {
            engine,
            names: b.names().into_iter().map(|n| (n, vec![here()])).collect(),
            asked: RefCell::default(),
            pages,
        }
    }
}

impl Web for Entry {
    fn look_up(&self, name: &str) -> Vec<IpAddr> {
        self.names.get(name).cloned().unwrap_or_default()
    }

    fn ask(&self, at: IpAddr, url: &str, form: Option<&[(&str, &str)]>) -> Result<Page, String> {
        self.asked.borrow_mut().push((at, url.to_string()));
        if at == elsewhere() {
            return Err("it answers with a certificate that is not this install's".into());
        }
        let world = self.engine.world();
        if let Some(form) = form {
            let field = |name: &str| form.iter().find(|(n, _)| *n == name).unwrap().1;
            let known = world
                .login
                .clients
                .values()
                .any(|c| c.id == field("client_id") && c.secret == field("client_secret"));
            let error = if known {
                "invalid_grant"
            } else {
                "invalid_client"
            };
            return Ok(page(400, None, &json!({"error": error}).to_string()));
        }
        world
            .pages
            .get(url)
            .or(self.pages.get(url))
            .cloned()
            .ok_or_else(|| format!("no page for {url}"))
    }

    fn fingerprint(&self) -> Option<String> {
        Some("AA:BB".into())
    }
}
