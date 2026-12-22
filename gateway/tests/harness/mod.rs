// SPDX-License-Identifier: BSD-3-Clause

//! What the tests stand on: the gateway as the program it is, with a
//! database of its own, stand-ins for the suppliers and the login, a browser
//! for a person and a program that calls models.

pub mod browser;
pub mod postgres;
pub mod program;

use std::collections::BTreeMap;
use std::fmt::Write as _;
use std::fs::{self, File};
use std::future::Future;
use std::os::unix::fs::PermissionsExt as _;
use std::path::PathBuf;
use std::process::{Child, Command, Stdio};
use std::sync::atomic::{AtomicU32, Ordering};
use std::time::{Duration, Instant};

use serde_json::json;

use crate::stand_in::login::{Client, Login};
use crate::stand_in::supplier::Supplier;
use browser::Browser;
use postgres::Database;
use program::Program;

/// Where people and programs find the gateway, they are told. The browser
/// here knows where it really is.
pub const PUBLIC: &str = "https://models.example.com";

/// The suppliers' keys. Nothing but the suppliers may ever see them.
pub const KEY_ONE: &str = "sk-supplier-one-5f0c7a2be9d14c68";
pub const KEY_TWO: &str = "sk-supplier-two-b81e3d6a70f942c5";
pub const LOGIN_SECRET: &str = "login-secret-93d1f0aa6b7e4c25";

const LIMIT: Duration = Duration::from_secs(240);

/// Runs a test, for four minutes at most.
pub fn run(test: impl Future<Output = ()>) {
    tokio::runtime::Builder::new_multi_thread()
        .worker_threads(2)
        .enable_all()
        .build()
        .unwrap()
        .block_on(async {
            tokio::time::timeout(LIMIT, test)
                .await
                .expect("the test ends within its time");
        });
}

/// Waits until `check` gives something, for half a minute at most.
pub async fn until<T, F: Future<Output = Option<T>>>(
    what: &str,
    mut check: impl FnMut() -> F,
) -> T {
    let since = Instant::now();
    loop {
        if let Some(found) = check().await {
            return found;
        }
        assert!(
            since.elapsed() < Duration::from_secs(30),
            "waited too long: {what}"
        );
        tokio::time::sleep(Duration::from_millis(50)).await;
    }
}

/// `gateway.yaml`, as far as the tests change it.
#[derive(Clone)]
pub struct Config {
    /// Alias, supplier, model.
    pub aliases: Vec<(&'static str, &'static str, &'static str)>,
    /// Tokens a month for any department, and for some by name.
    pub quota: String,
    pub departments: BTreeMap<&'static str, String>,
    pub keep_content: bool,
    pub quiet_seconds: u64,
}

impl Default for Config {
    fn default() -> Config {
        Config {
            aliases: vec![
                ("default", "one", "one-large"),
                ("code", "two", "two-code"),
                ("cheap", "one", "one-small"),
            ],
            quota: "1000000".into(),
            departments: BTreeMap::new(),
            keep_content: false,
            quiet_seconds: 60,
        }
    }
}

/// Everything one test needs, and nothing it shares with another but the
/// database server.
pub struct World {
    pub one: Supplier,
    pub two: Supplier,
    /// The company's own: it asks for no key and speaks one protocol. No
    /// alias leads to it at first.
    pub house: Supplier,
    pub login: Login,
    pub config: Config,
    pub database: Database,
    pub dir: PathBuf,
    gateway: Option<Child>,
    /// Where the gateway really is.
    pub at: String,
}

static NUMBER: AtomicU32 = AtomicU32::new(0);

impl World {
    pub async fn new() -> World {
        World::with(Config::default()).await
    }

    pub async fn with(config: Config) -> World {
        let mut world = World::unstarted(config).await;
        world.start().await;
        world
    }

    /// The same, before the gateway is started.
    pub async fn unstarted(config: Config) -> World {
        let any = "127.0.0.1:0".parse().unwrap();
        let client = Client {
            id: "gateway".into(),
            secret: LOGIN_SECRET.into(),
            redirect: format!("{PUBLIC}/login/callback"),
        };
        let person = |sub: &str, name: &str, groups: &[&str], roles: &[&str]| {
            let email = format!("{}@example.com", name.to_lowercase());
            json!({ "sub": sub, "name": name, "email": email, "groups": groups, "roles": roles })
        };
        let people = vec![
            person("mem_ada", "Ada", &["dep_research"], &["admin"]),
            person("mem_bo", "Bo", &["dep_sales"], &[]),
            person("mem_cy", "Cy", &[], &[]),
        ];
        let dir = std::env::temp_dir().join(format!(
            "zerg-gateway-test-{}-{}",
            std::process::id(),
            NUMBER.fetch_add(1, Ordering::Relaxed)
        ));
        fs::create_dir_all(&dir).unwrap();
        let world = World {
            one: Supplier::start(any, KEY_ONE).await,
            two: Supplier::start(any, KEY_TWO).await,
            house: Supplier::start(any, "").await,
            login: Login::start(any, client, people).await,
            config,
            database: Database::new().await,
            dir,
            gateway: None,
            at: String::new(),
        };
        world.write("one.key", KEY_ONE);
        world.write("two.key", KEY_TWO);
        world.write("login.secret", LOGIN_SECRET);
        world.write_config();
        world
    }

    /// Puts a file beside `gateway.yaml`, whole at once.
    pub fn write(&self, name: &str, text: &str) {
        let (new, path) = (self.dir.join(".new"), self.dir.join(name));
        fs::write(&new, format!("{text}\n")).unwrap();
        fs::set_permissions(&new, fs::Permissions::from_mode(0o600)).unwrap();
        fs::rename(new, path).unwrap();
    }

    pub fn write_config(&self) {
        let c = &self.config;
        let mut yaml = String::from("suppliers:\n");
        for (name, supplier) in [("one", &self.one), ("two", &self.two)] {
            write!(
                yaml,
                "  {name}:\n    key_file: {name}.key\n    openai: {}\n    anthropic: {}\n    \
                 plain_http: true\n    quiet_seconds: {}\n",
                supplier.openai(),
                supplier.anthropic(),
                c.quiet_seconds
            )
            .unwrap();
        }
        writeln!(yaml, "  house: {{ openai: {} }}", self.house.openai()).unwrap();
        yaml += "aliases:\n";
        for (alias, supplier, model) in &c.aliases {
            writeln!(
                yaml,
                "  {alias}: {{ supplier: {supplier}, model: {model} }}"
            )
            .unwrap();
        }
        write!(yaml, "quotas:\n  default: {}\n  departments:\n", c.quota).unwrap();
        for (department, tokens) in &c.departments {
            writeln!(yaml, "    {department}: {{ tokens: {tokens} }}").unwrap();
        }
        if c.departments.is_empty() {
            yaml = yaml.replace("  departments:\n", "");
        }
        writeln!(yaml, "audit: {{ keep_content: {} }}", c.keep_content).unwrap();
        self.write("gateway.yaml", &yaml);
    }

    /// Changes `gateway.yaml` and waits until the gateway has taken it.
    pub async fn reconfigure(&mut self, change: impl FnOnce(&mut Config)) {
        let taken = |log: String| log.matches("configuration read").count();
        let before = taken(self.log());
        change(&mut self.config);
        self.write_config();
        until("the new configuration is in use", || async {
            (taken(self.log()) > before).then_some(())
        })
        .await;
    }

    pub async fn start(&mut self) {
        let already = self.log().len();
        self.spawn();
        self.at = until("the gateway serves", || async {
            let log = self.log();
            let (_, rest) = log[already..].split_once("serves on ")?;
            Some(format!("http://{}", rest.split_once(',')?.0))
        })
        .await;
    }

    /// Starts the gateway's program, and does not wait for it to serve.
    pub fn spawn(&mut self) {
        let log = File::options()
            .create(true)
            .append(true)
            .open(self.dir.join("log"))
            .unwrap();
        let mut command = Command::new(env!("CARGO_BIN_EXE_zerg-gateway"));
        command
            .arg("serve")
            .env_clear()
            .env("ZERG_GATEWAY_LISTEN", "127.0.0.1:0")
            .env("ZERG_GATEWAY_PUBLIC_URL", PUBLIC)
            .env("ZERG_GATEWAY_CONFIG", self.dir.join("gateway.yaml"))
            .env("ZERG_GATEWAY_LOGIN_ISSUER", self.login.issuer())
            .env(
                "ZERG_GATEWAY_LOGIN_SECRET_FILE",
                self.dir.join("login.secret"),
            )
            // Whatever the libraries would say, it is not to be in the log.
            .env("RUST_LOG", "trace")
            .stdin(Stdio::null())
            .stdout(log.try_clone().unwrap())
            .stderr(log);
        self.database.tell(&mut command, &self.dir);
        self.gateway = Some(command.spawn().unwrap());
    }

    /// The gateway's process id.
    pub fn pid(&self) -> u32 {
        self.gateway.as_ref().expect("it runs").id()
    }

    pub fn signal(&self, signal: &str) {
        let done = Command::new("kill")
            .args([signal, &self.pid().to_string()])
            .status();
        assert!(done.unwrap().success());
    }

    /// Waits until the gateway has ended by itself, and says how.
    pub async fn ended(&mut self) -> std::process::ExitStatus {
        let mut gateway = self.gateway.take().expect("it runs");
        let since = Instant::now();
        loop {
            if let Some(status) = gateway.try_wait().unwrap() {
                return status;
            }
            assert!(since.elapsed() < Duration::from_secs(30), "it does not end");
            tokio::time::sleep(Duration::from_millis(50)).await;
        }
    }

    pub fn log(&self) -> String {
        fs::read_to_string(self.dir.join("log")).unwrap_or_default()
    }

    pub fn browser(&self) -> Browser {
        Browser::new(&self.at)
    }

    /// Signs a person in and gets them a key, as they would.
    pub async fn key(&self, person: &str) -> String {
        let mut browser = self.browser();
        let page = browser.sign_in(person).await;
        browser.press(&page, "/key").await.key()
    }

    pub fn program(&self, key: &str) -> Program {
        Program::new(&self.at, key)
    }

    /// The audit, as an administrator takes it: each call by the names of
    /// its columns, the oldest first.
    pub async fn audit(&self) -> Vec<BTreeMap<String, String>> {
        let mut browser = self.browser();
        browser.sign_in("mem_ada").await;
        let csv = browser.get("/admin/calls.csv").await;
        assert_eq!(csv.status, 200, "{}", csv.text);
        let text = csv.text.strip_prefix('\u{feff}');
        let mut lines = text.expect("the mark Excel needs").lines();
        let names: Vec<&str> = lines.next().expect("the names").split(',').collect();
        let mut calls: Vec<BTreeMap<String, String>> = lines
            .map(|line| {
                let cells = line.split(',').map(String::from);
                names.iter().map(|n| n.to_string()).zip(cells).collect()
            })
            .collect();
        calls.reverse();
        calls
    }

    /// What a department has used this month.
    pub async fn used(&self, department: &str) -> i64 {
        let rows = self
            .database
            .query(&format!(
                "select tokens from used where department = '{department}'"
            ))
            .await;
        rows.first().map_or(0, |r| r.get(0))
    }
}

impl Drop for World {
    fn drop(&mut self) {
        if let Some(mut gateway) = self.gateway.take() {
            let _ = gateway.kill();
            let _ = gateway.wait();
        }
        if std::thread::panicking() {
            eprintln!("the gateway's log:\n{}", self.log());
        }
        let _ = fs::remove_dir_all(&self.dir);
    }
}
