// SPDX-License-Identifier: BSD-3-Clause

//! A PostgreSQL server for one run of the tests, and a database in it for
//! each test. The server is the first of these there is:
//!
//! - the one `ZERG_GATEWAY_TEST_DATABASE` names, as an administrator of it and
//!   without a database, like `postgres://postgres:secret@127.0.0.1:5432`;
//! - PostgreSQL's own programs on this machine, run on files in a temporary
//!   directory;
//! - a container, if Docker is there.
//!
//! Without any the tests fail: they would test nothing.

use std::fs;
use std::io::{BufRead as _, BufReader};
use std::os::unix::fs::{chown, MetadataExt as _};
use std::os::unix::process::CommandExt as _;
use std::path::{Path, PathBuf};
use std::process::{Child, Command, Stdio};
use std::sync::OnceLock;
use std::time::{Duration, Instant};

use tokio_postgres::{Client, NoTls, Row};

const IMAGE: &str = "docker.io/library/postgres:18.7-alpine";

/// Runs a command until its own input is closed. The tests hold that input,
/// so however they end, killed too, the server ends with them.
const UNTIL_CLOSED: &str = "\"$@\" & cat > /dev/null; kill -INT $!; wait";

/// Fast, and safe enough for a database that lives a minute.
const SETTINGS: [&str; 8] = [
    "-c",
    "fsync=off",
    "-c",
    "synchronous_commit=off",
    "-c",
    "max_connections=300",
    "-c",
    "shared_buffers=32MB",
];

struct Server {
    /// Up to where the database's name goes.
    url: String,
    /// Holds the server's input open.
    _runs: Option<Child>,
}

fn server() -> &'static str {
    static SERVER: OnceLock<Server> = OnceLock::new();
    let server = SERVER.get_or_init(|| {
        if let Ok(url) = std::env::var("ZERG_GATEWAY_TEST_DATABASE") {
            let url = url.trim_end_matches('/').to_string();
            return Server { url, _runs: None };
        }
        programs().map(run_programs).or_else(run_container).expect(
            "the tests need PostgreSQL: install it (its programs initdb and postgres are \
                 enough), or Docker, or name a server in ZERG_GATEWAY_TEST_DATABASE",
        )
    });
    &server.url
}

/// Where PostgreSQL's programs are, if they are on this machine.
fn programs() -> Option<PathBuf> {
    let path = std::env::var_os("PATH").unwrap_or_default();
    let mut places: Vec<PathBuf> = std::env::split_paths(&path).collect();
    // Debian and its like keep them out of the path, by version.
    let versions = fs::read_dir("/usr/lib/postgresql").into_iter().flatten();
    places.extend(versions.flatten().map(|v| v.path().join("bin")));
    places
        .into_iter()
        .rev()
        .find(|p| p.join("initdb").exists() && p.join("postgres").exists())
}

fn run_programs(programs: PathBuf) -> Server {
    let dir = std::env::temp_dir().join(format!("zerg-gateway-pg-{}", std::process::id()));
    let _ = fs::remove_dir_all(&dir);
    fs::create_dir_all(&dir).unwrap();
    // PostgreSQL refuses to run as root, as which CI often runs.
    let other = (fs::metadata(&dir).unwrap().uid() == 0).then(unprivileged);
    if let Some((user, group)) = other {
        chown(&dir, Some(user), Some(group)).unwrap();
    }
    let command = |program: &str| {
        let mut command = Command::new(program);
        if let Some((user, group)) = other {
            command.uid(user).gid(group);
        }
        command.current_dir(&dir);
        command
    };
    let made = command(programs.join("initdb").to_str().unwrap())
        .args(["-D", "data", "-U", "postgres", "-A", "trust", "-E", "UTF8"])
        .args(["--no-locale", "--no-sync"])
        .stdout(Stdio::null())
        .status();
    assert!(made.unwrap().success(), "initdb failed");
    let log = fs::File::create(dir.join("log")).unwrap();
    let runs = command("sh")
        .args(["-c", &format!("{UNTIL_CLOSED}; rm -rf \"$MADE\""), "sh"])
        .env("MADE", &dir)
        .arg(programs.join("postgres"))
        // On a socket in the directory: no port to find free.
        .args(["-D", "data", "-c", "listen_addresses=", "-k"])
        .arg(&dir)
        .args(SETTINGS)
        .stdin(Stdio::piped())
        .stdout(log.try_clone().unwrap())
        .stderr(log)
        .spawn()
        .unwrap();
    let socket = dir.to_str().unwrap().replace('/', "%2F");
    Server {
        url: format!("postgres://postgres@{socket}"),
        _runs: Some(runs),
    }
}

/// The user and group ids of `postgres`, or of `nobody`.
fn unprivileged() -> (u32, u32) {
    let users = fs::read_to_string("/etc/passwd").unwrap();
    ["postgres", "nobody"]
        .iter()
        .find_map(|name| {
            let mut fields = users
                .lines()
                .find(|l| l.starts_with(&format!("{name}:")))?
                .split(':');
            Some((fields.nth(2)?.parse().ok()?, fields.next()?.parse().ok()?))
        })
        .expect("a user other than root")
}

fn run_container() -> Option<Server> {
    let name = format!("zerg-gateway-test-{}", std::process::id());
    let mut runs = Command::new("docker")
        .args(["run", "--rm", "-i", "--name", &name])
        .args(["--memory=768m", "--cpus=2", "--pids-limit=500"])
        .args(["--publish=127.0.0.1::5432"])
        .args([
            "--env=POSTGRES_PASSWORD=for-tests",
            "--entrypoint=sh",
            IMAGE,
        ])
        .args(["-c", UNTIL_CLOSED, "sh", "docker-entrypoint.sh", "postgres"])
        .args(SETTINGS)
        .stdin(Stdio::piped())
        .stdout(Stdio::null())
        .stderr(Stdio::piped())
        .spawn()
        .ok()?;
    let mut log = BufReader::new(runs.stderr.take()?)
        .lines()
        .map_while(Result::ok);
    // Fetching the image is waited for here too. What the server that only
    // sets the other one up says is not on this stream.
    let (mut said, mut ready) = (String::new(), false);
    for line in log.by_ref() {
        ready = line.contains("ready to accept connections");
        said += &(line + "\n");
        if ready {
            break;
        }
    }
    if !ready {
        eprintln!("docker does not run {IMAGE}:\n{said}");
        return None;
    }
    // Read on, so that the server never waits for someone to read its log.
    std::thread::spawn(move || log.for_each(drop));
    let port = Command::new("docker")
        .args(["port", &name, "5432/tcp"])
        .output()
        .ok()?;
    let port = String::from_utf8(port.stdout).ok()?;
    let port = port.lines().next()?;
    Some(Server {
        url: format!("postgres://postgres:for-tests@{port}"),
        _runs: Some(runs),
    })
}

/// A database of one test, dropped with it.
pub struct Database {
    name: String,
    client: Client,
}

impl Database {
    pub async fn new() -> Database {
        let mut bytes = [0u8; 8];
        aws_lc_rs::rand::fill(&mut bytes).unwrap();
        let name = format!("zerg_gateway_{:016x}", u64::from_be_bytes(bytes));
        let since = Instant::now();
        let administrator = loop {
            match connect("postgres").await {
                Ok(client) => break client,
                Err(e) if since.elapsed() > Duration::from_secs(120) => {
                    panic!("PostgreSQL does not answer: {e}")
                }
                Err(_) => tokio::time::sleep(Duration::from_millis(200)).await,
            }
        };
        administrator
            .batch_execute(&format!("create database {name}"))
            .await
            .unwrap();
        let client = connect(&name).await.unwrap();
        Database { name, client }
    }

    /// Gives a gateway this database, the password in a file.
    pub fn tell(&self, gateway: &mut Command, dir: &Path) {
        let mut url = url::Url::parse(&format!("{}/{}", server(), self.name)).unwrap();
        if let Some(password) = url.password().map(String::from) {
            let file = dir.join("database.password");
            fs::write(&file, password).unwrap();
            gateway.env("ZERG_GATEWAY_DATABASE_PASSWORD_FILE", file);
            url.set_password(None).unwrap();
        }
        gateway.env("ZERG_GATEWAY_DATABASE", url.as_str());
    }

    pub async fn query(&self, sql: &str) -> Vec<Row> {
        self.client.query(sql, &[]).await.unwrap()
    }

    /// Everything in the database as text, bytes in hexadecimal.
    pub async fn everything(&self) -> String {
        let tables = self
            .query("select tablename from pg_tables where schemaname = 'public' order by 1")
            .await;
        assert!(tables.len() >= 6, "the gateway's tables are there");
        let mut all = String::new();
        for table in tables {
            let table: String = table.get(0);
            for row in self
                .query(&format!("select row_to_json(t)::text from \"{table}\" t"))
                .await
            {
                all += &row.get::<_, String>(0);
                all.push('\n');
            }
        }
        all
    }

    /// Lets nobody write into a table, until what it gives is dropped:
    /// whoever tries to has to wait.
    pub async fn hold(&self, table: &str) -> Client {
        let client = connect(&self.name).await.unwrap();
        let sql = format!("begin; lock table {table} in exclusive mode");
        client.batch_execute(&sql).await.unwrap();
        client
    }

    /// Lets nobody in, or everybody again.
    pub async fn open(&self, open: bool) {
        let administrator = connect("postgres").await.unwrap();
        administrator
            .batch_execute(&format!(
                "alter database {} allow_connections {open}",
                self.name
            ))
            .await
            .unwrap();
        if !open {
            let sql = format!(
                "select pg_terminate_backend(pid) from pg_stat_activity
                  where datname = '{}' and application_name = 'zerg-gateway'",
                self.name
            );
            administrator.query(&sql, &[]).await.unwrap();
        }
    }
}

impl Drop for Database {
    fn drop(&mut self) {
        let drop = format!("drop database if exists {} with (force)", self.name);
        // A runtime cannot be waited for inside another: a thread can.
        let _ = std::thread::spawn(move || {
            tokio::runtime::Builder::new_current_thread()
                .enable_all()
                .build()
                .unwrap()
                .block_on(async {
                    if let Ok(client) = connect("postgres").await {
                        let _ = client.batch_execute(&drop).await;
                    }
                });
        })
        .join();
    }
}

async fn connect(database: &str) -> Result<Client, tokio_postgres::Error> {
    let url = format!("{}/{database}", server());
    let (client, connection) = tokio_postgres::connect(&url, NoTls).await?;
    tokio::spawn(connection);
    Ok(client)
}
