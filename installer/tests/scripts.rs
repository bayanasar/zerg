// SPDX-License-Identifier: BSD-3-Clause

//! The scripts that take the backups and fill the databases from them, as
//! `zerg render` writes them. They run here, in a directory of their own,
//! with stand-ins for the programs they call: what is tested is what they
//! do when something is missing, broken or already there.

#![cfg(unix)]

use std::fs;
use std::os::unix::fs::PermissionsExt;
use std::path::PathBuf;
use std::process::{Child, Command, ExitStatus, Stdio};
use std::time::{Duration, Instant};

/// Long, for a machine that is busy; a script that hangs fails the test.
const LIMIT: Duration = Duration::from_secs(120);

/// Notes what it was asked, and keeps a repository of one file.
const RESTIC: &str = r#"#!/bin/sh
echo "restic $*" >> "$T/log"
case $1 in
  init) mkdir -p "$RESTIC_REPOSITORY" && echo ours > "$RESTIC_REPOSITORY/config" ;;
  cat) grep -q ours "$RESTIC_REPOSITORY/config" || { echo "wrong password" >&2; exit 12; } ;;
  backup) (cd "$T/dumps" && ls -- */*.sql) > "$T/dumped" ;;
esac
"#;

/// Answers what the scripts ask, notes the rest.
const PSQL: &str = r#"#!/bin/sh
echo "psql $*" >> "$T/log"
case $* in
  *"SELECT datname"*) echo lair; echo grafana ;;
  *"SELECT count"*) cat "$T/tables" ;;
  *--file*) ;;
  *) cat > /dev/null ;;
esac
"#;

const PG_DUMP: &str = r#"#!/bin/sh
echo "a dump of $1"
"#;

const MARIADB_DUMP: &str = r#"#!/bin/sh
[ ! -e "$T/broken" ] || { echo "it broke off"; exit 1; }
echo "a dump"
"#;

/// The image's own, which prints the password of what it makes.
const CA_ENTRYPOINT: &str = r#"#!/bin/sh
[ ! -e "$T/broken" ] || { echo "why" >&2; exit 3; }
echo "Your CA administrative password is: a-secret"
exec "$@"
"#;

const STEP_CA: &str = r#"#!/bin/sh
echo "step-ca $*"
"#;

/// Only root can, and the tests are not.
const CHOWN: &str = r#"#!/bin/sh
echo "chown $*" >> "$T/log"
"#;

const MARIADB: &str = r#"#!/bin/sh
case $* in
  *"information_schema.tables"*) cat "$T/tables" ;;
  *"information_schema.schemata"*) cat "$T/begun" ;;
  *) echo "mariadb $*" >> "$T/log"; cat >> "$T/log" ;;
esac
"#;

struct Machine(PathBuf);

/// A script that runs beside the test, and no longer than it.
struct Running(Child);

impl Drop for Running {
    fn drop(&mut self) {
        let _ = self.0.kill();
        let _ = self.0.wait();
    }
}

impl Running {
    fn end(&mut self) -> ExitStatus {
        let start = Instant::now();
        loop {
            if let Some(status) = self.0.try_wait().unwrap() {
                return status;
            }
            assert!(start.elapsed() < LIMIT, "it did not end");
            std::thread::sleep(Duration::from_millis(20));
        }
    }
}

impl Drop for Machine {
    fn drop(&mut self) {
        let _ = fs::remove_dir_all(&self.0);
    }
}

impl Machine {
    fn new(name: &str) -> Machine {
        let root = std::env::temp_dir().join(format!("zerg-scripts-{name}-{}", std::process::id()));
        let _ = fs::remove_dir_all(&root);
        for dir in ["bin", "backup", "dumps", "state", "install", "data"] {
            fs::create_dir_all(root.join(dir)).unwrap();
        }
        let m = Machine(root);
        for (name, text) in [
            ("restic", RESTIC),
            ("psql", PSQL),
            ("pg_dump", PG_DUMP),
            ("mariadb-dump", MARIADB_DUMP),
            ("mariadb", MARIADB),
            ("entrypoint.sh", CA_ENTRYPOINT),
            ("step-ca", STEP_CA),
            ("chown", CHOWN),
        ] {
            let path = m.0.join("bin").join(name);
            fs::write(&path, text).unwrap();
            // In its image this one is only read.
            let mode = if name == "entrypoint.sh" {
                0o600
            } else {
                0o700
            };
            fs::set_permissions(&path, fs::Permissions::from_mode(mode)).unwrap();
        }
        m.write("install/.lock", "");
        m.write("tables", "0");
        m.write("begun", "0");
        m.write("log", "");

        let example = concat!(env!("CARGO_MANIFEST_DIR"), "/answers.example.yaml");
        let out = Command::new(env!("CARGO_BIN_EXE_zerg"))
            .args(["render", "--answers", example, "--out"])
            .arg(m.0.join("rendered"))
            .output()
            .unwrap();
        assert!(out.status.success(), "{out:?}");
        for (container, script) in [
            ("restic", "backup.sh"),
            ("postgres-dump", "dump.sh"),
            ("postgres", "databases.sh"),
            ("mariadb", "restore.sh"),
        ] {
            let text = m.read(&format!("rendered/config/{container}/{script}"));
            m.write(script, &m.moved(&text));
        }
        m
    }

    /// The script with the directories of its container moved in here.
    fn moved(&self, script: &str) -> String {
        [
            "/backup/", "/dumps", "/state", "/install", "/data", "/zerg/",
        ]
        .iter()
        .fold(script.to_string(), |s, dir| {
            s.replace(dir, &format!("@HERE@{dir}"))
        })
        .replace("@HERE@", &self.0.to_string_lossy())
    }

    fn write(&self, name: &str, text: &str) {
        fs::write(self.0.join(name), text).unwrap();
    }

    fn read(&self, name: &str) -> String {
        fs::read_to_string(self.0.join(name)).unwrap_or_default()
    }

    fn has(&self, name: &str) -> bool {
        self.0.join(name).exists()
    }

    fn start(&self, script: &str, args: &[&str]) -> Running {
        let path = format!(
            "{}:{}",
            self.0.join("bin").display(),
            std::env::var("PATH").unwrap()
        );
        let file = |name: &str| fs::File::create(self.0.join(name)).unwrap();
        let input = match fs::File::open(self.0.join("input")) {
            Ok(f) => Stdio::from(f),
            Err(_) => Stdio::null(),
        };
        let child = Command::new("sh")
            .arg(self.0.join(script))
            .args(args)
            .env("PATH", path)
            .env("T", &self.0)
            .env("RESTIC_REPOSITORY", self.0.join("backup/restic"))
            .env("MARIADB_ROOT_PASSWORD", "the-root-password")
            .env("PWDPATH", "the-password-file")
            .env("CONFIGPATH", "ca.json")
            .env("ZERG_DB_LAIR_PASSWORD", "the-login-password")
            .env("ZERG_DB_GRAFANA_PASSWORD", "the-metrics-password")
            .stdin(input)
            .stdout(file(&format!("{script}.out")))
            .stderr(file(&format!("{script}.err")))
            .spawn()
            .unwrap();
        Running(child)
    }

    /// Runs a script to its end: whether it went well, and all it said.
    fn run(&self, script: &str, args: &[&str]) -> (bool, String) {
        let status = self.start(script, args).end();
        let said = self.read(&format!("{script}.out")) + &self.read(&format!("{script}.err"));
        (status.success(), said)
    }

    /// The containers that dump the databases when they are asked.
    fn dumpers(&self) -> [Running; 2] {
        let dumpers = ["postgres", "mariadb"].map(|d| self.start("dump.sh", &[d]));
        let start = Instant::now();
        while !(self.has("dumps/postgres") && self.has("dumps/mariadb")) {
            assert!(start.elapsed() < LIMIT, "the dumpers do not start");
            std::thread::sleep(Duration::from_millis(20));
        }
        dumpers
    }

    fn log(&self) -> String {
        let log = self.read("log");
        self.write("log", "");
        log
    }
}

#[test]
fn a_backup_holds_a_dump_of_every_database_and_leaves_none_behind() {
    let m = Machine::new("backup");
    let _dumpers = m.dumpers();
    let (ok, said) = m.run("backup.sh", &["now", "locked"]);
    assert!(ok, "{said}");
    assert_eq!(
        m.read("dumped"),
        "mariadb/bookstack.sql\npostgres/grafana.sql\npostgres/lair.sql\n"
    );
    for dump in m.read("dumped").lines() {
        assert!(!m.has(&format!("dumps/{dump}")), "{dump} is left");
    }
    assert_eq!(m.run("backup.sh", &["health"]), (true, String::new()));
}

#[test]
fn backups_that_are_gone_are_not_begun_again_unasked() {
    let m = Machine::new("gone");
    let _dumpers = m.dumpers();
    assert!(m.run("backup.sh", &["now", "locked"]).0);
    fs::remove_dir_all(m.0.join("backup/restic")).unwrap();
    m.log();
    // It is said at once, not only when the next one is due.
    let (ok, said) = m.run("backup.sh", &["health"]);
    assert!(!ok && said.contains("gone"), "{said}");
    let (ok, said) = m.run("backup.sh", &["now", "locked"]);
    assert!(!ok && said.contains("zerg backup --new"), "{said}");
    assert!(!m.has("backup/restic") && !m.log().contains("init"));
    let (ok, said) = m.run("backup.sh", &["health"]);
    assert!(!ok && said.contains("gone"), "{said}");

    let (ok, said) = m.run("backup.sh", &["new", "locked"]);
    assert!(ok, "{said}");
    assert!(m.has("backup/restic/config"));
    assert!(m.run("backup.sh", &["health"]).0);
}

#[test]
fn backups_of_another_install_are_left_alone() {
    let m = Machine::new("another");
    fs::create_dir_all(m.0.join("backup/restic")).unwrap();
    m.write("backup/restic/config", "theirs");
    let (ok, said) = m.run("backup.sh", &["new", "locked"]);
    assert!(!ok && said.contains("another install's"), "{said}");
    assert_eq!(m.read("backup/restic/config"), "theirs");
    assert_eq!(m.log(), "restic cat config\n");
}

#[test]
fn half_a_dump_is_no_backup() {
    let m = Machine::new("half");
    let _dumpers = m.dumpers();
    m.write("broken", "");
    let (ok, said) = m.run("backup.sh", &["now", "locked"]);
    assert!(!ok && said.contains("databases of mariadb"), "{said}");
    assert!(!m.log().contains("restic backup") && !m.has("state/last"));
    assert!(!m.has("dumps/mariadb/bookstack.sql"));
    assert!(!m.run("backup.sh", &["health"]).0);

    fs::remove_file(m.0.join("broken")).unwrap();
    assert!(m.run("backup.sh", &["now", "locked"]).0);
    assert!(m.run("backup.sh", &["health"]).0);
}

#[test]
fn no_backup_is_taken_while_the_install_changes() {
    let m = Machine::new("lock");
    let _dumpers = m.dumpers();
    let lock = fs::File::open(m.0.join("install/.lock")).unwrap();
    lock.lock().unwrap();
    let mut backup = m.start("backup.sh", &["now"]);
    std::thread::sleep(Duration::from_secs(2));
    assert_eq!(m.read("log"), "", "it waits");
    drop(lock);
    assert!(backup.end().success());
    assert!(m.has("state/last"));
}

#[test]
fn the_password_of_the_certificate_authority_is_not_logged() {
    let m = Machine::new("ca");
    let compose: serde_norway::Value =
        serde_norway::from_str(&m.read("rendered/compose.yaml")).unwrap();
    let ca = &compose["services"]["step-ca"];
    assert_eq!(ca["entrypoint"][0].as_str(), Some("bash"));
    let script = ca["command"][0].as_str().unwrap();
    let ours = m.0.join("bin/entrypoint.sh");
    m.write(
        "ca.sh",
        &script
            .replace("$$", "$")
            .replace("/entrypoint.sh", &ours.to_string_lossy()),
    );
    let serves = "step-ca --password-file the-password-file ca.json\n";
    assert_eq!(m.run("ca.sh", &[]), (true, serves.into()));
    // What it does not get done is said, and it does not go on.
    m.write("broken", "");
    assert_eq!(m.run("ca.sh", &[]), (false, "why\n".into()));
}

#[test]
fn a_data_directory_is_one_installs_alone() {
    let m = Machine::new("claim");
    let compose: serde_norway::Value =
        serde_norway::from_str(&m.read("rendered/compose.yaml")).unwrap();
    let script = compose["services"]["prepare"]["entrypoint"][2]
        .as_str()
        .unwrap();
    let data = m.0.join("data");
    m.write(
        "prepare.sh",
        &script
            .replace("$$", "$")
            .replace("/zerg-data", &data.to_string_lossy()),
    );
    let claim = |id: &str, known: &str| {
        m.write("input", &format!("{id}\n"));
        m.start("prepare.sh", &["claim", known]).end().code()
    };
    let mode = || fs::metadata(&data).unwrap().permissions().mode() & 0o777;
    fs::set_permissions(&data, fs::Permissions::from_mode(0o755)).unwrap();

    // Someone's own files, which stay as they are, for all to read.
    m.write("data/letter", "");
    assert_eq!(claim("one", "new"), Some(5));
    assert_eq!(claim("one", "known"), Some(5));
    fs::remove_file(m.0.join("data/letter")).unwrap();
    // Empty, where the install had its data: it must be somewhere else.
    fs::create_dir(m.0.join("data/lost+found")).unwrap();
    assert_eq!(claim("one", "known"), Some(4));
    assert_eq!(mode(), 0o755);
    assert!(!m.has("data/.zerg-install"));

    assert_eq!(claim("one", "new"), Some(0));
    assert_eq!(mode(), 0o700);
    // Now it is the one's, whatever is in it, and no other's.
    m.write("data/pages", "");
    assert_eq!(claim("one", "new"), Some(0));
    assert_eq!(claim("one", "known"), Some(0));
    assert_eq!(claim("two", "new"), Some(3));
    assert_eq!(claim("two", "known"), Some(3));
    assert_eq!(m.log(), "", "it only looks");

    // Every start gives each directory below to who must own it.
    assert_eq!(m.run("prepare.sh", &[]), (true, String::new()));
    assert!(m.has("data/login/lair"));
    assert!(m.log().contains("chown 8640:8640"));
}

#[test]
fn only_an_empty_database_is_filled_from_its_dump() {
    let m = Machine::new("fill");
    // An install that is new has none, and only makes its databases.
    let (ok, said) = m.run("databases.sh", &[]);
    assert_eq!((ok, said.as_str()), (true, ""));
    let log = m.log();
    assert!(log.contains("--set=name=lair") && log.contains("--set=name=grafana"));
    assert!(!log.contains("--file"), "{log}");
    assert!(
        !log.contains("-password"),
        "every user could read it: {log}"
    );

    for d in ["postgres", "mariadb"] {
        fs::create_dir_all(m.0.join("dumps").join(d)).unwrap();
    }
    m.write("dumps/postgres/lair.sql", "");
    m.write("dumps/mariadb/bookstack.sql", "CREATE TABLE pages;");
    let (ok, said) = m.run("databases.sh", &[]);
    assert_eq!((ok, said.as_str()), (true, "lair: filled from its dump\n"));
    assert!(m.log().contains("--single-transaction --file"));
    let (ok, said) = m.run("restore.sh", &[]);
    assert_eq!(
        (ok, said.as_str()),
        (true, "bookstack: filled from its dump\n")
    );
    assert!(m.log().contains("CREATE TABLE pages"));

    // Someone has written in them since.
    m.write("tables", "57");
    assert_eq!(m.run("databases.sh", &[]), (true, String::new()));
    assert!(!m.log().contains("--file"));
    assert_eq!(m.run("restore.sh", &[]), (true, String::new()));
    assert_eq!(m.log(), "");

    // MariaDB commits each table as it goes: one that was cut short is
    // begun anew.
    m.write("begun", "1");
    assert!(m.run("restore.sh", &[]).1.contains("filled"));
    assert!(m.log().contains("DROP DATABASE IF EXISTS bookstack"));
}
