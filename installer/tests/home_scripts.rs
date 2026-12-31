// SPDX-License-Identifier: BSD-3-Clause

//! The scripts a home's containers start with, as `zerg render` writes
//! them. They run here, in a directory of their own, with stand-ins for the
//! programs they call.

#![cfg(unix)]

use std::fs;
use std::os::unix::fs::PermissionsExt;
use std::path::PathBuf;
use std::process::{Child, Command, Stdio};
use std::time::{Duration, Instant};

/// Long, for a machine that is busy; a script that hangs fails the test.
const LIMIT: Duration = Duration::from_secs(120);

/// Says that it runs, and with what.
const PROGRAM: &str = "#!/bin/sh\necho \"${0##*/} $*\" >> \"$T/log\"\n";

/// Copies a database, or says that a copy is whole. As the real one, it does
/// not open one that is locked, nor one that has a log if the log is gone,
/// unless it is told that nobody writes to it.
const SQLITE3: &str = r#"#!/bin/sh
case $* in
  *quick_check*) if grep -q torn "$1"; then echo "a page is missing"; else echo ok; fi ;;
  *.backup*)
    from=${1#file:}; from=${from%%\?*}
    for to; do :; done
    case $1 in
      *immutable=1) 
        if grep -q opened "$from"; then : > "$from-wal"; fi
        if grep -q closed "$from"; then echo more >> "$from"; rm -f "$from-wal"; fi ;;
      *) ! grep -q locked "$from" && { [ -e "$from-wal" ] || ! grep -q 'has a log' "$from"; } || exit 1 ;;
    esac
    cp "$from" "${to#.backup }" ;;
esac
"#;

/// A database that has a log, as its nineteenth byte says.
const WITH_LOG: &str = "SQLite format 3 ..\u{2} has a log";

struct Home(PathBuf);

struct Running(Child);

impl Drop for Running {
    fn drop(&mut self) {
        let _ = self.0.kill();
        let _ = self.0.wait();
    }
}

impl Drop for Home {
    fn drop(&mut self) {
        let _ = fs::remove_dir_all(&self.0);
    }
}

fn until(what: &str, mut so: impl FnMut() -> bool) {
    let start = Instant::now();
    while !so() {
        assert!(start.elapsed() < LIMIT, "{what}");
        std::thread::sleep(Duration::from_millis(20));
    }
}

impl Home {
    fn new(name: &str) -> Home {
        let root = std::env::temp_dir().join(format!("zerg-home-{name}-{}", std::process::id()));
        let _ = fs::remove_dir_all(&root);
        for dir in [
            "bin",
            "data",
            "dumps",
            "from/state",
            "kavita/config",
            "state/own",
        ] {
            fs::create_dir_all(root.join(dir)).unwrap();
        }
        let h = Home(root);
        for (name, text) in [
            ("kuri-dot", PROGRAM),
            ("kuri-pub-files", PROGRAM),
            ("kuri-pub-follow", PROGRAM),
            ("kuri-pub-library", PROGRAM),
            ("entrypoint.sh", PROGRAM),
            ("sqlite3", SQLITE3),
        ] {
            let path = h.0.join("bin").join(name);
            fs::write(&path, text).unwrap();
            fs::set_permissions(&path, fs::Permissions::from_mode(0o700)).unwrap();
        }
        let example = concat!(env!("CARGO_MANIFEST_DIR"), "/answers.home.example.yaml");
        let out = Command::new(env!("CARGO_BIN_EXE_zerg"))
            .args(["render", "--answers", example, "--out"])
            .arg(h.0.join("rendered"))
            .output()
            .unwrap();
        assert!(out.status.success(), "{out:?}");
        h
    }

    /// Starts a container's script, with the directories of the container
    /// moved in here.
    fn start(&self, script: &str) -> Running {
        let text = self.read(&format!("rendered/config/{script}"));
        assert!(!text.is_empty(), "{script}");
        let moved = [
            "/data/",
            "/state/",
            "/dumps",
            "/from ",
            "/kavita\n",
            "/pages/version",
        ]
        .iter()
        .fold(text, |s, dir| s.replace(dir, &format!("@HERE@{dir}")))
        // Not the part of a path that was moved already.
        .replace("/data@HERE@", "/data")
        .replace("/usr/local/bin/", "@HERE@/bin/")
        .replace("/entrypoint.sh", "@HERE@/bin/entrypoint.sh")
        .replace("/zerg/files.toml", "@HERE@/files.toml")
        .replace("@HERE@", &self.0.to_string_lossy());
        self.write("script", &moved);
        let path = std::env::var("PATH").unwrap();
        let child = Command::new("sh")
            .arg(self.0.join("script"))
            .env("PATH", format!("{}:{path}", self.0.join("bin").display()))
            .env("T", &self.0)
            .env("FROM", self.from())
            .env("IF_THERE", self.0.join("from/state/note.sqlite"))
            .stdin(Stdio::null())
            .spawn()
            .unwrap();
        Running(child)
    }

    /// What a dump copies from: a database of each kind of name.
    fn from(&self) -> String {
        let from = self.0.join("from");
        let from = from.display();
        format!("{from}/state/household.sqlite {from}/kavita.db")
    }

    fn write(&self, name: &str, text: &str) {
        let path = self.0.join(name);
        fs::create_dir_all(path.parent().unwrap()).unwrap();
        fs::write(path, text).unwrap();
    }

    fn read(&self, name: &str) -> String {
        fs::read_to_string(self.0.join(name)).unwrap_or_default()
    }

    fn has(&self, name: &str) -> bool {
        self.0.join(name).exists()
    }
}

#[test]
fn a_program_starts_once_it_has_a_ticket_or_was_let_in() {
    for (script, dir, ticket, kept) in [
        ("dot/start.sh", "data/state", "gateway.ticket", "gateway"),
        (
            "files/start.sh",
            "data/state/own",
            "gateway.ticket",
            "gateway",
        ),
        ("follower/start.sh", "state/own", "home.ticket", "home"),
        ("library/start.sh", "state", "gateway.ticket", "gateway"),
    ] {
        for has in [ticket, kept] {
            let name = script.replace('/', "-");
            let h = Home::new(&format!("{name}-{has}"));
            h.write("pages/version", "1.0-abc\n");
            h.write("files.toml", "");
            let mut run = h.start(script);
            // The one beside the files asks two other things first.
            until(script, || {
                !script.starts_with("files") || h.read("log").lines().count() == 2
            });
            std::thread::sleep(Duration::from_millis(300));
            assert!(run.0.try_wait().unwrap().is_none(), "{script} waits");
            let before = h.read("log").lines().count();
            h.write(&format!("{dir}/{has}"), "something");
            let mut ended = false;
            until(script, || {
                ended = ended || run.0.try_wait().unwrap().is_some();
                ended
            });
            assert_eq!(h.read("log").lines().count(), before + 1, "{script}");
        }
    }
}

#[test]
fn the_page_of_the_release_is_published_before_the_depot_runs() {
    let h = Home::new("publish");
    h.write("pages/version", "1.0-abc\n");
    h.write("files.toml", "of this release");
    // Of the one before.
    h.write("data/program/files.toml", "of an older one");
    h.write("data/state/own/gateway", "in");
    let mut run = h.start("files/start.sh");
    until("it runs", || run.0.try_wait().unwrap().is_some());
    let log = h.read("log");
    let asked: Vec<&str> = log.lines().collect();
    let file = h.0.join("data/program/files.toml");
    let file = file.display();
    assert_eq!(
        asked,
        [
            format!("kuri-pub-files prepare {file}"),
            format!("kuri-pub-files publish {file} app kuri-pub 1.0-abc /pages/source /pages/app stable"),
            format!("kuri-pub-files {file}"),
        ]
    );
    // It runs from beside its state, or the drive could share nothing.
    assert_eq!(h.read("data/program/files.toml"), "of this release");
    assert_eq!(h.read("data/program/kuri-pub-files"), PROGRAM);
    assert!(!h.has("data/program/new"));
}

#[test]
fn a_household_is_filled_from_its_copy_only_where_it_has_none() {
    let h = Home::new("copy");
    h.write("data/state/gateway", "in");
    h.write("dumps/household.sqlite", "who was in it");
    h.write("dumps/chat.sqlite", "what was said");
    h.write("dumps/calendar.sqlite", "what is on");
    h.write("dumps/note.sqlite", "what was noted");
    h.write("data/state/chat.sqlite", "what was said since");
    // Cut off while it was filled.
    h.write("data/state/household.part", "who w");
    let mut run = h.start("dot/start.sh");
    until("it runs", || run.0.try_wait().unwrap().is_some());
    assert_eq!(
        h.read("log"),
        format!("kuri-dot {}/data/state\n", h.0.display())
    );
    assert_eq!(h.read("data/state/household.sqlite"), "who was in it");
    assert_eq!(h.read("data/state/chat.sqlite"), "what was said since");
    assert_eq!(h.read("data/state/calendar.sqlite"), "what is on");
    assert_eq!(h.read("data/state/note.sqlite"), "what was noted");
    let mode = fs::metadata(h.0.join("data/state/household.sqlite")).unwrap();
    assert_eq!(mode.permissions().mode() & 0o077, 0, "for its owner alone");
}

#[test]
fn the_library_is_filled_from_its_copy_only_where_it_has_none() {
    for there in [false, true] {
        let h = Home::new(&format!("books-{there}"));
        h.write("dumps/kavita.sqlite", "what was read");
        // Cut off while it was filled.
        h.write("kavita/config/kavita.db.part", "what w");
        if there {
            h.write("kavita/config/kavita.db", "what was read since");
        }
        let mut run = h.start("kavita/start.sh");
        until("it runs", || run.0.try_wait().unwrap().is_some());
        assert_eq!(h.read("log"), "entrypoint.sh \n");
        let holds = ["what was read", "what was read since"][usize::from(there)];
        assert_eq!(h.read("kavita/config/kavita.db"), holds);
    }
}

#[test]
fn both_databases_are_copied_whole_or_the_backup_is_told() {
    let h = Home::new("dump");
    h.write("from/state/household.sqlite", "who is in it");
    h.write("from/kavita.db", "what is read");
    let _run = h.start("dot-dump/dump.sh");
    h.write("dumps/ask", "");
    until("it answers", || !h.has("dumps/ask") && h.has("dumps/done"));
    assert_eq!(h.read("dumps/household.sqlite"), "who is in it");
    assert_eq!(h.read("dumps/kavita.sqlite"), "what is read");
    assert!(!h.has("dumps/wrong"));
    // An older version keeps no notes; a newer one's are copied, or the
    // backup is told.
    assert!(!h.has("dumps/note.sqlite"));
    h.write("from/state/note.sqlite", "what was noted");
    h.write("dumps/ask", "");
    until("it answers", || !h.has("dumps/ask") && h.has("dumps/done"));
    assert_eq!(h.read("dumps/note.sqlite"), "what was noted");
    h.write("from/state/note.sqlite", "torn");
    h.write("dumps/ask", "");
    until("it answers", || !h.has("dumps/ask") && h.has("dumps/wrong"));
    assert!(!h.has("dumps/done") && !h.has("dumps/note.sqlite"));
    fs::remove_file(h.0.join("from/state/note.sqlite")).unwrap();
    h.write("dumps/ask", "");
    until("it answers", || !h.has("dumps/ask") && h.has("dumps/done"));
    // One is broken: what was copied before does not pass for it.
    h.write("from/kavita.db", "torn");
    h.write("dumps/ask", "");
    until("it answers", || !h.has("dumps/ask") && h.has("dumps/wrong"));
    assert!(!h.has("dumps/done"));
    assert!(!h.has("dumps/kavita.sqlite") && !h.has("dumps/kavita.part"));
    // And one that is not there is not a copy of nothing.
    fs::remove_file(h.0.join("from/state/household.sqlite")).unwrap();
    h.write("dumps/ask", "");
    until("it answers", || !h.has("dumps/ask") && h.has("dumps/wrong"));
    assert!(!h.has("dumps/household.sqlite"));
    // Where the service is not run, it has no directory: there is nothing to
    // copy, and what was copied before is gone.
    h.write("dumps/kavita.sqlite", "what was read");
    fs::remove_dir_all(h.0.join("from")).unwrap();
    h.write("dumps/ask", "");
    until("it answers", || !h.has("dumps/ask") && h.has("dumps/done"));
    assert!(!h.has("dumps/wrong") && !h.has("dumps/kavita.sqlite"));
}

#[test]
fn a_database_that_nobody_has_open_is_copied_as_well() {
    let h = Home::new("closed");
    h.write("from/state/household.sqlite", "who is in it");
    h.write("from/kavita.db", "what is read");
    // An older version runs again, and has no use for it.
    h.write("from/state/note.sqlite", WITH_LOG);
    let _run = h.start("dot-dump/dump.sh");
    h.write("dumps/ask", "");
    until("it answers", || !h.has("dumps/ask") && h.has("dumps/done"));
    assert_eq!(h.read("dumps/note.sqlite"), WITH_LOG);
    // Not one that someone opens or closes meanwhile, nor one without a log,
    // which may be written to without a sign.
    for text in [
        &format!("{WITH_LOG}, and is opened"),
        &format!("{WITH_LOG}, and is locked, then closed"),
        "it is locked",
    ] {
        h.write("from/state/note.sqlite", text);
        if text.contains("closed") {
            h.write("from/state/note.sqlite-wal", "");
        }
        h.write("dumps/ask", "");
        until(text, || !h.has("dumps/ask") && h.has("dumps/wrong"));
        assert!(!h.has("dumps/done") && !h.has("dumps/note.sqlite"));
        let _ = fs::remove_file(h.0.join("from/state/note.sqlite-wal"));
    }
}
