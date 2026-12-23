// SPDX-License-Identifier: BSD-3-Clause

//! Everything that is run on a file server is run here as it is, by this
//! machine's own shell and as whoever runs the tests, with a stand-in for
//! pub's program. What only a machine of another kind says is canned.

use super::*;
use crate::fake::{self, output, Fake};
use crate::files::Scratch;
use crate::ssh::tests::Sshd;
use std::cell::{Cell, RefCell};
use std::fs;
use std::time::Instant;

/// This machine, as if it was reached over SSH.
struct Here;

impl There for Here {
    fn run(&self, args: &[&str], input: &[u8], limit: Duration) -> Result<Output, String> {
        let mut c = Command::new("sh");
        c.args(["-c", &THERE.concat(), "zerg"]).args(args);
        process::run(c, input, limit, Group::Shared).map_err(|f| format!("{f:?}"))
    }
}

/// A file server that says what it is told to, by command.
struct Says(Vec<(&'static str, Output)>);

impl There for Says {
    fn run(&self, args: &[&str], _: &[u8], _: Duration) -> Result<Output, String> {
        let said = self.0.iter().find(|(c, _)| *c == args[0]);
        Ok(said.map_or_else(|| output(0, "", ""), |(_, o)| o.clone()))
    }
}

/// Does what `kuri-pub-files` does, as far as it is asked here, and writes
/// down what it was asked.
const PROGRAM_OF_THE_TESTS: &str = r#"#!/bin/sh
set -eu
here=$(cd "$(dirname "$0")/.." && pwd -P)
[ $# -gt 0 ] || { echo "usage: kuri-pub-files CONFIG" >&2; exit 1; }
echo "$1" >> "$here/../asked"
case $1 in
prepare) [ ! -e "$here/../full" ] || { echo "the disk is full" >&2; exit 1; } ;;
publish) ;;
mark) echo "a text" > "$2/.mark-1"; echo ".mark-1 a text" ;;
unmark) rm "$2/$3" ;;
*)
	mkdir -p "$here/state/own"
	: > "$here/../runs"
	# Pairs whatever has a ticket, unless the gateway is out of reach.
	for t in "$here"/state/*/gateway.ticket; do
		[ -s "$t" ] && [ ! -e "$here/../apart" ] || continue
		cat "$t" >> "$here/../used"
		mv "$t" "${t%.ticket}"
	done
	echo "no answer from the gateway"
	exec sleep 60
	;;
esac
"#;

/// A folder of this machine's as a file server's.
struct Server {
    dir: Scratch,
    agreed: Agreed,
    released: Cell<u32>,
    said: RefCell<Vec<String>>,
}

const MACHINE: Machine = Machine {
    processor: "x86_64",
    root: false,
    home: String::new(),
    boot: Boot::Other,
    sudo: false,
    sees: None,
};

impl Server {
    fn new(name: &str) -> Server {
        let dir = Scratch::new(&format!("file-server-{name}"));
        // Whatever the umask of whoever runs the tests.
        let real = fs::canonicalize(&*dir).unwrap();
        use std::os::unix::fs::PermissionsExt;
        fs::set_permissions(&real, fs::Permissions::from_mode(0o755)).unwrap();
        let at = |f: &str| real.join(f).to_str().unwrap().to_string();
        Server {
            agreed: Agreed {
                folder: at("pub"),
                user: None,
                program: at(PROGRAM),
                share: None,
            },
            dir,
            released: Cell::new(0),
            said: RefCell::default(),
        }
    }

    fn at(&self, file: &str) -> std::path::PathBuf {
        self.dir.join(file)
    }

    fn release(&self, held: &str) -> Release {
        self.released.set(self.released.get() + 1);
        let work = self.at("work");
        fs::create_dir_all(work.join("bin")).unwrap();
        fs::create_dir_all(work.join("pages")).unwrap();
        let program = work.join("bin/kuri-pub-files");
        fs::write(&program, PROGRAM_OF_THE_TESTS).unwrap();
        use std::os::unix::fs::PermissionsExt;
        fs::set_permissions(&program, fs::Permissions::from_mode(0o700)).unwrap();
        fs::write(work.join("pages/version"), format!("{held}\n")).unwrap();
        // More than the first half of what goes over a line that is cut.
        fs::write(work.join("pages/page"), "a page ".repeat(20_000)).unwrap();
        let tar = tar(&work).unwrap();
        fs::remove_dir_all(work).unwrap();
        Release {
            tar,
            held: held.into(),
        }
    }

    fn put_up(&self, held: &str) -> Result<(), String> {
        self.put_up_on(&Here, held)
    }

    fn put_up_on(&self, there: &dyn There, held: &str) -> Result<(), String> {
        let say = |s: &str| self.said.borrow_mut().push(s.into());
        let release = || Ok(self.release(held));
        put_up(there, &MACHINE, &self.agreed, held, release, &say)
    }

    /// What the program was asked since the last time.
    fn asked(&self) -> Vec<String> {
        let asked = fs::read_to_string(self.at("asked")).unwrap_or_default();
        let _ = fs::remove_file(self.at("asked"));
        asked.lines().map(String::from).collect()
    }

    fn run(&self, word: &str) -> bool {
        let run = format!("{}/run", self.agreed.program);
        let out = Command::new("sh").args([&run, word]).output().unwrap();
        out.status.success()
    }

    fn wait_for(&self, file: &str) {
        let start = Instant::now();
        while !self.at(file).exists() {
            let log = fs::read_to_string(self.at("zerg-files/log")).unwrap_or_default();
            assert!(start.elapsed().as_secs() < 60, "no {file}: {log}");
            std::thread::sleep(Duration::from_millis(50));
        }
    }
}

impl Drop for Server {
    fn drop(&mut self) {
        if self.at("zerg-files/run").exists() {
            self.run("stop");
        }
    }
}

#[test]
fn a_file_server_is_put_up_once() {
    let s = Server::new("once");
    s.put_up("one").unwrap();
    assert!(s.run("is_up"));
    assert!(s.asked().contains(&"prepare".to_string()));
    assert!(s.at("pub").is_dir());
    let settings = fs::read_to_string(s.at("zerg-files/files.toml")).unwrap();
    assert!(settings.contains(&format!("store = \"{}/store\"", s.agreed.folder)));
    let pid = || fs::read_to_string(s.at("zerg-files/pid")).unwrap();
    let first = pid();
    s.put_up("one").unwrap();
    assert_eq!((s.released.get(), pid()), (1, first.clone()));
    // Another release: it is another program that runs now.
    s.put_up("two").unwrap();
    assert_eq!(s.released.get(), 2);
    assert_ne!(pid(), first);
    let version = fs::read_to_string(s.at("zerg-files/pages/version")).unwrap();
    assert_eq!(version, "two\n");
    assert!(s.run("is_up") && s.run("stop") && !s.run("is_up"));
}

#[test]
fn it_waits_for_its_ticket_and_then_runs() {
    let s = Server::new("ticket");
    s.put_up("one").unwrap();
    std::thread::sleep(Duration::from_secs(3));
    assert!(!s.at("runs").exists());
    let own = s.at("zerg-files/state/own");
    fs::create_dir_all(&own).unwrap();
    fs::write(own.join("gateway.ticket"), "a ticket").unwrap();
    s.wait_for("runs");
}

impl Server {
    /// Has it let in, and says for which programs a ticket was asked.
    fn let_in(&self, known: Known) -> Vec<String> {
        let asked = RefCell::new(Vec::new());
        let ticket = |name: &str| {
            asked.borrow_mut().push(name.to_string());
            Ok(format!("for {name}"))
        };
        let_in(&Here, &MACHINE, &self.agreed, known, &ticket, &|_| {}).unwrap();
        asked.into_inner()
    }

    fn state(&self, file: &str) -> std::path::PathBuf {
        self.at("zerg-files/state").join(file)
    }
}

#[test]
fn each_program_there_is_let_in_when_it_has_to_be() {
    use std::os::unix::fs::PermissionsExt;
    let s = Server::new("let-in");
    s.put_up("one").unwrap();
    // Setup lets the depot and the drive in when an owner adds them.
    assert_eq!(s.let_in(Known::Never), ["own"]);
    assert!(s.run("is_up"));
    let mode = fs::metadata(s.state("own/gateway")).unwrap().permissions();
    assert_eq!(mode.mode() & 0o777, 0o600, "a ticket is a secret");
    let pid = || fs::read_to_string(s.at("zerg-files/pid")).unwrap();
    let before = pid();
    assert!(s.let_in(Known::Yes).is_empty());
    assert_eq!(pid(), before, "it is left alone");
    // The gateway is at another address: whatever was let in is told.
    fs::create_dir(s.state("depot")).unwrap();
    fs::write(s.state("depot/gateway"), "the old address").unwrap();
    fs::create_dir(s.state("drive")).unwrap();
    assert_eq!(s.let_in(Known::Elsewhere), ["own", "depot"]);
    assert_ne!(pid(), before);
    let kept = fs::read_to_string(s.state("depot/gateway")).unwrap();
    assert_eq!(kept, "for depot");
    // A home that knows nothing of it does not go by what another kept.
    assert_eq!(s.let_in(Known::Never), ["own"]);
    assert!(!s.state("depot/gateway").exists());
}

#[test]
fn a_ticket_goes_nowhere_but_to_its_program() {
    let s = Server::new("ticket-link");
    s.put_up("one").unwrap();
    s.run("stop");
    fs::create_dir_all(s.state("depot")).unwrap();
    fs::write(s.at("mine"), "a file of mine").unwrap();
    let give = |name: &str| ask(&Here, &["ticket", &s.agreed.program, name], b"t", ASK_LIMIT);
    // Whoever the depot runs as may have put a link there.
    std::os::unix::fs::symlink(s.at("mine"), s.state("depot/gateway.ticket")).unwrap();
    give("depot").unwrap();
    assert_eq!(fs::read_to_string(s.at("mine")).unwrap(), "a file of mine");
    let ticket = fs::symlink_metadata(s.state("depot/gateway.ticket")).unwrap();
    assert!(ticket.is_file());
    // Nor into a folder of that name, or one that a link there leads to.
    let folder = s.at("folder");
    fs::create_dir(&folder).unwrap();
    let nothing_in = |folder: &Path| fs::read_dir(folder).unwrap().next().is_none();
    let name = s.state("depot/gateway.ticket");
    fs::remove_file(&name).unwrap();
    std::os::unix::fs::symlink(&folder, &name).unwrap();
    assert!(give("depot").unwrap_err().contains("is a folder"));
    assert!(nothing_in(&folder));
    fs::remove_file(&name).unwrap();
    fs::create_dir(&name).unwrap();
    assert!(give("depot").unwrap_err().contains("is a folder"));
    assert!(nothing_in(&name));
    // Nor where the program's own folder is a link.
    fs::remove_dir_all(s.state("depot")).unwrap();
    std::os::unix::fs::symlink(&folder, s.state("depot")).unwrap();
    assert!(give("depot").unwrap_err().contains("is not there"));
    assert!(nothing_in(&folder));
    // A program that was never started has no folder, and is given none.
    assert!(give("drive").is_err());
    let empty = ask(&Here, &["ticket", &s.agreed.program, "own"], b"", ASK_LIMIT);
    assert!(empty.unwrap_err().contains("no ticket came"));
}

/// This machine with one command that is another system's.
struct With<'a>(&'a Path, &'static str, &'static str);

impl There for With<'_> {
    fn run(&self, args: &[&str], input: &[u8], limit: Duration) -> Result<Output, String> {
        use std::os::unix::fs::PermissionsExt;
        let bin = self.0.join("other-bin");
        fs::create_dir_all(&bin).unwrap();
        let command = bin.join(self.1);
        fs::write(&command, format!("#!/bin/sh\n{}\n", self.2)).unwrap();
        fs::set_permissions(&command, fs::Permissions::from_mode(0o755)).unwrap();
        let path = format!("{}:{}", bin.display(), std::env::var("PATH").unwrap());
        let mut c = Command::new("sh");
        c.args(["-c", &THERE.concat(), "zerg"]).args(args);
        c.env("PATH", path);
        process::run(c, input, limit, Group::Shared).map_err(|f| format!("{f:?}"))
    }
}

#[test]
fn a_ticket_arrives_where_mv_knows_less() {
    let s = Server::new("ticket-mv");
    s.put_up("one").unwrap();
    s.run("stop");
    let old = r#"case $1 in *T*) echo "invalid option" >&2; exit 1 ;; esac; exec /bin/mv "$@""#;
    let ticket = s.state("own/gateway.ticket");
    for there in [&Here as &dyn There, &With(&s.dir, "mv", old)] {
        for text in ["one", "another"] {
            let args = ["ticket", &s.agreed.program, "own"];
            ask(there, &args, text.as_bytes(), ASK_LIMIT).unwrap();
            assert_eq!(fs::read_to_string(&ticket).unwrap(), text);
        }
        fs::remove_file(&ticket).unwrap();
        let left = |f: &str| s.at("zerg-files").join(f).exists();
        assert!(!left(".try") && !left(".tried") && !left(".ticket"));
    }
}

#[test]
fn a_folder_with_an_access_list_is_said_to_have_one() {
    let s = Server::new("access-list");
    let listed = r#"/bin/ls "$@" | sed 's/^\(d.........\)[.]* /\1+ /'"#;
    let e = s.put_up_on(&With(&s.dir, "ls", listed), "one").unwrap_err();
    assert!(e.contains("has an access list"), "{e}");
}

/// This machine, with a stand-in for its systemd.
struct Systemd<'a>(&'a Server);

impl There for Systemd<'_> {
    fn run(&self, args: &[&str], input: &[u8], limit: Duration) -> Result<Output, String> {
        let (due, installed) = (self.0.at("zerg-files/due"), self.0.at("installed"));
        match args[0] {
            "unit" => {
                let units = fs::read_to_string(&installed).unwrap_or_default();
                let unit = fs::read_to_string(self.0.at("zerg-files").join(UNIT)).unwrap();
                fs::write(installed, units + &unit).unwrap();
                fs::remove_file(due).unwrap();
                Ok(output(0, "", ""))
            }
            "up" if !installed.exists() => Ok(output(0, "", "")),
            "up" if due.exists() => Ok(output(0, "up yes\ndue yes\n", "")),
            "up" => Ok(output(0, "up yes\n", "")),
            "stop" => Ok(output(0, "", "")),
            _ => Here.run(args, input, limit),
        }
    }
}

#[test]
fn a_unit_that_is_another_now_is_put_in_the_place_of_the_old() {
    let s = Server::new("unit");
    let machine = Machine {
        boot: Boot::Systemd,
        ..MACHINE
    };
    let put_up = || {
        let release = || Ok(s.release("one"));
        put_up(&Systemd(&s), &machine, &s.agreed, "one", release, &|_| {}).unwrap();
        let units = fs::read_to_string(s.at("installed")).unwrap();
        units.matches("[Unit]").count()
    };
    assert_eq!((put_up(), put_up()), (1, 1));
    // As an older zerg left it, while the program runs.
    fs::write(s.at("zerg-files").join(UNIT), "# zerg\n[Unit]\n").unwrap();
    assert_eq!((put_up(), put_up()), (2, 2));
    fs::remove_file(s.at("zerg-files").join(UNIT)).unwrap();
    assert_eq!((put_up(), put_up()), (3, 3));
    let unit = unit(&s.agreed);
    let may = format!(
        "ProtectSystem=strict\nProtectHome=read-only\nReadWritePaths=-{} -{}\n",
        s.agreed.program, s.agreed.folder
    );
    assert!(unit.contains(&may), "{unit}");
}

#[test]
fn a_zerg_that_would_do_anything_else_there_signs_in_again() {
    let s = Server::new("as-of");
    let login = Login {
        address: "192.168.1.20".into(),
        port: 22,
        account: "ana".into(),
    };
    let mut server = FileServer::of(login, "ssh-ed25519 AAAA".into());
    let before = server.as_of("an image");
    server.agreed = Some(s.agreed.clone());
    assert_ne!(server.as_of("an image"), before);
    assert_ne!(server.as_of("an image"), server.as_of("another"));
    let all = server.all_of_it("an image");
    for part in [
        RUN,
        THERE[0],
        THERE[1],
        &unit(&s.agreed),
        &settings(&s.agreed),
    ] {
        assert!(all.contains(part), "{part}");
    }
}

#[test]
fn a_run_that_was_stopped_halfway_is_finished() {
    /// A line that is cut while something goes over it.
    struct Cut(&'static str);
    impl There for Cut {
        fn run(&self, args: &[&str], input: &[u8], limit: Duration) -> Result<Output, String> {
            if args[0] != self.0 {
                return Here.run(args, input, limit);
            }
            let _ = Here.run(args, &input[..input.len() / 2], limit);
            Err("the connection to the file server was lost".into())
        }
    }
    let steps = [
        "make",
        "put",
        "write",
        "folder_make",
        "stop",
        "prepare",
        "start",
    ];
    // Each has a file server of its own, so none waits for another.
    std::thread::scope(|all| {
        for step in steps {
            all.spawn(move || {
                let s = Server::new(&format!("cut-{step}"));
                assert!(s.put_up_on(&Cut(step), "one").is_err(), "{step}");
                s.put_up("one")
                    .unwrap_or_else(|e| panic!("after {step}: {e}"));
                assert!(s.run("is_up"), "after {step}");
                let settings = fs::read_to_string(s.at("zerg-files/files.toml")).unwrap();
                assert!(settings.ends_with("pub\"]\n"), "after {step}");
                // And another release later on: what runs then is that one, though
                // what ran before went on in the meantime.
                if step != "make" {
                    let pid = || fs::read_to_string(s.at("zerg-files/pid")).unwrap();
                    let before = pid();
                    let _ = s.put_up_on(&Cut(step), "two");
                    s.put_up("two")
                        .unwrap_or_else(|e| panic!("after {step}: {e}"));
                    assert_ne!(pid(), before, "after {step}");
                }
            });
        }
    });
}

#[test]
fn letting_it_in_goes_on_from_wherever_it_was_stopped() {
    struct Cut(&'static str);
    impl There for Cut {
        fn run(&self, args: &[&str], input: &[u8], limit: Duration) -> Result<Output, String> {
            if args[0] != self.0 {
                return Here.run(args, input, limit);
            }
            Err("the connection to the file server was lost".into())
        }
    }
    std::thread::scope(|all| {
        for step in ["stop", "forget", "ticket", "start"] {
            all.spawn(move || {
                let s = Server::new(&format!("let-in-{step}"));
                s.put_up("one").unwrap();
                let a = &s.agreed;
                let known = Known::Never;
                let ticket = |_: &str| Ok("a ticket".to_string());
                let cut = let_in(&Cut(step), &MACHINE, a, known, &ticket, &|_| {});
                assert!(cut.is_err(), "{step}");
                // As the next run does it: what was put up is started first.
                s.put_up("one").unwrap();
                assert_eq!(s.let_in(known), ["own"], "after {step}");
                assert!(s.run("is_up"), "after {step}");
            });
        }
    });
}

#[test]
fn what_is_run_there_is_nobody_elses() {
    use std::os::unix::fs::PermissionsExt;
    let open = |path: &Path| fs::set_permissions(path, fs::Permissions::from_mode(0o777));
    // Someone's own folder of that name.
    let s = Server::new("other");
    fs::create_dir(&s.agreed.program).unwrap();
    fs::write(s.at("zerg-files/thesis"), "").unwrap();
    let e = s.put_up("one").unwrap_err();
    assert!(e.contains("is not zerg's"), "{e}");
    assert!(s.at("zerg-files/thesis").exists());
    // One that others can write in, or put another in the place of.
    let s = Server::new("open");
    open(&s.dir).unwrap();
    let e = s.put_up("one").unwrap_err();
    assert!(e.contains("others may write in"), "{e}");
    let s = Server::new("opened");
    s.put_up("one").unwrap();
    open(&s.at("zerg-files")).unwrap();
    let e = s.put_up("two").unwrap_err();
    assert!(e.contains("others may write in"), "{e}");
    // Closed again, so that it is stopped when the test ends.
    fs::set_permissions(s.at("zerg-files"), fs::Permissions::from_mode(0o755)).unwrap();
    // A link leads elsewhere tomorrow.
    let s = Server::new("link");
    fs::create_dir(s.at("elsewhere")).unwrap();
    fs::write(s.at("elsewhere/.zerg"), "").unwrap();
    std::os::unix::fs::symlink(s.at("elsewhere"), &s.agreed.program).unwrap();
    assert!(s.put_up("one").unwrap_err().contains("is not zerg's"));
}

#[test]
fn a_program_that_does_not_run_there_takes_the_place_of_none() {
    let s = Server::new("broken");
    s.put_up("one").unwrap();
    let broken = || {
        let mut r = s.release("two");
        let whole = String::from_utf8_lossy(&r.tar).into_owned();
        r.tar = whole.replace("#!/bin/sh", "#!/no/shh").into_bytes();
        Ok(r)
    };
    let e = put_up(&Here, &MACHINE, &s.agreed, "two", broken, &|_| {}).unwrap_err();
    assert!(e.contains("does not run there"), "{e}");
    let version = fs::read_to_string(s.at("zerg-files/pages/version")).unwrap();
    assert_eq!(version, "one\n");
    assert!(s.run("is_up"), "the one that was there goes on");
    s.put_up("two").unwrap();
    assert!(s.run("is_up"));
}

#[test]
fn a_folder_that_cannot_be_worked_in_is_said_and_nothing_starts() {
    let s = Server::new("full");
    fs::write(s.at("full"), "").unwrap();
    let e = s.put_up("one").unwrap_err();
    assert!(e.contains("the disk is full"), "{e}");
    assert!(!s.run("is_up"));
}

#[test]
fn a_folder_whose_disk_is_gone_is_not_made_again() {
    let s = Server::new("gone");
    s.put_up("one").unwrap();
    fs::remove_dir(s.at("pub")).unwrap();
    let e = s.put_up("one").unwrap_err();
    assert!(e.contains("connect the disk"), "{e}");
    assert!(!s.at("pub").exists());
}

#[test]
fn a_share_is_the_folder_that_was_named_or_it_is_said() {
    let mut s = Server::new("share");
    fs::create_dir(s.at("books")).unwrap();
    fs::create_dir(s.at("films")).unwrap();
    let path = |s: &Server, f: &str| s.at(f).to_str().unwrap().to_string();
    // What is mounted here from there: the same folder by another name.
    std::os::unix::fs::symlink(s.at("books"), s.at("mounted")).unwrap();
    s.agreed.share = Some(Share {
        here: path(&s, "mounted"),
        there: path(&s, "books"),
    });
    s.put_up("one").unwrap();
    s.agreed.share.as_mut().unwrap().there = path(&s, "films");
    let e = s.put_up("one").unwrap_err();
    assert!(e.contains("is not the folder"), "{e}");
    // A mark of another's is not taken for it.
    fs::write(s.at("books/.mark-1"), "another text").unwrap();
    assert!(s.put_up("one").is_err());
    fs::remove_file(s.at("books/.mark-1")).unwrap();
    for folder in ["books", "films"] {
        assert_eq!(fs::read_dir(s.at(folder)).unwrap().count(), 0, "{folder}");
    }
}

#[test]
fn only_a_machine_that_can_run_it_is_taken() {
    let about_ = |said: &str| about(&Says(vec![("about", output(0, said, ""))]));
    let linux = |machine: &str| format!("system Linux\nmachine {machine}\nuid 0\nhome /root\n");
    for (machine, processor) in [
        ("x86_64", "x86_64"),
        ("aarch64", "aarch64"),
        ("armv7l", "armv7"),
        ("armv8l", "armv7"),
    ] {
        assert_eq!(about_(&linux(machine)).unwrap().processor, processor);
    }
    for machine in ["armv5tel", "ppc", "mips64", "i686", ""] {
        let e = about_(&linux(machine)).unwrap_err();
        assert!(e.contains("x86_64, aarch64 and armv7"), "{e}");
    }
    let e = about_("system FreeBSD\nmachine amd64\nuid 0\n").unwrap_err();
    assert!(e.contains("needs Linux"), "{e}");
    // Only root can add something to what systemd starts.
    let with = |uid: &str| format!("system Linux\nmachine x86_64\nuid {uid}\nboot systemd\n");
    assert_eq!(about_(&with("0")).unwrap().boot, Boot::Systemd);
    assert_eq!(about_(&with("1000")).unwrap().boot, Boot::Other);
    // And this machine says what it is.
    let seen = |by: &str| about_(&format!("{}sees {by}\n", linux("x86_64"))).unwrap();
    let address = seen("192.168.1.10").sees.unwrap();
    assert_eq!(address.to_string(), "192.168.1.10");
    assert_eq!(seen("fe80::1%eth0").sees, None);
    let me = Here.run(&["about"], b"", ASK_LIMIT).unwrap();
    assert!(me.stdout.contains("system Linux\n"), "{}", me.stdout);
}

#[test]
fn files_are_not_put_where_they_would_be_lost_or_far_away() {
    let look_ = |said: &str| {
        look(&Says(vec![("folder", output(0, said, ""))]), "/volume1/pub").map(|f| f.mount)
    };
    let on = |kind: &str| {
        format!("near /volume1\nowner ana\nmount /volume1\ntype {kind}\nfree 9000000\n")
    };
    assert_eq!(look_(&on("ext4")).unwrap(), "/volume1");
    for (kind, why) in [
        ("nfs", "from another machine"),
        ("cifs", "from another machine"),
        ("fuse.sshfs", "from another machine"),
        ("tmpfs", "in memory"),
    ] {
        let e = look_(&on(kind)).unwrap_err();
        assert!(e.contains(why), "{kind}: {e}");
    }
    let small = on("ext4").replace("9000000", "1000");
    assert!(look_(&small).unwrap_err().contains("MiB left"));
    // The disk is not there, or its name was mistyped.
    let e = look_(&on("ext4").replace("near /volume1", "near /")).unwrap_err();
    assert!(e.contains("first"), "{e}");
    // And as this machine says it.
    let dir = Scratch::new("file-server-look");
    let at = dir.join("a/b").to_str().unwrap().to_string();
    let said = ask(&Here, &["folder", &at], b"", ASK_LIMIT).unwrap();
    assert_eq!(word(&said, "near"), dir.to_str().unwrap());
    assert!(!word(&said, "mount").is_empty() && !word(&said, "type").is_empty());
    assert!(word(&said, "free").parse::<u64>().is_ok());
    fs::write(dir.join("a"), "").unwrap();
    let e = ask(
        &Here,
        &["folder", dir.join("a").to_str().unwrap()],
        b"",
        ASK_LIMIT,
    );
    assert!(e.unwrap_err().contains("is no folder"));
}

#[test]
fn root_never_works_on_the_files_as_root() {
    let said = "near /volume1\nthere yes\nowner root\nmount /volume1\ntype ext4\nfree 9000000\n";
    let mut machine = MACHINE;
    machine.root = true;
    let there = Says(vec![
        ("folder", output(0, said, "")),
        ("root_alone", output(6, "", "not")),
    ]);
    let login = Login {
        address: "nas.local".into(),
        port: 22,
        account: "root".into(),
    };
    let server = FileServer::of(login, "ssh-ed25519 AAAA".into());
    let mut out = Vec::new();
    let a = agree(
        &mut "/volume1/pub\n\nana\n\n".as_bytes(),
        &mut out,
        &there,
        &server,
        &machine,
    )
    .unwrap();
    let out = String::from_utf8(out).unwrap();
    // It offers no one where it only knows root.
    assert!(out.contains("Account the files belong to: "), "{out}");
    assert_eq!(a.user.as_deref(), Some("ana"));
    assert!(settings(&a).contains("user = \"ana\"\n"));
    // Where others may write beside the files, the program is not there.
    assert_eq!(a.program, "/var/lib/zerg-files");
    // This machine's own root is refused.
    let e = ask(&Here, &["user", "root"], b"", ASK_LIMIT).unwrap_err();
    assert!(e.contains("is root"), "{e}");
    let e = ask(&Here, &["user", "no-such-user"], b"", ASK_LIMIT).unwrap_err();
    assert!(e.contains("no user"), "{e}");
}

#[test]
fn where_it_is_can_be_said_anew_and_its_key_is_looked_at_once() {
    let one = "ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAIMCI+hgDriKjlVxdR3UsbSAGoQZVaLBd5/KqFKI1tyUv";
    let other = one.replace("tyUv", "tyUw");
    let asked = Cell::new(0);
    let ask = |typed: &str, was: Option<FileServer>, key: &str| {
        asked.set(0);
        let mut out = Vec::new();
        let offered = |_: &Login| {
            asked.set(asked.get() + 1);
            Ok(key.to_string())
        };
        let server = ask_where(&mut typed.as_bytes(), &mut out, was, offered).unwrap();
        (server, String::from_utf8(out).unwrap())
    };
    let (first, said) = ask("nas.local:2222\nana\nyes\n", None, one);
    let mut first = first.unwrap();
    assert!(said.contains("Is it the same"), "{said}");
    first.agreed = Some(Agreed {
        folder: "/volume1/pub".into(),
        user: Some("ana".into()),
        program: "/var/lib/zerg-files".into(),
        share: None,
    });

    // Nothing new: no key is asked for.
    let (same, said) = ask("\n\n", Some(first.clone()), one);
    assert_eq!((same.as_ref(), asked.get()), (Some(&first), 0));
    assert!(said.contains("[nas.local:2222]") && said.contains("[ana]"));
    // Another account of the same machine.
    let (same, _) = ask("\nroot\n", Some(first.clone()), one);
    let same = same.unwrap();
    assert_eq!((same.login.account.as_str(), asked.get()), ("root", 0));
    // It moved, and shows the key it had.
    let (moved, said) = ask("192.168.1.9\n\n", Some(first.clone()), one);
    let moved = moved.unwrap();
    assert_eq!((moved.login.at().as_str(), asked.get()), ("192.168.1.9", 1));
    assert_eq!(moved.agreed, first.agreed);
    assert!(!said.contains("Is it the same"), "{said}");
    // Another machine: a person looks, and nothing agreed goes over to it.
    let (new, _) = ask("192.168.1.9\n\nyes\n", Some(first.clone()), &other);
    let new = new.unwrap();
    assert_eq!((new.host_key.as_str(), new.agreed), (other.as_str(), None));
    let (new, _) = ask("192.168.1.9\n\nno\n", Some(first), &other);
    assert_eq!(new, None);
}

#[test]
fn a_share_without_any_of_the_files_is_not_taken() {
    let said = "near /volume1\nthere yes\nowner ana\nmount /volume1\ntype ext4\nfree 9000000\n";
    let there = Says(vec![("folder", output(0, said, ""))]);
    let login = Login {
        address: "nas.local".into(),
        port: 22,
        account: "ana".into(),
    };
    let server = FileServer::of(login, "ssh-ed25519 AAAA".into());
    for (first, taken) in [
        ("/volume2/films\n/volume1/pub", "/volume1/pub"),
        ("/volume1/pubs\n/volume1", "/volume1"),
        ("/volume1\u{20}x\n/volume1/pub/books", "/volume1/pub/books"),
    ] {
        let typed = format!("/volume1/pub\n/mnt/nas\n{first}\n");
        let mut out = Vec::new();
        let a = agree(&mut typed.as_bytes(), &mut out, &there, &server, &MACHINE).unwrap();
        assert_eq!(a.share.unwrap().there, taken);
    }
}

#[test]
fn what_is_kept_of_it_is_held_to_what_was_asked() {
    let login = Login {
        address: "nas.local".into(),
        port: 2222,
        account: "ana".into(),
    };
    let mut f = FileServer::of(login, "ssh-ed25519 AAAAC3".into());
    f.agreed = Some(Agreed {
        folder: "/volume1/pub".into(),
        user: Some("ana".into()),
        program: "/volume1/zerg-files".into(),
        share: Some(Share {
            here: "/mnt/books".into(),
            there: "/volume1/books".into(),
        }),
    });
    let text = f.to_yaml();
    assert_eq!(FileServer::from_yaml(&text).unwrap(), f);
    for (old, new) in [
        ("nas.local", "-oProxyCommand=x"),
        ("account: ana", "account: a b"),
        ("ssh-ed25519 AAAAC3", "ssh-ed25519"),
        ("/volume1/pub", "/volume1/$(x)"),
        ("/volume1/pub", "/volume1/pub\\\" #"),
        ("/volume1/zerg-files", "/volume1/%n"),
        ("user: ana", "user: a;b"),
        ("version: 1", "version: 2"),
    ] {
        let changed = text.replacen(old, new, 1);
        assert_ne!(changed, text, "{old}");
        assert!(FileServer::from_yaml(&changed).is_err(), "{new}");
    }
}

#[test]
fn nothing_but_yes_makes_a_key_the_file_servers() {
    let login = Login {
        address: "nas.local".into(),
        port: 22,
        account: "ana".into(),
    };
    let confirm = |typed: &str| {
        let mut out = Vec::new();
        let kind = "ssh-ed25519";
        let r = confirm_key(&mut typed.as_bytes(), &mut out, &login, kind, "SHA256:abc");
        (r.ok(), String::from_utf8(out).unwrap())
    };
    let (yes, said) = confirm("yes\n");
    assert_eq!(yes, Some(true));
    assert!(said.contains("SHA256:abc") && said.contains("ssh_host_ed25519_key.pub"));
    assert_eq!(confirm("no\n").0, Some(false));
    // Neither Enter nor `y` is an answer to this.
    assert_eq!(confirm("\ny\nno\n").0, Some(false));
    assert_eq!(confirm("\n\n").0, None);
}

#[test]
fn where_it_cannot_be_done_from_here_a_person_is_told_how_it_starts() {
    let s = Server::new("boot");
    let with = |boot| {
        let mut m = MACHINE;
        (m.boot, m.root) = (boot, true);
        at_boot(&m, &s.agreed)
    };
    assert_eq!(with(Boot::Systemd), None);
    let line = format!("\n  sh {}/run start", s.agreed.program);
    for (boot, word) in [
        (Boot::Synology, "Task Scheduler"),
        (Boot::Qnap, "autorun.sh"),
        (Boot::TrueNas, "Post Init"),
        (Boot::Other, "@reboot"),
    ] {
        let said = with(boot).unwrap();
        assert!(said.contains(word) && said.ends_with(&line), "{said}");
    }
    let unit = unit(&s.agreed);
    let start = format!("ExecStart=/bin/sh {}/run\n", s.agreed.program);
    assert!(unit.contains(&start) && unit.contains("WantedBy="));
}

#[test]
fn the_program_comes_out_of_the_image() {
    let engine = Fake::new(&fake::home());
    let dir = Scratch::new("file-server-release");
    let work = dir.join("work");
    let r = release(&engine, "pub:1", "armv7", "id armv7".into(), &work).unwrap();
    assert_eq!(engine.log(), ["copy pub:1 /file-server/armv7 /pages"]);
    assert_eq!(r.held, "id armv7");
    assert!(!work.exists());
    let into = dir.join("into");
    fs::create_dir(&into).unwrap();
    fs::write(dir.join("tar"), r.tar).unwrap();
    let mut c = Command::new("tar");
    c.arg("-xf").arg(dir.join("tar")).arg("-C").arg(&into);
    assert!(c.status().unwrap().success());
    assert!(into.join("bin/from").exists() && into.join("pages/from").exists());
    let broken = ("copy ".to_string(), "no such path".to_string());
    engine.world().broken.extend([broken]);
    let e = release(&engine, "pub:1", "armv7", String::new(), &work);
    let e = e.err().unwrap();
    assert!(e.contains("has no program for a file server"), "{e}");
}

#[test]
fn over_ssh_it_is_the_same() {
    let server = Sshd::start("file-server");
    let there = server
        .open(&server.key("host"))
        .unwrap_or_else(|e| panic!("{e:?}"));
    let s = Server::new("ssh");
    let machine = about(&there).unwrap();
    assert!(!machine.processor.is_empty());
    assert!(machine.sees.unwrap().is_loopback());
    s.put_up_on(&there, "one").unwrap();
    assert!(s.run("is_up"));
    // What it started goes on without the connection.
    drop(there);
    std::thread::sleep(Duration::from_millis(500));
    assert!(s.run("is_up"));
}
