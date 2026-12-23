// SPDX-License-Identifier: BSD-3-Clause

use super::*;
use crate::files::Scratch;
use std::net::{Ipv4Addr, TcpListener};
use std::process::{Child, Stdio};
use std::time::Instant;

/// A server of the test's own, OpenSSH's, which lets this user in by a key
/// and runs what it is told as this user.
pub(crate) struct Sshd {
    dir: Scratch,
    login: Login,
    server: Child,
}

fn sshd() -> &'static str {
    let usual = ["/usr/sbin/sshd", "/usr/bin/sshd", "/usr/local/sbin/sshd"];
    let found = usual.into_iter().find(|p| Path::new(p).exists());
    found.expect("this test runs OpenSSH's server: install openssh-server")
}

fn done(program: &str, args: &[&str]) -> String {
    let out = Command::new(program).args(args).output().unwrap();
    assert!(out.status.success(), "{program}: {out:?}");
    String::from_utf8(out.stdout).unwrap().trim().to_string()
}

impl Sshd {
    pub(crate) fn start(name: &str) -> Sshd {
        let dir = Scratch::new(&format!("sshd-{name}"));
        let at = |f: &str| dir.join(f).display().to_string();
        for key in ["host", "user", "other"] {
            done(
                "ssh-keygen",
                &["-q", "-t", "ed25519", "-N", "", "-f", &at(key)],
            );
        }
        // Free again once this is said; nothing else here asks for one by
        // its number.
        let port = TcpListener::bind((Ipv4Addr::LOCALHOST, 0))
            .and_then(|l| l.local_addr())
            .unwrap()
            .port();
        let config = format!(
            "ListenAddress 127.0.0.1\nPort {port}\nHostKey {}\nAuthorizedKeysFile {}\n\
             StrictModes no\nPidFile none\nLogLevel DEBUG\n",
            at("host"),
            at("user.pub"),
        );
        std::fs::write(dir.join("config"), config).unwrap();
        let log = std::fs::File::create(dir.join("log")).unwrap();
        let server = Command::new(sshd())
            .args(["-D", "-e", "-f", &at("config")])
            .stdin(Stdio::null())
            .stderr(log)
            .spawn()
            .unwrap();
        let login = Login {
            address: "127.0.0.1".into(),
            port,
            account: done("id", &["-un"]),
        };
        let s = Sshd { dir, login, server };
        s.wait_for("Server listening");
        s
    }

    /// What it wrote into its log.
    fn said(&self) -> String {
        let log = std::fs::read(self.dir.join("log")).unwrap();
        String::from_utf8_lossy(&log).into_owned()
    }

    fn wait_for(&self, what: &str) {
        let start = Instant::now();
        while !self.said().contains(what) {
            assert!(start.elapsed() < SOON, "no {what:?}: {}", self.said());
            std::thread::sleep(Duration::from_millis(20));
        }
    }

    pub(crate) fn key(&self, name: &str) -> String {
        let text = std::fs::read_to_string(self.dir.join(format!("{name}.pub"))).unwrap();
        let words: Vec<&str> = text.split_whitespace().take(2).collect();
        words.join(" ")
    }

    pub(crate) fn open(&self, key: &str) -> Result<Session, Refused> {
        let identity = self.dir.join("user").display().to_string();
        let only = ["-o", "IdentitiesOnly=yes", "-o", "BatchMode=yes", "-i"];
        Session::open_with(&self.login, key, &[&only[..], &[&identity]].concat())
    }
}

impl Drop for Sshd {
    fn drop(&mut self) {
        let _ = self.server.kill();
        let _ = self.server.wait();
    }
}

const SOON: Duration = Duration::from_secs(60);

#[test]
fn a_machine_is_known_by_the_key_that_was_confirmed_and_no_other() {
    let s = Sshd::start("key");
    let key = s.login.offered_key().unwrap();
    assert_eq!(key, s.key("host"));
    let public = s.dir.join("host.pub").display().to_string();
    let shown = done("ssh-keygen", &["-l", "-f", &public]);
    assert!(shown.contains(&fingerprint(&key).unwrap()), "{shown}");
    assert!(s.open(&key).is_ok());

    // Another key: this side ends it before it says who it is.
    s.wait_for("Disconnected from user");
    let before = s.said().len();
    let Err(Refused::OtherKey(why)) = s.open(&s.key("other")) else {
        panic!("it was let through")
    };
    assert!(why.contains("another key"), "{why}");
    let said = s.said()[before..].to_string();
    assert!(!said.contains("userauth-request"), "{said}");
    assert!(!said.contains("Accepted"), "{said}");
}

#[test]
fn what_is_run_there_is_what_was_meant() {
    let s = Sshd::start("run");
    let there = s.open(&s.key("host")).unwrap_or_else(|e| panic!("{e:?}"));
    let script = "printf '%s|' \"$@\"; cat | wc -c | tr -d ' '; echo \"it's\" >&2; exit 6";
    let args = ["a b", "it's", "$HOME", "", "\\n"];
    let input = [0u8, 255, 10, 13].repeat(100_000);
    let out = there.run(script, &args, &input, SOON).unwrap();
    assert_eq!(out.code, Some(6));
    assert_eq!(out.stdout, "a b|it's|$HOME||\\n|400000\n");
    // Where root runs the tests, the server speaks here too, of its own work.
    let said = out.stderr.lines().filter(|l| !l.starts_with("debug1: "));
    assert_eq!(said.collect::<Vec<_>>(), ["it's"]);
    // One that is slow is not waited for without end.
    let e = there.run("sleep 30", &[], b"", Duration::from_secs(1));
    assert!(e.unwrap_err().contains("not answered"));
}

#[test]
fn a_connection_that_is_gone_is_not_made_again() {
    let s = Sshd::start("lost");
    let there = s.open(&s.key("host")).unwrap_or_else(|e| panic!("{e:?}"));
    assert!(there.remote("true", b"", SOON).unwrap().ok());
    std::fs::remove_file(there.dir.0.join("control")).unwrap();
    let e = there.remote("true", b"", SOON).unwrap_err();
    assert!(e.contains("was lost"), "{e}");
    // Not even tried: nobody came to its door again.
    assert_eq!(
        s.said().matches("Connection from").count(),
        1,
        "{}",
        s.said()
    );
}

#[test]
fn nothing_is_left_of_a_connection() {
    use std::os::unix::fs::PermissionsExt;
    let s = Sshd::start("left");
    let there = s.open(&s.key("host")).unwrap_or_else(|e| panic!("{e:?}"));
    let dir = there.dir.0.clone();
    let mode = std::fs::metadata(&dir).unwrap().permissions().mode();
    assert_eq!(mode & 0o777, 0o700);
    drop(there);
    assert!(!dir.exists());
    s.wait_for("Disconnected from user");
}

#[test]
fn an_address_is_no_option_of_sshs() {
    assert_eq!(address("nas.local"), Ok(("nas.local".into(), 22)));
    assert_eq!(address("10.0.0.2:2222"), Ok(("10.0.0.2".into(), 2222)));
    assert_eq!(address("fd00::2"), Ok(("fd00::2".into(), 22)));
    for wrong in [
        "",
        "-oProxyCommand=x",
        "-lroot",
        "a b",
        "nas:",
        "nas:0",
        "nas:99999",
        "me@nas",
        "nas;x",
        "$(x)",
    ] {
        assert!(address(wrong).is_err(), "{wrong}");
    }
    for wrong in ["", "-l", "a b", "root;x", "a@b"] {
        assert!(account(wrong).is_err(), "{wrong}");
    }
    for wrong in [
        "ssh-ed25519",
        "ssh-dss AAAA",
        "ssh-rsa AA\nother ssh-rsa AA",
        "ssh-rsa ",
    ] {
        assert!(!is_key(wrong), "{wrong:?}");
    }
}

#[test]
fn the_first_key_of_the_best_kind_is_shown() {
    let printed = "# nas:22 SSH-2.0-OpenSSH_7.4\nnas ssh-rsa AAAAB3\n\
                   # nas:22 SSH-2.0-OpenSSH_7.4\n[nas]:22 ecdsa-sha2-nistp256 AAAAE2\n";
    assert_eq!(first_key(printed).unwrap(), "ecdsa-sha2-nistp256 AAAAE2");
    assert_eq!(first_key("# nothing\n"), None);
    assert_eq!(first_key("nas ssh-ed25519 $(x)\n"), None);
}
