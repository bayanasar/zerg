// SPDX-License-Identifier: BSD-3-Clause

//! Another machine of the home, over SSH, with the `ssh` of this one. Which
//! machine it is, is settled before anyone types a password: it has to show
//! the key a person confirmed, and one with any other key is not spoken to.
//!
//! `ssh` itself asks for the account's password, on the terminal, so this
//! program never has it. What is run there afterwards goes through that one
//! connection.

use std::path::{Path, PathBuf};
use std::process::Command;
use std::time::Duration;

use serde::{Deserialize, Serialize};

use crate::files::{self, Mode};
use crate::process::{self, Failure, Group, Output};

/// How long a person may take to type a password, wrong ones too.
const OPEN_LIMIT: Duration = Duration::from_secs(5 * 60);
const ASK_LIMIT: Duration = Duration::from_secs(60);
/// What the machine is called in the file of known keys, whatever its
/// address is written like.
const ALIAS: &str = "file-server";
/// The kinds of key, the first of which it has is the one it is known by.
const KINDS: [&str; 5] = [
    "ssh-ed25519",
    "ecdsa-sha2-nistp256",
    "ecdsa-sha2-nistp384",
    "ecdsa-sha2-nistp521",
    "ssh-rsa",
];

/// Where a machine is reached, and as whom.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Login {
    pub address: String,
    pub port: u16,
    pub account: String,
}

pub const ADDRESS: &str = "an address or a name, like 192.168.1.20 or nas.local; with a port of its own, like nas.local:2222";
pub const ACCOUNT: &str = "the name of an account there: letters, digits, `.`, `_` and `-`";

/// The address and the port in what a person typed.
pub fn address(s: &str) -> Result<(String, u16), &'static str> {
    let (address, port) = match s.split_once(':') {
        // More than one colon is an IPv6 address.
        Some((name, port)) if !port.contains(':') => (name, port.parse().unwrap_or(0)),
        _ => (s, 22),
    };
    let plain = |c: char| c.is_ascii_alphanumeric() || ".-:_".contains(c);
    let ok = !address.is_empty() && !address.starts_with('-') && address.chars().all(plain);
    match ok && port != 0 {
        true => Ok((address.to_string(), port)),
        false => Err(ADDRESS),
    }
}

pub fn account(s: &str) -> Result<String, &'static str> {
    let plain = |c: char| c.is_ascii_alphanumeric() || "._-".contains(c);
    let ok = !s.is_empty() && !s.starts_with('-') && s.chars().all(plain);
    ok.then(|| s.to_string()).ok_or(ACCOUNT)
}

impl Login {
    /// What was written by hand is held to the same as what was asked.
    pub fn check(&self) -> Result<(), String> {
        let sound = |s: &str| !s.contains(':') || s.matches(':').count() > 1;
        if !sound(&self.address) || address(&self.address).is_err() || self.port == 0 {
            return Err(format!("the address {:?} must be {ADDRESS}", self.address));
        }
        account(&self.account)
            .map(|_| ())
            .map_err(|why| format!("the account {:?} must be {why}", self.account))
    }

    /// Its address as it is typed: what [`address`] reads.
    pub fn at(&self) -> String {
        match self.port {
            22 => self.address.clone(),
            port => format!("{}:{port}", self.address),
        }
    }

    /// The key the machine shows: what is seen on the network, and so no
    /// more than something to ask a person about.
    pub fn offered_key(&self) -> Result<String, String> {
        let mut c = Command::new("ssh-keyscan");
        c.args(["-T", "10", "-t", "ed25519,ecdsa,rsa", "-p"])
            .args([&self.port.to_string(), &self.address]);
        let out = finish(process::run(c, b"", ASK_LIMIT, Group::Shared))?;
        first_key(&out.stdout).ok_or_else(|| {
            format!(
                "nothing answers over SSH at {}, port {}. On a NAS, SSH is switched on in its settings",
                self.address, self.port
            )
        })
    }
}

/// The key of the best kind in what `ssh-keyscan` printed.
fn first_key(printed: &str) -> Option<String> {
    let keys: Vec<(&str, &str)> = printed
        .lines()
        .filter(|l| !l.starts_with('#'))
        .filter_map(|l| {
            let mut words = l.split_whitespace().skip(1);
            words.next().zip(words.next())
        })
        .collect();
    KINDS.iter().find_map(|kind| {
        let (kind, key) = keys.iter().find(|(k, _)| k == kind)?;
        let key = format!("{kind} {key}");
        is_key(&key).then_some(key)
    })
}

/// Whether it can be written into the file of known keys as it is.
pub fn is_key(key: &str) -> bool {
    let base64 = |c: char| c.is_ascii_alphanumeric() || "+/=".contains(c);
    key.split_once(' ')
        .is_some_and(|(kind, k)| KINDS.contains(&kind) && !k.is_empty() && k.chars().all(base64))
}

/// A directory of this program's alone, for as long as it runs. Its path is
/// short: a socket's may not be longer than some hundred letters.
struct Private(PathBuf);

impl Private {
    fn new() -> Result<Private, String> {
        let mut name = [0u8; 8];
        getrandom::fill(&mut name).map_err(|e| format!("no random numbers: {e}"))?;
        let name: String = name.iter().map(|b| format!("{b:02x}")).collect();
        let tmp = Path::new("/tmp");
        let tmp = match tmp.is_dir() {
            true => tmp.to_path_buf(),
            false => std::env::temp_dir(),
        };
        let dir = tmp.join(format!("zerg-{name}"));
        #[cfg_attr(not(unix), allow(unused_mut))]
        let mut b = std::fs::DirBuilder::new();
        #[cfg(unix)]
        std::os::unix::fs::DirBuilderExt::mode(&mut b, 0o700);
        // Fails if anyone made it first.
        b.create(&dir)
            .map_err(|e| format!("{}: {e}", dir.display()))?;
        Ok(Private(dir))
    }

    fn known(&self, key: &str) -> Result<PathBuf, String> {
        let path = self.0.join("known");
        files::write(&path, &format!("{ALIAS} {key}\n"), Mode::Private)?;
        Ok(path)
    }
}

impl Drop for Private {
    fn drop(&mut self) {
        let _ = std::fs::remove_dir_all(&self.0);
    }
}

/// A key as every system shows it to a person: `SHA256:` and its digest.
pub fn fingerprint(key: &str) -> Result<String, String> {
    let dir = Private::new()?;
    let mut c = Command::new("ssh-keygen");
    c.args(["-l", "-E", "sha256", "-f"]).arg(dir.known(key)?);
    let out = finish(process::run(c, b"", ASK_LIMIT, Group::Shared))?;
    let mut words = out.stdout.split_whitespace();
    words
        .find(|w| w.starts_with("SHA256:"))
        .map(str::to_string)
        .ok_or_else(|| "the key it shows could not be read".into())
}

/// How what is run there comes to be root's.
enum Root {
    /// It does not: the account is an ordinary one, or root itself.
    Not,
    /// By `sudo`, which asks this account for nothing.
    Sudo,
    /// By `sudo`, with the password it asks for.
    Password(String),
}

/// Why there is no connection.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Refused {
    /// By this side: it is not the machine that was confirmed.
    OtherKey(String),
    /// Anything else.
    Not(String),
}

/// A connection to the machine that has the key.
pub struct Session {
    login: Login,
    dir: Private,
    root: Root,
}

impl Session {
    /// Opens it. Where it takes a password, `ssh` asks for it on the
    /// terminal, once the machine has shown the key.
    pub fn open(login: &Login, key: &str) -> Result<Session, Refused> {
        Session::open_with(login, key, &[])
    }

    /// The same, with more of `ssh`'s options.
    fn open_with(login: &Login, key: &str, more: &[&str]) -> Result<Session, Refused> {
        let dir = Private::new().map_err(Refused::Not)?;
        dir.known(key).map_err(Refused::Not)?;
        let s = Session {
            login: login.clone(),
            dir,
            root: Root::Not,
        };
        let mut c = s.ssh();
        c.args(more);
        c.args(["-M", "-N", "-f", "-o", "ControlPersist=yes"])
            .args(["-o", "ConnectTimeout=20", "-o", "NumberOfPasswordPrompts=3"])
            .args([
                "-o",
                "ServerAliveInterval=15",
                "-o",
                "ServerAliveCountMax=4",
            ])
            .arg(&s.login.address);
        let out = finish(process::run(c, b"", OPEN_LIMIT, Group::Shared)).map_err(Refused::Not)?;
        match out.ok() {
            true => Ok(s),
            false => Err(refused(login, &out.stderr)),
        }
    }

    /// `ssh` as it is always run here: nothing of this machine's own
    /// settings, which may say that keys are not looked at, holds for it.
    fn ssh(&self) -> Command {
        let mut c = Command::new("ssh");
        let at = |option: &str, file: &str| format!("{option}={}", self.dir.0.join(file).display());
        for option in [
            at("UserKnownHostsFile", "known"),
            at("ControlPath", "control"),
            format!("HostKeyAlias={ALIAS}"),
        ] {
            c.args(["-o", &option]);
        }
        for option in [
            "GlobalKnownHostsFile=/dev/null",
            "StrictHostKeyChecking=yes",
            "UpdateHostKeys=no",
            "VerifyHostKeyDNS=no",
            "ForwardAgent=no",
            "ForwardX11=no",
            "ClearAllForwardings=yes",
            "PermitLocalCommand=no",
            "LogLevel=ERROR",
        ] {
            c.args(["-o", option]);
        }
        c.args(["-F", "/dev/null", "-a", "-x", "-l", &self.login.account]);
        c.args(["-p", &self.login.port.to_string()]);
        c
    }

    /// Runs `script` there with `args`, as root if this may.
    pub fn run(
        &self,
        script: &str,
        args: &[&str],
        input: &[u8],
        limit: Duration,
    ) -> Result<Output, String> {
        let mut line = String::from("exec ");
        let mut sent = Vec::new();
        match &self.root {
            Root::Not => {}
            // Whatever it remembers of an earlier time does not count, so
            // that it is known whether it reads a password from the input.
            Root::Sudo => line += "sudo -k -n ",
            Root::Password(p) => {
                line += "sudo -k -S -p '' ";
                sent.extend(p.as_bytes());
                sent.push(b'\n');
            }
        }
        line += "sh -c ";
        line += &quoted(script);
        line += " zerg";
        for a in args {
            line.push(' ');
            line += &quoted(a);
        }
        sent.extend(input);
        self.remote(&line, &sent, limit)
    }

    fn remote(&self, line: &str, input: &[u8], limit: Duration) -> Result<Output, String> {
        let mut c = self.ssh();
        // Through the connection there is, or not at all.
        c.args(["-T", "-o", "ControlMaster=no", "-o", "BatchMode=yes"])
            .args(["-o", "ProxyCommand=false"])
            .args([&self.login.address, line]);
        let out = finish(process::run(c, input, limit, Group::Shared))?;
        match out.code {
            Some(255) => Err("the connection to the file server was lost".into()),
            _ => Ok(out),
        }
    }

    /// Has everything after this run as root, if the account can have that:
    /// `password` is asked for the one that `sudo` wants. False if not.
    pub fn as_root(
        &mut self,
        mut password: impl FnMut() -> Result<Option<String>, String>,
    ) -> Result<bool, String> {
        for _ in 0..4 {
            self.root = match self.root {
                Root::Not => Root::Sudo,
                _ => match password()? {
                    Some(p) => Root::Password(p),
                    None => break,
                },
            };
            let out = self.run("id -u", &[], b"", ASK_LIMIT)?;
            if out.ok() && out.stdout.trim() == "0" {
                return Ok(true);
            }
        }
        self.root = Root::Not;
        Ok(false)
    }
}

impl Drop for Session {
    fn drop(&mut self) {
        let mut c = self.ssh();
        c.args(["-O", "exit", &self.login.address]);
        let _ = process::run(c, b"", ASK_LIMIT, Group::Shared);
    }
}

/// Why it was not let in, from what `ssh` said.
fn refused(login: &Login, stderr: &str) -> Refused {
    if stderr.contains("Host key verification failed") {
        return Refused::OtherKey(format!(
            "what answers at {} has another key than the file server that was confirmed. It may be another machine that poses as it, so nothing was sent to it, and no password was asked for",
            login.address
        ));
    }
    let last = stderr.lines().rev().find(|l| !l.trim().is_empty());
    Refused::Not(format!(
        "{} did not let {} in: {}",
        login.address,
        login.account,
        last.unwrap_or("it did not say why").trim()
    ))
}

/// `s` as one word of the shell's.
fn quoted(s: &str) -> String {
    format!("'{}'", s.replace('\'', r"'\''"))
}

fn finish(run: Result<Output, Failure>) -> Result<Output, String> {
    run.map_err(|f| match f {
        Failure::Missing => {
            "there is no `ssh` here, which reaches the file server: install OpenSSH's client".into()
        }
        Failure::TimedOut(limit) => format!(
            "the file server had not answered after {} minutes",
            limit.as_secs().div_ceil(60)
        ),
        Failure::Other(e) => format!("ssh could not be run: {e}"),
    })
}

#[cfg(all(test, unix))]
pub(crate) mod tests;
