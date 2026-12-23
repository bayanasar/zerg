// SPDX-License-Identifier: BSD-3-Clause

//! A home's files on a machine of their own, as a NAS that is too old or too
//! small for containers. What pub has beside the files runs there: one
//! program, put there over SSH with the pages of the release, which makes its
//! folders and tries them, and is started again whenever that machine starts.
//!
//! It is let in by a ticket of the gateway's, as every program of the home
//! is. The ticket says where the gateway is: at the address this machine has
//! on the home's network, which the file server itself says, since it sees
//! who signs in.

use std::collections::BTreeMap;
use std::io::{BufRead, Write};
use std::net::IpAddr;
use std::path::Path;
use std::process::Command;
use std::time::{Duration, Instant};

use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};

use crate::answers::{ask_until, plain, under, Share};
use crate::engine::Engine;
use crate::facts::{scrub, scrub_lines};
use crate::files;
use crate::process::{self, Failure, Group, Output};
use crate::ssh::{self, Login, Session};

const VERSION: u32 = 1;
/// What is known of a home's file server, beside the answers.
pub const FILE: &str = "file-server.yaml";
/// The programs there that the gateway lets in: the one that is put there,
/// and the two that setup has it start.
const OWN: &str = "own";
const PROGRAMS: [&str; 3] = [OWN, "depot", "drive"];
/// How long the program may take from its ticket until it is in: it first
/// puts the page of the release in its store.
const LET_IN: Duration = Duration::from_secs(if cfg!(test) { 60 } else { 10 * 60 });
/// What is run there; the last is the one part of it that a home on one
/// machine has as well.
const THERE: [&str; 2] = [
    include_str!("folder.sh"),
    include_str!("file_server/there.sh"),
];
/// The unit that has systemd start it, as it is kept beside the program.
const UNIT: &str = "zerg-files.service";
/// What keeps the program running there.
const RUN: &str = include_str!("file_server/run.sh");
/// The folder of the program, wherever it is.
const PROGRAM: &str = "zerg-files";
/// How much room the program and the pages take there, in KiB.
const ROOM: u64 = 300 * 1024;

const ASK_LIMIT: Duration = Duration::from_secs(2 * 60);
/// Unpacking the pages on a slow disk, and a first look at each of them.
const PUT_LIMIT: Duration = Duration::from_secs(30 * 60);
const LOOK: Duration = Duration::from_millis(if cfg!(test) { 50 } else { 2000 });
/// How long a share may show an old list of what is in a folder: NFS keeps
/// one for up to a minute.
const SHOWN: Duration = Duration::from_secs(if cfg!(test) { 0 } else { 90 });

/// What is known of the file server, and kept beside the answers.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct FileServer {
    pub version: u32,
    #[serde(rename = "at")]
    pub login: Login,
    /// The one key it may show. A person confirmed it.
    pub host_key: String,
    /// What was agreed to, once it was.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub agreed: Option<Agreed>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Agreed {
    /// The folder of the household's files, there.
    pub folder: String,
    /// The account there that the files belong to, and that the program
    /// works on them as. None where all of it runs as the one that signs in.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub user: Option<String>,
    /// The folder of the program, there.
    pub program: String,
    /// A folder of the file server's that this machine sees over the
    /// network.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub share: Option<Share>,
}

impl FileServer {
    /// One whose key was just confirmed, and nothing else.
    pub fn of(login: Login, host_key: String) -> FileServer {
        FileServer {
            version: VERSION,
            login,
            host_key,
            agreed: None,
        }
    }

    /// The one of the install in `dir`, if it has one.
    pub fn read(dir: &Path) -> Result<Option<FileServer>, String> {
        let path = dir.join(FILE);
        let at = |e: String| format!("{}: {e}", path.display());
        match std::fs::read_to_string(&path) {
            Ok(text) => FileServer::from_yaml(&text).map(Some).map_err(at),
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => Ok(None),
            Err(e) => Err(at(e.to_string())),
        }
    }

    pub fn keep(&self, dir: &Path) -> Result<(), String> {
        files::write(&dir.join(FILE), &self.to_yaml(), files::Mode::Private).map(|_| ())
    }

    /// What tells everything it is brought to from anything else: a zerg that
    /// would do or write anything else there has to sign in again.
    pub fn as_of(&self, image: &str) -> String {
        let digest = Sha256::digest(self.all_of_it(image).as_bytes());
        digest.iter().map(|b| format!("{b:02x}")).collect()
    }

    fn all_of_it(&self, image: &str) -> String {
        let written = self.agreed.as_ref().map(|a| settings(a) + &unit(a));
        [
            image,
            &self.to_yaml(),
            &written.unwrap_or_default(),
            RUN,
            &THERE.concat(),
        ]
        .join("\n")
    }

    pub fn from_yaml(text: &str) -> Result<FileServer, String> {
        let f: FileServer = serde_norway::from_str(text).map_err(|e| e.to_string())?;
        if f.version != VERSION {
            return Err(format!("version {} is not one this zerg knows", f.version));
        }
        f.login.check()?;
        if !ssh::is_key(&f.host_key) {
            return Err("host_key must be the kind of a key and the key".into());
        }
        if let Some(a) = &f.agreed {
            let share = a.share.iter().flat_map(|s| [&s.here, &s.there]);
            for path in [&a.folder, &a.program].into_iter().chain(share) {
                plain(path).map_err(|why| format!("{path:?} must be {why}"))?;
            }
            if let Some(user) = &a.user {
                ssh::account(user).map_err(|why| format!("the user {user:?} must be {why}"))?;
            }
        }
        Ok(f)
    }

    pub fn to_yaml(&self) -> String {
        serde_norway::to_string(self).expect("what is known of a file server serializes")
    }
}

/// Runs a command of `there.sh` on the file server.
pub trait There {
    fn run(&self, args: &[&str], input: &[u8], limit: Duration) -> Result<Output, String>;
}

impl There for Session {
    fn run(&self, args: &[&str], input: &[u8], limit: Duration) -> Result<Output, String> {
        Session::run(self, &THERE.concat(), args, input, limit)
    }
}

/// A file server that was signed in to.
pub struct Reached {
    pub there: Box<dyn There>,
    pub machine: Machine,
}

/// How it is signed in to.
pub type Reach = dyn Fn(&FileServer) -> Result<Reached, String>;

/// What a command said, by its words.
type Said = BTreeMap<String, String>;

fn ask(there: &dyn There, args: &[&str], input: &[u8], limit: Duration) -> Result<Said, String> {
    let out = there.run(args, input, limit)?;
    if !out.ok() {
        let why = scrub_lines(&out.stderr);
        return Err(match why.is_empty() {
            true => format!("the file server could not do `{}`", args[0]),
            false => format!("on the file server: {why}"),
        });
    }
    let words = out.stdout.lines().filter_map(|l| l.split_once(' '));
    Ok(words.map(|(k, v)| (k.into(), v.trim().into())).collect())
}

fn word<'a>(said: &'a Said, name: &str) -> &'a str {
    said.get(name).map_or("", String::as_str)
}

/// The processors there is a program for, by what `uname` calls them.
fn processor(machine: &str) -> Option<&'static str> {
    match machine {
        "x86_64" => Some("x86_64"),
        "aarch64" | "arm64" => Some("aarch64"),
        // An older system on a newer processor runs the older program.
        "armv7l" | "armv8l" => Some("armv7"),
        _ => None,
    }
}

/// The machine, as far as it matters here.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Machine {
    /// Which of the programs it runs.
    pub processor: &'static str,
    pub root: bool,
    pub home: String,
    /// How it starts something when it starts itself.
    pub boot: Boot,
    /// Whether the account could become root if it was asked to.
    pub sudo: bool,
    /// From which address it sees this machine sign in.
    pub sees: Option<IpAddr>,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Boot {
    Systemd,
    Synology,
    Qnap,
    TrueNas,
    /// In no way that is known here.
    Other,
}

pub fn about(there: &dyn There) -> Result<Machine, String> {
    let said = ask(there, &["about"], b"", ASK_LIMIT)?;
    let (system, machine) = (word(&said, "system"), word(&said, "machine"));
    if system != "Linux" {
        return Err(format!(
            "the file server runs {system}, and pub's program needs Linux"
        ));
    }
    let processor = processor(machine).ok_or_else(|| {
        format!("the file server has a processor of the kind {machine}. There is a program for x86_64, aarch64 and armv7")
    })?;
    let root = word(&said, "uid") == "0";
    Ok(Machine {
        processor,
        root,
        home: word(&said, "home").into(),
        boot: match word(&said, "boot") {
            // Only root may add something to it.
            "systemd" if root => Boot::Systemd,
            "synology" => Boot::Synology,
            "qnap" => Boot::Qnap,
            "truenas" => Boot::TrueNas,
            _ => Boot::Other,
        },
        sudo: word(&said, "sudo") == "yes",
        // One of a single link leads nowhere without the link's name.
        sees: word(&said, "sees").parse().ok(),
    })
}

/// What is asked once it is known what the machine is, and what is wrong
/// with the answers.
pub fn agree(
    input: &mut impl BufRead,
    output: &mut impl Write,
    there: &dyn There,
    server: &FileServer,
    machine: &Machine,
) -> Result<Agreed, String> {
    let e = |e: std::io::Error| format!("setup: {e}");
    let before = server.agreed.as_ref();
    writeln!(
        output,
        "\npub keeps what you give it in one folder there, and sees nothing else."
    )
    .map_err(e)?;
    let (folder, found) = loop {
        let was = before.map_or("", |a| a.folder.as_str());
        let folder =
            ask_until(input, output, "Folder for your files, there", was, plain).map_err(e)?;
        match look(there, &folder) {
            Ok(found) => break (folder, found),
            Err(why) => writeln!(output, "  {why}").map_err(e)?,
        }
    };

    let user = match machine.root {
        false => None,
        true => {
            let usual = [
                before.and_then(|a| a.user.as_deref()).unwrap_or_default(),
                found.owner.as_str(),
                server.login.account.as_str(),
            ];
            let usual = usual.into_iter().find(|u| !u.is_empty() && *u != "root");
            writeln!(
                output,
                "\nThe program works on your files as an account of the file server that is not\n\
                 root: the one the files are to belong to."
            )
            .map_err(e)?;
            Some(loop {
                let user = ask_until(
                    input,
                    output,
                    "Account the files belong to",
                    usual.unwrap_or_default(),
                    ssh::account,
                )
                .map_err(e)?;
                match ask(there, &["user", &user], b"", ASK_LIMIT) {
                    Ok(_) => break user,
                    Err(why) => writeln!(output, "  {why}").map_err(e)?,
                }
            })
        }
    };

    writeln!(
        output,
        "\nIf this machine sees a folder of the file server over the network, as books are\n\
         read from later, say where. If it does not, only press Enter."
    )
    .map_err(e)?;
    let was = before.and_then(|a| a.share.as_ref());
    let maybe = |s: &str| match s {
        "" | "none" => Ok(None),
        s => plain(s).map(Some),
    };
    let here = ask_until(
        input,
        output,
        "Folder of this machine, or none",
        was.map_or("none", |s| s.here.as_str()),
        maybe,
    )
    .map_err(e)?;
    let share = match here {
        None => None,
        Some(here) => {
            // Books are chosen among what the drive has, by the names there.
            let meets = |s: &str| match plain(s)? {
                there if under(&there, &folder) || under(&folder, &there) => Ok(there),
                _ => Err("the folder for your files, one in it, or one that it is in"),
            };
            let was = was.map_or("", |s| s.there.as_str());
            let question = "Which folder of the file server that is";
            let there = ask_until(input, output, question, was, meets).map_err(e)?;
            Some(Share { here, there })
        }
    };
    let program = match before {
        // It is where it was put.
        Some(a) => a.program.clone(),
        None => place(there, machine, &found),
    };
    Ok(Agreed {
        folder,
        user,
        program,
        share,
    })
}

/// A folder there, before anything is made.
struct Found {
    owner: String,
    /// The file system it is on, by where that is mounted.
    mount: String,
}

/// Looks at the folder the files are to be in, and refuses one that the
/// program could not keep them in.
fn look(there: &dyn There, folder: &str) -> Result<Found, String> {
    let said = ask(there, &["folder", folder], b"", ASK_LIMIT)?;
    let near = word(&said, "near");
    if word(&said, "there") != "yes" && folder.rsplit_once('/').map(|(up, _)| up) != Some(near) {
        // On a NAS, a disk that is not there leaves no more than this.
        return Err(format!(
            "{near} is there, and what is to be in it is not. Make the folder that {folder} is to be in first"
        ));
    }
    let kind = word(&said, "type");
    let network = [
        "nfs", "nfs4", "cifs", "smb3", "smbfs", "ncpfs", "afs", "ceph", "9p",
    ];
    if network.contains(&kind) || kind.starts_with("fuse.") && kind.contains("ssh") {
        return Err(format!(
            "{folder} comes to the file server from another machine, over {kind}. Name the machine that has its disk"
        ));
    }
    if ["tmpfs", "ramfs", "devtmpfs"].contains(&kind) {
        return Err(format!(
            "{folder} is in memory there, and is lost when the file server is switched off"
        ));
    }
    let free: u64 = word(&said, "free").parse().unwrap_or(u64::MAX);
    if free < ROOM {
        return Err(format!(
            "{folder} is on a disk with {} MiB left, and {} are needed to begin with",
            free / 1024,
            ROOM / 1024
        ));
    }
    Ok(Found {
        owner: word(&said, "owner").into(),
        mount: word(&said, "mount").into(),
    })
}

/// Where the program goes: only root may write there, since root runs it,
/// and on a NAS best beside the files, as its own disk is small and made
/// anew by every update.
fn place(there: &dyn There, machine: &Machine, found: &Found) -> String {
    if !machine.root {
        return format!("{}/{PROGRAM}", machine.home.trim_end_matches('/'));
    }
    let alone = found.mount != "/"
        && plain(&found.mount).is_ok()
        && ask(there, &["root_alone", &found.mount], b"", ASK_LIMIT).is_ok();
    match alone {
        true => format!("{}/{PROGRAM}", found.mount),
        false => format!("/var/lib/{PROGRAM}"),
    }
}

/// The files of the program, as they are in pub's image: a tar of `bin` and
/// `pages`, and what tells this release from another.
pub struct Release {
    pub tar: Vec<u8>,
    pub held: String,
}

/// Takes what a file server with that processor needs out of pub's image,
/// `held` of which says what it is. `work` is a directory to do it in.
pub fn release(
    engine: &dyn Engine,
    image: &str,
    processor: &str,
    held: String,
    work: &Path,
) -> Result<Release, String> {
    let clear = || {
        let _ = std::fs::remove_dir_all(work);
    };
    clear();
    files::make_private_dir(work)?;
    let program = format!("/file-server/{processor}");
    let taken = engine
        .copy_out(
            image,
            &[
                (&program, &work.join("bin")),
                ("/pages", &work.join("pages")),
            ],
        )
        .and_then(|out| match out.ok() {
            true => tar(work),
            false => Err(format!(
                "{image} has no program for a file server with this processor ({processor}): {}",
                scrub(out.stderr.trim())
            )),
        });
    clear();
    Ok(Release { tar: taken?, held })
}

fn tar(dir: &Path) -> Result<Vec<u8>, String> {
    let (file, failed) = (dir.join("tar"), |e: String| format!("tar: {e}"));
    let mut c = Command::new("tar");
    c.arg("-cf")
        .arg(&file)
        .arg("-C")
        .arg(dir)
        .args(["bin", "pages"]);
    let out = process::run(c, b"", PUT_LIMIT, Group::Shared).map_err(|f| match f {
        Failure::Missing => failed("this machine has none".into()),
        f => failed(format!("{f:?}")),
    })?;
    match out.ok() {
        true => std::fs::read(&file).map_err(|e| failed(e.to_string())),
        false => Err(failed(out.stderr)),
    }
}

/// Brings the file server to what was agreed, but for what is so already.
/// `release` is only asked for if it is needed.
pub fn put_up(
    there: &dyn There,
    machine: &Machine,
    a: &Agreed,
    held: &str,
    release: impl FnOnce() -> Result<Release, String>,
    say: &dyn Fn(&str),
) -> Result<(), String> {
    let dir = a.program.as_str();
    let systemd = match machine.boot {
        Boot::Systemd => "yes",
        _ => "no",
    };
    let said = ask(there, &["stand", dir], b"", ASK_LIMIT)?;
    if word(&said, "held") != held {
        say("Copying the program and the pages to the file server");
        let release = release()?;
        ask(there, &["make", dir], b"", ASK_LIMIT)?;
        ask(there, &["put", dir, &release.held], &release.tar, PUT_LIMIT)?;
    }
    let mut texts = vec![("files.toml", settings(a)), ("run", RUN.to_string())];
    if machine.boot == Boot::Systemd {
        texts.push((UNIT, unit(a)));
    }
    for (name, text) in texts {
        ask(there, &["write", dir, name], text.as_bytes(), ASK_LIMIT)?;
    }
    let user = match &a.user {
        Some(user) => user.clone(),
        None => account(there)?,
    };
    ask(
        there,
        &["folder_make", dir, &a.folder, &user],
        b"",
        ASK_LIMIT,
    )?;
    let up = |there: &dyn There| -> Result<bool, String> {
        let said = ask(there, &["up", dir, systemd], b"", ASK_LIMIT)?;
        Ok(word(&said, "up") == "yes" && word(&said, "due") != "yes")
    };
    if !up(there)? {
        say("Trying the folders, and starting the program");
        ask(there, &["stop", dir, systemd], b"", ASK_LIMIT)?;
        ask(there, &["prepare", dir], b"", PUT_LIMIT)?;
        match machine.boot {
            Boot::Systemd => ask(there, &["unit", dir], b"", ASK_LIMIT)?,
            _ => ask(there, &["start", dir, systemd], b"", ASK_LIMIT)?,
        };
        if !up(there)? {
            return Err(format!(
                "the program on the file server ended as soon as it was started: {} says why",
                match machine.boot {
                    Boot::Systemd => "`journalctl -u zerg-files` there".to_string(),
                    _ => format!("{dir}/log there"),
                }
            ));
        }
    }
    if let Some(share) = &a.share {
        say("Looking whether the share is the folder you named");
        look_through(there, dir, share)?;
    }
    Ok(())
}

/// Has the gateway let in what runs there. `known` says whether the programs
/// were let in by this gateway before, and it was at the same address then:
/// what they keep of any other is of no use.
pub fn let_in(
    there: &dyn There,
    machine: &Machine,
    a: &Agreed,
    known: Known,
    ticket: &dyn Fn(&str) -> Result<String, String>,
    say: &dyn Fn(&str),
) -> Result<(), String> {
    let dir = a.program.as_str();
    let systemd = match machine.boot {
        Boot::Systemd => "yes",
        _ => "no",
    };
    let stop = || ask(there, &["stop", dir, systemd], b"", ASK_LIMIT).map(|_| ());
    if known == Known::Never {
        // They are another home's, or this one's before it began again.
        // Setup starts the depot and the drive anew.
        stop()?;
        ask(there, &["forget", dir], b"", ASK_LIMIT)?;
    }
    let said = ask(there, &["paired", dir], b"", ASK_LIMIT)?;
    let mut given = false;
    for name in PROGRAMS {
        let needs = match word(&said, name) {
            "in" => known == Known::Elsewhere,
            _ => name == OWN,
        };
        if !needs {
            continue;
        }
        if !given {
            // It looks for a ticket when it starts.
            stop()?;
            given = true;
        }
        let ticket = ticket(name)?;
        ask(there, &["ticket", dir, name], ticket.as_bytes(), ASK_LIMIT)?;
    }
    if !given && known != Known::Never {
        return Ok(());
    }
    say("Waiting for the file server to find its way back here");
    ask(there, &["start", dir, systemd], b"", ASK_LIMIT)?;
    let start = Instant::now();
    loop {
        let said = ask(there, &["paired", dir], b"", ASK_LIMIT)?;
        // It removes a ticket once it is in, and has kept the rest.
        let waits = PROGRAMS.iter().any(|n| word(&said, n) == "waits");
        if word(&said, OWN) == "in" && !waits {
            return Ok(());
        }
        if start.elapsed() > LET_IN {
            let last = there.run(&["said", dir, systemd], b"", ASK_LIMIT)?;
            return Err(format!(
                "the program on the file server did not reach the gateway here. The last it said:\n{}\nWhat to do: see that nothing between the two machines keeps them apart, as a firewall here that is closed to UDP, and run this again",
                scrub_lines(&last.stdout)
            ));
        }
        std::thread::sleep(LOOK);
    }
}

/// Whether the programs there were let in by the home's gateway.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Known {
    /// Not that this install knows of.
    Never,
    /// Yes, but the gateway was at another address.
    Elsewhere,
    Yes,
}

/// The account that signs in, by the name the machine has for it.
fn account(there: &dyn There) -> Result<String, String> {
    let said = ask(there, &["me"], b"", ASK_LIMIT)?;
    Ok(word(&said, "name").into())
}

/// The program's configuration.
fn settings(a: &Agreed) -> String {
    let user = match &a.user {
        Some(user) => format!("user = \"{user}\"\n"),
        None => String::new(),
    };
    format!(
        "# zerg writes this anew when it is run again.\n\
         state = \"{}/state\"\n\n\
         [depot]\n\
         store = \"{folder}/store\"\n\
         share = \"{folder}/delivered\"\n\
         {user}\n\
         [drive]\n\
         roots = [\"{folder}\"]\n\
         {user}",
        a.program,
        folder = a.folder
    )
}

/// It runs as root, since it gives the files to an account that is not, but
/// can write nowhere but in its own folder and the household's. One of them
/// may be on a disk that comes later, which `-` allows for.
fn unit(a: &Agreed) -> String {
    format!(
        "# zerg writes this anew when it is run again.\n\
         [Unit]\n\
         Description=The files of a home, for pub\n\
         Wants=network-online.target\n\
         After=network-online.target\n\
         RequiresMountsFor={program}\n\n\
         [Service]\n\
         ExecStart=/bin/sh {program}/run\n\
         Restart=always\n\
         RestartSec=10\n\
         NoNewPrivileges=yes\n\
         PrivateTmp=yes\n\
         ProtectSystem=strict\n\
         ProtectHome=read-only\n\
         ReadWritePaths=-{program} -{folder}\n\n\
         [Install]\n\
         WantedBy=multi-user.target\n",
        program = a.program,
        folder = a.folder
    )
}

/// Whether what this machine sees at `share.here` is the folder
/// `share.there` of the file server: a mark that is left there has to be
/// here as well. It is taken away again, whatever comes of it.
fn look_through(there: &dyn There, dir: &str, share: &Share) -> Result<(), String> {
    let said = ask(there, &["mark", dir, &share.there], b"", ASK_LIMIT)?;
    let (name, text) = (word(&said, "name"), word(&said, "text"));
    let seen = match name.is_empty() || name.contains('/') || text.is_empty() {
        true => Err("the file server left no mark".into()),
        false => seen(&Path::new(&share.here).join(name), text),
    };
    let gone = ask(there, &["unmark", dir, &share.there, name], b"", ASK_LIMIT);
    match seen? {
        true => gone.map(|_| ()),
        false => Err(format!(
            "{} on this machine is not the folder {} of the file server: what was left there is not seen here. Mount the share first, or name the folder that it is",
            share.here, share.there
        )),
    }
}

fn seen(mark: &Path, text: &str) -> Result<bool, String> {
    let start = std::time::Instant::now();
    loop {
        match std::fs::read_to_string(mark) {
            Ok(found) => return Ok(found.trim() == text),
            Err(e) if e.kind() == std::io::ErrorKind::PermissionDenied => {
                return Err(format!("{}: {e}", mark.display()))
            }
            Err(_) if start.elapsed() < SHOWN => std::thread::sleep(Duration::from_secs(2)),
            Err(_) => return Ok(false),
        }
    }
}

/// What a person still has to do so that it starts with the file server,
/// where no way of doing it from here is documented.
pub fn at_boot(machine: &Machine, a: &Agreed) -> Option<String> {
    let line = format!("sh {}/run start", a.program);
    let who = if machine.root { "root" } else { "your account" };
    let how = match machine.boot {
        Boot::Systemd => return None,
        Boot::Synology => format!(
            "In DSM, open Control Panel, Task Scheduler, and Create a Triggered Task with a\n\
             User-defined script. Its user is {who}, its event is Boot-up, and its script is"
        ),
        Boot::Qnap => {
            "QTS runs a file named autorun.sh when it starts, if `Run user defined startup\n\
             processes` is on in Control Panel, Hardware, General. QNAP's page `Running Your\n\
             Own Application at Startup` says where that file goes on your model. Its line is"
                .into()
        }
        Boot::TrueNas => {
            "In TrueNAS, open System, Advanced Settings, Init/Shutdown Scripts, and add a\n\
             Command for the time Post Init. The command is"
                .into()
        }
        Boot::Other => format!(
            "Have the file server run this as {who} each time it starts. Its manual says how;\n\
             where it has cron, `crontab -e` takes a line that begins with @reboot. The command is"
        ),
    };
    Some(format!("{how}\n  {line}"))
}

/// Shows the key the machine offers, and has a person say that it is the
/// file server's. Nothing but `yes` will do.
fn confirm_key(
    input: &mut impl BufRead,
    output: &mut impl Write,
    login: &Login,
    kind: &str,
    fingerprint: &str,
) -> std::io::Result<bool> {
    writeln!(
        output,
        "\n{} shows this key:\n  {fingerprint} ({kind})\n\n\
         Make sure that it is your file server's before you type a password: anyone on the\n\
         network could answer instead. On the file server itself, or in its settings, this\n\
         shows the same key:\n  ssh-keygen -l -f /etc/ssh/ssh_host_{}_key.pub",
        login.address,
        match kind {
            "ssh-ed25519" => "ed25519",
            "ssh-rsa" => "rsa",
            _ => "ecdsa",
        }
    )?;
    ask_until(input, output, "Is it the same? yes or no", "", |s| match s
        .to_ascii_lowercase()
        .as_str()
    {
        "yes" => Ok(true),
        "no" => Ok(false),
        _ => Err("yes or no"),
    })
}

/// Asks where the file server is, and has a person look at its key if it is not
/// the one of the server there `was`: that one may only have moved. `None` if
/// the key is not the file server's. `offered` is the key a machine shows.
pub fn ask_where(
    input: &mut impl BufRead,
    output: &mut impl Write,
    was: Option<FileServer>,
    offered: impl Fn(&Login) -> Result<String, String>,
) -> Result<Option<FileServer>, String> {
    let e = |e: std::io::Error| format!("setup: {e}");
    let login = ask_login(input, output, was.as_ref().map(|s| &s.login)).map_err(e)?;
    let there = |l: &Login| (l.address.clone(), l.port);
    if let Some(was) = was.as_ref().filter(|s| there(&s.login) == there(&login)) {
        return Ok(Some(FileServer {
            login,
            ..was.clone()
        }));
    }
    let host_key = offered(&login)?;
    if let Some(was) = was.filter(|s| s.host_key == host_key) {
        return Ok(Some(FileServer { login, ..was }));
    }
    let shown = ssh::fingerprint(&host_key)?;
    let kind = host_key.split(' ').next().unwrap_or_default();
    let yes = confirm_key(input, output, &login, kind, &shown).map_err(e)?;
    Ok(yes.then(|| FileServer::of(login, host_key)))
}

/// Asks where the file server is, and offers where it `was`.
fn ask_login(
    input: &mut impl BufRead,
    output: &mut impl Write,
    was: Option<&Login>,
) -> std::io::Result<Login> {
    let at = was.map_or(String::new(), Login::at);
    let (address, port) = ask_until(
        input,
        output,
        "\nAddress of the file server on your network",
        &at,
        ssh::address,
    )?;
    let account = ask_until(
        input,
        output,
        "Account to sign in with there, one that may act as root if there is one",
        was.map_or("", |l| &l.account),
        ssh::account,
    )?;
    Ok(Login {
        address,
        port,
        account,
    })
}

#[cfg(all(test, unix))]
mod tests;
