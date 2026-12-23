// SPDX-License-Identifier: BSD-3-Clause

//! A home's files on a machine of their own, as a NAS that is too old or too
//! small for containers. What pub has beside the files runs there: one
//! program, put there over SSH with the pages of the release, which makes its
//! folders and tries them, and is started again whenever that machine starts.
//!
//! One step is still to come: the program is let in by a ticket of the
//! gateway's, which says where the gateway is. The gateway names the address
//! it has among the containers, and that leads nowhere from another machine.
//! So nothing here asks it for a ticket, `zerg install` does not ask about a
//! file server, and the program waits there until it finds a ticket in
//! `state/own/gateway.ticket`.

use std::collections::BTreeMap;
use std::io::{BufRead, Write};
use std::path::Path;
use std::process::Command;
use std::time::Duration;

use serde::{Deserialize, Serialize};

use crate::answers::{absolute, ask_until, yes, PATH};
use crate::engine::Engine;
use crate::facts::scrub;
use crate::files;
use crate::process::{self, Failure, Group, Output};
use crate::ssh::{self, Login, Session};

const VERSION: u32 = 1;
/// What is run there; the last is the one part of it that a home on one
/// machine has as well.
const THERE: [&str; 2] = [
    include_str!("folder.sh"),
    include_str!("file_server/there.sh"),
];
/// What keeps the program running there.
const RUN: &str = include_str!("file_server/run.sh");
/// The folder of the program, wherever it is.
const PROGRAM: &str = "zerg-files";
/// How much room the program and the pages take there, in KiB.
const ROOM: u64 = 300 * 1024;

const ASK_LIMIT: Duration = Duration::from_secs(2 * 60);
/// Unpacking the pages on a slow disk, and a first look at each of them.
const PUT_LIMIT: Duration = Duration::from_secs(30 * 60);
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

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Share {
    /// Where it is mounted here, and which folder it is there.
    pub here: String,
    pub there: String,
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

/// A path that is written into a shell script, a unit of systemd's and a
/// TOML file, and means itself in each.
fn plain(s: &str) -> Result<String, &'static str> {
    let path = absolute(s)?;
    let plain = |c: char| c.is_alphanumeric() || "/._-+@".contains(c);
    match path.chars().all(plain) {
        true => Ok(path),
        false => Err(PATH),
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

/// What a command said, by its words.
type Said = BTreeMap<String, String>;

fn ask(there: &dyn There, args: &[&str], input: &[u8], limit: Duration) -> Result<Said, String> {
    let out = there.run(args, input, limit)?;
    if !out.ok() {
        let why = scrub(out.stderr.trim());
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
        Some(here) => Some(Share {
            there: ask_until(
                input,
                output,
                "Which folder of the file server that is",
                was.map_or("", |s| s.there.as_str()),
                plain,
            )
            .map_err(e)?,
            here,
        }),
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

/// What will be so there, for a person to agree to.
pub fn summary(server: &FileServer, machine: &Machine, a: &Agreed) -> String {
    let who = match &a.user {
        Some(user) => format!("{user}, and the program that starts it as root"),
        None => server.login.account.clone(),
    };
    let start = match machine.boot {
        Boot::Systemd => "by systemd, as zerg-files.service",
        _ => "by an entry you make on the file server; it is shown at the end",
    };
    let mut s = format!(
        "\nWhat it will do on {}:\n\n  \
         Your files        {}\n  \
         The program       {}\n  \
         Works as          {who}\n  \
         Starts            {start}\n",
        server.login.address, a.folder, a.program,
    );
    if let Some(share) = &a.share {
        s += &format!(
            "  Looks whether     {} here is {} there\n",
            share.here, share.there
        );
    }
    s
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
    for (name, text) in [("files.toml", settings(a)), ("run", RUN.to_string())] {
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
            Boot::Systemd => ask(there, &["unit", dir], unit(a).as_bytes(), ASK_LIMIT)?,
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
         {user}",
        a.program,
        folder = a.folder
    )
}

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
         RestartSec=10\n\n\
         [Install]\n\
         WantedBy=multi-user.target\n",
        program = a.program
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
pub fn confirm_key(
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

/// Asks where the file server is.
pub fn ask_login(input: &mut impl BufRead, output: &mut impl Write) -> std::io::Result<Login> {
    let (address, port) = ask_until(
        input,
        output,
        "\nAddress of the file server on your network",
        "",
        ssh::address,
    )?;
    let account = ask_until(
        input,
        output,
        "Account to sign in with there, one that may act as root if there is one",
        "",
        ssh::account,
    )?;
    Ok(Login {
        address,
        port,
        account,
    })
}

/// Whether the plan is agreed to.
pub fn agreed(input: &mut impl BufRead, output: &mut impl Write) -> std::io::Result<bool> {
    yes(input, output, "\nDo it")
}

#[cfg(all(test, unix))]
mod tests;
