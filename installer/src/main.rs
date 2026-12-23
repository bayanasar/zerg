// SPDX-License-Identifier: BSD-3-Clause

//! Zerg's installer: preflight → plan → a person agrees → apply → verify →
//! rollback. `preflight` reads the machine and changes nothing; `plan` says
//! what an install would change; `setup` asks the questions, does both, and
//! goes on to `apply` if the person agrees, which brings the services up and
//! waits until they work. `install` is `setup` for someone who only knows
//! that they want it, and asks which edition first. `backup` and `restore` are for the day the machine
//! is lost.

// On Windows the program makes the plan and stops there: what brings an
// install up is compiled for it, so that it stays able to, and never run.
#![cfg_attr(not(unix), allow(dead_code))]

mod answers;
mod apply;
mod backup;
mod blueprint;
mod browser;
mod commands;
mod engine;
mod facts;
#[cfg(test)]
mod fake;
mod file_server;
mod files;
mod home;
mod install;
mod lair;
mod manifest;
mod network;
mod plan;
mod probe;
mod process;
mod release;
mod render;
mod secrets;
mod ssh;
mod start_page;
mod verify;

use std::fs;
use std::io::{self, Write};
use std::path::{Path, PathBuf};
use std::process::ExitCode;

use clap::{Args, Parser, Subcommand};

use answers::{Answers, Tier};
use commands::Passphrase;
use facts::Facts;
use manifest::Manifest;
use network::Subnet;

/// Exit codes: 0 done; 1 failed, or a check did not pass; 2 the command
/// line is wrong; 4 something on the machine or in the answers blocks the
/// install, and nothing was changed.
const FAILED: u8 = 1;
const BLOCKED: u8 = 4;

#[derive(Parser)]
#[command(
    version,
    about = "Zerg's installer: it plans, brings up, checks, backs up and restores an install on one machine"
)]
struct Cli {
    #[command(subcommand)]
    command: Cmd,
}

/// The directory of an install: its answers, its settings and its secrets.
#[derive(Args)]
struct Dir {
    /// The directory of the install: if not given, this one, or where
    /// `zerg install` put it.
    #[arg(long)]
    dir: Option<PathBuf>,
}

impl Dir {
    fn path(self) -> PathBuf {
        commands::dir(self.dir)
    }
}

#[derive(Args)]
struct Secret {
    /// Read the recovery passphrase from the first line of this file,
    /// instead of asking for it.
    #[arg(long, value_name = "FILE")]
    recovery_passphrase_file: Option<PathBuf>,
}

impl Secret {
    fn passphrase(self) -> Passphrase {
        Passphrase::from(self.recovery_passphrase_file)
    }
}

#[derive(Subcommand)]
enum Cmd {
    /// Install Zerg on this machine: ask a few questions, show what it will
    /// do, and do it if you agree.
    ///
    /// Run it again at any time: it finishes what was stopped, and keeps
    /// what is there.
    Install {
        /// Which edition: home, or company. It asks if this is not given.
        #[arg(value_parser = edition)]
        edition: Option<Tier>,
        /// The directory for its settings and secrets: if not given,
        /// /etc/zerg, or `zerg` in your home directory if you are not root.
        #[arg(long)]
        dir: Option<PathBuf>,
        #[command(flatten)]
        secret: Secret,
    },
    /// Ask the questions, show the plan, and install if you agree.
    ///
    /// Writes answers.yaml, facts.json and plan.yaml. Run it again to
    /// change an answer.
    Setup {
        #[command(flatten)]
        dir: Dir,
        #[command(flatten)]
        secret: Secret,
    },
    /// Bring the install up, or in line with its answers, and wait until it
    /// works.
    ///
    /// Run it again after a failure, or at any time: it does only what is
    /// not done yet.
    Apply {
        #[command(flatten)]
        dir: Dir,
        #[command(flatten)]
        secret: Secret,
    },
    /// Check that everything works, as the people who use it would find it.
    Verify {
        #[command(flatten)]
        dir: Dir,
        /// Do not check that the names lead here, as before the records
        /// are made.
        #[arg(long)]
        skip_names: bool,
    },
    /// Bring back the settings and versions that ran before the last apply.
    ///
    /// The data stays as it is.
    Rollback {
        #[command(flatten)]
        dir: Dir,
    },
    /// Take a backup now. One is taken every day without this.
    Backup {
        #[command(flatten)]
        dir: Dir,
        /// Start a new set of backups, when the disk with the old ones is
        /// gone for good.
        #[arg(long)]
        new: bool,
        #[command(flatten)]
        secret: Secret,
    },
    /// Make an install again from its backups, with the recovery passphrase.
    ///
    /// Starts nothing: `zerg apply` does, in the new directory.
    Restore {
        /// The directory the backups are in.
        #[arg(long)]
        from: PathBuf,
        /// Only list the backups there are.
        #[arg(long)]
        list: bool,
        /// Which backup, as `--list` names it.
        #[arg(long, default_value = "latest")]
        snapshot: String,
        /// The directory of the new install.
        #[arg(long, default_value = ".")]
        dir: PathBuf,
        /// Where to put its data, if not where it was.
        #[arg(long)]
        data_dir: Option<String>,
        /// Where to keep its backups from now on, if not in --from.
        #[arg(long)]
        backup_dir: Option<String>,
        /// Another name for it, to try a backup beside the install it is
        /// from.
        #[arg(long)]
        project: Option<String>,
        /// Another image of restic to read them with, as from a registry of
        /// your own.
        #[arg(long)]
        image: Option<String>,
        #[command(flatten)]
        secret: Secret,
    },
    /// Choose another recovery passphrase for the backups.
    Passphrase {
        #[command(flatten)]
        dir: Dir,
        #[command(flatten)]
        secret: Secret,
    },
    /// Make a new link with which the first administrator chooses a
    /// password, when nobody else can let them in.
    AdminLink {
        #[command(flatten)]
        dir: Dir,
    },
    /// Make a new link with which an owner of a home opens its setup page,
    /// on a new device or when every other was lost.
    Link {
        /// Which owner, if there are several.
        person: Option<String>,
        #[command(flatten)]
        dir: Dir,
    },
    /// Put the program beside a home's files on a file server of its own,
    /// over SSH. It is not let into the home yet, so it is not shown.
    #[command(hide = true)]
    FileServer {
        #[command(flatten)]
        dir: Dir,
    },
    /// Read the machine, change nothing; write the facts as JSON.
    Preflight {
        /// Write the facts here instead of to standard output.
        #[arg(long)]
        out: Option<PathBuf>,
        /// A `host:port` to try to reach; repeat for more. Without one,
        /// preflight connects nowhere.
        #[arg(long)]
        egress: Vec<String>,
    },
    /// Say what an install would change, from facts and answers alone.
    Plan {
        #[arg(long)]
        facts: PathBuf,
        #[arg(long)]
        answers: PathBuf,
        /// Write the plan here instead of to standard output.
        #[arg(long)]
        out: Option<PathBuf>,
    },
    /// Write the files the services run from, to read them. Runs nothing.
    Render {
        /// The stack manifest; this release's if not given.
        #[arg(long)]
        manifest: Option<PathBuf>,
        #[arg(long)]
        answers: PathBuf,
        /// The directory to write into. Secrets already in it are kept.
        #[arg(long)]
        out: PathBuf,
    },
}

/// An edition, as the command line has it.
fn edition(s: &str) -> Result<Tier, String> {
    answers::edition(s).map_err(|e| format!("it is {e}"))
}

fn main() -> ExitCode {
    match run(Cli::parse().command) {
        Ok(code) => ExitCode::from(code),
        Err(e) => {
            eprintln!("zerg: {e}");
            ExitCode::from(FAILED)
        }
    }
}

fn run(cmd: Cmd) -> Result<u8, String> {
    match cmd {
        Cmd::Install {
            edition,
            dir,
            secret,
        } => commands::install(dir, edition, &secret.passphrase()),
        Cmd::Setup { dir, secret } => commands::setup(&dir.path(), None, &secret.passphrase()),
        Cmd::Apply { dir, secret } => commands::apply(&dir.path(), &secret.passphrase()),
        Cmd::Verify { dir, skip_names } => commands::verify(&dir.path(), skip_names),
        Cmd::Rollback { dir } => commands::rollback(&dir.path()),
        Cmd::Backup { dir, new, secret } => {
            commands::backup(&dir.path(), new, &secret.passphrase())
        }
        Cmd::Restore {
            from,
            list,
            snapshot,
            dir,
            data_dir,
            backup_dir,
            project,
            image,
            secret,
        } => commands::restore(
            commands::RestoreArgs {
                from,
                list,
                snapshot,
                dir,
                data_dir,
                backup_dir,
                project,
                image,
            },
            &secret.passphrase(),
        ),
        Cmd::Passphrase { dir, secret } => commands::passphrase(&dir.path(), &secret.passphrase()),
        Cmd::AdminLink { dir } => commands::admin_link(&dir.path()),
        Cmd::Link { person, dir } => commands::link(&dir.path(), person),
        Cmd::FileServer { dir } => commands::file_server(&dir.path()),
        Cmd::Preflight { out, egress } => {
            announce(&egress);
            let facts = probe::preflight(&egress);
            emit(out.as_deref(), &facts_json(&facts))?;
            eprint!("{}", facts_summary(&facts));
            Ok(0)
        }
        Cmd::Plan {
            facts,
            answers,
            out,
        } => {
            let facts: Facts =
                serde_json::from_str(&read(&facts)?).map_err(|e| format!("facts: {e}"))?;
            let answers = Answers::from_yaml(&read(&answers)?)?;
            let plan = plan::plan(&facts, &answers, &release::manifest(answers.tier)?)?;
            emit(out.as_deref(), &plan.to_yaml())?;
            eprint!("{}", plan.summary());
            Ok(if plan.ready { 0 } else { BLOCKED })
        }
        Cmd::Render {
            manifest,
            answers,
            out,
        } => {
            let answers = Answers::from_yaml(&read(&answers)?)?;
            let manifest = match manifest {
                Some(p) => Manifest::from_yaml(&read(&p)?)?,
                None => release::manifest(answers.tier)?,
            };
            let r = render::render_to(&out, &manifest, &answers, Subnet::DEFAULT)?;
            eprintln!(
                "Rendered {} services ({} containers) into {}: {} files, {} changed, and {} secrets made.\n\
                 `zerg apply` writes the same, and runs them.",
                r.services.len(),
                r.containers,
                out.display(),
                r.files,
                r.files_changed,
                r.secrets_made
            );
            Ok(0)
        }
    }
}

/// Says where preflight is about to connect, before it does.
fn announce(egress: &[String]) {
    if !egress.is_empty() {
        eprintln!("Trying to connect to: {}", egress.join(", "));
    }
}

fn facts_json(facts: &Facts) -> String {
    serde_json::to_string_pretty(facts).expect("facts serialise") + "\n"
}

fn facts_summary(f: &Facts) -> String {
    let gib = |b: u64| b / (1024 * 1024 * 1024);
    let mut s = format!(
        "{} ({} {}, {}{}), {} CPUs, {} GiB memory, {} GPU(s), {} ports listening\n",
        f.os.hostname,
        f.os.name,
        f.os.version,
        f.os.arch,
        match f.os.wsl {
            Some(2) => ", WSL2",
            Some(_) => ", WSL1",
            None => "",
        },
        f.cpu.logical,
        gib(f.memory.total_bytes),
        f.gpus.len(),
        f.listening_tcp.len()
    );
    for (check, why) in &f.unknown {
        s += &format!("  not read: {check}: {why}\n");
    }
    s
}

fn read(path: &Path) -> Result<String, String> {
    fs::read_to_string(path).map_err(|e| format!("{}: {e}", path.display()))
}

fn emit(out: Option<&Path>, text: &str) -> Result<(), String> {
    match out {
        Some(p) => fs::write(p, text).map_err(|e| format!("{}: {e}", p.display())),
        None => io::stdout()
            .write_all(text.as_bytes())
            .map_err(|e| format!("stdout: {e}")),
    }
}
