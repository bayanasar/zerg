// SPDX-License-Identifier: BSD-3-Clause

//! Zerg's installer: preflight → plan → a person agrees → apply → verify.
//! `preflight` reads the machine and changes nothing; `plan` says
//! what an install would change; `setup` asks the questions, does both, and
//! goes on to `apply` if the person agrees, which brings the services up and
//! waits until they work.

// On Windows the program makes the plan and stops there: what brings an
// install up is compiled for it, so that it stays able to, and never run.
#![cfg_attr(not(unix), allow(dead_code))]

mod answers;
mod apply;
mod blueprint;
mod browser;
mod commands;
mod engine;
mod facts;
#[cfg(test)]
mod fake;
mod files;
mod install;
mod lair;
mod manifest;
mod network;
mod plan;
mod probe;
mod process;
mod render;
mod secrets;
mod start_page;
mod verify;

use std::fs;
use std::io::{self, Write};
use std::path::{Path, PathBuf};
use std::process::ExitCode;

use clap::{Args, Parser, Subcommand};

use answers::Answers;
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
    about = "Zerg's installer: it plans, brings up, and checks the base tier on one machine"
)]
struct Cli {
    #[command(subcommand)]
    command: Cmd,
}

/// The directory of an install: its answers, its settings and its secrets.
#[derive(Args)]
struct Dir {
    /// The directory of the install.
    #[arg(long, default_value = ".")]
    dir: PathBuf,
}

#[derive(Subcommand)]
enum Cmd {
    /// Ask the questions, show the plan, and install if you agree.
    ///
    /// Writes answers.yaml, facts.json and plan.yaml. Run it again to
    /// change an answer.
    Setup {
        #[command(flatten)]
        dir: Dir,
    },
    /// Bring the install up, or in line with its answers, and wait until it
    /// works.
    ///
    /// Run it again after a failure, or at any time: it does only what is
    /// not done yet.
    Apply {
        #[command(flatten)]
        dir: Dir,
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
    /// Make a new link with which the first administrator chooses a
    /// password, when nobody else can let them in.
    AdminLink {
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
        /// The stack manifest; the base tier's built-in one if not given.
        #[arg(long)]
        manifest: Option<PathBuf>,
        #[arg(long)]
        answers: PathBuf,
        /// The directory to write into. Secrets already in it are kept.
        #[arg(long)]
        out: PathBuf,
    },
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
        Cmd::Setup { dir } => commands::setup(&dir.dir),
        Cmd::Apply { dir } => commands::apply(&dir.dir),
        Cmd::Verify { dir, skip_names } => commands::verify(&dir.dir, skip_names),
        Cmd::AdminLink { dir } => commands::admin_link(&dir.dir),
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
            let plan = plan::plan(&facts, &answers)?;
            emit(out.as_deref(), &plan.to_yaml())?;
            eprint!("{}", plan.summary());
            Ok(if plan.ready { 0 } else { BLOCKED })
        }
        Cmd::Render {
            manifest,
            answers,
            out,
        } => {
            let manifest = match manifest {
                Some(p) => Manifest::from_yaml(&read(&p)?)?,
                None => Manifest::base(),
            };
            let answers = Answers::from_yaml(&read(&answers)?)?;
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
