// SPDX-License-Identifier: BSD-3-Clause

//! Zerg's installer. v0 does the first two steps of
//! preflight → plan → a person agrees → apply → verify → rollback:
//! `preflight` reads the machine and changes nothing; `plan` says what an
//! install would change. `render` writes the files an install runs from,
//! without running them. The later steps exist as commands and say they
//! are not there yet.

mod answers;
mod facts;
mod files;
mod manifest;
mod network;
mod plan;
mod probe;
mod render;
mod secrets;
mod start_page;

use std::fs;
use std::io::{self, Write};
use std::path::{Path, PathBuf};
use std::process::ExitCode;

use clap::{Parser, Subcommand};

use answers::{Answers, Asking};
use facts::Facts;
use manifest::Manifest;
use network::Subnet;

/// Exit codes: 0 done; 1 failed; 3 not in this version; 4 a plan was made
/// and something blocks the install.
const NOT_YET: u8 = 3;
const BLOCKED: u8 = 4;

#[derive(Parser)]
#[command(version, about = "Zerg's installer: preflight, plan and render (v0)")]
struct Cli {
    #[command(subcommand)]
    command: Cmd,
}

#[derive(Subcommand)]
enum Cmd {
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
    /// Write the files the services run from: a Compose project, its
    /// configuration, and secrets made on this machine. Runs nothing.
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
    /// Ask the questions, write the answers, run preflight and plan.
    /// Writes answers.yaml, facts.json and plan.yaml into DIR.
    Setup {
        #[arg(long, default_value = ".")]
        dir: PathBuf,
    },
    /// Not in v0.
    Apply,
    /// Not in v0.
    Verify,
    /// Not in v0.
    Rollback,
}

fn main() -> ExitCode {
    match run(Cli::parse().command) {
        Ok(code) => ExitCode::from(code),
        Err(e) => {
            eprintln!("zerg: {e}");
            ExitCode::FAILURE
        }
    }
}

fn run(cmd: Cmd) -> Result<u8, String> {
    match cmd {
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
                "Rendered {} services ({} containers) into {}: {} files, {} changed, and {} secrets made.",
                r.services.len(),
                r.containers,
                out.display(),
                r.files,
                r.files_changed,
                r.secrets_made
            );
            Ok(0)
        }
        Cmd::Setup { dir } => {
            // Nothing is tried on the network until the answers say what
            // the install needs to reach.
            let mut facts = probe::preflight(&[]);
            eprint!("{}", facts_summary(&facts));
            let stdin = io::stdin();
            // On another run the questions offer what was answered before.
            let file = dir.join("answers.yaml");
            let before = match file.exists() {
                true => Answers::from_yaml(&read(&file)?)?,
                false => Answers::default(),
            };
            let answers = answers::ask(
                &mut stdin.lock(),
                &mut io::stderr(),
                &Asking {
                    windows: facts.os.family == "windows",
                    taken: facts.listening_tcp.clone(),
                    image_of: Manifest::base()
                        .images_missing(&Answers::default())
                        .next()
                        .map(str::to_string),
                },
                before,
            )
            .map_err(|e| format!("setup: {e}"))?;
            if let Some(endpoint) = answers.model_provider.endpoint() {
                announce(&[endpoint.to_string()]);
                facts
                    .network
                    .egress
                    .insert(endpoint.to_string(), probe::reachable(endpoint));
            }
            let plan = plan::plan(&facts, &answers)?;
            fs::create_dir_all(&dir).map_err(|e| format!("{}: {e}", dir.display()))?;
            emit(Some(&dir.join("answers.yaml")), &answers.to_yaml())?;
            emit(Some(&dir.join("facts.json")), &facts_json(&facts))?;
            emit(Some(&dir.join("plan.yaml")), &plan.to_yaml())?;
            eprint!("{}", plan.summary());
            eprintln!(
                "Wrote answers.yaml, facts.json and plan.yaml in {}. The same plan again:\n  zerg plan --facts facts.json --answers answers.yaml",
                dir.display()
            );
            Ok(if plan.ready { 0 } else { BLOCKED })
        }
        Cmd::Apply | Cmd::Verify | Cmd::Rollback => {
            eprintln!("zerg: not in this version; v0 has preflight, plan, render and setup");
            Ok(NOT_YET)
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
