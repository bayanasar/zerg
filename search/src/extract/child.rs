// SPDX-License-Identifier: BSD-3-Clause
//! The process that reads one file: `zerg-search extract`. The file comes in
//! on standard input, the text goes out on standard output as JSON.

use std::io::{Read, Write};
use std::process::ExitCode;
use std::time::{Duration, Instant};

use rustix::process::{setrlimit, Resource, Rlimit};

use super::{office, pdf, plain, Extract, Kind, Problem};
use crate::passage::Block;

/// Exit codes. Any other end is a crash.
pub const UNREADABLE: i32 = 3;
pub const PASSWORD: i32 = 4;

/// Text beyond this many bytes is left out.
const MOST_TEXT: usize = 8 << 20;

pub fn run(kind: Kind, seconds: u64, memory: u64) -> ExitCode {
    if let Err(error) = limit(seconds, memory) {
        eprintln!("cannot limit this process: {error}");
        return ExitCode::FAILURE;
    }
    let mut file = Vec::new();
    if std::io::stdin().read_to_end(&mut file).is_err() {
        return ExitCode::FAILURE;
    }
    // Stop in time to hand over what was read by then.
    let budget = Budget {
        until: Instant::now() + Duration::from_secs(seconds) * 2 / 3,
        text: MOST_TEXT,
    };
    match read(kind, file, budget) {
        Ok(extract) => {
            let mut out = std::io::stdout().lock();
            let written = serde_json::to_writer(&mut out, &extract).is_ok() && out.flush().is_ok();
            if written {
                ExitCode::SUCCESS
            } else {
                ExitCode::FAILURE
            }
        }
        Err(Problem::Password) => ExitCode::from(PASSWORD as u8),
        Err(_) => ExitCode::from(UNREADABLE as u8),
    }
}

/// Before the first byte of the file is read.
fn limit(seconds: u64, memory: u64) -> rustix::io::Result<()> {
    let to = |most: u64| Rlimit {
        current: Some(most),
        maximum: Some(most),
    };
    setrlimit(Resource::As, to(memory))?;
    setrlimit(Resource::Cpu, to(seconds))?;
    setrlimit(Resource::Core, to(0))?;
    // It has no file to write and none to open but the three it was given.
    setrlimit(Resource::Fsize, to(0))?;
    setrlimit(Resource::Nofile, to(3))
}

fn read(kind: Kind, file: Vec<u8>, budget: Budget) -> Result<Extract, Problem> {
    match kind {
        Kind::Pdf => pdf::read(file, budget),
        Kind::Html => {
            let (title, blocks) = crate::html::read(&plain::decode(&file));
            Ok(budget.keep(title, blocks))
        }
        Kind::Markdown => Ok(budget.keep(None, plain::markdown(&plain::decode(&file)))),
        Kind::Csv => Ok(budget.keep(None, plain::rows(&plain::decode(&file)))),
        Kind::Text => Ok(budget.keep(None, plain::paragraphs(&plain::decode(&file)))),
        Kind::Docx | Kind::Xlsx | Kind::Pptx | Kind::Doc | Kind::Xls | Kind::Ppt => {
            office::read(kind, file, budget)
        }
    }
}

/// How long, and how much, to go on reading.
pub(super) struct Budget {
    until: Instant,
    text: usize,
}

impl Budget {
    /// Takes this much text off the budget; false once it is spent.
    pub(super) fn spend(&mut self, text: usize) -> bool {
        self.text = self.text.saturating_sub(text);
        self.text > 0 && Instant::now() < self.until
    }

    fn keep(mut self, title: Option<String>, mut blocks: Vec<Block>) -> Extract {
        let all = blocks.len();
        let fits = blocks
            .iter()
            .take_while(|block| self.spend(size(block)))
            .count();
        blocks.truncate(fits);
        Extract {
            title,
            blocks,
            cut: fits < all,
        }
    }
}

pub(super) fn size(block: &Block) -> usize {
    match block {
        Block::Heading { text, .. } | Block::Text(text) => text.len(),
        Block::Table(rows) => rows.iter().map(String::len).sum(),
        Block::Page(_) => 1,
    }
}
