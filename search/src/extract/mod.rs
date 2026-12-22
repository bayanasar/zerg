// SPDX-License-Identifier: BSD-3-Clause
//! Text out of files that people put into a bucket.
//!
//! Nobody vouches for these files, and the libraries that read them are
//! large. So each file is read by a process of its own ([`child`]): this same
//! program, started with an empty environment and the file as its standard
//! input, which first limits its own memory and processor time. The service
//! waits for it no longer than the limit and then kills it. Whatever a file
//! does to its reader, the service goes on, and the file is still found by
//! its name.

pub mod child;
mod office;
mod pdf;
pub mod plain;

use std::fs::File;
use std::path::PathBuf;
use std::process::Stdio;
use std::time::Duration;

use serde::{Deserialize, Serialize};
use tokio::io::AsyncReadExt;
use tokio::process::Command;
use tokio::sync::Semaphore;

use crate::passage::Block;

/// The kinds of file whose text is read.
#[derive(Debug, Clone, Copy, PartialEq, Eq, clap::ValueEnum)]
pub enum Kind {
    Docx,
    Xlsx,
    Pptx,
    Doc,
    Xls,
    Ppt,
    Pdf,
    Html,
    Markdown,
    Csv,
    Text,
}

impl Kind {
    /// By the name's ending. `None`: not a kind whose text is read.
    pub fn of(name: &str) -> Option<Kind> {
        let (_, ending) = name.rsplit_once('.')?;
        Some(match ending.to_ascii_lowercase().as_str() {
            "docx" | "docm" | "dotx" | "dotm" => Kind::Docx,
            "xlsx" | "xlsm" | "xltx" | "xltm" | "xlsb" => Kind::Xlsx,
            "pptx" | "pptm" | "potx" | "potm" | "ppsx" | "ppsm" => Kind::Pptx,
            "doc" | "dot" => Kind::Doc,
            "xls" | "xlt" => Kind::Xls,
            "ppt" | "pps" | "pot" => Kind::Ppt,
            "pdf" => Kind::Pdf,
            "html" | "htm" | "xhtml" => Kind::Html,
            "md" | "markdown" => Kind::Markdown,
            "csv" | "tsv" => Kind::Csv,
            "txt" | "text" | "log" => Kind::Text,
            _ => return None,
        })
    }
}

/// What was read out of a file.
#[derive(Debug, Default, PartialEq, Serialize, Deserialize)]
pub struct Extract {
    /// The title the file gives itself.
    pub title: Option<String>,
    pub blocks: Vec<Block>,
    /// There was more than the limits allow, or parts could not be read.
    pub cut: bool,
}

/// Why a document is found by its name only, or not to its end.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize, thiserror::Error)]
#[serde(rename_all = "kebab-case")]
pub enum Problem {
    #[error("the file is larger than the limit")]
    TooLarge,
    #[error("the file is damaged, protected, or not what its name says")]
    Unreadable,
    #[error("the file is protected by a password")]
    Password,
    #[error("reading the file took longer than the limit")]
    TooSlow,
    #[error("reading the file took more memory than the limit, or failed")]
    Failed,
    #[error("only the first part of the file was read")]
    Cut,
}

/// What reading one file may take.
#[derive(Debug, Clone, Copy)]
pub struct Limits {
    pub time: Duration,
    /// Bytes of address space.
    pub memory: u64,
}

/// More output than this is not what the child ever writes.
const MOST_OUTPUT: u64 = 64 << 20;

pub struct Extractor {
    /// This program.
    program: PathBuf,
    limits: Limits,
    /// How many files are read at once.
    slots: Semaphore,
}

impl Extractor {
    pub fn new(program: PathBuf, limits: Limits, at_once: usize) -> Self {
        Extractor {
            program,
            limits,
            slots: Semaphore::new(at_once),
        }
    }

    /// Reads the file, which must be at its beginning. The outer error says
    /// nothing about the file: its process could not even be started.
    pub async fn read(&self, kind: Kind, file: File) -> std::io::Result<Result<Extract, Problem>> {
        let slot = self.slots.acquire().await;
        let _slot = slot.map_err(std::io::Error::other)?;
        let mut child = Command::new(&self.program)
            .arg("extract")
            .args([
                "--kind",
                clap::ValueEnum::to_possible_value(&kind)
                    .unwrap()
                    .get_name(),
            ])
            .args(["--seconds", &self.limits.time.as_secs().max(1).to_string()])
            .args(["--memory", &self.limits.memory.to_string()])
            .env_clear()
            .current_dir("/")
            .stdin(Stdio::from(file))
            .stdout(Stdio::piped())
            // What a parser says when it fails can quote the document.
            .stderr(Stdio::null())
            .kill_on_drop(true)
            .spawn()?;
        let mut output = Vec::new();
        let mut stdout = child.stdout.take().expect("piped").take(MOST_OUTPUT);
        let work = async {
            stdout.read_to_end(&mut output).await?;
            drop(stdout);
            child.wait().await
        };
        // Dropping the child on the way out kills it.
        let status = match tokio::time::timeout(self.limits.time, work).await {
            Err(_) => return Ok(Err(Problem::TooSlow)),
            Ok(Err(_)) => return Ok(Err(Problem::Failed)),
            Ok(Ok(status)) => status,
        };
        Ok(match status.code() {
            Some(0) => serde_json::from_slice(&output).map_err(|_| Problem::Failed),
            Some(child::UNREADABLE) => Err(Problem::Unreadable),
            Some(child::PASSWORD) => Err(Problem::Password),
            _ => {
                use std::os::unix::process::ExitStatusExt;
                let out_of_time = status.signal() == Some(rustix::process::Signal::XCPU.as_raw());
                Err(if out_of_time {
                    Problem::TooSlow
                } else {
                    Problem::Failed
                })
            }
        })
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn kinds_go_by_the_ending() {
        assert_eq!(Kind::of("a/差旅.DOCX"), Some(Kind::Docx));
        assert_eq!(Kind::of("report.final.pdf"), Some(Kind::Pdf));
        assert_eq!(Kind::of("photo.jpg"), None);
        assert_eq!(Kind::of("docx"), None);
    }
}
