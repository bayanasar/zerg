// SPDX-License-Identifier: BSD-3-Clause

//! Running other programs: each with a time limit, and with what it prints
//! kept in memory. Nothing it prints is shown or written anywhere here: some
//! of it is secret, and what to show is the caller's to say.

use std::io::{Read, Write};
use std::process::{Child, Command, ExitStatus, Stdio};
use std::sync::mpsc;
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

/// How long what a program started may hold its output open after it ended.
const PIPE_GRACE: Duration = Duration::from_secs(2);
/// How long a program told to stop has before it is killed.
#[cfg(unix)]
const STOP_GRACE: Duration = Duration::from_secs(10);

/// What a program printed, and how it ended.
#[derive(Clone, PartialEq, Eq)]
pub struct Output {
    /// None when a signal ended it.
    pub code: Option<i32>,
    pub stdout: String,
    pub stderr: String,
}

impl Output {
    pub fn ok(&self) -> bool {
        self.code == Some(0)
    }
}

/// Says how it ended, never what it printed: that may be secret.
impl std::fmt::Debug for Output {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("Output")
            .field("code", &self.code)
            .finish_non_exhaustive()
    }
}

#[derive(Debug, PartialEq, Eq)]
pub enum Failure {
    /// There is no such program here.
    Missing,
    /// It had not ended in this time, and was stopped.
    TimedOut(Duration),
    Other(String),
}

/// What happens to a program when a person stops the installer.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Group {
    /// It is on its own, and what it leaves running is stopped when it
    /// ends: for commands that only report.
    Own,
    /// It is stopped with the installer: for commands that change things,
    /// which must not go on by themselves.
    Shared,
}

/// Runs `command`, gives it `input`, and waits for it no longer than `limit`.
pub fn run(
    mut command: Command,
    input: &[u8],
    limit: Duration,
    group: Group,
) -> Result<Output, Failure> {
    command
        .stdin(if input.is_empty() {
            Stdio::null()
        } else {
            Stdio::piped()
        })
        .stdout(Stdio::piped())
        .stderr(Stdio::piped());
    #[cfg(unix)]
    if group == Group::Own {
        std::os::unix::process::CommandExt::process_group(&mut command, 0);
    }
    let mut child = command.spawn().map_err(|e| match e.kind() {
        std::io::ErrorKind::NotFound => Failure::Missing,
        _ => Failure::Other(e.to_string()),
    })?;
    if let Some(mut stdin) = child.stdin.take() {
        let input = input.to_vec();
        std::thread::spawn(move || {
            // A program that ends without reading it all says so by how it
            // ends; the pipe that breaks says nothing more.
            let _ = stdin.write_all(&input);
        });
    }
    let (tx, rx) = mpsc::channel();
    let stdout = collect(child.stdout.take(), tx.clone());
    let stderr = collect(child.stderr.take(), tx);

    let deadline = Instant::now() + limit;
    let status = loop {
        match child.try_wait() {
            Ok(Some(status)) => break Some(status),
            Ok(None) if Instant::now() < deadline => std::thread::sleep(Duration::from_millis(20)),
            _ => break None,
        }
    };
    stop(&mut child, group, status.is_some());
    let status = status.ok_or(Failure::TimedOut(limit))?;
    // Both readers, or what they have by the end of the grace.
    let until = Instant::now() + PIPE_GRACE;
    for _ in 0..2 {
        let left = until.saturating_duration_since(Instant::now());
        if rx.recv_timeout(left).is_err() {
            break;
        }
    }
    let text = |b: &Mutex<Vec<u8>>| decode(&b.lock().expect("no reader panics"));
    Ok(Output {
        code: code(status),
        stdout: text(&stdout),
        stderr: text(&stderr),
    })
}

/// Reads a pipe to its end on a thread of its own, and says when it did.
fn collect(
    pipe: Option<impl Read + Send + 'static>,
    done: mpsc::Sender<()>,
) -> Arc<Mutex<Vec<u8>>> {
    let kept = Arc::new(Mutex::new(Vec::new()));
    let into = Arc::clone(&kept);
    std::thread::spawn(move || {
        if let Some(mut pipe) = pipe {
            let mut buf = [0u8; 8192];
            while let Ok(n) = pipe.read(&mut buf) {
                if n == 0 {
                    break;
                }
                into.lock().expect("no reader panics").extend(&buf[..n]);
            }
        }
        let _ = done.send(());
    });
    kept
}

fn code(status: ExitStatus) -> Option<i32> {
    status.code()
}

/// Stops the program if it still runs, and with a group of its own whatever
/// it left behind: a helper that holds its output open would keep the
/// readers waiting.
#[cfg(unix)]
fn stop(child: &mut Child, group: Group, ended: bool) {
    let signal = |name: &str, whom: &str| {
        let _ = Command::new("kill")
            .args([name, "--", whom])
            .stdin(Stdio::null())
            .stdout(Stdio::null())
            .stderr(Stdio::null())
            .status();
    };
    let id = child.id().to_string();
    match group {
        // The group's id is the child's: it was made its own group's leader.
        Group::Own => signal("-KILL", &format!("-{id}")),
        Group::Shared if ended => return,
        // Asked first: it may have something of its own to stop.
        Group::Shared => {
            signal("-TERM", &id);
            let until = Instant::now() + STOP_GRACE;
            while Instant::now() < until && matches!(child.try_wait(), Ok(None)) {
                std::thread::sleep(Duration::from_millis(50));
            }
        }
    }
    let _ = child.kill();
    let _ = child.wait();
}

#[cfg(not(unix))]
fn stop(child: &mut Child, _: Group, _: bool) {
    let _ = child.kill();
    let _ = child.wait();
}

/// Decodes a program's output: UTF-16LE when it starts with a byte-order
/// mark or looks like it (`wsl.exe` writes that), UTF-8 otherwise.
fn decode(bytes: &[u8]) -> String {
    let utf16 = bytes.starts_with(&[0xff, 0xfe])
        || (bytes.len() >= 4 && bytes.len().is_multiple_of(2) && bytes[1] == 0 && bytes[3] == 0);
    if utf16 {
        let start = if bytes.starts_with(&[0xff, 0xfe]) {
            2
        } else {
            0
        };
        let units: Vec<u16> = bytes[start..]
            .chunks_exact(2)
            .map(|c| u16::from_le_bytes([c[0], c[1]]))
            .collect();
        String::from_utf16_lossy(&units)
    } else {
        String::from_utf8_lossy(bytes).into_owned()
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn utf16_output_is_decoded() {
        let s: Vec<u8> = "WSL 2"
            .encode_utf16()
            .flat_map(|u| u.to_le_bytes())
            .collect();
        assert_eq!(decode(&s), "WSL 2");
        let mut bom = vec![0xff, 0xfe];
        bom.extend_from_slice(&s);
        assert_eq!(decode(&bom), "WSL 2");
        assert_eq!(decode("plain".as_bytes()), "plain");
    }

    #[test]
    fn a_missing_program_is_said_to_be_missing() {
        let run = run(
            Command::new("zerg-no-such-program-here"),
            b"",
            Duration::from_secs(5),
            Group::Own,
        );
        assert_eq!(run.unwrap_err(), Failure::Missing);
    }

    #[cfg(unix)]
    fn sh(script: &str, input: &[u8], limit: u64, group: Group) -> Result<Output, Failure> {
        let mut c = Command::new("sh");
        c.args(["-c", script]);
        run(c, input, Duration::from_secs(limit), group)
    }

    #[cfg(unix)]
    #[test]
    fn input_output_and_the_exit_code_come_through() {
        let out = sh("cat; echo no >&2; exit 3", b"hello", 20, Group::Shared).unwrap();
        assert_eq!(out.code, Some(3));
        assert!(!out.ok());
        assert_eq!(out.stdout, "hello");
        assert_eq!(out.stderr, "no\n");
        // What it printed is not in what a panic or a log would show of it.
        assert!(!format!("{out:?}").contains("hello"));
        // More than a pipe holds, both ways at once.
        let much = "x".repeat(300_000);
        let out = sh("cat; cat /dev/null", much.as_bytes(), 20, Group::Own).unwrap();
        assert_eq!(out.stdout.len(), much.len());
    }

    #[cfg(unix)]
    #[test]
    fn a_helper_left_holding_the_output_is_not_waited_for() {
        for group in [Group::Own, Group::Shared] {
            let start = Instant::now();
            let out = sh("sleep 30 & echo $!", b"", 20, group).unwrap();
            assert!(out.ok());
            assert!(start.elapsed() < Duration::from_secs(10), "{group:?}");
            let helper = out.stdout.trim().to_string();
            if group == Group::Shared {
                // It was not ours to stop; this test's it is.
                assert!(Command::new("kill")
                    .arg(&helper)
                    .status()
                    .unwrap()
                    .success());
            }
            if cfg!(target_os = "linux") {
                while runs(&helper) {
                    assert!(start.elapsed() < Duration::from_secs(20), "{group:?}");
                    std::thread::sleep(Duration::from_millis(20));
                }
            }
        }
    }

    /// Whether a process still runs. One that was stopped may stay in the
    /// list until its parent asks after it.
    #[cfg(unix)]
    fn runs(pid: &str) -> bool {
        std::fs::read_to_string(format!("/proc/{pid}/stat")).is_ok_and(|s| {
            !s.rsplit(')')
                .next()
                .unwrap_or("")
                .trim_start()
                .starts_with('Z')
        })
    }

    #[cfg(unix)]
    #[test]
    fn a_program_that_hangs_is_stopped() {
        for group in [Group::Own, Group::Shared] {
            let start = Instant::now();
            let err = sh("sleep 60", b"", 1, group).unwrap_err();
            assert_eq!(err, Failure::TimedOut(Duration::from_secs(1)));
            assert!(start.elapsed() < Duration::from_secs(20), "{group:?}");
        }
    }
}
