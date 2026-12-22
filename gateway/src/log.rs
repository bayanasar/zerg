// SPDX-License-Identifier: BSD-3-Clause

//! The log: one line to standard error for each thing the person who runs
//! the gateway should know. Calls are not in it: the audit has them.
//!
//! Only this crate's own lines are written. The libraries under it can log
//! too, headers and query parameters among it, and nothing here listens to
//! them, whatever `RUST_LOG` says.

use std::fmt::Display;

pub fn info(line: impl Display) {
    write("info", line);
}

pub fn warn(line: impl Display) {
    write("warn", line);
}

pub fn error(line: impl Display) {
    write("error", line);
}

fn write(level: &str, line: impl Display) {
    eprintln!(
        "{:.0} {level}: {}",
        jiff::Timestamp::now(),
        one_line(&line.to_string())
    );
}

/// `text` without anything that could start a line of its own or move the
/// cursor of the terminal it is read on.
fn one_line(text: &str) -> String {
    text.chars()
        .map(|c| if c.is_control() { ' ' } else { c })
        .collect()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_line_stays_one_line() {
        assert_eq!(one_line("a\nerror: forged\u{1b}[2J"), "a error: forged [2J");
    }
}
