// SPDX-License-Identifier: BSD-3-Clause

//! The `zerg-gateway` command. What it does is in the library beside it.

use std::process::ExitCode;

#[cfg(unix)]
fn main() -> ExitCode {
    zerg_gateway::main()
}

#[cfg(not(unix))]
fn main() -> ExitCode {
    eprintln!("zerg-gateway runs on Linux: run it on the server, or in a container there.");
    ExitCode::FAILURE
}
