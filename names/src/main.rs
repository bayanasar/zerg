// SPDX-License-Identifier: BSD-3-Clause

//! Answers for the names of a home on its own network.
//!
//! ```text
//! zerg-names          answers for the names until it is stopped
//! zerg-names check    asks the network for one of them, as any device would
//! ```
//!
//! `NAMES` has the names, with a space between each two, as
//! `home.local pub-home.local`, and `PORT` where they are served.
//!
//! A name that ends in `.local` is kept by no server: a phone or a computer
//! asks everyone on its network for it, and whoever has it answers (mDNS,
//! RFC 6762). So a home needs no name server, and no one has to tell their
//! router anything. The addresses it answers with are those the machine has
//! on the network that was asked from, and are followed when they change.

use std::collections::HashMap;
use std::process::ExitCode;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::Arc;
use std::time::{Duration, Instant};

use mdns_sd::{
    DaemonEvent, HostnameResolutionEvent, IfKind, IfPredicate, ServiceDaemon, ServiceInfo,
};

/// What it is announced as. Nothing looks for this by itself; a name is
/// only answered for as part of a service.
const SERVICE: &str = "_https._tcp.local.";
/// How long the network has to answer a check.
const ANSWER: Duration = Duration::from_secs(4);
const LOOK: Duration = Duration::from_millis(500);
/// How the interfaces of containers begin, which no device is behind.
const CONTAINERS: [&str; 4] = ["docker", "br-", "veth", "virbr"];

fn main() -> ExitCode {
    let args: Vec<String> = std::env::args().skip(1).collect();
    let done = match args.iter().map(String::as_str).collect::<Vec<_>>()[..] {
        [] => names().and_then(|n| answer(&n, port()?)),
        ["check"] => names().and_then(|n| check(&n[0])),
        _ => Err("usage: zerg-names [check]".into()),
    };
    match done {
        Ok(()) => ExitCode::SUCCESS,
        Err(e) => {
            eprintln!("zerg-names: {e}");
            ExitCode::FAILURE
        }
    }
}

fn names() -> Result<Vec<String>, String> {
    parse(&std::env::var("NAMES").unwrap_or_default())
}

fn port() -> Result<u16, String> {
    let given = std::env::var("PORT").unwrap_or_else(|_| "443".into());
    given.parse().map_err(|_| format!("PORT is {given:?}"))
}

/// The names in `text`, each of the one kind that everyone looks up.
fn parse(text: &str) -> Result<Vec<String>, String> {
    let names: Vec<String> = text
        .split_whitespace()
        .map(str::to_ascii_lowercase)
        .collect();
    let plain = |label: &str| {
        (1..=63).contains(&label.len())
            && !label.starts_with('-')
            && !label.ends_with('-')
            && label.chars().all(|c| c.is_ascii_alphanumeric() || c == '-')
    };
    match names
        .iter()
        .find(|n| !n.strip_suffix(".local").is_some_and(plain))
    {
        Some(wrong) => Err(format!("NAMES: {wrong} is not one word and .local")),
        None if names.is_empty() => Err("NAMES names nothing".into()),
        None => Ok(names),
    }
}

/// The part of the network that others are on.
fn network() -> Result<ServiceDaemon, String> {
    let said = |e: mdns_sd::Error| format!("the network could not be listened on: {e}");
    let daemon = ServiceDaemon::new().map_err(said)?;
    // The entry is not reached over IPv6.
    let not_the_homes =
        IfPredicate::new(|i| i.is_loopback() || CONTAINERS.iter().any(|c| i.name.starts_with(c)));
    daemon
        .disable_interface(vec![IfKind::IPv6, IfKind::Predicate(not_the_homes)])
        .map_err(said)?;
    Ok(daemon)
}

fn answer(names: &[String], port: u16) -> Result<(), String> {
    let daemon = network()?;
    let events = daemon.monitor().map_err(|e| e.to_string())?;
    for name in names {
        let word = name.strip_suffix(".local").unwrap_or(name);
        let none: Option<HashMap<String, String>> = None;
        let info = ServiceInfo::new(SERVICE, word, &format!("{name}."), "", port, none)
            .map_err(|e| format!("{name}: {e}"))?
            .enable_addr_auto();
        daemon.register(info).map_err(|e| format!("{name}: {e}"))?;
    }
    println!("answering for {}", names.join(", "));

    let stop = Arc::new(AtomicBool::new(false));
    for signal in [signal_hook::consts::SIGTERM, signal_hook::consts::SIGINT] {
        signal_hook::flag::register(signal, stop.clone()).map_err(|e| e.to_string())?;
    }
    while !stop.load(Ordering::Relaxed) {
        match events.recv_timeout(LOOK) {
            // It would go on under another name, which nobody asks for.
            Ok(DaemonEvent::NameChange(change)) => {
                return Err(format!(
                    "another device on this network has the name {}: give this home another, as `portal_domain` in answers.yaml",
                    change.original.trim_end_matches('.')
                ));
            }
            Ok(DaemonEvent::Error(e)) => eprintln!("zerg-names: {e}"),
            _ => {}
        }
    }
    // Tells the others that the names are gone.
    if let Ok(done) = daemon.shutdown() {
        let _ = done.recv_timeout(ANSWER);
    }
    Ok(())
}

/// Whether someone on the network answers for `name`.
fn check(name: &str) -> Result<(), String> {
    let daemon = network()?;
    let answers = daemon
        .resolve_hostname(&format!("{name}."), Some(ANSWER.as_millis() as u64))
        .map_err(|e| e.to_string())?;
    let start = Instant::now();
    while start.elapsed() < ANSWER {
        match answers.recv_timeout(ANSWER) {
            Ok(HostnameResolutionEvent::AddressesFound(_, found)) => {
                let found: Vec<String> = found.iter().map(ToString::to_string).collect();
                println!("{name} leads to {}", found.join(", "));
                return Ok(());
            }
            Ok(HostnameResolutionEvent::SearchTimeout(_)) | Err(_) => break,
            Ok(_) => {}
        }
    }
    Err(format!("nobody on this network answers for {name}"))
}

#[cfg(test)]
mod tests {
    use super::parse;

    #[test]
    fn only_names_that_everyone_looks_up_are_taken() {
        assert_eq!(
            parse(" home.local  Pub-Home.local ").unwrap(),
            ["home.local", "pub-home.local"]
        );
        for wrong in [
            "",
            "home",
            "pub.home.local",
            "home.example",
            "-a.local",
            ".local",
        ] {
            assert!(parse(wrong).is_err(), "{wrong}");
        }
    }
}
