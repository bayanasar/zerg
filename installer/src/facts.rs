// SPDX-License-Identifier: BSD-3-Clause

//! What preflight finds on a machine. Every field is something read, never
//! something changed. The facts are written as JSON and read back by `plan`,
//! so the two can run on different machines (a customer's security team can
//! review the plan from the facts alone).

use std::collections::BTreeMap;

use serde::{Deserialize, Serialize};

/// The version of the facts format. `plan` refuses facts of another version.
pub const FACTS_VERSION: u32 = 1;

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct Facts {
    pub version: u32,
    pub os: Os,
    pub cpu: Cpu,
    pub memory: Memory,
    /// Mounted file systems, by mount point.
    pub disks: BTreeMap<String, Disk>,
    pub gpus: Vec<Gpu>,
    /// TCP ports something already listens on, sorted, without repeats.
    pub listening_tcp: Vec<u16>,
    pub containers: Containers,
    pub network: Network,
    pub time: TimeSync,
    /// Only on Windows: what decides where Linux runs there.
    pub windows: Option<Windows>,
    /// Checks that could not be made, with the reason. A missing tool is
    /// not an error; it is reported here and the check's field stays empty.
    pub unknown: BTreeMap<String, String>,
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct Os {
    /// `linux` or `windows`.
    pub family: String,
    /// The distribution or edition as the system names itself.
    pub name: String,
    pub version: String,
    pub kernel: String,
    /// `x86_64` or `aarch64`.
    pub arch: String,
    pub hostname: String,
    /// The WSL version this Linux runs under (1 or 2), if it does.
    pub wsl: Option<u32>,
    /// The machine is joined to a directory (an Active Directory domain, or
    /// a realm through sssd).
    pub domain: Option<String>,
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct Cpu {
    pub model: String,
    pub logical: u32,
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct Memory {
    pub total_bytes: u64,
    pub available_bytes: u64,
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct Disk {
    pub file_system: String,
    pub total_bytes: u64,
    pub available_bytes: u64,
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct Gpu {
    /// `nvidia`, `amd` or `intel`.
    pub vendor: String,
    pub name: String,
    pub memory_bytes: Option<u64>,
    pub driver: Option<String>,
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct Containers {
    /// `docker` or `podman`, when one is on PATH.
    pub runtime: Option<String>,
    /// The engine's version, when this user may ask it.
    pub server_version: Option<String>,
    /// The runtime is there but this user may not use it.
    pub denied: bool,
    /// The version of Docker's Compose plugin, when it is there.
    #[serde(default)]
    pub compose_version: Option<String>,
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct Network {
    pub nameservers: Vec<String>,
    pub search_domains: Vec<String>,
    /// Proxy settings from the environment, by variable name. Credentials in
    /// a proxy URL are removed before they are kept.
    pub proxy: BTreeMap<String, String>,
    /// Whether each `host:port` asked for could be reached over TCP.
    pub egress: BTreeMap<String, bool>,
    /// Where each name that was looked up leads; none for one that is not
    /// known.
    #[serde(default, skip_serializing_if = "BTreeMap::is_empty")]
    pub names: BTreeMap<String, Vec<String>>,
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct TimeSync {
    /// The clock is synchronised to a time source, when the system says.
    pub synchronized: Option<bool>,
    pub source: Option<String>,
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct Windows {
    /// `Core` (Home), `Professional`, `Enterprise`, `ServerStandard`, ...
    pub edition: String,
    pub build: String,
    /// The processor and firmware allow a hypervisor, or one is running.
    pub hyperv_capable: bool,
    /// A hypervisor is running now.
    pub hypervisor_present: bool,
    /// The processor's virtualization is turned on in the firmware, or a
    /// hypervisor runs: what WSL2 needs on any edition.
    pub virtualization: bool,
    /// `wsl --status` answers.
    pub wsl_available: bool,
    /// A group policy turns WSL off.
    pub wsl_blocked_by_policy: bool,
    /// Antivirus products registered with the Security Center.
    pub antivirus: Vec<String>,
}

/// Removes `user:password@` from a URL, keeping the rest.
pub fn without_credentials(url: &str) -> String {
    let (scheme, rest) = match url.split_once("://") {
        Some((s, r)) => (Some(s), r),
        None => (None, url),
    };
    let host_part_end = rest.find('/').unwrap_or(rest.len());
    let (authority, path) = rest.split_at(host_part_end);
    let authority = match authority.rsplit_once('@') {
        Some((_, host)) => host,
        None => authority,
    };
    match scheme {
        Some(s) => format!("{s}://{authority}{path}"),
        None => format!("{authority}{path}"),
    }
}

/// Removes the credentials of every URL in a message, and cuts it to 300
/// characters. Messages from other programs go through here before they
/// are kept, since they may quote a proxy setting with its password.
pub fn scrub(message: &str) -> String {
    let words: Vec<String> = message
        .split(' ')
        .map(|w| {
            if w.contains("://") || w.contains('@') {
                without_credentials(w)
            } else {
                w.to_string()
            }
        })
        .collect();
    words.join(" ").chars().take(300).collect()
}

/// Every line without the credentials a URL in it may have, and not too
/// long; empty lines go.
pub fn scrub_lines(text: &str) -> String {
    text.lines()
        .map(|l| scrub(l.trim_end()))
        .filter(|l| !l.is_empty())
        .collect::<Vec<_>>()
        .join("\n")
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn credentials_are_removed_from_a_proxy_url() {
        assert_eq!(
            without_credentials("http://u:p@proxy:3128/"),
            "http://proxy:3128/"
        );
        assert_eq!(
            without_credentials("http://u:p@w@proxy:3128"),
            "http://proxy:3128"
        );
        assert_eq!(without_credentials("proxy:3128"), "proxy:3128");
        assert_eq!(without_credentials("u@proxy:3128"), "proxy:3128");
        assert_eq!(without_credentials("http://proxy/a@b"), "http://proxy/a@b");
    }

    #[test]
    fn messages_lose_credentials() {
        assert_eq!(
            scrub("proxyconnect tcp: bad url \"http://user:s3cret@proxy:3128\": x"),
            "proxyconnect tcp: bad url \"http://proxy:3128\": x"
        );
        assert_eq!(scrub(&"a".repeat(400)).len(), 300);
    }
}
