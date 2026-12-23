// SPDX-License-Identifier: BSD-3-Clause

//! Preflight: reads the machine and changes nothing. It opens files to read
//! them, runs commands that only report (`nvidia-smi`, `docker version`,
//! `timedatectl show`, `reg query`, ...), and opens TCP connections, closed
//! at once, only to the `host:port` pairs it is given. It writes no file and
//! starts no service.

use std::collections::BTreeMap;
use std::net::{IpAddr, SocketAddr, TcpStream, ToSocketAddrs, UdpSocket};
use std::process::Command;
use std::time::Duration;

use sysinfo::{Disks, System};

use crate::facts::*;
use crate::process::{self, Group, Output};

#[cfg(target_os = "linux")]
mod linux;
#[cfg(windows)]
mod windows;

/// How long a reporting command may take before it is given up on.
const COMMAND_TIMEOUT: Duration = Duration::from_secs(10);
/// How long a TCP connection may take to open.
const CONNECT_TIMEOUT: Duration = Duration::from_secs(3);

/// The addresses a name leads to, as this machine looks it up.
pub fn look_up(name: &str) -> Vec<String> {
    use std::net::ToSocketAddrs;
    let found = (name, 0).to_socket_addrs().into_iter().flatten();
    let mut found: Vec<String> = found.map(|a| a.ip().to_string()).collect();
    found.sort();
    found.dedup();
    found
}

/// Reads the machine. `egress` lists the `host:port` pairs to try.
pub fn preflight(egress: &[String]) -> Facts {
    let mut unknown = BTreeMap::new();
    let (cpu, memory) = match System::new() {
        Ok(mut system) => {
            system.refresh_memory();
            system.refresh_cpu_all();
            let cpu = Cpu {
                model: system
                    .cpus()
                    .first()
                    .map(|c| c.brand().trim().to_string())
                    .unwrap_or_default(),
                logical: system.cpus().len() as u32,
            };
            let memory = Memory {
                total_bytes: system.total_memory(),
                available_bytes: system.available_memory(),
            };
            (cpu, memory)
        }
        Err(e) => {
            unknown.insert(
                "system".into(),
                format!("CPU and memory could not be read: {e}"),
            );
            (
                Cpu {
                    model: String::new(),
                    logical: 0,
                },
                Memory {
                    total_bytes: 0,
                    available_bytes: 0,
                },
            )
        }
    };
    let mut disks = BTreeMap::new();
    match Disks::new_with_refreshed_list() {
        Ok(list) => {
            for d in list
                .iter()
                .filter(|d| kept(d.mount_point(), d.file_system()))
            {
                disks.insert(
                    d.mount_point().to_string_lossy().into_owned(),
                    Disk {
                        file_system: d.file_system().to_string_lossy().into_owned(),
                        total_bytes: d.total_space(),
                        available_bytes: d.available_space(),
                    },
                );
            }
        }
        Err(e) => {
            unknown.insert(
                "disks".into(),
                format!("file systems could not be read: {e}"),
            );
        }
    }

    let mut proxy = BTreeMap::new();
    for name in [
        "HTTP_PROXY",
        "HTTPS_PROXY",
        "NO_PROXY",
        "http_proxy",
        "https_proxy",
        "no_proxy",
    ] {
        if let Ok(v) = std::env::var(name) {
            if !v.is_empty() {
                proxy.insert(name.to_string(), without_credentials(&v));
            }
        }
    }
    let egress = egress.iter().map(|t| (t.clone(), reachable(t))).collect();

    let mut facts = Facts {
        version: FACTS_VERSION,
        os: Os {
            family: std::env::consts::OS.to_string(),
            name: System::name().unwrap_or_default(),
            version: System::os_version().unwrap_or_default(),
            kernel: System::kernel_version().unwrap_or_default(),
            arch: std::env::consts::ARCH.to_string(),
            hostname: System::host_name().unwrap_or_default(),
            wsl: None,
            domain: None,
        },
        cpu,
        memory,
        disks,
        gpus: Vec::new(),
        listening_tcp: Vec::new(),
        containers: containers(&mut unknown),
        network: Network {
            nameservers: Vec::new(),
            search_domains: Vec::new(),
            proxy,
            egress,
            names: BTreeMap::new(),
        },
        time: TimeSync {
            synchronized: None,
            source: None,
        },
        windows: None,
        unknown: BTreeMap::new(),
    };

    #[cfg(target_os = "linux")]
    linux::fill(&mut facts, &mut unknown);
    #[cfg(windows)]
    windows::fill(&mut facts, &mut unknown);

    facts
        .gpus
        .sort_by(|a, b| (&a.vendor, &a.name).cmp(&(&b.vendor, &b.name)));
    facts.listening_tcp.sort_unstable();
    facts.listening_tcp.dedup();
    facts.unknown = unknown;
    facts
}

fn containers(unknown: &mut BTreeMap<String, String>) -> Containers {
    let mut found = Containers {
        runtime: None,
        server_version: None,
        denied: false,
        compose_version: None,
    };
    // Podman has no daemon; its client's own version is enough, and running
    // `podman version` could make its storage on first use.
    if !run("docker", &["--version"]).is_some_and(|o| o.ok()) {
        if run("podman", &["--version"]).is_some_and(|o| o.ok()) {
            found.runtime = Some("podman".into());
        }
        return found;
    }
    found.runtime = Some("docker".into());
    // The plugin answers by itself, without the daemon.
    found.compose_version = run("docker", &["compose", "version", "--short"])
        .filter(|o| o.ok())
        .map(|o| o.stdout.trim().to_string())
        .filter(|v| !v.is_empty());
    // Asking Docker's daemon can start it, when systemd listens on its
    // socket for it. Ask only when the daemon already runs.
    if !docker_running() {
        unknown.insert(
            "containers".into(),
            "docker is installed and its daemon is not running".into(),
        );
        return found;
    }
    let Some(out) = run("docker", &["version", "--format", "{{.Server.Version}}"]) else {
        unknown.insert(
            "containers".into(),
            "`docker version` did not answer".into(),
        );
        return found;
    };
    found.server_version =
        (out.ok() && !out.stdout.trim().is_empty()).then(|| out.stdout.trim().to_string());
    found.denied = !out.ok() && out.stderr.to_lowercase().contains("permission denied");
    if !out.ok() && !found.denied {
        unknown.insert(
            "containers".into(),
            format!("`docker version` failed: {}", first_line(&out.stderr)),
        );
    }
    found
}

/// Whether Docker's daemon runs now, found without asking it: from systemd
/// where there is one, which answers without starting anything; otherwise
/// from a `dockerd` among the processes.
#[cfg(target_os = "linux")]
fn docker_running() -> bool {
    if let Some(out) = run("systemctl", &["is-active", "docker.service"]) {
        let state = out.stdout.trim();
        if !state.is_empty() && state != "unknown" {
            return state == "active";
        }
    }
    std::fs::read_dir("/proc")
        .map(|entries| {
            entries.filter_map(|e| e.ok()).any(|e| {
                std::fs::read_to_string(e.path().join("comm")).is_ok_and(|c| c.trim() == "dockerd")
            })
        })
        .unwrap_or(false)
}

/// On Windows, Docker Desktop's engine runs in its own virtual machine and
/// is not started by a client's question.
#[cfg(not(target_os = "linux"))]
fn docker_running() -> bool {
    true
}

/// Whether a mount is storage the install could use: not a container's
/// layer, a snap, a WSL helper mount or a kernel file system, whose list
/// changes as they come and go. tmpfs is kept: a data directory on one must
/// be seen as such.
fn kept(mount: &std::path::Path, fs: &std::ffi::OsStr) -> bool {
    let fs = fs.to_string_lossy();
    let mount = mount.to_string_lossy();
    !matches!(fs.as_ref(), "overlay" | "squashfs")
        && ![
            "/var/lib/docker/",
            "/var/lib/containers/",
            "/snap/",
            "/mnt/wslg/",
            "/usr/lib/wsl/",
            "/run/",
            "/dev",
            "/sys/",
            "/proc/",
        ]
        .iter()
        .any(|p| mount.starts_with(p))
        && mount != "/run"
}

/// Whether a TCP connection to `target` (`host:port`) opens.
pub fn reachable(target: &str) -> bool {
    let Ok(addrs) = target.to_socket_addrs() else {
        return false;
    };
    addrs
        .into_iter()
        .any(|a| TcpStream::connect_timeout(&a, CONNECT_TIMEOUT).is_ok())
}

/// Whether this machine has that address now.
pub fn is_here(address: IpAddr) -> bool {
    // Only what is not here is refused so: whatever else goes wrong is no sign.
    !matches!(UdpSocket::bind((address, 0)),
        Err(e) if e.kind() == std::io::ErrorKind::AddrNotAvailable)
}

/// The address this machine has towards `host`: that of the interface its
/// packets would leave by. None is sent.
pub fn address_towards(host: &str) -> Option<IpAddr> {
    // Any port: a UDP socket that is connected has only looked up the way.
    let to = (host, 9).to_socket_addrs().ok()?.next()?;
    let any = match to {
        SocketAddr::V4(_) => "0.0.0.0:0",
        SocketAddr::V6(_) => "[::]:0",
    };
    let socket = UdpSocket::bind(any).ok()?;
    socket.connect(to).ok()?;
    Some(socket.local_addr().ok()?.ip())
}

/// Runs a command that only reports, with no input and a time limit, and
/// stops whatever it leaves running, so preflight leaves nothing of its own
/// behind. `None` when it is not there or did not finish in time.
pub(crate) fn run(program: &str, args: &[&str]) -> Option<Output> {
    let mut command = Command::new(program);
    command.args(args);
    process::run(command, b"", COMMAND_TIMEOUT, Group::Own).ok()
}

/// The first line of a command's message, with any credentials in a URL
/// removed and its length bounded: it is kept in the facts.
pub(crate) fn first_line(s: &str) -> String {
    scrub(
        s.lines()
            .find(|l| !l.trim().is_empty())
            .unwrap_or("")
            .trim(),
    )
}

#[cfg(test)]
mod tests {
    use super::*;

    #[cfg(unix)]
    #[test]
    fn a_command_that_hangs_is_given_up_on() {
        let start = std::time::Instant::now();
        assert!(run("sh", &["-c", "sleep 60"]).is_none());
        assert!(start.elapsed() < COMMAND_TIMEOUT + Duration::from_secs(5));
    }

    #[test]
    fn a_missing_program_is_none() {
        assert!(run("zerg-no-such-program-here", &[]).is_none());
    }
}
