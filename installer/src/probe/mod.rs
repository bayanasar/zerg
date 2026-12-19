// SPDX-License-Identifier: BSD-3-Clause

//! Preflight: reads the machine and changes nothing. It opens files to read
//! them, runs commands that only report (`nvidia-smi`, `docker version`,
//! `timedatectl show`, `reg query`, ...), and opens TCP connections, closed
//! at once, only to the `host:port` pairs it is given. It writes no file and
//! starts no service.

use std::collections::BTreeMap;
use std::io::Read;
use std::net::{TcpStream, ToSocketAddrs};
use std::process::{Command, Stdio};
use std::sync::mpsc;
use std::time::{Duration, Instant};

use sysinfo::{Disks, System};

use crate::facts::*;

#[cfg(target_os = "linux")]
mod linux;
#[cfg(windows)]
mod windows;

/// How long a reporting command may take before it is given up on.
const COMMAND_TIMEOUT: Duration = Duration::from_secs(10);
/// How long a TCP connection may take to open.
const CONNECT_TIMEOUT: Duration = Duration::from_secs(3);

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
    // Podman has no daemon; its client's own version is enough, and running
    // `podman version` could make its storage on first use.
    let docker_client = run("docker", &["--version"]).filter(|o| o.ok);
    if docker_client.is_none() {
        if run("podman", &["--version"]).is_some_and(|o| o.ok) {
            return Containers {
                runtime: Some("podman".into()),
                server_version: None,
                denied: false,
            };
        }
        return Containers {
            runtime: None,
            server_version: None,
            denied: false,
        };
    }
    // Asking Docker's daemon can start it, when systemd listens on its
    // socket for it. Ask only when the daemon already runs.
    if !docker_running() {
        unknown.insert(
            "containers".into(),
            "docker is installed and its daemon is not running".into(),
        );
        return Containers {
            runtime: Some("docker".into()),
            server_version: None,
            denied: false,
        };
    }
    let Some(out) = run("docker", &["version", "--format", "{{.Server.Version}}"]) else {
        unknown.insert(
            "containers".into(),
            "`docker version` did not answer".into(),
        );
        return Containers {
            runtime: Some("docker".into()),
            server_version: None,
            denied: false,
        };
    };
    let server_version =
        (out.ok && !out.stdout.trim().is_empty()).then(|| out.stdout.trim().to_string());
    let denied = !out.ok && out.stderr.to_lowercase().contains("permission denied");
    if !out.ok && !denied {
        unknown.insert(
            "containers".into(),
            format!("`docker version` failed: {}", first_line(&out.stderr)),
        );
    }
    Containers {
        runtime: Some("docker".into()),
        server_version,
        denied,
    }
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

/// What a reporting command printed.
pub(crate) struct Output {
    pub ok: bool,
    pub stdout: String,
    pub stderr: String,
}

/// Runs a command that only reports, with no input and a time limit.
/// `None` when it is not there or did not finish in time. On Unix it runs
/// in a process group of its own, and a command that hangs is stopped with
/// all it started, so preflight leaves nothing of its own running.
pub(crate) fn run(program: &str, args: &[&str]) -> Option<Output> {
    let mut command = Command::new(program);
    command
        .args(args)
        .stdin(Stdio::null())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped());
    #[cfg(unix)]
    std::os::unix::process::CommandExt::process_group(&mut command, 0);
    let mut child = command.spawn().ok()?;
    let (tx, rx) = mpsc::channel();
    for (n, mut pipe) in [
        (0, Box::new(child.stdout.take()?) as Box<dyn Read + Send>),
        (1, Box::new(child.stderr.take()?) as Box<dyn Read + Send>),
    ] {
        let tx = tx.clone();
        std::thread::spawn(move || {
            let mut b = Vec::new();
            let _ = pipe.read_to_end(&mut b);
            let _ = tx.send((n, b));
        });
    }
    let deadline = Instant::now() + COMMAND_TIMEOUT;
    let status = loop {
        match child.try_wait() {
            Ok(Some(status)) => break Some(status),
            Ok(None) if Instant::now() < deadline => std::thread::sleep(Duration::from_millis(20)),
            _ => break None,
        }
    };
    // Whatever the command left behind is stopped with it: a helper that
    // still holds its output open would keep the readers waiting.
    stop_group(&mut child);
    let status = status?;
    let mut out = [Vec::new(), Vec::new()];
    for _ in 0..2 {
        let (n, b) = rx.recv_timeout(Duration::from_secs(2)).ok()?;
        out[n] = b;
    }
    Some(Output {
        ok: status.success(),
        stdout: decode(&out[0]),
        stderr: decode(&out[1]),
    })
}

#[cfg(unix)]
fn stop_group(child: &mut std::process::Child) {
    // The group's id is the child's: it was made its own group's leader.
    let _ = Command::new("kill")
        .args(["-KILL", "--", &format!("-{}", child.id())])
        .stdin(Stdio::null())
        .stdout(Stdio::null())
        .stderr(Stdio::null())
        .status();
    let _ = child.kill();
    let _ = child.wait();
}

#[cfg(not(unix))]
fn stop_group(child: &mut std::process::Child) {
    let _ = child.kill();
    let _ = child.wait();
}

/// Decodes a command's output: UTF-16LE when it starts with a byte-order
/// mark or looks like it (`wsl.exe` writes that), UTF-8 otherwise.
pub(crate) fn decode(bytes: &[u8]) -> String {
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

    #[cfg(unix)]
    #[test]
    fn a_helper_left_holding_the_output_is_stopped() {
        let start = Instant::now();
        let out = run("sh", &["-c", "sleep 60 & echo started"]).unwrap();
        assert!(out.ok);
        assert!(start.elapsed() < Duration::from_secs(5));
    }

    #[cfg(unix)]
    #[test]
    fn a_command_that_hangs_is_given_up_on() {
        let start = Instant::now();
        assert!(run("sh", &["-c", "sleep 60"]).is_none());
        assert!(start.elapsed() < COMMAND_TIMEOUT + Duration::from_secs(5));
    }

    #[test]
    fn a_missing_program_is_none() {
        assert!(run("zerg-no-such-program-here", &[]).is_none());
    }
}
