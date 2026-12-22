// SPDX-License-Identifier: BSD-3-Clause

//! What only Linux has: /etc/os-release, /proc, sysfs, resolv.conf.

use std::collections::BTreeMap;
use std::fs;

use super::{first_line, run};
use crate::facts::*;

pub fn fill(facts: &mut Facts, unknown: &mut BTreeMap<String, String>) {
    if let Ok(release) = fs::read_to_string("/etc/os-release") {
        let fields = os_release(&release);
        if let Some(name) = fields.get("PRETTY_NAME").or(fields.get("NAME")) {
            facts.os.name = name.clone();
        }
        if let Some(v) = fields.get("VERSION_ID") {
            facts.os.version = v.clone();
        }
    }
    if let Ok(k) = fs::read_to_string("/proc/sys/kernel/osrelease") {
        facts.os.kernel = k.trim().to_string();
        facts.os.wsl = wsl_version(&k);
    }
    facts.os.domain = realm(unknown);

    let mut ports = Vec::new();
    for table in ["/proc/net/tcp", "/proc/net/tcp6"] {
        if let Ok(t) = fs::read_to_string(table) {
            ports.extend(listening(&t));
        }
    }
    facts.listening_tcp = ports;

    facts.gpus = gpus(unknown);

    if let Ok(conf) = fs::read_to_string("/etc/resolv.conf") {
        let (servers, search) = resolv_conf(&conf);
        facts.network.nameservers = servers;
        facts.network.search_domains = search;
    }

    facts.time = time_sync(unknown);
}

/// WSL2's kernels name themselves `...-microsoft-standard...`; WSL1 has
/// no Linux kernel and reports a Windows-made release ending `-Microsoft`.
fn wsl_version(release: &str) -> Option<u32> {
    let r = release.to_lowercase();
    if r.contains("microsoft-standard") {
        Some(2)
    } else if r.contains("microsoft") {
        Some(1)
    } else {
        None
    }
}

/// The `KEY=value` lines of os-release, unquoted.
fn os_release(text: &str) -> BTreeMap<String, String> {
    text.lines()
        .filter_map(|l| l.split_once('='))
        .map(|(k, v)| {
            (
                k.trim().to_string(),
                v.trim().trim_matches('"').trim_matches('\'').to_string(),
            )
        })
        .collect()
}

/// The local ports in LISTEN state (0A) in a /proc/net/tcp table.
fn listening(table: &str) -> Vec<u16> {
    table
        .lines()
        .skip(1)
        .filter_map(|line| {
            let mut cols = line.split_whitespace();
            let local = cols.nth(1)?;
            let state = cols.nth(1)?;
            if state != "0A" {
                return None;
            }
            let port = local.rsplit_once(':')?.1;
            u16::from_str_radix(port, 16).ok()
        })
        .collect()
}

fn resolv_conf(text: &str) -> (Vec<String>, Vec<String>) {
    let mut servers = Vec::new();
    let mut search = Vec::new();
    for line in text.lines() {
        let mut words = line.split_whitespace();
        match words.next() {
            Some("nameserver") => servers.extend(words.next().map(str::to_string)),
            Some("search") | Some("domain") => search.extend(words.map(str::to_string)),
            _ => {}
        }
    }
    (servers, search)
}

/// The realm the machine is joined to, if `realm list` names one.
fn realm(unknown: &mut BTreeMap<String, String>) -> Option<String> {
    let out = run("realm", &["list", "--name-only"])?;
    if !out.ok() {
        unknown.insert(
            "domain".into(),
            format!("`realm list` failed: {}", first_line(&out.stderr)),
        );
        return None;
    }
    out.stdout
        .lines()
        .map(str::trim)
        .find(|l| !l.is_empty())
        .map(str::to_string)
}

fn gpus(unknown: &mut BTreeMap<String, String>) -> Vec<Gpu> {
    let mut gpus = Vec::new();
    if let Some(out) = run(
        "nvidia-smi",
        &[
            "--query-gpu=name,memory.total,driver_version",
            "--format=csv,noheader,nounits",
        ],
    ) {
        if out.ok() {
            gpus.extend(nvidia_smi(&out.stdout));
        } else {
            unknown.insert(
                "gpu.nvidia".into(),
                format!("nvidia-smi failed: {}", first_line(&out.stderr)),
            );
        }
    }
    if let Some(out) = run(
        "rocm-smi",
        &["--showproductname", "--showmeminfo", "vram", "--json"],
    ) {
        if out.ok() {
            gpus.extend(rocm_smi(&out.stdout));
        } else {
            unknown.insert(
                "gpu.amd".into(),
                format!("rocm-smi failed: {}", first_line(&out.stderr)),
            );
        }
    }
    // Cards no vendor tool reported, by their PCI vendor in sysfs.
    let reported: Vec<String> = gpus.iter().map(|g| g.vendor.clone()).collect();
    if let Ok(entries) = fs::read_dir("/sys/class/drm") {
        let mut names: Vec<String> = entries
            .filter_map(|e| e.ok())
            .map(|e| e.file_name().to_string_lossy().into_owned())
            .collect();
        names.sort();
        for name in names
            .iter()
            .filter(|n| n.starts_with("card") && !n.contains('-'))
        {
            let Ok(vendor) = fs::read_to_string(format!("/sys/class/drm/{name}/device/vendor"))
            else {
                continue;
            };
            let vendor = match vendor.trim() {
                "0x10de" => "nvidia",
                "0x1002" => "amd",
                "0x8086" => "intel",
                _ => continue,
            };
            if !reported.iter().any(|r| r == vendor) {
                gpus.push(Gpu {
                    vendor: vendor.into(),
                    name: name.clone(),
                    memory_bytes: None,
                    driver: None,
                });
            }
        }
    }
    gpus
}

fn nvidia_smi(csv: &str) -> Vec<Gpu> {
    csv.lines()
        .filter_map(|l| {
            let cols: Vec<&str> = l.split(',').map(str::trim).collect();
            let [name, mib, driver] = cols[..] else {
                return None;
            };
            Some(Gpu {
                vendor: "nvidia".into(),
                name: name.into(),
                memory_bytes: mib.parse::<u64>().ok().map(|m| m * 1024 * 1024),
                driver: Some(driver.into()),
            })
        })
        .collect()
}

fn rocm_smi(json: &str) -> Vec<Gpu> {
    let Ok(serde_json::Value::Object(cards)) = serde_json::from_str::<serde_json::Value>(json)
    else {
        return Vec::new();
    };
    cards
        .iter()
        .filter(|(k, _)| k.starts_with("card"))
        .map(|(_, v)| {
            let field = |key: &str| v.get(key).and_then(|x| x.as_str()).map(str::to_string);
            Gpu {
                vendor: "amd".into(),
                name: field("Card Series")
                    .or(field("Card series"))
                    .unwrap_or_default(),
                memory_bytes: field("VRAM Total Memory (B)").and_then(|m| m.parse().ok()),
                driver: None,
            }
        })
        .collect()
}

fn time_sync(unknown: &mut BTreeMap<String, String>) -> TimeSync {
    if let Some(out) = run("timedatectl", &["show", "-p", "NTPSynchronized", "--value"]) {
        if out.ok() {
            let synced = out.stdout.trim() == "yes";
            let source = run(
                "timedatectl",
                &["show-timesync", "-p", "ServerName", "--value"],
            )
            .filter(|o| o.ok() && !o.stdout.trim().is_empty())
            .map(|o| o.stdout.trim().to_string());
            return TimeSync {
                synchronized: Some(synced),
                source,
            };
        }
    }
    if let Some(out) = run("chronyc", &["-n", "tracking"]) {
        if out.ok() {
            let source = out
                .stdout
                .lines()
                .find_map(|l| l.strip_prefix("Reference ID"))
                .map(|r| r.trim_start_matches([' ', ':']).trim().to_string());
            let synced = !out.stdout.contains("Not synchronised");
            return TimeSync {
                synchronized: Some(synced),
                source,
            };
        }
    }
    unknown.insert(
        "time".into(),
        "neither timedatectl nor chronyc answered".into(),
    );
    TimeSync {
        synchronized: None,
        source: None,
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn listening_ports_are_read_from_proc() {
        let t = "  sl  local_address rem_address   st tx_queue rx_queue tr tm->when retrnsmt   uid  timeout inode\n\
   0: 00000000:0016 00000000:0000 0A 00000000:00000000 00:00000000 00000000     0        0 1\n\
   1: 0100007F:1F90 0100007F:D2B4 01 00000000:00000000 00:00000000 00000000  1000        0 2\n\
   2: 00000000000000000000000000000000:01BB 00000000000000000000000000000000:0000 0A 0 0 0 0 0 3\n";
        assert_eq!(listening(t), vec![22, 443]);
    }

    #[test]
    fn wsl1_and_wsl2_are_told_apart() {
        assert_eq!(wsl_version("6.18.33.2-microsoft-standard-WSL2"), Some(2));
        assert_eq!(wsl_version("4.4.0-19041-Microsoft"), Some(1));
        assert_eq!(wsl_version("6.12.48+deb13-amd64"), None);
    }

    #[test]
    fn os_release_is_unquoted() {
        let f = os_release("NAME=\"Debian GNU/Linux\"\nVERSION_ID=\"13\"\nID=debian\n");
        assert_eq!(f["NAME"], "Debian GNU/Linux");
        assert_eq!(f["VERSION_ID"], "13");
    }

    #[test]
    fn resolv_conf_gives_servers_and_search() {
        let (s, d) = resolv_conf("# x\nnameserver 10.0.0.1\nnameserver ::1\nsearch a.lan b.lan\n");
        assert_eq!(s, vec!["10.0.0.1", "::1"]);
        assert_eq!(d, vec!["a.lan", "b.lan"]);
    }

    #[test]
    fn nvidia_smi_csv_is_read() {
        let g = nvidia_smi("NVIDIA GeForce RTX 5070 Ti, 16303, 591.44\n");
        assert_eq!(g.len(), 1);
        assert_eq!(g[0].memory_bytes, Some(16303 * 1024 * 1024));
        assert_eq!(g[0].driver.as_deref(), Some("591.44"));
    }
}
