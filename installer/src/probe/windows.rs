// SPDX-License-Identifier: BSD-3-Clause

//! What only Windows has. One PowerShell script reads it all and answers in
//! JSON; it only reads (Get-* cmdlets, the registry, CIM queries).

use std::collections::BTreeMap;

use serde::Deserialize;

use super::{first_line, run};
use crate::facts::scrub;
use crate::facts::*;

const SCRIPT: &str = r#"
$ErrorActionPreference = 'SilentlyContinue'
$cv = Get-ItemProperty 'HKLM:\SOFTWARE\Microsoft\Windows NT\CurrentVersion'
$cs = Get-CimInstance Win32_ComputerSystem
$cpu = Get-CimInstance Win32_Processor | Select-Object -First 1
$wslPolicy = Get-ItemProperty 'HKLM:\SOFTWARE\Policies\WSL'
$av = @(Get-CimInstance -Namespace root/SecurityCenter2 -ClassName AntivirusProduct | ForEach-Object { $_.displayName })
$dns = @(Get-DnsClientServerAddress -AddressFamily IPv4,IPv6 | ForEach-Object { $_.ServerAddresses } | Sort-Object -Unique)
$portsError = $null
try { $ports = @(Get-NetTCPConnection -State Listen -ErrorAction Stop | ForEach-Object { [int]$_.LocalPort } | Sort-Object -Unique) } catch { $ports = @(); $portsError = $_.Exception.Message }
$gpus = @(Get-CimInstance Win32_VideoController | ForEach-Object { [pscustomobject]@{ name = [string]$_.Name; pnp = [string]$_.PNPDeviceID; driver = [string]$_.DriverVersion } })
$w32 = (w32tm /query /status) -join "`n"
[pscustomobject]@{
  edition = [string]$cv.EditionID
  product = [string]$cv.ProductName
  display_version = [string]$cv.DisplayVersion
  build = "$($cv.CurrentBuild).$($cv.UBR)"
  part_of_domain = [bool]$cs.PartOfDomain
  domain = [string]$cs.Domain
  hypervisor_present = [bool]$cs.HypervisorPresent
  vm_monitor = [bool]$cpu.VMMonitorModeExtensions
  virt_firmware = [bool]$cpu.VirtualizationFirmwareEnabled
  slat = [bool]$cpu.SecondLevelAddressTranslationExtensions
  wsl_allowed = $wslPolicy.AllowWSL
  antivirus = $av
  dns = $dns
  ports = $ports
  ports_error = $portsError
  gpus = $gpus
  w32tm = $w32
} | ConvertTo-Json -Compress -Depth 3
"#;

#[derive(Deserialize, Default)]
#[serde(default)]
struct Answer {
    edition: String,
    product: String,
    display_version: String,
    build: String,
    part_of_domain: bool,
    domain: String,
    hypervisor_present: bool,
    vm_monitor: bool,
    virt_firmware: bool,
    slat: bool,
    wsl_allowed: Option<i64>,
    antivirus: Vec<String>,
    dns: Vec<String>,
    ports: Vec<u16>,
    ports_error: Option<String>,
    gpus: Vec<VideoController>,
    w32tm: String,
}

#[derive(Deserialize, Default)]
#[serde(default)]
struct VideoController {
    name: String,
    pnp: String,
    driver: String,
}

pub fn fill(facts: &mut Facts, unknown: &mut BTreeMap<String, String>) {
    let out = run(
        "powershell.exe",
        &[
            "-NoProfile",
            "-NonInteractive",
            "-ExecutionPolicy",
            "Bypass",
            "-Command",
            SCRIPT,
        ],
    );
    let answer = match out {
        Some(o) if o.ok() => match serde_json::from_str::<Answer>(o.stdout.trim()) {
            Ok(a) => a,
            Err(e) => {
                unknown.insert(
                    "windows".into(),
                    format!("PowerShell's answer did not parse: {e}"),
                );
                return;
            }
        },
        Some(o) => {
            unknown.insert(
                "windows".into(),
                format!("PowerShell failed: {}", first_line(&o.stderr)),
            );
            return;
        }
        None => {
            unknown.insert("windows".into(), "PowerShell did not answer".into());
            return;
        }
    };

    if !answer.product.is_empty() {
        facts.os.name = answer.product.clone();
    }
    if !answer.display_version.is_empty() {
        facts.os.version = answer.display_version.clone();
    }
    facts.os.domain = answer.part_of_domain.then(|| answer.domain.clone());
    facts.listening_tcp = answer.ports.clone();
    if let Some(e) = &answer.ports_error {
        unknown.insert(
            "ports".into(),
            format!("listening ports could not be read: {}", scrub(e)),
        );
    }
    facts.gpus = answer
        .gpus
        .iter()
        .filter_map(|g| {
            let pnp = g.pnp.to_uppercase();
            let vendor = if pnp.contains("VEN_10DE") {
                "nvidia"
            } else if pnp.contains("VEN_1002") {
                "amd"
            } else if pnp.contains("VEN_8086") {
                "intel"
            } else {
                return None;
            };
            Some(Gpu {
                vendor: vendor.into(),
                name: g.name.clone(),
                // Win32_VideoController's memory is a 32-bit count: at most
                // 4 GiB, so larger cards read as less. Left out rather than wrong.
                memory_bytes: None,
                driver: (!g.driver.is_empty()).then(|| g.driver.clone()),
            })
        })
        .collect();
    facts.network.nameservers = answer.dns.clone();
    facts.time = w32tm(&answer.w32tm);

    let wsl = run("wsl.exe", &["--status"]);
    let wsl_available = wsl.as_ref().is_some_and(|o| o.ok());
    facts.windows = Some(Windows {
        edition: answer.edition.clone(),
        build: answer.build.clone(),
        // With a hypervisor running, the processor no longer reports the
        // extensions, so a running one counts as capable.
        hyperv_capable: answer.hypervisor_present
            || (answer.vm_monitor && answer.virt_firmware && answer.slat),
        hypervisor_present: answer.hypervisor_present,
        virtualization: answer.hypervisor_present || answer.virt_firmware,
        wsl_available,
        wsl_blocked_by_policy: answer.wsl_allowed == Some(0),
        antivirus: {
            let mut a = answer.antivirus.clone();
            a.sort();
            a.dedup();
            a
        },
    });
}

/// Reads `w32tm /query /status`: its source, and whether it has synced.
fn w32tm(text: &str) -> TimeSync {
    let field = |name: &str| {
        text.lines()
            .find_map(|l| l.trim().strip_prefix(name))
            .map(|v| v.trim_start_matches(':').trim().to_string())
    };
    let source = field("Source");
    let synchronized = match (field("Leap Indicator"), source.as_deref()) {
        (Some(leap), _) if leap.starts_with('3') => Some(false),
        (_, Some(s)) if s.contains("Local CMOS Clock") || s.contains("Free-running") => Some(false),
        (Some(_), Some(_)) => Some(true),
        _ => None,
    };
    TimeSync {
        synchronized,
        source,
    }
}
