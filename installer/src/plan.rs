// SPDX-License-Identifier: BSD-3-Clause

//! The plan: what an install would change on a machine, made from
//! preflight's facts, the answers and the release's manifest alone. It is a
//! pure function of the three, so the same inputs give the same bytes; it
//! reads no clock, no environment and no file. Nothing in it is a secret.

use std::collections::BTreeSet;
use std::net::{IpAddr, Ipv4Addr};

use serde::Serialize;

use crate::answers::{self, tag, Answers, Landing, Reach};
use crate::facts::{scrub, Containers, Facts, FACTS_VERSION};
use crate::manifest::{Manifest, Role};

pub const PLAN_VERSION: u32 = 1;

const GIB: u64 = 1024 * 1024 * 1024;
/// The oldest that know everything compose.yaml asks of them.
const MIN_DOCKER: (u32, u32) = (25, 0);
const MIN_COMPOSE: (u32, u32) = (2, 24);

#[derive(Debug, Clone, PartialEq, Serialize)]
pub struct Plan {
    pub version: u32,
    pub tier: String,
    pub target: Target,
    /// No blocker was found: `apply` may go ahead once a person agrees.
    pub ready: bool,
    pub findings: Vec<Finding>,
    pub changes: Changes,
}

#[derive(Debug, Clone, PartialEq, Serialize)]
pub struct Target {
    pub hostname: String,
    pub os: String,
    pub arch: String,
    /// Where the services run: `linux`, `wsl2` (Linux in WSL2, on Windows
    /// or as found), or `hyperv` (a Linux virtual machine on Windows).
    pub landing: String,
}

#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord, Serialize)]
pub struct Finding {
    pub level: Level,
    pub check: String,
    pub message: String,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Serialize)]
#[serde(rename_all = "lowercase")]
pub enum Level {
    Blocker,
    Warning,
    Note,
}

#[derive(Debug, Clone, PartialEq, Serialize)]
pub struct Changes {
    /// Software installed on the machine itself, outside the services.
    pub packages: Vec<String>,
    /// Directories made, with the service that owns each.
    pub directories: Vec<String>,
    pub services: Vec<Service>,
    /// Ports opened in the machine's firewall: the entry's, unless it
    /// listens on a loopback address only.
    pub firewall_open_tcp: Vec<u16>,
    /// The same for UDP, where a service has any.
    #[serde(skip_serializing_if = "Vec::is_empty")]
    pub firewall_open_udp: Vec<u16>,
    /// Whether a licence file was given. Its path and contents are not shown.
    pub license: bool,
}

#[derive(Debug, Clone, PartialEq, Serialize)]
pub struct Service {
    pub name: String,
    /// What it is made of, as the manifest says.
    pub component: String,
    pub data: Option<String>,
}

pub fn plan(facts: &Facts, answers: &Answers, manifest: &Manifest) -> Result<Plan, String> {
    if facts.version != FACTS_VERSION {
        return Err(format!(
            "facts: version {} is not {FACTS_VERSION}; run this installer's preflight again",
            facts.version
        ));
    }
    answers.check()?;

    let mut findings = BTreeSet::new();
    let mut add = |level, check: &str, message: String| {
        findings.insert(Finding {
            level,
            check: check.into(),
            message,
        });
    };

    // Where Linux runs.
    let landing = match landing(facts, answers.windows_landing) {
        Ok(l) => l,
        Err(why) => {
            add(Level::Blocker, "landing", why);
            "none".to_string()
        }
    };
    if facts.os.family == "linux" && facts.os.wsl == Some(2) {
        add(
            Level::Warning,
            "landing",
            "this Linux runs in WSL2: the services stop when WSL2 does; a machine of its own, or a Hyper-V virtual machine, keeps them up".into(),
        );
    }
    if landing == "wsl2" && facts.os.family == "windows" {
        add(
            Level::Warning,
            "landing",
            "WSL2 runs while a user is signed in; the services stop when they sign out".into(),
        );
    }

    if !matches!(facts.os.arch.as_str(), "x86_64" | "aarch64") {
        add(
            Level::Blocker,
            "arch",
            format!("{} is not x86_64 or aarch64", facts.os.arch),
        );
    }

    // Size. On Windows the services run in a Linux whose share is set at
    // install, so the whole machine's numbers are an upper bound.
    let tier = &manifest.tier;
    let needs = &manifest.machine;
    let mem = facts.memory.total_bytes;
    let memory = needs.memory;
    if mem < on_the_box(memory.least) {
        add(
            Level::Blocker,
            "memory",
            format!(
                "{} GiB; the {tier} tier needs {} GiB",
                mem / GIB,
                memory.least
            ),
        );
    } else if mem < on_the_box(memory.good) {
        add(
            Level::Warning,
            "memory",
            format!("{} GiB; {} GiB is recommended", mem / GIB, memory.good),
        );
    }
    let cpus = facts.cpu.logical;
    if cpus < needs.processors.least {
        add(
            Level::Blocker,
            "cpu",
            format!(
                "{cpus} logical processors; the {tier} tier needs {}",
                needs.processors.least
            ),
        );
    } else if cpus < needs.processors.good {
        add(
            Level::Warning,
            "cpu",
            format!(
                "{cpus} logical processors; {} are recommended",
                needs.processors.good
            ),
        );
    }
    let disk = |gib: u32| u64::from(gib) * GIB;
    if facts.os.family == "linux" {
        match disk_for(facts, &answers.data_dir) {
            Some((mount, _, fs)) if matches!(fs.as_str(), "tmpfs" | "ramfs") => add(
                Level::Blocker,
                "disk",
                format!(
                    "{} is on {mount}, a {fs} in memory: its data would be lost at every restart",
                    answers.data_dir
                ),
            ),
            Some((mount, free, _)) if free < disk(needs.disk.least) => add(
                Level::Blocker,
                "disk",
                format!(
                    "{} GiB free on {mount} for {}; the {tier} tier needs {} GiB",
                    free / GIB,
                    answers.data_dir,
                    needs.disk.least
                ),
            ),
            Some((mount, free, _)) if free < disk(needs.disk.good) => add(
                Level::Warning,
                "disk",
                format!(
                    "{} GiB free on {mount} for {}; {} GiB is recommended",
                    free / GIB,
                    answers.data_dir,
                    needs.disk.good
                ),
            ),
            Some(_) => {}
            None => add(
                Level::Warning,
                "disk",
                format!(
                    "the free space for {} could not be read: no file system preflight \
                     counts holds it (a container's overlay root is not counted)",
                    answers.data_dir
                ),
            ),
        }
        if let (Some((data, _, _)), Some((backup, _, _))) = (
            disk_for(facts, &answers.data_dir),
            disk_for(facts, &answers.backup_dir),
        ) {
            if data == backup {
                add(
                    Level::Warning,
                    "backup",
                    format!("backups go to the same file system as the data ({data}); a lost disk loses both"),
                );
            }
        }
    }

    // Ports the entry needs.
    let entry_ports = [answers.entry.http_port, answers.entry.https_port];
    for port in entry_ports {
        if facts.listening_tcp.contains(&port) {
            add(
                Level::Blocker,
                "ports",
                format!(
                    "another program uses TCP {port}, which the entry needs: stop that program, \
                     or run `zerg setup` again, which asks for another port"
                ),
            );
        }
    }

    if let Some(m) = &answers.meetings {
        // Behind a router the two are different, and right. `::` is every
        // address of IPv6 and none of IPv4, which this one is.
        let bind = answers.entry.bind.parse::<IpAddr>().ok();
        let leads = [IpAddr::V4(Ipv4Addr::UNSPECIFIED), IpAddr::V4(m.address)];
        if let Some(on) = bind.filter(|on| !leads.contains(on)) {
            add(
                Level::Warning,
                "ports",
                format!(
                    "meetings listen on {on} alone, and people are sent to {}: that works only \
                     if a router leads the one to the other",
                    m.address
                ),
            );
        }
    }
    for (service, kind, port) in manifest.direct_ports(answers) {
        // Which UDP ports are taken is not read.
        if kind == "tcp" && entry_ports.contains(&port) {
            add(
                Level::Blocker,
                "ports",
                format!("the entry and {service} would both have TCP {port}: give the entry another port"),
            );
        } else if kind == "tcp" && facts.listening_tcp.contains(&port) {
            add(
                Level::Blocker,
                "ports",
                format!(
                    "another program uses TCP {port}, which {service} need: stop that program, \
                     or run `zerg setup` again and leave {service} out"
                ),
            );
        }
    }

    // Containers. A Linux made for the install (a Hyper-V virtual machine,
    // or WSL2 set up from Windows) has none yet, whatever Windows has.
    let mut packages = Vec::new();
    if facts.os.family == "windows" {
        packages.push("container engine, in the new Linux".to_string());
    } else if let Err(why) = engine(&facts.containers) {
        add(Level::Blocker, "containers", why);
    }

    // What only a person can answer.
    let login = manifest.with_role(Role::Login).is_some();
    if login && (answers.organisation.is_none() || answers.first_admin.is_none()) {
        add(
            Level::Blocker,
            "answers",
            "the login needs the organisation's name and its first administrator: `zerg setup` asks for them".into(),
        );
    }
    if let Some(home) = &answers.home {
        if home.owner.is_none() {
            add(
                Level::Blocker,
                "answers",
                "nobody has the say in this home yet: `zerg setup` asks who does".into(),
            );
        }
        if home.reach == Reach::Anywhere {
            for (level, message) in names(facts, answers, manifest) {
                add(level, "names", message);
            }
        }
    }
    for container in manifest.images_missing(answers) {
        add(
            Level::Blocker,
            "answers",
            format!("no image is named for {container}: `zerg setup` asks for it"),
        );
    }
    // A name given once, as to a `zerg` built from source, stays while the
    // releases go on.
    for (_, c) in manifest.wanted(answers) {
        let Some(given) = answers.images.get(&c.name) else {
            continue;
        };
        if let (Some(image), Some(version)) = (&c.image, &c.tag) {
            if tag(given) != Some(version.as_str()) {
                add(
                    Level::Warning,
                    "answers",
                    format!(
                        "{} runs {given}, as `images` in answers.yaml says, and this release has {image}:{version}: to run that one, take the line out",
                        c.name
                    ),
                );
            }
        }
    }

    match facts.time.synchronized {
        Some(true) => {}
        Some(false) => add(
            Level::Warning,
            "time",
            "the clock is not synchronised; logins and certificates need a right clock".into(),
        ),
        // Said once: if preflight said why, that is the note.
        None if facts.unknown.contains_key("time") => {}
        None => add(
            Level::Note,
            "time",
            "whether the clock is synchronised could not be read".into(),
        ),
    }

    if let (true, Some(domain)) = (login, &facts.os.domain) {
        add(
            Level::Note,
            "directory",
            format!("joined to {domain}; login can take its users later"),
        );
    }

    if let Some(endpoint) = answers.model_provider.endpoint() {
        match facts.network.egress.get(endpoint) {
            Some(true) => {}
            Some(false) => add(
                Level::Warning,
                "egress",
                format!("{endpoint} could not be reached; the model gateway needs it"),
            ),
            None => add(
                Level::Note,
                "egress",
                format!("{endpoint} was not tried at preflight; try it with --egress {endpoint}"),
            ),
        }
    }

    if let Some(w) = &facts.windows {
        if !w.antivirus.is_empty() {
            add(
                Level::Note,
                "antivirus",
                format!(
                    "{} may hold the install's files for scanning",
                    w.antivirus.join(", ")
                ),
            );
        }
    }

    // Facts may come from anywhere; their messages are scrubbed again.
    for (check, why) in &facts.unknown {
        add(Level::Note, check, format!("not read: {}", scrub(why)));
    }

    // What the services are: the tier's manifest, as `render` reads it.
    let mut wanted: Vec<_> = manifest
        .services
        .iter()
        .filter(|s| s.wanted(answers))
        .collect();
    wanted.sort_by(|a, b| a.name.cmp(&b.name));
    let mut services = Vec::new();
    let mut directories = vec![answers.data_dir.clone(), answers.backup_dir.clone()];
    let folder = answers.home.as_ref().and_then(|h| h.folder_here());
    directories.extend(folder.map(str::to_string));
    for s in wanted {
        let data = s
            .keeps_data()
            .then(|| format!("{}/{}", answers.data_dir, s.name));
        directories.extend(data.clone());
        services.push(Service {
            name: s.name.clone(),
            component: s.component.clone(),
            data,
        });
    }
    directories.sort();
    directories.dedup();

    let findings: Vec<Finding> = findings.into_iter().collect();
    let direct = |of: &str| -> Vec<u16> {
        let all = manifest.direct_ports(answers);
        all.filter(|(_, kind, _)| *kind == of)
            .map(|(_, _, port)| port)
            .collect()
    };
    let (open_tcp, open_udp) = match answers.entry.loopback() {
        true => (Vec::new(), Vec::new()),
        false => (
            [entry_ports.to_vec(), direct("tcp")].concat(),
            direct("udp"),
        ),
    };
    Ok(Plan {
        version: PLAN_VERSION,
        tier: tier.clone(),
        target: Target {
            hostname: facts.os.hostname.clone(),
            os: format!("{} {}", facts.os.name, facts.os.version)
                .trim()
                .to_string(),
            arch: facts.os.arch.clone(),
            landing,
        },
        ready: !findings.iter().any(|f| f.level == Level::Blocker),
        findings,
        changes: Changes {
            packages,
            directories,
            services,
            firewall_open_tcp: open_tcp,
            firewall_open_udp: open_udp,
            license: answers.license_file.is_some(),
        },
    })
}

/// What is to be done about the names of a home that is reached from
/// anywhere. Certificates are only given for a name that leads here, so all
/// of them have to before anything is started; and where another machine has
/// the one that is kept for previews, it could show a page as if it were
/// this home's.
fn names(facts: &Facts, answers: &Answers, manifest: &Manifest) -> Vec<(Level, String)> {
    let led = |name: &str| facts.network.names.get(name);
    let mut wrong = Vec::new();
    let mine = led(&answers.portal_domain).cloned().unwrap_or_default();
    let unknown: Vec<String> = manifest
        .names(answers)
        .into_iter()
        .filter(|name| led(name).is_none_or(|to| to.is_empty()))
        .collect();
    let domain = &answers.portal_domain;
    if !unknown.is_empty() {
        wrong.push((
            Level::Blocker,
            format!(
                "{} not known on the internet yet. Where you got the name {domain}, have it, and *.{domain}, lead to your home's address on the internet: that page has a place for it, called DNS or records. Your router's own page, or your provider, says which address that is. It can take an hour until it is known everywhere",
                match unknown.as_slice() {
                    [one] => format!("{one} is"),
                    all => format!("{} are", all.join(", ")),
                }
            ),
        ));
    }
    let others = |name: &str| led(name).filter(|to| !to.is_empty() && **to != mine);
    if unknown.is_empty() {
        for name in manifest.names(answers) {
            if let Some(to) = others(&name) {
                wrong.push((
                    Level::Blocker,
                    format!(
                        "{name} leads to {}, and {domain} to {}: have both lead to your home",
                        to.join(" and "),
                        mine.join(" and ")
                    ),
                ));
            }
        }
        wrong.push((
            Level::Note,
            format!(
                "{domain} leads to {}. On your router's own page, have it send what comes in on ports 80 and 443 to this machine (often called port forwarding): people come in there, and Let's Encrypt, which gives the certificates, looks there",
                mine.join(" and ")
            ),
        ));
    }
    let preview = answers.name_of(PREVIEW);
    if let (Some(to), false) = (others(&preview), mine.is_empty()) {
        wrong.push((
            Level::Blocker,
            format!(
                "{preview} is kept for showing a change before it is made, and leads to {}, which is not your home: take that out",
                to.join(" and ")
            ),
        ));
    }
    wrong
}

/// The names a home that is reached from anywhere is looked up under, before
/// its plan is made.
pub fn names_to_look_up(answers: &Answers, manifest: &Manifest) -> Vec<String> {
    match &answers.home {
        Some(h) if h.reach == Reach::Anywhere => {
            let mut names = manifest.names(answers);
            names.push(answers.name_of(PREVIEW));
            names
        }
        _ => Vec::new(),
    }
}

/// The host kept for the page that shows a change before it is made. The
/// entry has no such name until what serves it runs.
const PREVIEW: &str = "preview";

/// The memory a machine sold with `gib` of it reports, once firmware and
/// devices have taken their share.
fn on_the_box(gib: u32) -> u64 {
    u64::from(gib) * GIB / 16 * 15
}

/// Whether the container engine is one the install can run on, and if not,
/// what to do about it.
fn engine(found: &Containers) -> Result<(), String> {
    const INSTALL: &str = "https://docs.docker.com/engine/install/";
    match found.runtime.as_deref() {
        Some("docker") => {}
        Some(other) => {
            return Err(format!(
                "{other} is here, but the services run on Docker only: install Docker Engine ({INSTALL})"
            ))
        }
        None => {
            return Err(format!(
                "Docker is not installed: install Docker Engine ({INSTALL})"
            ))
        }
    }
    if found.denied {
        return Err(
            "this user may not use Docker: run zerg with sudo, or allow the user with \
             `sudo usermod -aG docker $USER` and sign in again"
                .into(),
        );
    }
    let Some(server) = &found.server_version else {
        return Err("Docker is installed but does not answer: start it with \
             `sudo systemctl enable --now docker`"
            .into());
    };
    if version(server).is_some_and(|v| v < MIN_DOCKER) {
        return Err(format!(
            "Docker {server} is too old, {} or later is needed: {INSTALL}",
            MIN_DOCKER.0
        ));
    }
    match &found.compose_version {
        None => Err(format!(
            "Docker's Compose plugin is missing: install the package docker-compose-plugin ({INSTALL})"
        )),
        Some(v) if version(v).is_some_and(|v| v < MIN_COMPOSE) => Err(format!(
            "Docker Compose {v} is too old, {}.{} or later is needed: {INSTALL}",
            MIN_COMPOSE.0, MIN_COMPOSE.1
        )),
        Some(_) => Ok(()),
    }
}

/// The first two numbers of a version, `26.1.5+dfsg1` or `v2.26.1-4`. One
/// that does not start like that is not judged.
fn version(v: &str) -> Option<(u32, u32)> {
    let mut parts = v
        .trim_start_matches('v')
        .split(|c: char| !c.is_ascii_digit());
    let major = parts.next()?.parse().ok()?;
    let minor = parts.next().and_then(|p| p.parse().ok()).unwrap_or(0);
    Some((major, minor))
}

/// Where the services' Linux lives.
///
/// On Linux: the machine itself (or the WSL2 it is). On Windows, `auto`
/// picks a Hyper-V virtual machine when the edition has Hyper-V and the
/// machine can run it, because a virtual machine runs with no one signed
/// in; WSL2 otherwise, as on Home editions, unless a policy forbids it.
/// An explicit answer is taken only if the machine can do it.
pub fn landing(facts: &Facts, wanted: Landing) -> Result<String, String> {
    if facts.os.family == "linux" {
        return match facts.os.wsl {
            None => Ok("linux".into()),
            Some(2) => Ok("wsl2".into()),
            Some(_) => Err(
                "this Linux runs in WSL1, which cannot run containers; convert it to WSL2".into(),
            ),
        };
    }
    let Some(w) = &facts.windows else {
        return Err(format!(
            "{} is not Linux or Windows, or Windows could not be read",
            facts.os.family
        ));
    };
    let home = w.edition.starts_with("Core");
    let hyperv = !home && w.hyperv_capable;
    let wsl2 = w.wsl_available && !w.wsl_blocked_by_policy && w.virtualization;
    match wanted {
        Landing::Hyperv if hyperv => Ok("hyperv".into()),
        Landing::Hyperv => Err(format!(
            "Hyper-V is not available: {}",
            if home {
                "a Home edition has none"
            } else {
                "the processor or firmware does not allow it"
            }
        )),
        Landing::Wsl2 if wsl2 => Ok("wsl2".into()),
        Landing::Wsl2 => Err(wsl2_missing(w)),
        Landing::Auto if hyperv => Ok("hyperv".into()),
        Landing::Auto if wsl2 => Ok("wsl2".into()),
        Landing::Auto => Err(format!(
            "neither Hyper-V nor WSL2 can run here: {}",
            wsl2_missing(w)
        )),
    }
}

fn wsl2_missing(w: &crate::facts::Windows) -> String {
    if !w.virtualization {
        "the processor's virtualization is off in the firmware, which WSL2 needs".into()
    } else if w.wsl_blocked_by_policy {
        "a group policy turns WSL off".into()
    } else {
        "WSL2 is not installed".into()
    }
}

/// How much of the disk that is to have the data mail, chat and documents may
/// fill, in GiB: half of what is free, so that the databases, the wiki and
/// the office have the other. None where the disk is not known. For a new
/// install only: what one has already is not free.
pub fn files_gib(facts: &Facts, data_dir: &str) -> Option<u32> {
    let (_, free, _) = disk_for(facts, data_dir)?;
    u32::try_from(free / 2 / GIB).ok().map(|n| n.max(1))
}

/// The mount point holding `path`, and the space free there: the longest
/// mount point that is `path` or a parent of it.
fn disk_for(facts: &Facts, path: &str) -> Option<(String, u64, String)> {
    facts
        .disks
        .iter()
        .filter(|(mount, _)| {
            let m = mount.trim_end_matches('/');
            m.is_empty() || path == m || path.starts_with(&format!("{m}/"))
        })
        .max_by_key(|(mount, _)| mount.len())
        .map(|(mount, d)| (mount.clone(), d.available_bytes, d.file_system.clone()))
}

impl Plan {
    pub fn to_yaml(&self) -> String {
        serde_norway::to_string(self).expect("plan serialises")
    }

    /// What stands in the way, and what to know, for a person to read.
    pub fn concerns(&self) -> String {
        self.findings
            .iter()
            .map(|f| {
                let tag = match f.level {
                    Level::Blocker => "BLOCKER",
                    Level::Warning => "warning",
                    Level::Note => "note",
                };
                format!("  {tag:<7} {}: {}\n", f.check, f.message)
            })
            .collect()
    }

    /// The same for a household: where things will be, and not how.
    pub fn summary_of_a_home(&self, a: &Answers, home: &answers::Home) -> String {
        let mut s = format!(
            "\nWhat it will do on this machine:\n\n  \
             The page for every day        {}\n  \
             The page for who may use it   {}\n  \
             Your files                    {}\n  \
             What it keeps for itself      {}\n  \
             A copy of that, every day     {}\n\n\
             It runs in Docker, apart from your other programs, and starts with the machine.\n",
            a.public_url("pub"),
            a.public_url("setup"),
            match &home.elsewhere {
                None => home.folder.clone(),
                Some(_) => format!("{}, on the file server", home.folder),
            },
            a.data_dir,
            a.backup_dir,
        );
        s += match (a.files_seen(), &home.elsewhere) {
            (true, _) => "Books take a program of their own, about 400 MB of memory.\n",
            (false, _) => {
                "There is no library for books: this machine sees no folder of the file server.\n"
            }
        };
        if home.elsewhere.is_some() {
            s += &format!(
                "The file server reaches it by a port of this machine's, {} for UDP, which is open to\nyour network.\n",
                crate::manifest::LINK_PORT
            );
        }
        let of = |blocking: bool| -> String {
            let all = self.findings.iter();
            all.filter(|f| (f.level == Level::Blocker) == blocking)
                .map(|f| format!("  - {}\n", f.message))
                .collect()
        };
        for (what, said) in [
            ("This has to be mended first", of(true)),
            ("To know before", of(false)),
        ] {
            if !said.is_empty() {
                s += &format!("\n{what}:\n{said}");
            }
        }
        s
    }

    /// A summary for a person to read.
    pub fn summary(&self) -> String {
        let mut s = String::new();
        s += &format!(
            "Plan for {} ({}, {}), services in: {}\n",
            self.target.hostname, self.target.os, self.target.arch, self.target.landing
        );
        s += if self.ready {
            "Ready: nothing blocks the install.\n"
        } else {
            "Not ready: blockers below.\n"
        };
        s += &self.concerns();
        s += "Would install:\n";
        for p in &self.changes.packages {
            s += &format!("  {p}\n");
        }
        for svc in &self.changes.services {
            s += &format!("  {:<9} {}\n", svc.name, svc.component);
        }
        let dirs = self.changes.directories.len();
        s += &match self.changes.firewall_open_tcp.as_slice() {
            [] => format!("Would open no port in the firewall and make {dirs} directories.\n"),
            tcp => {
                let list = |p: &[u16]| p.iter().map(u16::to_string).collect::<Vec<_>>().join(", ");
                let udp = match self.changes.firewall_open_udp.as_slice() {
                    [] => String::new(),
                    udp => format!(" and UDP {}", list(udp)),
                };
                format!(
                    "Would open TCP {}{udp}, and make {dirs} directories.\n",
                    list(tcp)
                )
            }
        };
        s
    }
}

#[cfg(test)]
pub(crate) mod tests {
    use std::collections::BTreeMap;

    use super::*;
    use crate::answers::Provider;
    use crate::facts::*;
    use crate::release;

    fn plan(facts: &Facts, answers: &Answers) -> Result<Plan, String> {
        super::plan(facts, answers, &Manifest::base())
    }

    /// A machine an install can be planned for.
    pub(crate) fn linux() -> Facts {
        let mut disks = BTreeMap::new();
        disks.insert(
            "/".to_string(),
            Disk {
                file_system: "ext4".into(),
                total_bytes: 1000 * GIB,
                available_bytes: 500 * GIB,
            },
        );
        disks.insert(
            "/backup".to_string(),
            Disk {
                file_system: "ext4".into(),
                total_bytes: 1000 * GIB,
                available_bytes: 900 * GIB,
            },
        );
        Facts {
            version: FACTS_VERSION,
            os: Os {
                family: "linux".into(),
                name: "Debian".into(),
                version: "13".into(),
                kernel: "6.12".into(),
                arch: "x86_64".into(),
                hostname: "host".into(),
                wsl: None,
                domain: None,
            },
            cpu: Cpu {
                model: "cpu".into(),
                logical: 16,
            },
            memory: Memory {
                total_bytes: 64 * GIB,
                available_bytes: 60 * GIB,
            },
            disks,
            gpus: Vec::new(),
            listening_tcp: vec![22],
            containers: Containers {
                runtime: Some("docker".into()),
                server_version: Some("27".into()),
                denied: false,
                compose_version: Some("2.26.1-4".into()),
            },
            network: Network {
                nameservers: Vec::new(),
                search_domains: Vec::new(),
                proxy: BTreeMap::new(),
                egress: BTreeMap::new(),
                names: BTreeMap::new(),
            },
            time: TimeSync {
                synchronized: Some(true),
                source: None,
            },
            windows: None,
            unknown: BTreeMap::new(),
        }
    }

    fn answers() -> Answers {
        Answers {
            backup_dir: "/backup/zerg".into(),
            organisation: Some("Acme".into()),
            first_admin: Some(crate::answers::FirstAdmin {
                name: "Wang Fang".into(),
                address: "wang.fang@acme.com".into(),
            }),
            images: BTreeMap::from([("lair".into(), "registry.example.com/lair:1.0".into())]),
            ..Answers::default()
        }
    }

    fn windows(edition: &str, virtualization: bool, wsl: bool) -> Facts {
        let mut f = linux();
        f.os.family = "windows".into();
        f.windows = Some(crate::facts::Windows {
            edition: edition.into(),
            build: "26100.1".into(),
            hyperv_capable: virtualization,
            hypervisor_present: false,
            virtualization,
            wsl_available: wsl,
            wsl_blocked_by_policy: false,
            antivirus: Vec::new(),
        });
        f
    }

    #[test]
    fn a_fit_linux_machine_is_ready() {
        let p = plan(&linux(), &answers()).unwrap();
        assert!(p.ready, "{:?}", p.findings);
        assert_eq!(p.target.landing, "linux");
        assert!(p.changes.packages.is_empty());
    }

    #[test]
    fn the_same_inputs_give_the_same_bytes() {
        let a = plan(&linux(), &answers()).unwrap().to_yaml();
        let b = plan(&linux(), &answers()).unwrap().to_yaml();
        assert_eq!(a, b);
    }

    /// What the login needs, and what size of machine, is the manifest's
    /// to say.
    #[test]
    fn a_tier_asks_only_for_what_it_has() {
        let small = Manifest::from_yaml(crate::fake::SMALL).unwrap();
        let mut f = linux();
        f.memory.total_bytes = 2 * GIB / 16 * 15;
        f.cpu.logical = 2;
        f.os.domain = Some("corp.example".into());
        let a = Answers::default();
        let p = super::plan(&f, &a, &small).unwrap();
        assert!(p.ready, "{:?}", p.findings);
        assert_eq!(p.tier, "small");
        let said = |p: &Plan, check: &str| p.findings.iter().any(|f| f.check == check);
        for check in ["answers", "directory", "memory", "cpu"] {
            assert!(!said(&p, check), "{check}: {:?}", p.findings);
        }
        let base = plan(&f, &a).unwrap();
        for check in ["answers", "directory", "memory", "cpu"] {
            assert!(said(&base, check), "{check}: {:?}", base.findings);
        }
        f.memory.total_bytes = GIB / 2;
        let p = super::plan(&f, &a, &small).unwrap();
        assert!(!p.ready);
        assert!(p.summary().contains("0 GiB; the small tier needs 1 GiB"));
    }

    #[test]
    fn a_data_directory_in_memory_blocks() {
        let mut f = linux();
        f.disks.insert(
            "/srv/zerg".into(),
            Disk {
                file_system: "tmpfs".into(),
                total_bytes: 2 * GIB,
                available_bytes: 2 * GIB,
            },
        );
        let p = plan(&f, &answers()).unwrap();
        assert!(!p.ready);
        assert!(p
            .findings
            .iter()
            .any(|x| x.check == "disk" && x.message.contains("tmpfs")));
    }

    #[test]
    fn a_taken_entry_port_blocks() {
        let mut f = linux();
        f.listening_tcp.push(443);
        assert!(!plan(&f, &answers()).unwrap().ready);
    }

    #[test]
    fn an_engine_that_cannot_run_the_services_blocks_and_says_what_to_do() {
        let ok = linux().containers;
        assert_eq!(engine(&ok), Ok(()));
        let with = |edit: fn(&mut Containers)| {
            let mut c = ok.clone();
            edit(&mut c);
            let mut f = linux();
            f.containers = c.clone();
            assert!(!plan(&f, &answers()).unwrap().ready, "{c:?}");
            engine(&c).unwrap_err()
        };
        assert!(with(|c| c.runtime = None).contains("not installed: install"));
        assert!(with(|c| c.runtime = Some("podman".into())).contains("Docker only"));
        assert!(with(|c| c.denied = true).contains("usermod -aG docker"));
        assert!(with(|c| c.server_version = None).contains("systemctl enable --now docker"));
        assert!(
            with(|c| c.server_version = Some("24.0.9".into())).contains("24.0.9 is too old, 25")
        );
        assert!(with(|c| c.compose_version = None).contains("docker-compose-plugin"));
        assert!(with(|c| c.compose_version = Some("v2.17.3".into())).contains("2.24 or later"));
    }

    #[test]
    fn versions_are_compared_as_numbers() {
        assert_eq!(version("26.1.5+dfsg1"), Some((26, 1)));
        assert_eq!(version("v2.26.1-4"), Some((2, 26)));
        assert_eq!(version("27"), Some((27, 0)));
        assert!(version("2.9.0") < Some(MIN_COMPOSE));
        assert_eq!(version("dev"), None);
    }

    #[test]
    fn what_only_a_person_can_answer_blocks_until_it_is_answered() {
        let missing = |edit: fn(&mut Answers)| {
            let mut a = answers();
            edit(&mut a);
            let p = plan(&linux(), &a).unwrap();
            assert!(!p.ready);
            p.findings
                .into_iter()
                .filter(|f| f.level == Level::Blocker)
                .map(|f| f.message)
                .collect::<String>()
        };
        assert!(missing(|a| a.organisation = None).contains("`zerg setup` asks"));
        assert!(missing(|a| a.first_admin = None).contains("first administrator"));
        assert!(missing(|a| a.images.clear()).contains("no image is named for lair"));
    }

    #[test]
    fn a_release_that_names_the_logins_image_asks_for_none() {
        let manifest = release::tests::of_a_release("plan-release");
        let mut a = answers();
        let of = |a: &Answers| super::plan(&linux(), a, &manifest).unwrap();
        a.images.clear();
        assert!(of(&a).ready);
        assert!(!plan(&linux(), &a).unwrap().ready);

        // One named before stays, and is not left unsaid once it is older.
        let mut concerns = |image: &str| {
            a.images.insert("lair".into(), image.into());
            of(&a).concerns()
        };
        assert_eq!(concerns("registry.acme.com:5000/lair:1.0"), "");
        let said = concerns("registry.acme.com:5000/lair:0.9");
        assert!(
            said.contains("lair runs registry.acme.com:5000/lair:0.9")
                && said.contains(&format!("this release has {}", release::tests::LAIR)),
            "{said}"
        );
    }

    #[test]
    fn wsl1_blocks() {
        let mut f = linux();
        f.os.wsl = Some(1);
        assert!(!plan(&f, &answers()).unwrap().ready);
    }

    #[test]
    fn windows_lands_by_edition_and_virtualization() {
        assert_eq!(
            landing(&windows("Professional", true, true), Landing::Auto).unwrap(),
            "hyperv"
        );
        assert_eq!(
            landing(&windows("Core", true, true), Landing::Auto).unwrap(),
            "wsl2"
        );
        // Home with virtualization off: WSL answers, WSL2 still cannot run.
        assert!(landing(&windows("Core", false, true), Landing::Auto).is_err());
        assert!(landing(&windows("Core", true, true), Landing::Hyperv).is_err());
    }

    #[test]
    fn a_new_linux_on_windows_gets_an_engine_whatever_windows_has() {
        let p = plan(&windows("Professional", true, true), &answers()).unwrap();
        assert!(p.changes.packages.iter().any(|x| x.contains("new Linux")));
    }

    #[test]
    fn messages_in_the_facts_are_scrubbed_again() {
        let mut f = linux();
        f.unknown.insert(
            "containers".into(),
            "bad proxy http://u:s3cret@proxy:3128".into(),
        );
        let p = plan(&f, &answers()).unwrap();
        assert!(!p.to_yaml().contains("s3cret"));
        assert!(!p.summary().contains("s3cret"));
    }

    #[test]
    fn only_the_chosen_providers_endpoint_is_checked() {
        let mut f = linux();
        let mut a = answers();
        a.model_provider = Provider::Kimi;
        let egress = |p: &Plan| -> Vec<Finding> {
            p.findings
                .iter()
                .filter(|x| x.check == "egress")
                .cloned()
                .collect()
        };
        // Not tried: a note that says how to try it.
        let e = egress(&plan(&f, &a).unwrap());
        assert_eq!(e.len(), 1);
        assert_eq!(e[0].level, Level::Note);
        assert!(e[0].message.contains("--egress api.moonshot.cn:443"));
        // Tried and not reached: a warning. Another provider's endpoint is
        // not the gateway's business.
        f.network.egress.insert("api.moonshot.cn:443".into(), false);
        f.network
            .egress
            .insert("api.minimaxi.com:443".into(), false);
        let e = egress(&plan(&f, &a).unwrap());
        assert_eq!(e.len(), 1);
        assert_eq!(e[0].level, Level::Warning);
        // No provider: nothing to reach.
        a.model_provider = Provider::None;
        assert!(egress(&plan(&f, &a).unwrap()).is_empty());
    }

    #[test]
    fn a_clock_not_read_is_noted_once() {
        let mut f = linux();
        f.time.synchronized = None;
        let p = plan(&f, &answers()).unwrap();
        assert_eq!(p.findings.iter().filter(|x| x.check == "time").count(), 1);
        f.unknown.insert(
            "time".into(),
            "neither timedatectl nor chronyc answered".into(),
        );
        let p = plan(&f, &answers()).unwrap();
        let time: Vec<_> = p.findings.iter().filter(|x| x.check == "time").collect();
        assert_eq!(time.len(), 1);
        assert!(time[0].message.contains("timedatectl"));
    }

    #[test]
    fn services_come_from_the_manifest_and_follow_the_answers() {
        let names = |a: &Answers| -> Vec<String> {
            plan(&linux(), a)
                .unwrap()
                .changes
                .services
                .into_iter()
                .map(|s| s.name)
                .collect()
        };
        assert_eq!(
            names(&answers()),
            ["backup", "cache", "database", "entry", "login", "metrics", "objects", "wiki"]
        );
        let a = Answers {
            office: true,
            model_provider: Provider::Kimi,
            ..answers()
        };
        assert!(names(&a).contains(&"gateway".to_string()));
        assert!(names(&a).contains(&"office".to_string()));
        let p = plan(&linux(), &answers()).unwrap();
        assert!(p
            .changes
            .directories
            .contains(&"/srv/zerg/wiki".to_string()));
    }

    #[test]
    fn a_moved_entry_needs_its_own_ports() {
        let mut a = answers();
        a.entry.bind = "127.0.0.1".into();
        a.entry.http_port = 18080;
        a.entry.https_port = 18443;
        let mut f = linux();
        f.listening_tcp.push(443);
        let p = plan(&f, &a).unwrap();
        assert!(p.ready);
        assert!(p.changes.firewall_open_tcp.is_empty());
        assert!(p
            .summary()
            .contains("Would open no port in the firewall and make"));
        assert!(!p.summary().contains("TCP  and"));
        f.listening_tcp.push(18443);
        assert!(!plan(&f, &a).unwrap().ready);
    }

    #[test]
    fn meetings_need_ports_of_their_own() {
        let mut a = answers();
        a.meetings = Some(answers::Meetings {
            address: "192.168.1.10".parse().unwrap(),
        });
        let mut f = linux();
        let p = plan(&f, &a).unwrap();
        assert!(p.ready);
        assert_eq!(p.changes.firewall_open_tcp, [80, 443, 7881]);
        assert_eq!(p.changes.firewall_open_udp, [7882]);
        let said = p.summary();
        assert!(
            said.contains("TCP 80, 443, 7881 and UDP 7882, and"),
            "{said}"
        );

        f.listening_tcp.push(7881);
        let p = plan(&f, &a).unwrap();
        assert!(!p.ready);
        let said = p.concerns();
        assert!(said.contains("TCP 7881, which meetings need"), "{said}");
        f.listening_tcp.pop();
        a.entry.https_port = 7881;
        let p = plan(&f, &a).unwrap();
        assert!(!p.ready);
        assert!(p.concerns().contains("would both have TCP 7881"));
        a.entry.https_port = 443;
        f.listening_tcp.push(7881);
        // Without them it is nobody's business who has it.
        a.meetings = None;
        let p = plan(&f, &a).unwrap();
        assert!(p.ready);
        assert!(p.changes.firewall_open_udp.is_empty());
        assert!(!p.to_yaml().contains("udp"));
    }

    #[test]
    fn meetings_at_another_address_than_the_entrys_are_pointed_out() {
        let said = |bind: &str| {
            let mut a = answers();
            a.meetings = Some(answers::Meetings {
                address: "192.168.1.10".parse().unwrap(),
            });
            a.entry.bind = bind.into();
            let p = plan(&linux(), &a).unwrap();
            assert!(p.ready, "{bind}");
            p.concerns()
                .contains("if a router leads the one to the other")
        };
        assert!(!said("0.0.0.0"));
        assert!(!said("192.168.1.10"));
        assert!(said("10.0.0.5"));
        assert!(said("::"), "that is IPv6 alone");
    }

    #[test]
    fn files_get_half_of_what_is_free() {
        let mut f = linux();
        let (_, free, _) = disk_for(&f, "/srv/zerg").unwrap();
        let half = files_gib(&f, "/srv/zerg").unwrap();
        assert!(half > 1);
        assert_eq!(u64::from(half), free / 2 / GIB);
        // The least the login takes, which the plan has more to say of.
        f.disks.values_mut().for_each(|d| d.available_bytes = 5);
        assert_eq!(files_gib(&f, "/srv/zerg"), Some(1));
        f.disks.clear();
        assert_eq!(files_gib(&f, "/srv/zerg"), None);
    }

    #[test]
    fn the_licence_path_is_not_shown() {
        let a = Answers {
            license_file: Some("/home/me/secret-licence.lic".into()),
            ..answers()
        };
        let p = plan(&linux(), &a).unwrap();
        assert!(p.changes.license);
        assert!(!p.to_yaml().contains("secret-licence"));
    }

    fn plan_a_home(facts: &Facts, a: &Answers) -> Plan {
        super::plan(facts, a, &Manifest::home()).unwrap()
    }

    #[test]
    fn a_home_runs_on_a_small_machine_and_needs_an_owner() {
        let mut f = linux();
        f.memory.total_bytes = 4 * GIB / 16 * 15;
        f.cpu.logical = 2;
        let mut a = crate::fake::home_answers();
        let p = plan_a_home(&f, &a);
        assert!(p.ready, "{:?}", p.findings);
        assert!(p.changes.directories.contains(&"/srv/pub".to_string()));
        let said = p.summary_of_a_home(&a, a.home.as_ref().unwrap());
        for what in [
            "https://pub-home.local",
            "https://setup-home.local",
            "/srv/pub",
            "/srv/zerg-backup",
        ] {
            assert!(said.contains(what), "{what}: {said}");
        }
        a.home.as_mut().unwrap().owner = None;
        let p = plan_a_home(&f, &a);
        assert!(!p.ready);
        assert!(p.concerns().contains("nobody has the say"));
    }

    #[test]
    fn the_names_of_a_home_reached_from_anywhere_lead_to_it_before_anything_starts() {
        let mut a = crate::fake::home_answers();
        a.portal_domain = "home.example.com".into();
        a.home.as_mut().unwrap().reach = Reach::Anywhere;
        let names = names_to_look_up(&a, &Manifest::home());
        assert_eq!(names.len(), 5, "{names:?}");
        assert!(names.contains(&"preview.home.example.com".to_string()));
        let mut f = linux();
        // Nobody looked, and nobody knows them: the same.
        assert!(!plan_a_home(&f, &a).ready);
        for n in &names {
            f.network.names.insert(n.clone(), Vec::new());
        }
        let p = plan_a_home(&f, &a);
        assert!(!p.ready);
        assert!(p.concerns().contains("relay.home.example.com"));
        assert!(!p.concerns().contains("preview"), "{}", p.concerns());

        let lead = |f: &mut Facts, name: &str, to: &str| {
            let to = vec![to.to_string()];
            f.network.names.insert(name.to_string(), to);
        };
        for n in names.iter().filter(|n| !n.starts_with("preview")) {
            lead(&mut f, n, "203.0.113.7");
        }
        let p = plan_a_home(&f, &a);
        assert!(p.ready, "{}", p.concerns());
        assert!(p.concerns().contains("ports 80 and 443"));
        // One that is not here, and one that would pass for a preview.
        for wrong in ["setup.home.example.com", "preview.home.example.com"] {
            let mut f = f.clone();
            lead(&mut f, wrong, "198.51.100.1");
            let p = plan_a_home(&f, &a);
            assert!(!p.ready, "{wrong}");
            assert!(p.concerns().contains(wrong), "{}", p.concerns());
        }
        // By one name for all, it leads here too, and shows nothing.
        lead(&mut f, "preview.home.example.com", "203.0.113.7");
        assert!(plan_a_home(&f, &a).ready);
        // At home, none is looked up.
        let here = crate::fake::home_answers();
        assert_eq!(names_to_look_up(&here, &Manifest::home()), [""; 0]);
    }
}
