// SPDX-License-Identifier: BSD-3-Clause

//! The container engine: Docker, through its own command line and its
//! Compose plugin, on the project the renderer wrote. [`Engine`] is what the
//! rest of the installer needs of it, so that the order of an install can be
//! tested without one.

use std::path::{Path, PathBuf};
use std::process::Command;
use std::time::Duration;

use serde::Deserialize;

use crate::network::Block;
use crate::process::{self, Failure, Group, Output};

/// Long enough for a large database to come up after a hard stop.
const UP_LIMIT: Duration = Duration::from_secs(20 * 60);
const PULL_LIMIT: Duration = Duration::from_secs(60 * 60);
const STOP_LIMIT: Duration = Duration::from_secs(10 * 60);
const ASK_LIMIT: Duration = Duration::from_secs(60);
/// A first backup of an install that is not new may read a lot.
const EXEC_LIMIT: Duration = Duration::from_secs(6 * 60 * 60);

/// A container of the project, as the engine sees it now.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Seen {
    /// Its name in the manifest.
    pub name: String,
    /// `running`, `exited`, `restarting`, `created`, …
    pub state: String,
    /// `healthy`, `unhealthy`, `starting`, or empty with no health check.
    pub health: String,
    pub exit_code: i32,
    /// The ports of the machine it holds.
    pub ports: Vec<u16>,
    /// The directory of the install that started it.
    pub dir: String,
}

pub trait Engine {
    /// Every container of the project, the stopped ones too.
    fn seen(&self) -> Result<Vec<Seen>, String>;
    /// The addresses Docker's networks have, but for the project's own.
    fn networks(&self) -> Result<Vec<Block>, String>;
    /// The id of the image that has this name, or this id, if one on this
    /// machine does.
    fn image_id(&self, image: &str) -> Result<Option<String>, String>;
    /// Gives an image another name.
    fn tag(&self, image: &str, name: &str) -> Result<Output, String>;
    fn pull(&self, image: &str) -> Result<Output, String>;
    /// Starts the containers named, or with none every one of the project's,
    /// and those they wait for. One whose settings did not change is left
    /// as it is.
    fn up(&self, containers: &[&str]) -> Result<Output, String>;
    /// Starts one container again as it is, its directories as they are on
    /// the machine now.
    fn restart(&self, container: &str) -> Result<Output, String>;
    /// Stops and removes the project's containers and networks. The data
    /// directories stay.
    fn down(&self) -> Result<Output, String>;
    /// Runs a task container once, with nothing it prints kept by the
    /// engine, and removes it.
    fn task(&self, container: &str, args: &[&str], input: &[u8]) -> Result<Output, String>;
    /// Runs a command in a container that is up.
    fn exec(&self, container: &str, command: &[&str], input: &[u8]) -> Result<Output, String>;
    /// Copies what is at each path in an image into a directory that is not
    /// there yet. Nothing of the image is run.
    fn copy_out(&self, image: &str, what: &[(&str, &Path)]) -> Result<Output, String>;
    /// The last messages of a container.
    fn logs(&self, container: &str, lines: u32) -> String;
    /// Whether the engine stopped it for taking more memory than it may.
    fn out_of_memory(&self, container: &str) -> bool;
}

/// The project in `dir`.
pub struct Docker {
    dir: PathBuf,
    project: String,
}

impl Docker {
    pub fn new(dir: &Path, project: &str) -> Docker {
        Docker {
            dir: dir.to_path_buf(),
            project: project.to_string(),
        }
    }

    fn docker(&self, args: &[&str], limit: Duration) -> Result<Output, String> {
        let mut c = Command::new("docker");
        c.args(args);
        finish(process::run(c, b"", limit, Group::Shared))
    }

    fn compose(&self, args: &[&str], input: &[u8], limit: Duration) -> Result<Output, String> {
        let mut c = Command::new("docker");
        // Named outright, so that no COMPOSE_… variable of the person who
        // runs it leads elsewhere.
        c.args(["compose", "--progress", "quiet", "--ansi", "never"])
            .arg("--project-directory")
            .arg(&self.dir)
            .arg("--file")
            .arg(self.dir.join("compose.yaml"))
            .args(["--project-name", &self.project])
            .args(args)
            // It would start others with it, or only some.
            .env_remove("COMPOSE_PROFILES");
        finish(process::run(c, input, limit, Group::Shared))
    }

    /// The name a task's container has while it runs: known, so that one a
    /// crash left behind can be cleared away.
    fn task_name(&self, container: &str) -> String {
        format!("{}-{container}-task", self.project)
    }
}

fn finish(run: Result<Output, Failure>) -> Result<Output, String> {
    run.map_err(|f| match f {
        Failure::Missing => "Docker is not installed: there is no `docker` command here".into(),
        Failure::TimedOut(limit) => format!(
            "Docker had not finished after {} minutes and was stopped",
            limit.as_secs().div_ceil(60)
        ),
        Failure::Other(e) => format!("Docker could not be run: {e}"),
    })
}

impl Engine for Docker {
    fn seen(&self) -> Result<Vec<Seen>, String> {
        // Asked of the engine by the project's label, not of Compose: there
        // may be no compose.yaml yet, or no longer the same.
        let project = format!("label=com.docker.compose.project={}", self.project);
        let out = self.docker(
            &[
                "ps",
                "--all",
                "--no-trunc",
                "--quiet",
                "--filter",
                &project,
                "--filter",
                "label=com.docker.compose.oneoff=False",
            ],
            ASK_LIMIT,
        )?;
        let failed =
            |o: &Output| format!("the containers could not be listed: {}", o.stderr.trim());
        if !out.ok() {
            return Err(failed(&out));
        }
        let ids: Vec<&str> = out.stdout.split_whitespace().collect();
        if ids.is_empty() {
            return Ok(Vec::new());
        }
        let mut args = vec!["inspect", "--type", "container"];
        args.extend(&ids);
        let out = self.docker(&args, ASK_LIMIT)?;
        // One that went in between is no failure; what is there is listed.
        if !out.ok() && out.stdout.trim().is_empty() {
            return Err(failed(&out));
        }
        parse_inspect(&out.stdout)
    }

    fn networks(&self) -> Result<Vec<Block>, String> {
        let failed =
            |o: &Output| format!("Docker's networks could not be read: {}", o.stderr.trim());
        let out = self.docker(&["network", "ls", "--quiet", "--no-trunc"], ASK_LIMIT)?;
        if !out.ok() {
            return Err(failed(&out));
        }
        let ids: Vec<&str> = out.stdout.split_whitespace().collect();
        if ids.is_empty() {
            return Ok(Vec::new());
        }
        let format = "{{index .Labels \"com.docker.compose.project\"}}|{{range .IPAM.Config}}{{.Subnet}} {{end}}";
        let mut args = vec!["network", "inspect", "--format", format];
        args.extend(&ids);
        let out = self.docker(&args, ASK_LIMIT)?;
        if !out.ok() && out.stdout.trim().is_empty() {
            return Err(failed(&out));
        }
        Ok(parse_networks(&out.stdout, &self.project))
    }

    fn image_id(&self, image: &str) -> Result<Option<String>, String> {
        let out = self.docker(
            &["image", "inspect", "--format", "{{.Id}}", image],
            ASK_LIMIT,
        )?;
        Ok(out.ok().then(|| out.stdout.trim().to_string()))
    }

    fn tag(&self, image: &str, name: &str) -> Result<Output, String> {
        self.docker(&["image", "tag", image, name], ASK_LIMIT)
    }

    fn pull(&self, image: &str) -> Result<Output, String> {
        self.docker(&["pull", "--quiet", image], PULL_LIMIT)
    }

    fn up(&self, containers: &[&str]) -> Result<Output, String> {
        // Never pulled here: the images were fetched before, where a
        // failure can say which one and why. A container the manifest no
        // longer has goes.
        let mut args = vec!["up", "--detach", "--pull", "never"];
        if containers.is_empty() {
            args.push("--remove-orphans");
        }
        args.extend(containers);
        self.compose(&args, b"", UP_LIMIT)
    }

    fn restart(&self, container: &str) -> Result<Output, String> {
        self.compose(&["restart", container], b"", STOP_LIMIT)
    }

    fn down(&self) -> Result<Output, String> {
        self.compose(&["down", "--remove-orphans"], b"", STOP_LIMIT)
    }

    fn task(&self, container: &str, args: &[&str], input: &[u8]) -> Result<Output, String> {
        let name = self.task_name(container);
        // One left by a run that was stopped. Not there is as good.
        self.docker(&["rm", "--force", "--volumes", &name], STOP_LIMIT)?;
        let mut all = vec!["run", "--rm", "--no-TTY", "--no-deps", "--name", &name];
        all.push(container);
        all.extend(args);
        let out = self.compose(&all, input, UP_LIMIT);
        if out.is_err() {
            let _ = self.docker(&["rm", "--force", "--volumes", &name], STOP_LIMIT);
        }
        out
    }

    fn exec(&self, container: &str, command: &[&str], input: &[u8]) -> Result<Output, String> {
        let mut args = vec!["exec", "--no-TTY", container];
        args.extend(command);
        let out = self.compose(&args, input, EXEC_LIMIT)?;
        match is_down(&out, container) {
            true => Err(format!("{container} does not run: `zerg apply` starts it")),
            false => Ok(out),
        }
    }

    fn copy_out(&self, image: &str, what: &[(&str, &Path)]) -> Result<Output, String> {
        let name = self.task_name("copy");
        let gone = || self.docker(&["rm", "--force", "--volumes", &name], STOP_LIMIT);
        gone()?;
        let create = ["create", "--pull", "never", "--network", "none", "--name"];
        let mut out = self.docker(&[&create[..], &[&name, image]].concat(), ASK_LIMIT)?;
        for (from, to) in what {
            if out.ok() {
                let from = format!("{name}:{from}");
                let to = to.to_string_lossy();
                out = self.docker(&["cp", &from, &to], PULL_LIMIT)?;
            }
        }
        gone()?;
        Ok(out)
    }

    fn logs(&self, container: &str, lines: u32) -> String {
        let name = format!("{}-{container}-1", self.project);
        self.docker(&["logs", "--tail", &lines.to_string(), &name], ASK_LIMIT)
            .map(|o| o.stdout + &o.stderr)
            .unwrap_or_default()
    }

    fn out_of_memory(&self, container: &str) -> bool {
        let name = format!("{}-{container}-1", self.project);
        self.docker(
            &["inspect", "--format", "{{.State.OOMKilled}}", &name],
            ASK_LIMIT,
        )
        .is_ok_and(|o| o.stdout.trim() == "true")
    }
}

/// Whether a command was not run at all, because its container does not.
fn is_down(out: &Output, container: &str) -> bool {
    !out.ok() && out.stderr.trim() == format!("service \"{container}\" is not running")
}

/// What `docker inspect` says of the project's containers.
fn parse_inspect(text: &str) -> Result<Vec<Seen>, String> {
    #[derive(Deserialize)]
    #[serde(rename_all = "PascalCase")]
    struct Row {
        state: State,
        config: Config,
        #[serde(default)]
        host_config: Host,
    }
    #[derive(Deserialize)]
    #[serde(rename_all = "PascalCase")]
    struct State {
        status: String,
        #[serde(default)]
        exit_code: i32,
        #[serde(default)]
        health: Option<Health>,
    }
    #[derive(Deserialize)]
    #[serde(rename_all = "PascalCase")]
    struct Health {
        status: String,
    }
    #[derive(Deserialize)]
    #[serde(rename_all = "PascalCase")]
    struct Config {
        #[serde(default)]
        labels: std::collections::BTreeMap<String, String>,
    }
    #[derive(Deserialize, Default)]
    #[serde(rename_all = "PascalCase")]
    struct Host {
        #[serde(default)]
        port_bindings: Option<std::collections::BTreeMap<String, Option<Vec<Binding>>>>,
    }
    #[derive(Deserialize)]
    #[serde(rename_all = "PascalCase")]
    struct Binding {
        #[serde(default)]
        host_port: String,
    }
    let rows: Vec<Row> = serde_json::from_str(text)
        .map_err(|e| format!("what Docker says of the containers could not be read: {e}"))?;
    let mut seen: Vec<Seen> = rows
        .into_iter()
        .filter_map(|r| {
            let label = |name: &str| r.config.labels.get(name).cloned();
            let name = label("com.docker.compose.service")?;
            let dir = label("com.docker.compose.project.working_dir").unwrap_or_default();
            let mut ports: Vec<u16> = r
                .host_config
                .port_bindings
                .into_iter()
                .flatten()
                .flat_map(|(_, b)| b.into_iter().flatten())
                .filter_map(|b| b.host_port.parse().ok())
                .collect();
            ports.sort_unstable();
            ports.dedup();
            Some(Seen {
                name,
                state: r.state.status,
                health: r.state.health.map(|h| h.status).unwrap_or_default(),
                exit_code: r.state.exit_code,
                ports,
                dir,
            })
        })
        .collect();
    seen.sort_by(|a, b| a.name.cmp(&b.name));
    Ok(seen)
}

/// The addresses in lines of `project|subnet subnet …`, but for `own`'s.
fn parse_networks(text: &str, own: &str) -> Vec<Block> {
    text.lines()
        .filter_map(|l| l.split_once('|'))
        .filter(|(project, _)| *project != own)
        .flat_map(|(_, subnets)| subnets.split_whitespace().filter_map(Block::parse))
        .collect()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn containers_are_read_as_docker_says_them() {
        let seen = parse_inspect(
            r#"[
              {"State": {"Status": "exited", "ExitCode": 0},
               "Config": {"Labels": {"com.docker.compose.service": "prepare"}},
               "HostConfig": {"PortBindings": null}},
              {"State": {"Status": "running", "ExitCode": 0, "Health": {"Status": "healthy", "Log": []}},
               "Config": {"Labels": {"com.docker.compose.service": "caddy",
                                     "com.docker.compose.project.working_dir": "/srv/x"}},
               "HostConfig": {"PortBindings": {
                 "80/tcp": [{"HostIp": "127.0.0.1", "HostPort": "18080"}],
                 "443/tcp": [{"HostIp": "", "HostPort": "18443"}, {"HostIp": "::", "HostPort": "18443"}],
                 "2019/tcp": null}}}
            ]"#,
        )
        .unwrap();
        assert_eq!(seen.len(), 2);
        assert_eq!(seen[0].name, "caddy");
        assert_eq!(seen[0].ports, [18080, 18443]);
        assert_eq!(seen[0].health, "healthy");
        assert_eq!(seen[0].dir, "/srv/x");
        assert_eq!((seen[1].state.as_str(), seen[1].exit_code), ("exited", 0));
        assert!(seen[1].health.is_empty());
        assert!(parse_inspect("Error: no such object").is_err());
    }

    #[test]
    fn a_service_that_is_down_is_told_from_a_command_that_fails() {
        let out = |code, stderr: &str| Output {
            code: Some(code),
            stdout: String::new(),
            stderr: stderr.into(),
        };
        let down = "service \"lair\" is not running\n";
        assert!(is_down(&out(1, down), "lair"));
        assert!(!is_down(&out(1, down), "caddy"));
        assert!(!is_down(&out(1, "no such member\n"), "lair"));
        assert!(!is_down(&out(0, down), "lair"));
    }

    #[test]
    fn the_projects_own_network_is_not_in_its_way() {
        let text = "|172.17.0.0/16 \nzerg|172.31.250.0/24 \nother|10.231.0.0/16 fd00::/64 \n|\n";
        assert_eq!(
            parse_networks(text, "zerg"),
            [
                Block::parse("172.17.0.0/16").unwrap(),
                Block::parse("10.231.0.0/16").unwrap()
            ]
        );
        assert_eq!(parse_networks(text, "trial").len(), 3);
    }
}
