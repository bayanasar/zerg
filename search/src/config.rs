// SPDX-License-Identifier: BSD-3-Clause
//! The configuration file. `config.example.yaml` explains every field.

use std::collections::BTreeSet;
use std::net::SocketAddr;
use std::path::{Path, PathBuf};

use serde::Deserialize;

#[derive(Debug, Clone, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Config {
    #[serde(default = "listen")]
    pub listen: SocketAddr,
    pub engine: Engine,
    pub login: Login,
    pub ca_file: Option<PathBuf>,
    #[serde(default = "five_minutes")]
    pub hide_after_seconds: u64,
    #[serde(default)]
    pub files: Files,
    pub sources: Vec<Source>,
}

#[derive(Debug, Clone, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Engine {
    pub url: String,
    pub key_file: PathBuf,
    #[serde(default = "index")]
    pub index: String,
}

#[derive(Debug, Clone, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Login {
    pub issuer: String,
    pub audience: Vec<String>,
    pub jwks_url: Option<String>,
    #[serde(default = "sub")]
    pub person_claim: String,
    #[serde(default = "groups")]
    pub groups_claim: String,
}

/// What reading one file may take.
#[derive(Debug, Clone, Deserialize)]
#[serde(deny_unknown_fields, default)]
pub struct Files {
    pub largest_mib: u64,
    pub time_limit_seconds: u64,
    pub memory_limit_mib: u64,
    pub at_once: usize,
}

impl Default for Files {
    fn default() -> Self {
        Files {
            largest_mib: 50,
            time_limit_seconds: 60,
            memory_limit_mib: 1024,
            at_once: 2,
        }
    }
}

#[derive(Debug, Clone, Deserialize)]
#[serde(tag = "kind", rename_all = "kebab-case")]
pub enum Source {
    Bookstack(Bookstack),
    S3(S3),
}

#[derive(Debug, Clone, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Bookstack {
    pub name: String,
    pub url: String,
    pub public_url: Option<String>,
    pub token_file: PathBuf,
    #[serde(default = "quarter_minute")]
    pub every_seconds: u64,
    pub barred_role: Option<String>,
}

#[derive(Debug, Clone, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct S3 {
    pub name: String,
    pub endpoint: String,
    #[serde(default = "region")]
    pub region: String,
    pub bucket: String,
    #[serde(default)]
    pub bucket_in_host: bool,
    pub access_key_file: PathBuf,
    pub secret_key_file: PathBuf,
    #[serde(default)]
    pub prefix: String,
    pub link: Option<String>,
    pub readers_file: PathBuf,
    #[serde(default = "minute")]
    pub every_seconds: u64,
}

impl Source {
    pub fn name(&self) -> &str {
        match self {
            Source::Bookstack(source) => &source.name,
            Source::S3(source) => &source.name,
        }
    }

    pub fn every_seconds(&self) -> u64 {
        match self {
            Source::Bookstack(source) => source.every_seconds,
            Source::S3(source) => source.every_seconds,
        }
    }
}

fn listen() -> SocketAddr {
    ([127, 0, 0, 1], 7710).into()
}
fn five_minutes() -> u64 {
    300
}
fn minute() -> u64 {
    60
}
fn quarter_minute() -> u64 {
    15
}
fn index() -> String {
    "documents".into()
}
fn sub() -> String {
    "sub".into()
}
fn groups() -> String {
    "groups".into()
}
fn region() -> String {
    "us-east-1".into()
}

impl Config {
    pub fn read(path: &Path) -> Result<Config, String> {
        let text = std::fs::read_to_string(path)
            .map_err(|error| format!("cannot read {}: {error}", path.display()))?;
        Config::parse(&text).map_err(|error| format!("{}: {error}", path.display()))
    }

    pub fn parse(text: &str) -> Result<Config, String> {
        let config: Config = serde_norway::from_str(text).map_err(|error| error.to_string())?;
        config.check()?;
        Ok(config)
    }

    fn check(&self) -> Result<(), String> {
        let mut names = BTreeSet::new();
        for source in &self.sources {
            let name = source.name();
            // Names go into filters and are compared by the engine.
            let plain = |b: u8| b.is_ascii_lowercase() || b.is_ascii_digit() || b == b'-';
            if name.is_empty() || name.len() > 32 || !name.bytes().all(plain) {
                return Err(format!(
                    "the source name {name:?} is not 1 to 32 small letters, digits and dashes"
                ));
            }
            if !names.insert(name) {
                return Err(format!("two sources are named {name:?}"));
            }
            let every = source.every_seconds();
            if every == 0 || every * 2 > self.hide_after_seconds {
                return Err(format!(
                    "{name} is looked at every {every} seconds: hide_after_seconds must be at \
                     least twice that, or it would be hidden between two looks"
                ));
            }
        }
        for source in &self.sources {
            if let Source::Bookstack(Bookstack {
                barred_role: Some(role),
                ..
            }) = source
            {
                if role.trim().is_empty() {
                    return Err("barred_role is empty: leave it out if there is none".into());
                }
            }
        }
        let audience = &self.login.audience;
        if audience.is_empty() || audience.iter().any(|client| client.trim().is_empty()) {
            return Err("login.audience is empty: whom may tokens be issued for?".into());
        }
        let index = &self.engine.index;
        let plain = |b: u8| b.is_ascii_alphanumeric() || b == b'-' || b == b'_';
        if index.is_empty() || index.len() > 100 || !index.bytes().all(plain) {
            return Err(format!(
                "engine.index {index:?} is not letters, digits, - and _"
            ));
        }
        if self.files.at_once == 0 || self.files.time_limit_seconds == 0 {
            return Err("files.at_once and files.time_limit_seconds must be more than 0".into());
        }
        Ok(())
    }
}

/// A secret from its file, without the line end that editors leave.
pub fn secret(path: &Path) -> Result<String, String> {
    let text = std::fs::read_to_string(path)
        .map_err(|error| format!("cannot read {}: {error}", path.display()))?;
    let secret = text.trim_end_matches(['\r', '\n']);
    if secret.is_empty() {
        return Err(format!("{} is empty", path.display()));
    }
    Ok(secret.to_string())
}

/// The client for everything but the engine: it trusts the install's own
/// certificate authority as well as the public ones.
pub fn http_client(ca_file: Option<&Path>) -> Result<reqwest::Client, String> {
    let mut client = reqwest::Client::builder()
        .connect_timeout(std::time::Duration::from_secs(10))
        .read_timeout(std::time::Duration::from_secs(30))
        .redirect(reqwest::redirect::Policy::none())
        .user_agent(concat!("zerg-search/", env!("CARGO_PKG_VERSION")));
    if let Some(path) = ca_file {
        let pem = std::fs::read(path)
            .map_err(|error| format!("cannot read {}: {error}", path.display()))?;
        let certificates = reqwest::Certificate::from_pem_bundle(&pem)
            .map_err(|error| format!("{}: {error}", path.display()))?;
        for certificate in certificates {
            client = client.add_root_certificate(certificate);
        }
    }
    client.build().map_err(|error| error.to_string())
}

#[cfg(test)]
mod tests {
    use super::*;

    const EXAMPLE: &str = include_str!("../config.example.yaml");

    #[test]
    fn the_example_is_valid() {
        let config = Config::parse(EXAMPLE).unwrap();
        let names: Vec<&str> = config.sources.iter().map(Source::name).collect();
        assert_eq!(names, ["wiki", "files"]);
    }

    #[test]
    fn mistakes_are_named() {
        for (from, to, complaint) in [
            ("name: files", "name: wiki", "two sources are named"),
            ("name: files", "name: 'Files\" OR'", "small letters"),
            (
                "hide_after_seconds: 300",
                "hide_after_seconds: 60",
                "at least twice",
            ),
            ("listen:", "lisen:", "unknown field"),
            ("bucket: documents", "buckets: documents", "unknown field"),
            ("kind: s3", "kind: ftp", "unknown variant"),
            ("audience: [entry]", "audience: []", "audience"),
            ("audience: [entry]", "audience: [entry, '']", "audience"),
            ("barred_role: null", "barred_role: ''", "barred_role"),
        ] {
            assert!(EXAMPLE.contains(from), "{from}");
            let error = Config::parse(&EXAMPLE.replacen(from, to, 1)).unwrap_err();
            assert!(error.contains(complaint), "{to}: {error}");
        }
    }
}
