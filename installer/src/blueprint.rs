// SPDX-License-Identifier: BSD-3-Clause

//! Everything an install is made of, and what bringing it up takes, worked
//! out from the manifest and the answers before anything is done. It is a
//! pure function of the two and the internal network, and holds no secret:
//! it is kept, so that `zerg rollback` can bring up again what ran before,
//! whatever the installer that is asked to would make of the answers now.

use std::collections::{BTreeMap, BTreeSet};

use serde::{Deserialize, Serialize};

use crate::answers::Answers;
use crate::home::Home;
use crate::lair::Lair;
use crate::manifest::{Bundled, Kind, Login, Manifest, Role, Secret};
use crate::network::Subnet;
use crate::render::{self, needed_secrets, render, Rendered};

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Blueprint {
    pub answers: Answers,
    pub network: Subnet,
    pub rendered: Rendered,
    /// The secrets made for it on this machine.
    pub secrets: Vec<Secret>,
    /// Every image it runs.
    pub images: BTreeSet<String>,
    /// Those of them that a bundle brought.
    #[serde(default)]
    pub bundled: Vec<Bundled>,
    /// The containers that run all the time, and those that run once and
    /// must end well.
    pub services: BTreeSet<String>,
    pub jobs: BTreeSet<String>,
    /// Commands run in a container once it is healthy, by container: first
    /// in those the login needs, then, with everything up, in the others.
    pub first: BTreeMap<String, Vec<String>>,
    pub then: BTreeMap<String, Vec<String>>,
    /// How its login is set up, in a tier that has one.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub lair: Option<Lair>,
    /// How a household is let in, in a tier for one.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub home: Option<Home>,
    /// The container that takes the backups.
    pub backup: String,
    pub entry: Entry,
    pub routes: Vec<Route>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub beneath: Vec<Beneath>,
}

/// A path of a route that another service has.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Beneath {
    pub service: String,
    pub container: String,
    /// What is asked of it, and the status it answers with.
    pub url: String,
    pub answers: u16,
}

/// Where the machine lets people in.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Entry {
    pub container: String,
    /// The certificate every computer here must trust, in that container.
    pub ca: Option<String>,
}

/// A service people reach, for the checks and the words at the end.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Route {
    pub name: String,
    pub url: String,
    /// How the start page names it.
    pub title: Option<String>,
    /// Behind the entry's own check: an administrator's console.
    pub console: bool,
    pub login: bool,
}

impl Blueprint {
    /// Every public name: the start page's, and each service's.
    pub fn names(&self) -> Vec<String> {
        std::iter::once(self.answers.portal_domain.clone())
            .chain(self.routes.iter().map(|r| r.name.clone()))
            .collect()
    }

    pub fn new(m: &Manifest, a: &Answers, network: Subnet) -> Result<Blueprint, String> {
        let rendered = render(m, a, network)?;
        let of = |kind: Kind| -> BTreeSet<String> {
            m.wanted(a)
                .filter(|(_, c)| c.kind == kind)
                .map(|(_, c)| c.name.clone())
                .collect()
        };
        let setups = |clients: bool| -> BTreeMap<String, Vec<String>> {
            m.wanted(a)
                .filter(|(_, c)| c.oidc.is_some() == clients)
                .filter_map(|(_, c)| Some((c.name.clone(), c.setup.clone()?)))
                .collect()
        };
        let (_, entry) = m.with_role(Role::Entry).expect("a validated manifest");
        let (_, backup) = m.with_role(Role::Backup).expect("a validated manifest");
        let images: BTreeSet<String> = m.wanted(a).filter_map(|(_, c)| m.image(c, a)).collect();
        let lair = match m.with_role(Role::Login) {
            Some(_) => Some(Lair::new(m, a)?),
            None => None,
        };
        let mut jobs = of(Kind::Job);
        jobs.insert(render::PREPARE.into());
        Ok(Blueprint {
            answers: a.clone(),
            network,
            rendered,
            secrets: needed_secrets(m, a).into_iter().cloned().collect(),
            bundled: m
                .containers()
                .filter_map(|(_, c)| c.bundled.clone())
                .filter(|b| images.contains(&b.name))
                .collect(),
            images,
            services: of(Kind::Service),
            jobs,
            first: setups(false),
            then: setups(true),
            lair,
            home: Home::new(m, a),
            backup: backup.name.clone(),
            entry: Entry {
                container: entry.name.clone(),
                ca: m.own_authority(a).map(|t| t.acme_ca_root.clone()),
            },
            routes: render::routes(m, a)
                .map(|(c, r)| Route {
                    name: a.name_of(&r.host),
                    url: a.public_url(&r.host),
                    title: r.page.as_ref().map(|p| p.title.clone()),
                    console: r.login == Login::ForwardAuth,
                    login: c.role == Some(Role::Login),
                })
                .chain(render::sites(m, a).map(|s| Route {
                    name: a.name_of(&s.host),
                    url: a.public_url(&s.host),
                    title: s.page.as_ref().map(|p| p.title.clone()),
                    console: false,
                    login: false,
                }))
                .collect(),
            beneath: m
                .wanted(a)
                .filter_map(|(s, c)| {
                    let b = c.beneath.as_ref()?;
                    Some(Beneath {
                        service: s.name.clone(),
                        container: c.name.clone(),
                        url: format!("{}{}", a.public_url(&b.host), b.asked),
                        answers: b.answers,
                    })
                })
                .collect(),
        })
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::fake::{answers, blueprint, small};

    /// As the first version of this installer keeps it in `history/`. It is
    /// on machines out there: what no longer reads it can neither change
    /// those installs nor roll them back. A new field needs a default.
    const KEPT: &str = r#"{
      "answers": {
        "version": 1,
        "tier": "base",
        "portal_domain": "zerg.example.com",
        "organisation": "Acme",
        "first_admin": { "name": "Wang Fang", "address": "wang.fang@example.com" },
        "data_dir": "/srv/zerg",
        "backup_dir": "/mnt/backup",
        "model_provider": "none",
        "office": false,
        "windows_landing": "auto",
        "images": { "lair": "registry.example.com/lair:1.0" }
      },
      "network": "172.31.250.0/24",
      "rendered": {
        "files": { "compose.yaml": "name: zerg\n" },
        "env": { "grafana": { "GF_SECURITY_ADMIN_PASSWORD": "grafana-admin-password" } }
      },
      "secrets": [
        { "name": "grafana-admin-password", "format": "alnum", "length": 24 },
        { "name": "wiki-app-key", "format": "laravel-key", "length": null }
      ],
      "images": ["docker.io/library/caddy:2.11.9"],
      "services": ["caddy", "lair"],
      "jobs": ["lair-migrate"],
      "first": { "postgres": ["sh", "/zerg/databases.sh"] },
      "then": {},
      "lair": {
        "container": "lair",
        "task": "lair-apply",
        "needs": ["postgres"],
        "setup": {
          "version": 1,
          "tenant": { "name": "Acme" },
          "domains": ["example.com"],
          "first_admin": { "name": "Wang Fang", "address": "wang.fang@example.com" },
          "key_file": "/var/lib/lair/master.key",
          "services": [
            {
              "key": "wiki",
              "name": "Wiki",
              "kind": "bookstack",
              "redirect_uris": ["https://wiki.zerg.example.com/oidc/callback"],
              "post_logout_uris": [],
              "first_party": true,
              "id_token_alg": "RS256"
            }
          ]
        },
        "hooks": [
          { "key": "wiki", "container": "bookstack", "url": "http://bookstack", "command": ["php"] }
        ]
      },
      "backup": "restic",
      "entry": { "container": "caddy", "ca": "/ca-certs/root_ca.crt" },
      "routes": [
        {
          "name": "login.zerg.example.com",
          "url": "https://login.zerg.example.com",
          "title": "Your account",
          "console": false,
          "login": true
        }
      ]
    }"#;

    #[test]
    fn one_kept_by_the_first_version_can_still_be_read() {
        let b: Blueprint = serde_json::from_str(KEPT).unwrap();
        assert_eq!(b.names(), ["zerg.example.com", "login.zerg.example.com"]);
        assert_eq!(b.answers.project, "zerg");
        assert!(b.lair.is_some());
    }

    #[test]
    fn it_is_the_same_once_kept_and_read() {
        for b in [blueprint(&answers()), small()] {
            let text = serde_json::to_string(&b).unwrap();
            assert_eq!(serde_json::from_str::<Blueprint>(&text).unwrap(), b);
        }
        assert!(small().lair.is_none());
    }
}
