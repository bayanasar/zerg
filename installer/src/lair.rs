// SPDX-License-Identifier: BSD-3-Clause

//! What the installer and the login, Lair, say to each other.
//!
//! `lair apply` is run in a task container of its own. On standard input it
//! gets one line of JSON, [`Setup`]: the organisation, its first
//! administrator, and every service people sign in to through it; then a
//! line with a key and a token for each service whose sessions it may end.
//! What it answers on standard output, [`Answer`], holds secrets: it stays
//! in memory here, and the secrets go into the install's own at once.
//!
//! It can be run again at any time: it changes only what is not yet as it
//! is told, all of it or nothing. A service's secret is given once, when it
//! is registered or when a new one is asked for.

use std::time::Duration;

use serde::{Deserialize, Serialize};

use crate::answers::{Answers, FirstAdmin};
use crate::engine::Engine;
use crate::manifest::{ClientKind, Login, Manifest, Role};
use crate::render::{routes, PREPARE};
use crate::secrets::{client_id, client_secret, Secrets};

/// The claim of a person's tokens that names their roles, and the role of
/// an administrator: the services' settings in the stack name both.
#[cfg(test)]
pub const ROLES: &str = "roles";
#[cfg(test)]
pub const ADMIN: &str = "admin";
/// How long an access token is good for.
#[cfg(test)]
pub const ACCESS_TOKEN_SECONDS: u64 = 600;

/// Where the task keeps what it is given: memory, gone with the container.
const GIVEN: &str = "/run/zerg";
/// How often it is tried while its database does not answer yet, and how
/// long to wait in between.
const TRIES: u32 = 30;
const BETWEEN: Duration = Duration::from_secs(if cfg!(test) { 0 } else { 4 });

/// How the login of an install is set up: all that follows from the
/// manifest and the answers. It holds no secret.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Lair {
    /// The container that serves it.
    pub container: String,
    /// The task that sets it up, and what must be up before that runs.
    task: String,
    pub needs: Vec<String>,
    setup: Setup,
    hooks: Vec<Hook>,
}

/// What the login is told, as `lair apply` takes it.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
struct Setup {
    version: u32,
    tenant: Tenant,
    domains: Vec<String>,
    first_admin: FirstAdmin,
    /// The login's master key: made there the first time, read after.
    key_file: String,
    services: Vec<Client>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
struct Tenant {
    name: String,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
struct Client {
    key: String,
    name: String,
    kind: ClientKind,
    redirect_uris: Vec<String>,
    post_logout_uris: Vec<String>,
    /// One of the install's own: no page asks whether to trust it.
    first_party: bool,
    id_token_alg: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    hook: Option<ClientHook>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
struct ClientHook {
    url: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    source_id: Option<i64>,
    token_file: String,
}

/// A service that keeps sessions of its own, which the login ends when a
/// person's account is closed: where, and how to get the token it needs.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
struct Hook {
    /// The client's key at the login.
    key: String,
    container: String,
    url: String,
    command: Vec<String>,
}

/// What a hook's command prints.
#[derive(Deserialize)]
struct HookToken {
    token: String,
    #[serde(default)]
    source_id: Option<i64>,
}

#[derive(Deserialize)]
struct Answer {
    #[serde(default)]
    first_admin: Option<Admin>,
    services: Vec<Registered>,
}

#[derive(Deserialize)]
struct Registered {
    key: String,
    client_id: String,
    client_secret: Option<String>,
    #[serde(default)]
    hook: Option<String>,
}

/// The first administrator, when this run made them one.
#[derive(Clone, PartialEq, Eq, Deserialize)]
pub struct Admin {
    /// Their id at the login.
    pub member: String,
    /// Where they choose their password. Whoever has it is them: it is
    /// shown once, to the person who runs the installer. None when they
    /// had a password before.
    pub setup_link: Option<String>,
}

impl Lair {
    pub fn new(m: &Manifest, a: &Answers) -> Result<Lair, String> {
        let missing = |what: &str| format!("answers: no {what}: `zerg setup` asks for it");
        let (_, server) = m.with_role(Role::Login).expect("a validated manifest");
        let (_, task) = m.with_role(Role::LoginSetup).expect("a validated manifest");
        let first_admin = a
            .first_admin
            .clone()
            .ok_or_else(|| missing("first administrator"))?;
        let mut services = Vec::new();
        let mut hooks = Vec::new();
        for (_, c) in m.wanted(a) {
            let Some(o) = &c.oidc else { continue };
            // What asks before the consoles signs people in to each of them.
            let hosts: Vec<&str> = match c.role {
                Some(Role::ForwardAuth) => routes(m, a)
                    .filter(|(_, r)| r.login == Login::ForwardAuth)
                    .map(|(_, r)| r.host.as_str())
                    .collect(),
                _ => c.route.iter().map(|r| r.host.as_str()).collect(),
            };
            let at = |path: &String| -> Vec<String> {
                hosts
                    .iter()
                    .map(|h| a.public_url(h) + path)
                    .collect::<Vec<_>>()
            };
            services.push(Client {
                key: o.key.clone(),
                name: o.name.clone(),
                kind: o.kind,
                redirect_uris: at(&o.callback),
                post_logout_uris: o.after_logout.iter().flat_map(at).collect(),
                first_party: true,
                id_token_alg: "RS256".into(),
                hook: None,
            });
            if let Some(h) = &o.hook {
                hooks.push(Hook {
                    key: o.key.clone(),
                    container: c.name.clone(),
                    url: h.url.clone(),
                    command: h.command.clone(),
                });
            }
        }
        services.sort_by(|x, y| x.key.cmp(&y.key));
        Ok(Lair {
            container: server.name.clone(),
            task: task.name.clone(),
            // The task is run alone, which starts none of these for it.
            needs: task
                .depends_on
                .iter()
                .cloned()
                .chain(
                    task.mounts
                        .iter()
                        .any(|mt| mt.owner.is_some())
                        .then(|| PREPARE.to_string()),
                )
                .collect(),
            setup: Setup {
                version: 1,
                tenant: Tenant {
                    name: a
                        .organisation
                        .clone()
                        .ok_or_else(|| missing("organisation"))?,
                },
                domains: first_admin
                    .address
                    .split_once('@')
                    .map(|(_, domain)| domain.to_string())
                    .into_iter()
                    .collect(),
                first_admin,
                key_file: m
                    .login_key_file()
                    .expect("a validated manifest")
                    .to_string(),
                services,
            },
            hooks,
        })
    }

    /// The keys of its clients.
    fn clients(&self) -> impl Iterator<Item = &str> {
        self.setup.services.iter().map(|s| s.key.as_str())
    }

    /// Its clients, each with an address people are sent back to.
    pub fn redirects(&self) -> impl Iterator<Item = (&str, &str)> {
        self.setup.services.iter().map(|s| {
            let first = s.redirect_uris.first().map_or("", String::as_str);
            (s.key.as_str(), first)
        })
    }

    /// Registers every service, and keeps the ids and secrets the login
    /// makes for them. One whose secret is not here, or that `renew` names,
    /// gets a new one; the old one stops working. Returns the keys of the
    /// services whose sessions the login cannot end yet.
    ///
    /// `admin` is the first administrator, if this made them one: set even
    /// when something after that fails, since their link is given once.
    pub fn register(
        &self,
        engine: &dyn Engine,
        secrets: &mut Secrets,
        renew: &[String],
        admin: &mut Option<Admin>,
    ) -> Result<Vec<String>, String> {
        let mut rotate: Vec<String> = self
            .clients()
            .filter(|k| {
                secrets.get(&client_id(k)).is_none()
                    || secrets.get(&client_secret(k)).is_none()
                    || renew.iter().any(|r| r == k)
            })
            .map(str::to_string)
            .collect();
        for last in [false, true] {
            let answer = self.run(engine, secrets, &self.setup, &[], &rotate)?;
            if answer.first_admin.is_some() {
                *admin = answer.first_admin;
            }
            rotate.clear();
            for s in &answer.services {
                match &s.client_secret {
                    Some(secret) => {
                        secrets.keep(&client_secret(&s.key), secret)?;
                        secrets.keep(&client_id(&s.key), &s.client_id)?;
                    }
                    // The secret here is another client's: of a login that
                    // is no longer there, say.
                    None if secrets.get(&client_id(&s.key)) != Some(&s.client_id) => {
                        rotate.push(s.key.clone());
                    }
                    None => {}
                }
            }
            if rotate.is_empty() || last {
                return Ok(answer
                    .services
                    .into_iter()
                    .filter(|s| s.hook.is_none())
                    .map(|s| s.key)
                    .filter(|k| self.hooks.iter().any(|h| h.key == *k))
                    .collect());
            }
        }
        unreachable!("the second time is the last")
    }

    /// Gives the login a token for each service of `keys`, with which it
    /// ends the sessions of a person whose account is closed. The services
    /// must be up.
    pub fn hook(
        &self,
        engine: &dyn Engine,
        secrets: &Secrets,
        keys: &[String],
    ) -> Result<(), String> {
        let mut setup = self.setup.clone();
        let mut tokens = Vec::new();
        for h in self.hooks.iter().filter(|h| keys.contains(&h.key)) {
            let command: Vec<&str> = h.command.iter().map(String::as_str).collect();
            let out = engine.exec(&h.container, &command, b"")?;
            let unread = |why: &str| {
                format!(
                    "{} gave the login no way to end its sessions: {why}",
                    h.container
                )
            };
            if !out.ok() {
                return Err(unread(&secrets.hide(last_line(&out.stderr))));
            }
            // What was printed is not repeated: it holds the token.
            let given: HookToken = serde_json::from_str(out.stdout.trim())
                .map_err(|_| unread("its answer could not be read"))?;
            if given.token.is_empty() || given.token.contains(char::is_whitespace) {
                return Err(unread("its token is not one word"));
            }
            for s in setup.services.iter_mut().filter(|s| s.key == h.key) {
                s.hook = Some(ClientHook {
                    url: h.url.clone(),
                    source_id: given.source_id,
                    token_file: format!("{GIVEN}/{}", h.key),
                });
            }
            tokens.push((h.key.clone(), given.token));
        }
        self.run(engine, secrets, &setup, &tokens, &[]).map(|_| ())
    }

    /// A new link for a person to choose their password with. One given
    /// before stops working.
    pub fn link(
        &self,
        engine: &dyn Engine,
        secrets: &Secrets,
        member: &str,
    ) -> Result<String, String> {
        let out = engine.exec(&self.container, &["lair", "setup-link", member], b"")?;
        let link = out.stdout.trim();
        if out.ok() && link.starts_with("https://") && !link.contains(char::is_whitespace) {
            Ok(link.to_string())
        } else {
            Err(format!(
                "the login gave no link: {}",
                secrets.hide(last_line(&out.stderr))
            ))
        }
    }

    fn run(
        &self,
        engine: &dyn Engine,
        secrets: &Secrets,
        setup: &Setup,
        tokens: &[(String, String)],
        rotate: &[String],
    ) -> Result<Answer, String> {
        let mut input = serde_json::to_string(setup).expect("the setup serialises") + "\n";
        for (key, token) in tokens {
            input += &format!("{key} {token}\n");
        }
        let args: Vec<&str> = rotate.iter().flat_map(|k| ["--rotate", k]).collect();
        for _ in 0..TRIES {
            let out = engine.task(&self.task, &args, input.as_bytes())?;
            let why = || secrets.hide(last_line(&out.stderr));
            match out.code {
                Some(0) => {
                    // Where it goes wrong, and not what is there: the
                    // answer holds secrets.
                    return serde_json::from_str(&out.stdout).map_err(|e| {
                        format!(
                            "the login's answer could not be read, from line {}, column {}: is its image of another version?",
                            e.line(),
                            e.column()
                        )
                    });
                }
                Some(3) => std::thread::sleep(BETWEEN),
                Some(2) => {
                    return Err(format!(
                        "the login does not take what it was told: {}",
                        why()
                    ))
                }
                _ => return Err(format!("the login could not be set up: {}", why())),
            }
        }
        Err("the login's database did not answer in time: run this again".into())
    }
}

/// The last line of what a program said: where it says why it failed.
fn last_line(text: &str) -> &str {
    text.lines()
        .rev()
        .map(str::trim)
        .find(|l| !l.is_empty())
        .unwrap_or("it did not say why")
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::answers::Provider;
    use crate::fake::{answers, blueprint, Fake};
    use crate::files::Scratch;

    struct Dir(Scratch);

    impl Dir {
        fn new(name: &str) -> Dir {
            Dir(Scratch::new(&format!("lair-{name}")))
        }

        fn secrets(&self) -> Secrets {
            Secrets::open(&self.0, &[]).unwrap().0
        }
    }

    fn known(s: &Secrets, key: &str) -> (Option<String>, Option<String>) {
        (
            s.get(&client_id(key)).map(str::to_string),
            s.get(&client_secret(key)).map(str::to_string),
        )
    }

    #[test]
    fn the_login_is_told_who_and_what_there_is() {
        let mut a = answers();
        a.entry.https_port = 8443;
        a.model_provider = Provider::Kimi;
        let l = Lair::new(&Manifest::base(), &a).unwrap();
        let told = serde_json::to_value(&l.setup).unwrap();
        assert_eq!(told["version"], 1);
        assert_eq!(told["tenant"]["name"], "Acme");
        assert_eq!(told["domains"], serde_json::json!(["acme.example"]));
        assert_eq!(told["first_admin"]["address"], "wang.fang@acme.example");
        assert_eq!(told["key_file"], "/var/lib/lair/master.key");
        let service = |key: &str| {
            let all = told["services"].as_array().unwrap();
            all.iter().find(|s| s["key"] == key).unwrap().clone()
        };
        // Each console behind the entry's check signs in at its own name.
        assert_eq!(
            service("entry")["redirect_uris"],
            serde_json::json!([
                "https://gateway.zerg.internal:8443/oauth2/callback",
                "https://objects.zerg.internal:8443/oauth2/callback"
            ])
        );
        let wiki = service("wiki");
        assert_eq!(wiki["kind"], "bookstack");
        assert_eq!(wiki["first_party"], true);
        assert_eq!(
            wiki["redirect_uris"],
            serde_json::json!(["https://wiki.zerg.internal:8443/oidc/callback"])
        );
        assert_eq!(
            wiki["post_logout_uris"],
            serde_json::json!(["https://wiki.zerg.internal:8443/login?prevent_auto_init=true"])
        );
        // The token it needs to end sessions is told later, when there is one.
        assert!(wiki.get("hook").is_none());
        // Its key's directory must be its own before it can write there.
        assert_eq!(l.needs, ["postgres", "lair-migrate", "prepare"]);

        a.first_admin = None;
        assert!(Lair::new(&Manifest::base(), &a)
            .unwrap_err()
            .contains("zerg setup"));
    }

    #[test]
    fn each_service_gets_its_id_and_secret_once() {
        let dir = Dir::new("once");
        let b = blueprint(&answers());
        let engine = Fake::new(&b);
        let mut secrets = dir.secrets();
        let mut admin = None;
        let without = b
            .lair
            .as_ref()
            .unwrap()
            .register(&engine, &mut secrets, &[], &mut admin)
            .unwrap();
        assert_eq!(without, ["wiki"], "only the wiki has a hook");
        let admin = admin.unwrap();
        assert_eq!(admin.member, "mem_1");
        assert!(admin.setup_link.unwrap().contains("#token="));
        let first = known(&secrets, "metrics");
        assert!(first.0.is_some() && first.1.is_some());

        // Again, with what is on the disk: nothing is asked for anew.
        engine.log();
        let mut secrets = dir.secrets();
        let mut admin = None;
        b.lair
            .as_ref()
            .unwrap()
            .register(&engine, &mut secrets, &[], &mut admin)
            .unwrap();
        assert!(admin.is_none());
        assert_eq!(engine.log(), ["task lair-apply"]);
        assert_eq!(known(&secrets, "metrics"), first);
    }

    #[test]
    fn a_secret_that_is_not_here_is_made_anew_and_no_other() {
        let dir = Dir::new("anew");
        let b = blueprint(&answers());
        let engine = Fake::new(&b);
        let mut secrets = dir.secrets();
        b.lair
            .as_ref()
            .unwrap()
            .register(&engine, &mut secrets, &[], &mut None)
            .unwrap();
        let (wiki, metrics) = (known(&secrets, "wiki"), known(&secrets, "metrics"));
        std::fs::remove_file(dir.0.join(client_secret("wiki"))).unwrap();
        engine.log();
        let mut secrets = dir.secrets();
        let renew = ["metrics".to_string()];
        b.lair
            .as_ref()
            .unwrap()
            .register(&engine, &mut secrets, &renew, &mut None)
            .unwrap();
        assert_eq!(
            engine.log(),
            ["task lair-apply --rotate metrics --rotate wiki"]
        );
        assert_eq!(known(&secrets, "wiki").0, wiki.0, "the same client");
        assert_ne!(known(&secrets, "wiki").1, wiki.1);
        assert_ne!(
            known(&secrets, "metrics").1,
            metrics.1,
            "as it was asked to"
        );
        for key in ["entry", "metrics", "wiki"] {
            let there = engine.world().login.clients[key].clone();
            assert_eq!(known(&secrets, key), (Some(there.id), Some(there.secret)));
        }
    }

    #[test]
    fn a_secret_of_another_login_is_not_kept() {
        let dir = Dir::new("other");
        let b = blueprint(&answers());
        let engine = Fake::new(&b);
        let mut secrets = dir.secrets();
        b.lair
            .as_ref()
            .unwrap()
            .register(&engine, &mut secrets, &[], &mut None)
            .unwrap();
        // The login's database is another now: it knows a wiki, and it is
        // not the one whose secret is here.
        {
            let mut w = engine.world();
            w.login.admin = None;
            let wiki = w.login.clients.get_mut("wiki").unwrap();
            wiki.id = "svc_another".into();
            wiki.secret = "another-secret".into();
        }
        engine.log();
        let mut admin = None;
        b.lair
            .as_ref()
            .unwrap()
            .register(&engine, &mut secrets, &[], &mut admin)
            .unwrap();
        assert_eq!(
            engine.log(),
            ["task lair-apply", "task lair-apply --rotate wiki"]
        );
        let there = engine.world().login.clients["wiki"].clone();
        assert_eq!(there.id, "svc_another");
        assert_eq!(
            known(&secrets, "wiki"),
            (Some(there.id), Some(there.secret))
        );
        // Made in the first of the two rounds, and not lost in the second.
        assert!(admin.unwrap().setup_link.is_some());
    }

    #[test]
    fn the_first_administrator_is_told_even_if_the_rest_fails() {
        let dir = Dir::new("told");
        let b = blueprint(&answers());
        let engine = Fake::new(&b);
        let mut secrets = dir.secrets();
        for key in ["entry", "metrics", "wiki"] {
            secrets.keep(&client_id(key), "svc_old").unwrap();
            secrets.keep(&client_secret(key), "an old secret").unwrap();
            let c = crate::fake::Client {
                id: "svc_new".into(),
                secret: "x".into(),
                hook: false,
            };
            engine.world().login.clients.insert(key.into(), c);
        }
        let broken = ("task lair-apply --rotate".into(), "lair: no".into());
        engine.world().broken.extend([broken]);
        let mut admin = None;
        let e = b
            .lair
            .as_ref()
            .unwrap()
            .register(&engine, &mut secrets, &[], &mut admin)
            .unwrap_err();
        assert!(e.contains("lair: no"), "{e}");
        assert_eq!(admin.unwrap().member, "mem_1");
    }

    #[test]
    fn the_wiki_gives_a_token_and_the_login_gets_it_in_a_file() {
        let dir = Dir::new("hook");
        let b = blueprint(&answers());
        let engine = Fake::new(&b);
        let mut secrets = dir.secrets();
        let without = b
            .lair
            .as_ref()
            .unwrap()
            .register(&engine, &mut secrets, &[], &mut None)
            .unwrap();
        b.lair
            .as_ref()
            .unwrap()
            .hook(&engine, &secrets, &without)
            .unwrap();
        {
            let w = engine.world();
            assert_eq!(w.login.tokens, ["wiki an-id:a-secret"]);
            let services = w.login.told["services"].as_array().unwrap();
            let hooks: Vec<_> = services.iter().filter_map(|s| s.get("hook")).collect();
            assert_eq!(
                hooks,
                [&serde_json::json!({
                    "url": "http://bookstack",
                    "token_file": "/run/zerg/wiki"
                })]
            );
            assert!(!w.login.told.to_string().contains("a-secret"));
            // Nor is it an argument, which the machine's users can read.
            assert!(!w.log.iter().any(|l| l.contains("a-secret")), "{:?}", w.log);
        }
        let without = b
            .lair
            .as_ref()
            .unwrap()
            .register(&engine, &mut secrets, &[], &mut None)
            .unwrap();
        assert!(without.is_empty());
    }

    #[test]
    fn its_database_is_waited_for_but_not_for_ever() {
        let dir = Dir::new("wait");
        let b = blueprint(&answers());
        let engine = Fake::new(&b);
        let mut secrets = dir.secrets();
        engine.world().login.codes.extend([3, 3]);
        b.lair
            .as_ref()
            .unwrap()
            .register(&engine, &mut secrets, &[], &mut None)
            .unwrap();
        assert_eq!(engine.log().len(), 3);
        engine.world().login.codes.extend([3; 100]);
        let e = b
            .lair
            .as_ref()
            .unwrap()
            .register(&engine, &mut secrets, &[], &mut None)
            .unwrap_err();
        assert!(e.contains("in time"), "{e}");
        assert_eq!(engine.log().len(), TRIES as usize);
    }

    #[test]
    fn what_it_says_when_it_fails_is_told_without_secrets() {
        let dir = Dir::new("said");
        let b = blueprint(&answers());
        let engine = Fake::new(&b);
        let mut secrets = dir.secrets();
        secrets
            .keep("login-db-password", "hunter2-hunter2")
            .unwrap();
        for (code, how) in [(1, "could not be set up"), (2, "does not take")] {
            engine.world().login.codes.push_back(code);
            let e = b
                .lair
                .as_ref()
                .unwrap()
                .register(&engine, &mut secrets, &[], &mut None)
                .unwrap_err();
            assert!(e.contains(how) && e.contains("this is why"), "{e}");
            assert!(!e.contains("something is wrong"), "only the last line: {e}");
        }
        let said = "x\npassword hunter2-hunter2 refused\n".to_string();
        engine.world().broken.insert("task".into(), said);
        let e = b
            .lair
            .as_ref()
            .unwrap()
            .register(&engine, &mut secrets, &[], &mut None)
            .unwrap_err();
        assert!(e.contains("password [hidden] refused"), "{e}");
    }

    #[test]
    fn an_answer_that_cannot_be_read_is_not_repeated() {
        let dir = Dir::new("unread");
        let b = blueprint(&answers());
        let engine = Fake::new(&b);
        engine.world().login.says = Some("{\"services\": \"a-secret\"}".into());
        let e = b
            .lair
            .as_ref()
            .unwrap()
            .register(&engine, &mut dir.secrets(), &[], &mut None)
            .unwrap_err();
        assert!(e.contains("could not be read"), "{e}");
        assert!(!e.contains("a-secret"), "{e}");
    }

    #[test]
    fn a_link_is_one_or_an_error() {
        let dir = Dir::new("link");
        let b = blueprint(&answers());
        let engine = Fake::new(&b);
        let secrets = dir.secrets();
        let link = b
            .lair
            .as_ref()
            .unwrap()
            .link(&engine, &secrets, "mem_7")
            .unwrap();
        assert_eq!(link, "https://login/login/setup#token=mem_7");
        let broken = ("exec lair".into(), "lair: no such member".into());
        engine.world().broken.extend([broken]);
        let e = b
            .lair
            .as_ref()
            .unwrap()
            .link(&engine, &secrets, "mem_7")
            .unwrap_err();
        assert!(e.contains("no such member"), "{e}");
    }
}
