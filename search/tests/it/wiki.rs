// SPDX-License-Identifier: BSD-3-Clause
//! The wiki connector, with a stand-in that answers as the wiki does.

use std::collections::BTreeMap;
use std::io::Write;
use std::sync::{Arc, Mutex};
use std::time::Duration;

use axum::extract::State;
use axum::http::{HeaderMap, StatusCode, Uri};
use axum::response::{IntoResponse, Response};
use axum::{Json, Router};
use serde_json::{json, Value};
use tokio::net::TcpListener;
use zerg_search::config;
use zerg_search::login::Person;
use zerg_search::passage::Block;
use zerg_search::source::bookstack::BookStack;
use zerg_search::source::{Item, Look, Source, SourceError};

use crate::support::{http, within};

type Shared = Arc<Mutex<Wiki>>;

/// The wiki: roles 1 (admin), 2 (reads everything) and 3 (reads what an entry
/// lets it), with a user of each: 1 "root", 2 "ada", 3 "bo".
#[derive(Default)]
struct Wiki {
    events: Vec<Value>,
    books: Vec<u64>,
    /// With their book.
    chapters: BTreeMap<u64, u64>,
    pages: BTreeMap<u64, Value>,
    rules: BTreeMap<String, Value>,
    roles: BTreeMap<u64, Value>,
    /// Name at the login, and roles.
    users: BTreeMap<u64, (String, Vec<u64>)>,
    /// Paths that answer with an error, by how they begin.
    failing: BTreeMap<String, u16>,
    /// What it says of its limit of requests: allowed, left.
    limit: Option<(u64, u64)>,
    /// Answers 429 this many times.
    refuse: u32,
    /// How long it takes to say who may read something.
    slow: Duration,
    asked: Vec<String>,
    /// Happens as soon as something with this path has been answered.
    meanwhile: Option<(String, Change)>,
}

type Change = Box<dyn FnOnce(&mut Wiki) + Send>;

impl Wiki {
    fn event(&mut self, kind: &str, on: Option<(&str, u64)>, user: u64) {
        let id = self.events.len() as u64 + 1;
        self.events.push(json!({
            "id": id, "type": kind, "created_at": format!("2026-12-01T00:00:{id:02}Z"),
            "user_id": user, "loggable_type": on.map(|on| on.0), "loggable_id": on.map(|on| on.1),
        }));
    }

    fn page(&mut self, id: u64, book: u64, chapter: u64, html: &str) {
        self.pages.insert(
            id,
            json!({
                "id": id, "book_id": book, "chapter_id": chapter, "draft": false, "owned_by": 1,
                "updated_at": format!("2026-12-01T00:00:{:02}.000000Z", self.events.len()),
                "name": format!("Page {id}"), "raw_html": html,
            }),
        );
        self.event("page_update", Some(("page", id)), 1);
    }

    fn rule(&mut self, on: (&str, u64), roles: &[(u64, bool)], others: Option<bool>) {
        let roles: Vec<Value> = roles
            .iter()
            .map(|(id, view)| json!({ "role_id": id, "view": view }))
            .collect();
        let rule = json!({
            "role_permissions": roles,
            "fallback_permissions": { "inheriting": others.is_none(), "view": others },
        });
        self.rules.insert(format!("{}/{}", on.0, on.1), rule);
        self.event("permissions_update", Some(on), 1);
    }

    fn answer(&mut self, path: &str, query: &str) -> Result<Value, u16> {
        self.asked.push(path.to_string());
        if self.refuse > 0 {
            self.refuse -= 1;
            return Err(429);
        }
        if let Some((_, status)) = self
            .failing
            .iter()
            .find(|(start, _)| path.starts_with(start.as_str()))
        {
            return Err(*status);
        }
        let parameter = |name: &str| {
            let mut pairs = query.split('&').filter_map(|pair| pair.split_once('='));
            pairs.find(|(key, _)| *key == name).map(|(_, value)| value)
        };
        let list = |rows: Vec<Value>| {
            let id = |row: &Value| row["id"].as_u64().unwrap();
            let after = parameter("filter[id:gt]").map_or(0, |after| after.parse().unwrap());
            let only = parameter("filter[id]").map(|only| only.parse::<u64>().unwrap());
            let count = parameter("count").map_or(100, |count| count.parse().unwrap());
            let mut rows: Vec<Value> = rows
                .into_iter()
                .filter(|row| id(row) > after && only.is_none_or(|only| only == id(row)))
                .collect();
            rows.sort_by_key(id);
            if parameter("sort") == Some("-id") {
                rows.reverse();
            }
            rows.truncate(count);
            Ok(json!({ "data": rows }))
        };
        let ids = |ids: Vec<u64>| ids.into_iter().map(|id| json!({ "id": id })).collect();
        let (kind, id) = path.split_once('/').unwrap_or((path, ""));
        let number = || id.parse::<u64>().map_err(|_| 404_u16);
        match (kind, id) {
            ("audit-log", "") => list(self.events.clone()),
            ("books", "") => list(ids(self.books.clone())),
            ("chapters", "") => list(ids(self.chapters.keys().copied().collect())),
            ("pages", "") => list(self.pages.values().cloned().collect()),
            ("roles", "") => list(ids(self.roles.keys().copied().collect())),
            ("users", "") => {
                let row = |(id, user): (&u64, &(String, Vec<u64>))| json!({ "id": id, "external_auth_id": user.0 });
                list(self.users.iter().map(row).collect())
            }
            ("pages", _) => self.pages.get(&number()?).cloned().ok_or(404),
            ("content-permissions", _) => {
                let there = match id.split_once('/').unwrap() {
                    ("book", id) => self.books.contains(&id.parse().unwrap()),
                    ("chapter", id) => self.chapters.contains_key(&id.parse().unwrap()),
                    (_, id) => self.pages.contains_key(&id.parse().unwrap()),
                };
                let none = json!({
                    "role_permissions": [],
                    "fallback_permissions": { "inheriting": true, "view": null },
                });
                there
                    .then(|| self.rules.get(id).cloned().unwrap_or(none))
                    .ok_or(404)
            }
            ("roles", _) => {
                let mut role = self.roles.get(&number()?).cloned().ok_or(404_u16)?;
                let has = |user: &&(String, Vec<u64>)| user.1.contains(&number().unwrap());
                let users: Vec<u64> = self
                    .users
                    .iter()
                    .filter(|(_, user)| has(user))
                    .map(|(id, _)| *id)
                    .collect();
                role["users"] = Value::Array(ids(users));
                Ok(role)
            }
            ("users", _) => {
                let (name, roles) = self.users.get(&number()?).ok_or(404_u16)?;
                let roles: Vec<Value> = ids(roles.clone());
                Ok(json!({ "id": number()?, "external_auth_id": name, "roles": roles }))
            }
            _ => Err(404),
        }
    }
}

async fn serve(State(wiki): State<Shared>, uri: Uri, headers: HeaderMap) -> Response {
    if uri.path().starts_with("/api/content-permissions/") {
        let slow = wiki.lock().unwrap().slow;
        tokio::time::sleep(slow).await;
    }
    let mut wiki = wiki.lock().unwrap();
    let mut answer = if headers
        .get("authorization")
        .is_none_or(|token| token != "Token id:secret")
    {
        StatusCode::UNAUTHORIZED.into_response()
    } else {
        let path = uri.path().strip_prefix("/api/").unwrap();
        match wiki.answer(path, uri.query().unwrap_or("")) {
            Ok(answer) => Json(answer).into_response(),
            Err(status) => StatusCode::from_u16(status).unwrap().into_response(),
        }
    };
    let path = uri.path().strip_prefix("/api/").unwrap();
    if let Some((_, change)) = wiki.meanwhile.take_if(|(after, _)| after == path) {
        change(&mut wiki);
    }
    if answer.status() == StatusCode::TOO_MANY_REQUESTS {
        answer
            .headers_mut()
            .insert("retry-after", "1".parse().unwrap());
    }
    if let Some((allowed, left)) = wiki.limit {
        let headers = answer.headers_mut();
        headers.insert("x-ratelimit-limit", allowed.to_string().parse().unwrap());
        headers.insert("x-ratelimit-remaining", left.to_string().parse().unwrap());
    }
    answer
}

struct Here {
    wiki: Shared,
    config: config::Bookstack,
    _token: tempfile::NamedTempFile,
}

/// A wiki with book 1 (pages 1 and, in chapter 1, 2) and book 2 (page 3).
async fn start() -> Here {
    let mut wiki = Wiki {
        books: vec![1, 2],
        chapters: BTreeMap::from([(1, 1)]),
        ..Wiki::default()
    };
    let all = json!(["page-view-all", "access-api"]);
    for (id, system, permissions) in [(1, "admin", all.clone()), (2, "", all), (3, "", json!([]))] {
        let role = json!({
            "display_name": format!("Role {id}"), "system_name": system, "permissions": permissions,
        });
        wiki.roles.insert(id, role);
        let name = ["root", "ada", "bo"][id as usize - 1];
        wiki.users.insert(id, (name.into(), vec![id]));
    }
    wiki.page(1, 1, 0, "<p>one</p>");
    wiki.page(2, 1, 1, "<h2>Two</h2><p>two {{@3}}</p>");
    wiki.page(3, 2, 0, "<p>three</p>");
    let wiki = Arc::new(Mutex::new(wiki));
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let url = format!("http://{}", listener.local_addr().unwrap());
    let app = Router::new().fallback(serve).with_state(wiki.clone());
    tokio::spawn(async { axum::serve(listener, app).await.unwrap() });
    let mut token = tempfile::NamedTempFile::new().unwrap();
    writeln!(token, "id:secret").unwrap();
    let config = config::Bookstack {
        name: "wiki".into(),
        url,
        public_url: Some("https://wiki.example.com/".into()),
        token_file: token.path().into(),
        every_seconds: 10,
        barred_role: None,
    };
    Here {
        wiki,
        config,
        _token: token,
    }
}

impl Here {
    fn connect(&self, note: Option<&str>) -> BookStack {
        BookStack::new(&self.config, http(), note).unwrap()
    }

    fn change(&self, change: impl FnOnce(&mut Wiki)) {
        change(&mut self.wiki.lock().unwrap());
    }

    fn asked(&self) -> Vec<String> {
        std::mem::take(&mut self.wiki.lock().unwrap().asked)
    }
}

async fn look(wiki: &BookStack) -> Look {
    within(30, wiki.look())
        .await
        .unwrap_or_else(|error| panic!("{error}"))
}

/// Which pages this person is let into.
fn sees(wiki: &BookStack, items: &[Item], who: &str) -> Vec<String> {
    let person = Person {
        id: who.into(),
        groups: Default::default(),
    };
    let names = wiki.names(&person);
    let items = items.iter().filter(|item| item.access.lets_in(&names));
    items.map(|item| item.reference.clone()).collect()
}

fn version(items: &[Item], page: &str) -> String {
    items
        .iter()
        .find(|item| item.reference == page)
        .unwrap()
        .version
        .clone()
}

/// Looks so many times at most, until this is what the person may read.
async fn look_until(wiki: &BookStack, times: usize, person: &str, expected: &[&str]) {
    let mut seen = Vec::new();
    for _ in 0..times {
        if let Some(items) = look(wiki).await.items {
            seen = sees(wiki, &items, person);
        }
        if seen == expected {
            return;
        }
    }
    panic!("{person} sees {seen:?} and not {expected:?}");
}

#[tokio::test]
async fn a_change_is_seen_without_asking_for_everything_again() {
    let here = start().await;
    let wiki = here.connect(None);
    let first = look(&wiki).await.items.unwrap();
    assert_eq!(sees(&wiki, &first, "root"), ["1", "2", "3"]);
    assert_eq!(sees(&wiki, &first, "ada"), ["1", "2", "3"]);
    assert_eq!(sees(&wiki, &first, "bo"), [""; 0]);
    assert_eq!(sees(&wiki, &first, "stranger"), [""; 0]);

    // Nothing new: the log is asked, and some permissions are checked again.
    here.asked();
    assert!(look(&wiki).await.items.is_none());
    let asked = here.asked();
    assert_eq!(asked[0], "audit-log");
    assert!(
        asked[1..]
            .iter()
            .all(|path| path.starts_with("content-permissions/")),
        "{asked:?}"
    );

    // An edit: only that page.
    here.change(|wiki| wiki.page(1, 1, 0, "<p>one, edited</p>"));
    let items = look(&wiki).await.items.unwrap();
    assert_ne!(version(&items, "1"), version(&first, "1"));
    assert_eq!(version(&items, "2"), version(&first, "2"));
    let asked = here.asked();
    let (log, rest) = (&asked[0], &asked[1]);
    assert_eq!(
        (log.as_str(), rest.as_str()),
        ("audit-log", "pages"),
        "{asked:?}"
    );

    // Two edits in the same second are two versions.
    here.change(|wiki| {
        wiki.pages.get_mut(&1).unwrap()["raw_html"] = json!("<p>again</p>");
        wiki.event("page_update", Some(("page", 1)), 1);
    });
    let again = look(&wiki).await.items.unwrap();
    assert_ne!(version(&again, "1"), version(&items, "1"));

    // A book is opened to role 3 and closed to role 2: its pages follow, and
    // none of them is asked for.
    here.asked();
    here.change(|wiki| wiki.rule(("book", 1), &[(3, true), (2, false)], None));
    let items = look(&wiki).await.items.unwrap();
    assert_eq!(sees(&wiki, &items, "bo"), ["1", "2"]);
    assert_eq!(sees(&wiki, &items, "ada"), ["3"]);
    assert_eq!(sees(&wiki, &items, "root"), ["1", "2", "3"]);
    let asked = here.asked();
    assert!(asked.contains(&"content-permissions/book/1".to_string()));
    let mut others = asked.iter().filter(|path| *path != "audit-log");
    assert!(
        others.all(|path| path.starts_with("content-permissions/")),
        "{asked:?}"
    );
    // A page in it is closed to everyone.
    here.change(|wiki| wiki.rule(("page", 2), &[], Some(false)));
    let items = look(&wiki).await.items.unwrap();
    assert_eq!(sees(&wiki, &items, "bo"), ["1"]);

    // Gone, together with what the log no longer names.
    here.change(|wiki| {
        wiki.pages.remove(&1);
        wiki.event("page_delete", None, 1);
    });
    let items = look(&wiki).await.items.unwrap();
    assert_eq!(sees(&wiki, &items, "root"), ["2", "3"]);
}

#[tokio::test]
async fn people_and_roles_follow() {
    let here = start().await;
    let wiki = here.connect(None);
    let items = look(&wiki).await.items.unwrap();
    assert_eq!(sees(&wiki, &items, "bo"), [""; 0]);
    // The login puts him into another role when he signs in.
    here.asked();
    here.change(|wiki| {
        wiki.users.get_mut(&3).unwrap().1 = vec![2];
        wiki.event("auth_login", None, 3);
    });
    look(&wiki).await;
    assert_eq!(sees(&wiki, &items, "bo"), ["1", "2", "3"]);
    assert!(here.asked().contains(&"users/3".to_string()));
    // A role loses its right.
    here.change(|wiki| {
        wiki.roles.get_mut(&2).unwrap()["permissions"] = json!([]);
        wiki.event("role_update", None, 1);
    });
    look(&wiki).await;
    assert_eq!(sees(&wiki, &items, "bo"), [""; 0]);
    assert_eq!(sees(&wiki, &items, "ada"), [""; 0]);
}

#[tokio::test]
async fn whoever_is_barred_from_the_wiki_is_barred_here() {
    let mut here = start().await;
    here.config.barred_role = Some("Role 3".into());
    here.change(|wiki| wiki.users.get_mut(&2).unwrap().1 = vec![2, 3]);
    let wiki = here.connect(None);
    let items = look(&wiki).await.items.unwrap();
    assert_eq!(sees(&wiki, &items, "ada"), [""; 0]);
    assert_eq!(sees(&wiki, &items, "root"), ["1", "2", "3"]);
    // A name that is not there bars nobody, which must not go unnoticed.
    here.config.barred_role = Some("Role 33".into());
    let answer = here.connect(None).look().await.err().unwrap();
    assert!(answer.to_string().contains("Role 33"), "{answer}");
}

#[tokio::test]
async fn permissions_that_cannot_be_read_hide_the_page() {
    let here = start().await;
    here.change(|wiki| {
        wiki.failing
            .insert("content-permissions/page/2".into(), 500);
        wiki.failing
            .insert("content-permissions/book/2".into(), 500);
    });
    let wiki = here.connect(None);
    let items = look(&wiki).await.items.unwrap();
    assert_eq!(items.len(), 3);
    assert_eq!(sees(&wiki, &items, "root"), ["1"]);
    // They are asked for again until they can be read.
    here.change(|wiki| wiki.failing.clear());
    let items = look(&wiki).await.items.unwrap();
    assert_eq!(sees(&wiki, &items, "root"), ["1", "2", "3"]);
    // Known, changed, and not to be read again: hidden, too.
    here.change(|wiki| {
        wiki.failing
            .insert("content-permissions/page/2".into(), 500);
        wiki.rule(("page", 2), &[], Some(false));
    });
    let items = look(&wiki).await.items.unwrap();
    assert_eq!(sees(&wiki, &items, "root"), ["1", "3"]);
}

#[tokio::test]
async fn a_wiki_that_does_not_answer_is_down() {
    let here = start().await;
    let wiki = here.connect(None);
    look(&wiki).await;
    for path in ["audit-log", "pages", "books"] {
        here.change(|wiki| {
            wiki.failing.insert(path.into(), 503);
            wiki.event("page_move", Some(("page", 1)), 1);
        });
        let answer = wiki.look().await;
        assert!(matches!(answer, Err(SourceError::Down(_))), "{path}");
        here.change(|wiki| wiki.failing.clear());
    }
    // What happened meanwhile is not forgotten.
    here.change(|wiki| {
        wiki.pages.remove(&1);
    });
    assert_eq!(look(&wiki).await.items.unwrap().len(), 2);

    std::fs::write(&here.config.token_file, "id:wrong").unwrap();
    let answer = here.connect(None).look().await.err().unwrap();
    assert!(answer.to_string().contains("admin role"), "{answer}");
}

#[tokio::test]
async fn a_restart_goes_on_from_the_note() {
    let here = start().await;
    here.change(|wiki| wiki.rule(("page", 3), &[], Some(false)));
    let note = look(&here.connect(None)).await.note.unwrap();
    here.asked();
    here.change(|wiki| wiki.page(1, 1, 0, "<p>edited meanwhile</p>"));
    let wiki = here.connect(Some(&note));
    let items = look(&wiki).await.items.unwrap();
    assert_eq!(sees(&wiki, &items, "ada"), ["1", "2"]);
    let asked = here.asked();
    let checked = asked
        .iter()
        .filter(|path| path.starts_with("content-permissions"))
        .count();
    // Nothing was unknown; the round of checks goes on.
    assert!(
        asked.contains(&"audit-log".to_string()) && checked <= 6,
        "{asked:?}"
    );

    // An older backup of the wiki: the log does not go on where it was.
    here.change(|wiki| {
        wiki.events.truncate(2);
        wiki.events[1]["created_at"] = json!("2026-12-09T00:00:00Z");
        wiki.pages.remove(&3);
        wiki.rules.clear();
    });
    let items = look(&wiki).await.items.unwrap();
    assert_eq!(sees(&wiki, &items, "ada"), ["1", "2"]);
    // A note that is none.
    let wiki = here.connect(Some("{\"last\":3}"));
    assert_eq!(look(&wiki).await.items.unwrap().len(), 2);
}

/// Permissions copied from a shelf to its books are not in the log. The turn
/// of every book to be checked comes, however slow the wiki is, however many
/// requests it allows, and whatever else it does not answer.
#[tokio::test]
async fn what_the_log_does_not_say_is_found_all_the_same() {
    let mut here = start().await;
    here.change(|wiki| {
        wiki.books = (1..=40).collect();
        wiki.page(4, 40, 0, "<p>four</p>");
        wiki.limit = Some((100_000, 99_000));
    });
    here.config.every_seconds = 1;
    let wiki = here.connect(None);
    look_until(&wiki, 20, "ada", &["1", "2", "3", "4"]).await;
    here.change(|wiki| {
        wiki.slow = Duration::from_millis(100);
        wiki.limit = Some((100_000, 1_000));
        wiki.failing
            .insert("content-permissions/page/1".into(), 500);
        wiki.rule(("book", 40), &[], Some(false));
        wiki.events.pop();
    });
    look_until(&wiki, 60, "ada", &["2", "3"]).await;
}

/// A page and its permissions can change together. Neither the old text with
/// the new readers nor the new text with the old ones is ever handed over.
#[tokio::test]
async fn a_page_and_its_readers_are_from_one_moment() {
    let here = start().await;
    let wiki = here.connect(None);
    let first = look(&wiki).await.items.unwrap();
    assert_eq!(sees(&wiki, &first, "ada"), ["1", "2", "3"]);
    // Edited since the look, perhaps for other readers.
    here.change(|wiki| wiki.page(3, 2, 0, "<p>three, and a secret</p>"));
    assert!(wiki.read(&first[2]).await.unwrap().is_none());
    let items = look(&wiki).await.items.unwrap();
    assert!(wiki.read(&items[2]).await.unwrap().is_some());

    // Between the listing and the permissions, page 1 is cleaned and opened.
    here.change(|wiki| {
        wiki.rule(("page", 2), &[], None);
        wiki.rule(("page", 1), &[], None);
        let change: Change = Box::new(|wiki| {
            wiki.page(1, 1, 0, "<p>cleaned</p>");
            wiki.rule(("page", 1), &[(3, true)], None);
        });
        wiki.meanwhile = Some(("pages".into(), change));
    });
    let during = look(&wiki).await.items.unwrap();
    assert_eq!(version(&during, "1"), version(&items, "1"));
    // Until the next look nobody finds it, whichever text is there.
    assert_eq!(sees(&wiki, &during, "bo"), [""; 0]);
    assert_eq!(sees(&wiki, &during, "ada"), ["2", "3"]);
    let after = look(&wiki).await.items.unwrap();
    assert_ne!(version(&after, "1"), version(&items, "1"));
    assert_eq!(sees(&wiki, &after, "bo"), ["1"]);
    assert_eq!(sees(&wiki, &after, "ada"), ["1", "2", "3"]);
}

#[tokio::test]
async fn pages_are_read_as_they_are_stored() {
    let here = start().await;
    here.change(|wiki| {
        wiki.page(4, 2, 0, "<p>a draft</p>");
        wiki.pages.get_mut(&4).unwrap()["draft"] = json!(true);
    });
    let wiki = here.connect(None);
    let items = look(&wiki).await.items.unwrap();
    let references: Vec<&str> = items.iter().map(|item| item.reference.as_str()).collect();
    assert_eq!(references, ["1", "2", "3"]);
    let page = wiki.read(&items[1]).await.unwrap().unwrap();
    assert_eq!(page.title, "Page 2");
    assert_eq!(page.url.unwrap(), "https://wiki.example.com/link/2");
    // Not what `{{@3}}` stands for: page 3 has readers of its own.
    let two = Block::Heading {
        level: 2,
        text: "Two".into(),
    };
    assert_eq!(page.blocks, [two, Block::Text("two ".into())]);
    here.change(|wiki| {
        wiki.pages.remove(&1);
    });
    assert!(wiki.read(&items[0]).await.unwrap().is_none());
}

#[tokio::test]
async fn the_wikis_limit_of_requests_is_kept() {
    let here = start().await;
    here.change(|wiki| wiki.refuse = 2);
    let wiki = here.connect(None);
    let items = look(&wiki).await.items.unwrap();
    assert_eq!(items.len(), 3);
    // Almost none left: pages wait, but changes are still looked for.
    here.change(|wiki| wiki.limit = Some((180, 40)));
    look(&wiki).await;
    assert!(matches!(
        wiki.read(&items[0]).await,
        Err(SourceError::Later)
    ));
    here.change(|wiki| wiki.rule(("book", 1), &[], Some(false)));
    let now = look(&wiki).await.items.unwrap();
    assert_eq!(sees(&wiki, &now, "ada"), ["3"]);
    here.change(|wiki| wiki.limit = Some((180, 170)));
    look(&wiki).await;
    assert!(wiki.read(&items[0]).await.unwrap().is_some());
}
