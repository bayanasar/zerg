// SPDX-License-Identifier: BSD-3-Clause
//! BookStack, by its API.
//!
//! The connector keeps a small copy of the wiki in memory ([`Mirror`]): which
//! books, chapters and pages there are, and what permissions are set on each.
//! A look reads the wiki's audit log from where the last one stopped, and
//! asks again only for what the events name. From the mirror follows, by the
//! wiki's own rule ([`access`]), who may read each page, so a change to a
//! book reaches all its pages without asking for any of them.
//!
//! Two things are not in the audit log: permissions copied from a shelf to
//! its books, and the pages a deletion or a restored backup takes along. So
//! events other than plain edits list the wiki again, and every look checks
//! the permissions of a few books and pages that have waited longest.
//!
//! Permissions that are not known, not yet or because reading them failed,
//! let nobody in. Nor does a page that was edited during a look: its text and
//! its permissions may have changed together, and the look may have seen one
//! as it was before and the other as it is now.

use std::collections::{BTreeMap, BTreeSet, HashMap, HashSet, VecDeque};
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Arc, RwLock};
use std::time::{Duration, Instant};

use async_trait::async_trait;
use futures_util::StreamExt;
use reqwest::StatusCode;
use serde::de::DeserializeOwned;
use serde::{Deserialize, Serialize};

use super::{unreachable, Document, Item, Look, Source, SourceError};
use crate::access::{Access, Names};
use crate::config;
use crate::html;
use crate::id::Name;
use crate::login::Person;

/// The most the wiki returns in one listing.
const PAGE: usize = 500;
/// Requests at once.
const AT_ONCE: usize = 4;
/// People and roles are read again at least this often: changes that the
/// wiki makes by itself, following the login's groups, are not all logged.
const PEOPLE: Duration = Duration::from_secs(600);
/// The mirror is handed over to be kept no more often than this. If the
/// service stops in between, the audit log is read again from the older one.
const NOTE: Duration = Duration::from_secs(300);

pub struct BookStack {
    name: Arc<str>,
    http: reqwest::Client,
    url: String,
    public_url: String,
    token: String,
    barred_role: Option<String>,
    /// How long one look may go on reading permissions it does not know yet.
    patience: Duration,
    state: tokio::sync::Mutex<State>,
    people: RwLock<Arc<People>>,
    /// Requests the wiki still allows this minute, and how many it allows in
    /// all, as it says itself with every answer.
    left: AtomicU64,
    allowed: AtomicU64,
}

/// What only the looks use, one at a time.
#[derive(Default)]
struct State {
    mirror: Mirror,
    /// Whether the mirror has been handed over since the service started.
    told: bool,
    noted: Option<Instant>,
    /// The mirror has changed since it was last handed over to be kept.
    unkept: bool,
    listed: Option<Instant>,
    people: Option<Instant>,
    /// Entities in the order their permissions are checked again.
    rounds: [VecDeque<Entity>; 2],
}

/// The wiki as last seen.
#[derive(Debug, Clone, Default, PartialEq, Serialize, Deserialize)]
struct Mirror {
    /// The last event of the audit log that is taken into account.
    last: Option<Event>,
    books: BTreeMap<u64, Book>,
    chapters: BTreeMap<u64, Chapter>,
    pages: BTreeMap<u64, Page>,
}

#[derive(Debug, Clone, Default, PartialEq, Serialize, Deserialize)]
struct Book {
    rules: Option<Rules>,
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
struct Chapter {
    rules: Option<Rules>,
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
struct Page {
    book: u64,
    /// 0: directly in the book.
    chapter: u64,
    owner: Option<u64>,
    updated_at: String,
    /// The last event that edited it. Two edits can fall into one second.
    edit: u64,
    rules: Option<Rules>,
}

/// The permissions set on one book, chapter or page. The default is none:
/// what is above decides.
#[derive(Debug, Clone, Default, PartialEq, Serialize, Deserialize)]
struct Rules {
    /// By role, whether it may view.
    #[serde(default, skip_serializing_if = "BTreeMap::is_empty")]
    roles: BTreeMap<u64, bool>,
    /// Whether everyone else may. `None`: what is above decides for them.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    others: Option<bool>,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, PartialOrd, Ord)]
enum Entity {
    Book(u64),
    Chapter(u64),
    Page(u64),
}

#[derive(Debug, Clone, Default)]
struct People {
    /// By the id the login knows them by.
    ids: HashMap<String, u64>,
    users: HashMap<u64, BTreeSet<u64>>,
    roles: HashMap<u64, Role>,
}

#[derive(Debug, Clone, Default)]
struct Role {
    admin: bool,
    /// Nobody with this role uses the wiki.
    barred: bool,
    views_all: bool,
    views_own: bool,
}

// What the wiki answers.

#[derive(Deserialize)]
struct Listing<T> {
    data: Vec<T>,
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
struct Event {
    id: u64,
    #[serde(rename = "type")]
    kind: String,
    created_at: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    user_id: Option<u64>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    loggable_id: Option<u64>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    loggable_type: Option<String>,
}

#[derive(Deserialize)]
struct Listed {
    id: u64,
}

#[derive(Deserialize)]
struct ListedPage {
    id: u64,
    book_id: u64,
    chapter_id: Option<u64>,
    draft: bool,
    owned_by: Option<u64>,
    updated_at: String,
}

#[derive(Deserialize)]
struct Content {
    name: String,
    updated_at: String,
    raw_html: String,
    #[serde(default)]
    draft: bool,
}

#[derive(Deserialize)]
struct Permissions {
    role_permissions: Vec<RolePermission>,
    fallback_permissions: Fallback,
}

#[derive(Deserialize)]
struct RolePermission {
    role_id: u64,
    view: bool,
}

#[derive(Deserialize)]
struct Fallback {
    inheriting: bool,
    view: Option<bool>,
}

#[derive(Deserialize)]
struct RoleAnswer {
    display_name: String,
    system_name: Option<String>,
    permissions: Vec<String>,
    users: Vec<Listed>,
}

#[derive(Deserialize)]
struct ListedUser {
    id: u64,
    external_auth_id: Option<String>,
}

#[derive(Deserialize)]
struct UserAnswer {
    id: u64,
    external_auth_id: Option<String>,
    roles: Vec<Listed>,
}

/// Something of a listing, for paging through it.
trait HasId {
    fn id(&self) -> u64;
}

macro_rules! has_id {
    ($($kind:ty),*) => { $(impl HasId for $kind { fn id(&self) -> u64 { self.id } })* };
}
has_id!(Event, Listed, ListedPage, ListedUser);

impl BookStack {
    pub fn new(
        config: &config::Bookstack,
        http: reqwest::Client,
        note: Option<&str>,
    ) -> Result<BookStack, String> {
        let token = config::secret(&config.token_file)?;
        if !token.contains(':') {
            return Err(format!(
                "{} does not hold ID:SECRET",
                config.token_file.display()
            ));
        }
        let url = config.url.trim_end_matches('/').to_string();
        let public_url = config
            .public_url
            .as_deref()
            .unwrap_or(&url)
            .trim_end_matches('/');
        // A note that cannot be read is no more than a slower start.
        let mirror = note
            .and_then(|note| serde_json::from_str(note).ok())
            .unwrap_or_default();
        Ok(BookStack {
            name: config.name.as_str().into(),
            http,
            public_url: public_url.to_string(),
            url,
            token: format!("Token {token}"),
            barred_role: config.barred_role.clone(),
            // The other half of the time is for reading pages.
            patience: Duration::from_secs(config.every_seconds) / 2,
            state: tokio::sync::Mutex::new(State {
                mirror,
                ..State::default()
            }),
            people: RwLock::default(),
            left: AtomicU64::new(u64::MAX),
            allowed: AtomicU64::new(0),
        })
    }

    /// Whether requests that can wait should. The rest of what the wiki
    /// allows in a minute is kept for finding out what has changed.
    fn busy(&self) -> bool {
        self.left.load(Ordering::Relaxed) < self.allowed.load(Ordering::Relaxed) / 4
    }

    /// `None`: there is no such thing (any more).
    async fn get<T: DeserializeOwned>(&self, path: &str) -> Result<Option<T>, SourceError> {
        let down = |what: String| Err(SourceError::Down(format!("{path}: {what}")));
        for attempt in 0.. {
            let response = self
                .http
                .get(format!("{}/api/{path}", self.url))
                .header(reqwest::header::AUTHORIZATION, &self.token)
                .timeout(Duration::from_secs(30))
                .send()
                .await
                .map_err(|error| unreachable(path, error))?;
            let number = |name: &str| -> Option<u64> {
                response
                    .headers()
                    .get(name)?
                    .to_str()
                    .ok()?
                    .trim()
                    .parse()
                    .ok()
            };
            if let (Some(allowed), Some(left)) =
                (number("x-ratelimit-limit"), number("x-ratelimit-remaining"))
            {
                self.allowed.store(allowed, Ordering::Relaxed);
                self.left.store(left, Ordering::Relaxed);
            }
            let status = response.status();
            return match status {
                StatusCode::OK => match response.json().await {
                    Ok(answer) => Ok(Some(answer)),
                    Err(error) => Err(unreachable(path, error)),
                },
                StatusCode::NOT_FOUND => Ok(None),
                StatusCode::TOO_MANY_REQUESTS if attempt < 2 => {
                    let wait = number("retry-after").unwrap_or(10).clamp(1, 60);
                    tokio::time::sleep(Duration::from_secs(wait)).await;
                    continue;
                }
                StatusCode::UNAUTHORIZED | StatusCode::FORBIDDEN => down(format!(
                    "{status}: the token must be of a user with the admin role, who may use the API"
                )),
                StatusCode::INTERNAL_SERVER_ERROR => {
                    Err(SourceError::Document(format!("{path}: {status}")))
                }
                _ => down(status.to_string()),
            };
        }
        unreachable!("the loop returns")
    }

    /// Everything of a kind with an id greater than `after`, in order. Paging
    /// goes by id and not by position, so that nothing is missed when
    /// something before it is deleted meanwhile.
    async fn list<T: DeserializeOwned + HasId>(
        &self,
        kind: &str,
        after: Option<u64>,
    ) -> Result<Vec<T>, SourceError> {
        let mut out: Vec<T> = Vec::new();
        loop {
            let after = out.last().map(HasId::id).or(after);
            let after = after
                .map(|id| format!("&filter[id:gt]={id}"))
                .unwrap_or_default();
            let path = format!("{kind}?count={PAGE}&sort=id{after}");
            let page: Option<Listing<T>> = self.get(&path).await?;
            let Some(page) = page else {
                return Err(SourceError::Down(format!(
                    "{kind}: this wiki has no such API"
                )));
            };
            let last = page.data.len() < PAGE;
            out.extend(page.data);
            if last {
                return Ok(out);
            }
        }
    }

    async fn newest_event(&self) -> Result<Option<Event>, SourceError> {
        let newest: Option<Listing<Event>> = self.get("audit-log?count=1&sort=-id").await?;
        Ok(newest.and_then(|listing| listing.data.into_iter().next()))
    }

    /// Events after the last one known, or `None` if that one is no longer
    /// there: then this is not the wiki it was, but an older backup of it.
    async fn events(&self, last: &Event) -> Result<Option<Vec<Event>>, SourceError> {
        let before = last.id.saturating_sub(1);
        let mut events: Vec<Event> = self.list("audit-log", Some(before)).await?;
        let same = events.first().is_some_and(|event| {
            // Its page may have been deleted since, which changes the rest.
            (event.id, &event.kind, &event.created_at) == (last.id, &last.kind, &last.created_at)
        });
        Ok(same.then(|| events.split_off(1)))
    }

    /// The pages edited after what the mirror takes into account.
    async fn edited_since(&self, mirror: &Mirror) -> Result<Vec<u64>, SourceError> {
        let events = match &mirror.last {
            Some(last) => self.events(last).await?,
            None => Some(self.list("audit-log", None).await?),
        };
        let events = events.ok_or_else(|| {
            SourceError::Down("the audit log was replaced during the look".into())
        })?;
        Ok(read_events(&events).pages.into_keys().collect())
    }

    async fn rules(&self, entity: Entity) -> Result<Option<Rules>, SourceError> {
        let (kind, id) = match entity {
            Entity::Book(id) => ("book", id),
            Entity::Chapter(id) => ("chapter", id),
            Entity::Page(id) => ("page", id),
        };
        let answer: Option<Permissions> = self
            .get(&format!("content-permissions/{kind}/{id}"))
            .await?;
        Ok(answer.map(|set| Rules {
            roles: set
                .role_permissions
                .iter()
                .map(|role| (role.role_id, role.view))
                .collect(),
            others: (!set.fallback_permissions.inheriting)
                // Set, but not saying what: nobody else.
                .then(|| set.fallback_permissions.view.unwrap_or(false)),
        }))
    }

    async fn all_people(&self) -> Result<People, SourceError> {
        let mut people = People::default();
        let roles: Vec<Listed> = self.list("roles", None).await?;
        for role in roles {
            let Some(answer) = self
                .get::<RoleAnswer>(&format!("roles/{}", role.id))
                .await?
            else {
                continue;
            };
            let may = |permission: &str| answer.permissions.iter().any(|name| name == permission);
            let called = |name: &String| {
                answer.display_name == *name || answer.system_name.as_ref() == Some(name)
            };
            let known = Role {
                admin: answer.system_name.as_deref() == Some("admin"),
                barred: self.barred_role.as_ref().is_some_and(called),
                views_all: may("page-view-all"),
                views_own: may("page-view-own"),
            };
            people.roles.insert(role.id, known);
            for user in answer.users {
                people.users.entry(user.id).or_default().insert(role.id);
            }
        }
        if let Some(name) = &self.barred_role {
            if !people.roles.values().any(|role| role.barred) {
                // Going on would let in the very people it is there to keep out.
                return Err(SourceError::Down(format!(
                    "there is no role named {name:?}"
                )));
            }
        }
        let users: Vec<ListedUser> = self.list("users", None).await?;
        let known = users
            .into_iter()
            .filter_map(|user| Some((user.external_auth_id?, user.id)));
        people.ids = known.filter(|(login, _)| !login.is_empty()).collect();
        Ok(people)
    }

    /// Lists books, chapters and pages again. What is known of those that are
    /// still there stays.
    async fn list_all(&self, mirror: &mut Mirror) -> Result<(), SourceError> {
        let books: Vec<Listed> = self.list("books", None).await?;
        let chapters: Vec<Listed> = self.list("chapters", None).await?;
        let pages: Vec<ListedPage> = self.list("pages", None).await?;
        let mut old = std::mem::take(&mut mirror.books);
        mirror.books = books
            .iter()
            .map(|book| (book.id, old.remove(&book.id).unwrap_or_default()))
            .collect();
        let mut old = std::mem::take(&mut mirror.chapters);
        mirror.chapters = chapters
            .iter()
            .map(|chapter| {
                (
                    chapter.id,
                    old.remove(&chapter.id).unwrap_or(Chapter { rules: None }),
                )
            })
            .collect();
        let there: HashSet<u64> = pages.iter().map(|page| page.id).collect();
        mirror.pages.retain(|id, _| there.contains(id));
        for page in pages {
            mirror.meet(page);
        }
        Ok(())
    }
}

impl Mirror {
    fn meet(&mut self, page: ListedPage) {
        // A draft is its writer's alone until it is published.
        if page.draft {
            self.pages.remove(&page.id);
            return;
        }
        let known = self.pages.remove(&page.id);
        let (edit, rules) = known.map_or((0, None), |known| (known.edit, known.rules));
        let page_now = Page {
            book: page.book_id,
            chapter: page.chapter_id.unwrap_or(0),
            owner: page.owned_by,
            updated_at: page.updated_at,
            edit,
            rules,
        };
        self.pages.insert(page.id, page_now);
    }

    fn rules_mut(&mut self, entity: Entity) -> Option<&mut Option<Rules>> {
        match entity {
            Entity::Book(id) => self.books.get_mut(&id).map(|book| &mut book.rules),
            Entity::Chapter(id) => self.chapters.get_mut(&id).map(|chapter| &mut chapter.rules),
            Entity::Page(id) => self.pages.get_mut(&id).map(|page| &mut page.rules),
        }
    }

    /// Books first: more pages hang on each.
    fn unknown(&self) -> Vec<Entity> {
        let books = self.books.iter().filter(|(_, book)| book.rules.is_none());
        let chapters = self
            .chapters
            .iter()
            .filter(|(_, chapter)| chapter.rules.is_none());
        let pages = self.pages.iter().filter(|(_, page)| page.rules.is_none());
        books
            .map(|(id, _)| Entity::Book(*id))
            .chain(chapters.map(|(id, _)| Entity::Chapter(*id)))
            // The newest pages first.
            .chain(pages.rev().map(|(id, _)| Entity::Page(*id)))
            .collect()
    }

    fn items(&self, source: &str) -> Vec<Item> {
        // Most pages have no permissions of their own and share an owner and
        // a place with others.
        let mut shared: HashMap<(u64, u64, Option<u64>), Arc<Access>> = HashMap::new();
        let mut out = Vec::with_capacity(self.pages.len());
        for (id, page) in &self.pages {
            let work_out = || {
                let book = self
                    .books
                    .get(&page.book)
                    .and_then(|book| book.rules.as_ref());
                let chapter = self
                    .chapters
                    .get(&page.chapter)
                    .and_then(|c| c.rules.as_ref());
                let mut above = vec![page.rules.as_ref()];
                if page.chapter != 0 {
                    above.push(chapter);
                }
                above.push(book);
                Arc::new(access(source, &above, page.owner))
            };
            let access = if page.rules == Some(Rules::default()) {
                let place = (page.book, page.chapter, page.owner);
                shared.entry(place).or_insert_with(work_out).clone()
            } else {
                work_out()
            };
            out.push(Item {
                reference: id.to_string(),
                version: format!("{}#{}", page.updated_at, page.edit),
                updated_at: page.updated_at.parse().ok(),
                access,
            });
        }
        out
    }
}

/// Who may read a page, from the permissions set on it, on its chapter if it
/// is in one, and on its book, in this order.
///
/// The wiki's rule: for each role the entry nearest to the page decides. The
/// first level that says what everyone else may do ends the walk. A role
/// without an entry gets that, or, if no level says, what the role itself
/// may do. Of a person's roles, one that is let in by an entry outweighs one
/// that is kept out by an entry, and that one outweighs everything else.
fn access(source: &str, levels: &[Option<&Rules>], owner: Option<u64>) -> Access {
    let role = |id: u64| Name::new(source, "role", &id.to_string());
    let mut entries: BTreeMap<u64, bool> = BTreeMap::new();
    let mut others = None;
    for rules in levels {
        // Not known: nobody.
        let Some(rules) = rules else {
            return Access::default();
        };
        for (role, view) in &rules.roles {
            entries.entry(*role).or_insert(*view);
        }
        if rules.others.is_some() {
            others = rules.others;
            break;
        }
    }
    let pick = |wanted: bool| entries.iter().filter(move |(_, view)| **view == wanted);
    let mut out = Access {
        grant: pick(true).map(|(id, _)| role(*id)).collect(),
        deny: pick(false).map(|(id, _)| role(*id)).collect(),
        allow: BTreeSet::new(),
    };
    out.grant.insert(Name::new(source, "wiki", "admin"));
    match others {
        Some(true) => {
            out.allow.insert(Name::new(source, "wiki", "member"));
        }
        Some(false) => {}
        None => {
            out.allow.insert(Name::new(source, "wiki", "views-all"));
            if let Some(owner) = owner {
                out.allow
                    .insert(Name::new(source, "owner", &owner.to_string()));
            }
        }
    }
    out
}

impl People {
    /// Takes what the wiki says about one user in place of what was known.
    fn meet(&mut self, user: u64, login: Option<String>, roles: &[Listed]) {
        self.ids.retain(|_, known| *known != user);
        if let Some(login) = login.filter(|login| !login.is_empty()) {
            self.ids.insert(login, user);
        }
        self.users
            .insert(user, roles.iter().map(|role| role.id).collect());
    }

    fn names(&self, source: &str, person: &Person) -> Names {
        let mut names = Names::new();
        let Some(user) = self.ids.get(&person.id) else {
            // Someone who has never opened the wiki.
            return names;
        };
        for id in self.users.get(user).into_iter().flatten() {
            // A role not known yet lets nobody in.
            let Some(role) = self.roles.get(id) else {
                continue;
            };
            if role.barred {
                return Names::new();
            }
            names.insert(Name::new(source, "role", &id.to_string()));
            names.insert(Name::new(source, "wiki", "member"));
            if role.admin {
                names.insert(Name::new(source, "wiki", "admin"));
            }
            if role.views_all {
                names.insert(Name::new(source, "wiki", "views-all"));
            }
            if role.views_own {
                names.insert(Name::new(source, "owner", &user.to_string()));
            }
        }
        names
    }
}

/// What a run of events asks for.
#[derive(Debug, Default, PartialEq)]
struct Asked {
    /// Pages that were written, with the event that did it.
    pages: BTreeMap<u64, u64>,
    /// What may have other permissions now.
    rules: BTreeSet<Entity>,
    everything: bool,
    people: bool,
    /// Users who signed in, when their roles may have been brought in line
    /// with the login's groups.
    signed_in: BTreeSet<u64>,
}

fn read_events(events: &[Event]) -> Asked {
    let mut asked = Asked::default();
    for event in events {
        let entity = match (event.loggable_type.as_deref(), event.loggable_id) {
            (Some("page"), Some(id)) => Some(Entity::Page(id)),
            (Some("chapter"), Some(id)) => Some(Entity::Chapter(id)),
            (Some("book"), Some(id)) => Some(Entity::Book(id)),
            _ => None,
        };
        match event.kind.as_str() {
            "page_create" | "page_update" | "page_restore" | "revision_restore" => match entity {
                Some(Entity::Page(id)) => {
                    asked.pages.insert(id, event.id);
                }
                // Deleted since.
                _ => asked.everything = true,
            },
            "permissions_update" => match entity {
                // This is also how a page gets another owner.
                Some(Entity::Page(id)) => {
                    asked.rules.insert(Entity::Page(id));
                    asked.pages.entry(id).or_insert(0);
                }
                Some(entity) => {
                    asked.rules.insert(entity);
                }
                // A shelf's are its own.
                None if event.loggable_type.as_deref() == Some("bookshelf") => {}
                None => asked.everything = true,
            },
            "auth_login" | "auth_register" => match event.user_id {
                Some(user) => {
                    asked.signed_in.insert(user);
                }
                None => asked.people = true,
            },
            // With a user go, or change hands, the pages they own.
            "user_delete" => (asked.people, asked.everything) = (true, true),
            kind if kind.starts_with("user_") || kind.starts_with("role_") => asked.people = true,
            // Nothing that is searched, and no one's rights.
            kind if [
                "comment",
                "bookshelf_",
                "webhook_",
                "api_token_",
                "mfa_",
                "auth_",
                "sort_rule_",
                "settings_",
                "maintenance_",
                "revision_delete",
            ]
            .iter()
            .any(|known| kind.starts_with(known)) => {}
            // Everything else moves, deletes or restores something, or is new
            // to us.
            _ => asked.everything = true,
        }
    }
    asked
}

/// More pages than this and listing all of them is quicker.
const ONE_BY_ONE: usize = 10;

#[async_trait]
impl Source for BookStack {
    async fn look(&self) -> Result<Look, SourceError> {
        let mut state = self.state.lock().await;
        let begun = Instant::now();
        let mut mirror = state.mirror.clone();
        let mut people = (**self.people.read().unwrap()).clone();

        // 1. What has happened. The place in the log is taken before anything
        // is read: what happens meanwhile is seen again at the next look.
        let mut asked = Asked {
            everything: state
                .listed
                .is_none_or(|at| at.elapsed() > Duration::from_secs(3600)),
            people: state.people.is_none_or(|at| at.elapsed() > PEOPLE),
            ..Asked::default()
        };
        let events = match &mirror.last {
            Some(last) => self.events(last).await?,
            None => None,
        };
        match events {
            Some(events) => {
                let found = read_events(&events);
                asked = Asked {
                    everything: found.everything || asked.everything,
                    people: found.people || asked.people,
                    ..found
                };
                mirror.last = events.into_iter().next_back().or(mirror.last);
            }
            None => {
                mirror = Mirror {
                    last: self.newest_event().await?,
                    ..Mirror::default()
                };
                asked.everything = true;
                asked.people = true;
            }
        }

        // 2. Who is who.
        if asked.people {
            people = self.all_people().await?;
        } else {
            for user in &asked.signed_in {
                if let Some(user) = self.get::<UserAnswer>(&format!("users/{user}")).await? {
                    people.meet(user.id, user.external_auth_id, &user.roles);
                }
            }
        }

        // 3. What there is.
        if asked.everything || asked.pages.len() > ONE_BY_ONE {
            self.list_all(&mut mirror).await?;
        } else {
            for id in asked.pages.keys() {
                let path = format!("pages?filter[id]={id}");
                let found: Option<Listing<ListedPage>> = self.get(&path).await?;
                match found.and_then(|listing| listing.data.into_iter().next()) {
                    Some(page) => mirror.meet(page),
                    None => {
                        mirror.pages.remove(id);
                    }
                }
            }
        }
        for (id, event) in &asked.pages {
            if let Some(page) = mirror.pages.get_mut(id) {
                page.edit = page.edit.max(*event);
            }
        }

        // 4. Who may read it. First what an event named, however long it takes.
        let mut wanted: Vec<Entity> = asked.rules.iter().copied().collect();
        // Then a few that are due to be checked again, also at every look:
        // left for when there is time, they might wait for good.
        let due = state.next_to_check(&mirror, self.allowed.load(Ordering::Relaxed));
        let (some, more) = due.split_at(due.len().min(AT_ONCE));
        wanted.extend(some.iter().filter(|entity| !asked.rules.contains(*entity)));
        let urgent = wanted.len();
        // And what there is time for: first what is not known at all.
        let mut known: HashSet<Entity> = wanted.iter().copied().collect();
        let rest = mirror.unknown().into_iter().chain(more.iter().copied());
        wanted.extend(rest.filter(|entity| known.insert(*entity)));
        let reads = futures_util::stream::iter(wanted.into_iter().enumerate())
            .map(|(i, entity)| async move {
                let can_wait = i >= urgent;
                if can_wait && (self.busy() || begun.elapsed() > self.patience) {
                    return (entity, Ok(None));
                }
                (entity, self.rules(entity).await.map(Some))
            })
            .buffer_unordered(AT_ONCE)
            .collect::<Vec<_>>()
            .await;
        let mut checked = HashSet::new();
        for (entity, read) in reads {
            let rules = match read {
                // Left for the next look.
                Ok(None) => continue,
                Ok(Some(rules)) => rules,
                Err(SourceError::Document(error)) => {
                    tracing::warn!(source = %self.name, "cannot read permissions: {error}");
                    None
                }
                Err(down) => return Err(down),
            };
            checked.insert(entity);
            if let Some(known) = mirror.rules_mut(entity) {
                *known = rules;
            }
        }

        // 5. All of it has been read: take it over.
        let changed = !state.told
            || (&mirror.books, &mirror.chapters, &mirror.pages)
                != (
                    &state.mirror.books,
                    &state.mirror.chapters,
                    &state.mirror.pages,
                );
        if changed {
            for id in self.edited_since(&mirror).await? {
                if let Some(page) = mirror.pages.get_mut(&id) {
                    page.rules = None;
                }
            }
        }
        let items = changed.then(|| mirror.items(&self.name));
        state.unkept |= mirror != state.mirror;
        let mut note = None;
        if state.unkept && state.noted.is_none_or(|at| at.elapsed() >= NOTE) {
            note = Some(serde_json::to_string(&mirror).expect("the mirror is plain data"));
            state.noted = Some(begun);
            state.unkept = false;
        }
        if asked.everything {
            state.listed = Some(begun);
        }
        if asked.people {
            state.people = Some(begun);
        }
        for round in &mut state.rounds {
            round.retain(|entity| !checked.contains(entity));
        }
        state.told = true;
        state.mirror = mirror;
        *self.people.write().unwrap() = Arc::new(people);
        Ok(Look { items, note })
    }

    async fn read(&self, item: &Item) -> Result<Option<Document>, SourceError> {
        if self.busy() {
            return Err(SourceError::Later);
        }
        let page: Option<Content> = self.get(&format!("pages/{}", item.reference)).await?;
        // Edited since the look, for readers that may be others.
        let page = page.filter(|page| page.updated_at.parse().ok() == item.updated_at);
        Ok(page.filter(|page| !page.draft).map(|page| Document {
            title: page.name,
            url: Some(format!("{}/link/{}", self.public_url, item.reference)),
            // As it is stored. The rendered page would hold parts of other
            // pages, which its readers may not be allowed to read.
            blocks: html::read(&without_includes(&page.raw_html)).1,
            problem: None,
        }))
    }

    fn names(&self, person: &Person) -> Names {
        self.people.read().unwrap().names(&self.name, person)
    }
}

impl State {
    /// The entities whose permissions have gone unchecked longest: by turns a
    /// book, which are few and matter most, and one of the rest. They stay in
    /// line until they have been checked.
    fn next_to_check(&mut self, mirror: &Mirror, allowed: u64) -> Vec<Entity> {
        let many = (allowed / 36).clamp(5, 50) as usize;
        let [books, others] = &mut self.rounds;
        if books.is_empty() {
            books.extend(mirror.books.keys().map(|id| Entity::Book(*id)));
        }
        if others.is_empty() {
            others.extend(mirror.chapters.keys().map(|id| Entity::Chapter(*id)));
            others.extend(mirror.pages.keys().map(|id| Entity::Page(*id)));
        }
        let mut next: Vec<Entity> = Vec::new();
        for i in 0..many {
            next.extend(books.get(i));
            next.extend(others.get(i));
        }
        next
    }
}

/// The page without its `{{@12}}`, which stand for parts of other pages.
fn without_includes(html: &str) -> String {
    let mut out = String::with_capacity(html.len());
    let mut rest = html;
    while let Some(start) = rest.find("{{@") {
        out.push_str(&rest[..start]);
        rest = &rest[start..];
        match rest.find("}}") {
            Some(end) if end < 300 => rest = &rest[end + 2..],
            _ => {
                out.push_str(&rest[..3]);
                rest = &rest[3..];
            }
        }
    }
    out.push_str(rest);
    out
}

#[cfg(test)]
mod tests {
    use super::*;

    /// Numbers that look random and are the same at every run.
    struct Dice(u64);

    impl Dice {
        fn throw(&mut self, sides: u64) -> u64 {
            self.0 ^= self.0 << 13;
            self.0 ^= self.0 >> 7;
            self.0 ^= self.0 << 17;
            self.0 % sides
        }
    }

    /// What the wiki itself works out, step by step as it does: a status for
    /// each of the person's roles, and then the highest of them.
    fn wiki_shows(levels: &[Rules], owner: u64, user: u64, roles: &[(u64, Role)]) -> bool {
        if roles.iter().any(|(_, role)| role.admin) {
            return true;
        }
        let mut highest = 0;
        let mut owns = false;
        for (id, role) in roles {
            let mut entry = None;
            let mut fallback = None;
            for level in levels {
                entry = entry.or(level.roles.get(id).copied());
                fallback = level.others;
                if fallback.is_some() {
                    break;
                }
            }
            let status = match (entry, fallback) {
                (Some(true), _) => 3,
                (Some(false), _) => 2,
                (None, Some(true)) => 1,
                (None, Some(false)) => 0,
                (None, None) => {
                    owns |= role.views_own && owner == user;
                    u32::from(role.views_all)
                }
            };
            highest = highest.max(status);
        }
        highest == 1 || highest == 3 || (owns && highest != 2)
    }

    #[test]
    fn readers_are_those_the_wiki_shows_a_page_to() {
        let mut dice = Dice(20_261_222);
        let mut shown = 0;
        for _ in 0..20_000 {
            let levels: Vec<Rules> = (0..2 + dice.throw(2))
                .map(|_| Rules {
                    roles: (1..=4)
                        .filter_map(|id| match dice.throw(5) {
                            0 => Some((id, true)),
                            1 => Some((id, false)),
                            _ => None,
                        })
                        .collect(),
                    others: match dice.throw(4) {
                        0 => Some(true),
                        1 => Some(false),
                        _ => None,
                    },
                })
                .collect();
            let roles: Vec<(u64, Role)> = (1..=4)
                .filter(|_| dice.throw(2) == 0)
                .collect::<Vec<u64>>()
                .into_iter()
                .map(|id| {
                    let role = Role {
                        admin: dice.throw(20) == 0,
                        barred: false,
                        views_all: dice.throw(2) == 0,
                        views_own: dice.throw(2) == 0,
                    };
                    (id, role)
                })
                .collect();
            let owner = 7 + dice.throw(2);
            let people = People {
                ids: HashMap::from([("ada".into(), 7)]),
                users: HashMap::from([(7, roles.iter().map(|(id, _)| *id).collect())]),
                roles: roles.iter().cloned().collect(),
            };
            let ada = Person {
                id: "ada".into(),
                groups: BTreeSet::new(),
            };
            let known: Vec<Option<&Rules>> = levels.iter().map(Some).collect();
            let let_in = access("wiki", &known, Some(owner)).lets_in(&people.names("wiki", &ada));
            assert_eq!(
                let_in,
                wiki_shows(&levels, owner, 7, &roles),
                "{levels:?} {roles:?}"
            );
            shown += u32::from(let_in);
        }
        // Both answers were put to the test.
        assert!((5_000..15_000).contains(&shown), "{shown}");
    }

    #[test]
    fn unknown_permissions_let_nobody_in() {
        let open = Rules {
            roles: BTreeMap::from([(1, true)]),
            others: Some(true),
        };
        assert_eq!(
            access("wiki", &[None, Some(&open)], Some(1)),
            Access::default()
        );
        assert_eq!(
            access("wiki", &[Some(&Rules::default()), None], Some(1)),
            Access::default()
        );
        // But what is above a level that decides for everyone is not needed.
        assert_ne!(
            access("wiki", &[Some(&open), None], Some(1)),
            Access::default()
        );
    }

    #[test]
    fn a_person_is_let_in_by_what_the_wiki_knows_of_them() {
        let role = |views_all, barred| Role {
            views_all,
            barred,
            ..Role::default()
        };
        let mut people = People {
            ids: HashMap::from([("ada".into(), 7)]),
            users: HashMap::from([(7, BTreeSet::from([1, 9]))]),
            roles: HashMap::from([(1, role(true, false)), (2, role(true, true))]),
        };
        let person = |id: &str| Person {
            id: id.into(),
            groups: BTreeSet::from(["admin".into()]),
        };
        let names = people.names("wiki", &person("ada"));
        assert!(names.contains(&Name::new("wiki", "role", "1")));
        // A role that nothing is known of counts for nothing.
        assert!(!names.contains(&Name::new("wiki", "role", "9")));
        assert!(!names.contains(&Name::new("wiki", "wiki", "admin")));
        assert_eq!(people.names("wiki", &person("Ada")), Names::new());

        // With the barred role, nothing, whatever else there is.
        people.meet(7, Some("ada".into()), &[Listed { id: 1 }, Listed { id: 2 }]);
        assert_eq!(people.names("wiki", &person("ada")), Names::new());
        // Another login id: the old one is nobody.
        people.meet(7, Some("ada-2".into()), &[Listed { id: 1 }]);
        assert_eq!(people.names("wiki", &person("ada")), Names::new());
        assert_ne!(people.names("wiki", &person("ada-2")), Names::new());
        people.meet(7, None, &[Listed { id: 1 }]);
        assert_eq!(people.names("wiki", &person("ada-2")), Names::new());
        assert_eq!(people.names("wiki", &person("")), Names::new());
    }

    #[test]
    fn events_ask_only_for_what_they_name() {
        let event = |id, kind: &str, on: Option<(&str, u64)>, user_id| Event {
            id,
            kind: kind.into(),
            created_at: String::new(),
            user_id,
            loggable_type: on.map(|(kind, _)| kind.into()),
            loggable_id: on.map(|(_, id)| id),
        };
        let asked = read_events(&[
            event(1, "page_update", Some(("page", 4)), Some(1)),
            event(2, "page_update", Some(("page", 4)), Some(1)),
            event(3, "permissions_update", Some(("page", 4)), Some(1)),
            event(4, "permissions_update", Some(("book", 2)), Some(1)),
            event(5, "permissions_update", Some(("bookshelf", 9)), Some(1)),
            event(6, "comment_create", None, Some(1)),
            event(7, "auth_login", None, Some(8)),
            event(8, "bookshelf_update", Some(("bookshelf", 9)), Some(1)),
        ]);
        let expected = Asked {
            pages: BTreeMap::from([(4, 2)]),
            rules: BTreeSet::from([Entity::Page(4), Entity::Book(2)]),
            signed_in: BTreeSet::from([8]),
            ..Asked::default()
        };
        assert_eq!(asked, expected);

        let all = |kind: &str| read_events(&[event(1, kind, None, Some(1))]).everything;
        for kind in [
            "page_delete",
            "page_move",
            "page_update",
            "permissions_update",
            "chapter_move",
            "book_sort",
            "recycle_bin_restore",
            "user_delete",
            "something_new",
        ] {
            assert!(all(kind), "{kind}");
        }
        let people = |kind: &str| read_events(&[event(1, kind, None, None)]).people;
        for kind in ["role_update", "user_update", "user_delete", "auth_login"] {
            assert!(people(kind), "{kind}");
        }
        assert!(!people("page_update"));
    }

    #[test]
    fn includes_are_taken_out() {
        assert_eq!(
            without_includes("<p>a {{@12#bkmrk-x}} b</p>{{@3}}"),
            "<p>a  b</p>"
        );
        // Not includes, and an unfinished one.
        assert_eq!(without_includes("{{ x }} {{@ and on"), "{{ x }} {{@ and on");
    }
}
