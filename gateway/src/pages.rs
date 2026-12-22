// SPDX-License-Identifier: BSD-3-Clause

//! The pages: where people get their key, and where administrators see who
//! uses what, revoke keys and read the audit.
//!
//! They are written here on the server and run no script. A session lasts ten
//! minutes, and signing in again takes no typing while the login's own
//! session lasts; so whoever stops being an administrator at the login stops
//! being one here within minutes.

use std::collections::{BTreeMap, HashMap};
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

use axum::body::Body;
use axum::extract::{Form, Path, Query, Request, State};
use axum::http::{header, HeaderMap, HeaderValue, Method, StatusCode};
use axum::middleware::Next;
use axum::response::{IntoResponse, Redirect, Response};
use axum::routing::{get, post};
use axum::{middleware, Router};
use jiff::civil::Date;
use jiff::tz::TimeZone;
use jiff::Timestamp;
use maud::{html, Html, DOCTYPE};
use serde::Deserialize;

use crate::config::{Limit, Quotas};
use crate::keys::{self, random_word, NewKey};
use crate::log;
use crate::store::{Call, Deed, Filter, Person};
use crate::App;

const SESSION: Duration = Duration::from_secs(10 * 60);
/// How long a person may take to sign in, in seconds.
const SIGNING_IN: u32 = 10 * 60;
/// More sessions than people who sign in within ten minutes.
const MOST_SESSIONS: usize = 100_000;

pub fn router(app: Arc<App>) -> Router<Arc<App>> {
    let administrators = Router::new()
        .route("/admin", get(overview))
        .route("/admin/people", get(people))
        .route("/admin/people/{id}/{act}", post(act_on_person))
        .route("/admin/calls", get(calls))
        .route("/admin/calls.csv", get(calls_csv))
        .route("/admin/calls/{id}", get(one_call))
        .route("/admin/acts", get(acts))
        .route_layer(middleware::from_fn_with_state(app, administrators_only));
    Router::new()
        .route("/", get(home))
        .route("/key", post(new_key))
        .route("/key/revoke", post(revoke_key))
        .route("/login", get(login))
        .route("/login/callback", get(callback))
        .merge(administrators)
        .layer(middleware::map_response(careful))
        .route("/style.css", get(style))
}

async fn style() -> impl IntoResponse {
    (
        [
            (header::CONTENT_TYPE, "text/css; charset=utf-8"),
            (header::CACHE_CONTROL, "max-age=3600"),
        ],
        include_str!("style.css"),
    )
}

/// What every page is sent with: it runs no script, is put in no frame, and
/// is kept in no cache.
async fn careful(mut response: Response) -> Response {
    let headers = response.headers_mut();
    for (name, value) in [
        (
            header::CONTENT_SECURITY_POLICY,
            "default-src 'none'; style-src 'self'; form-action 'self'; frame-ancestors 'none'; \
             base-uri 'none'",
        ),
        (header::CACHE_CONTROL, "no-store"),
        (header::REFERRER_POLICY, "no-referrer"),
        (header::X_CONTENT_TYPE_OPTIONS, "nosniff"),
    ] {
        headers.insert(name, HeaderValue::from_static(value));
    }
    response
}

// ---- sessions ----

#[derive(Clone)]
pub struct Session {
    person: i64,
    admin: bool,
    /// Every form carries it, so that no other site can post one.
    form: String,
    ends: Instant,
}

/// Who is signed in, by the hash of the word in the browser's cookie. In
/// memory: after a restart people sign in again.
#[derive(Default)]
pub struct Sessions(Mutex<HashMap<Vec<u8>, Session>>);

impl Sessions {
    fn lock(&self) -> std::sync::MutexGuard<'_, HashMap<Vec<u8>, Session>> {
        self.0.lock().expect("nothing panics while holding it")
    }

    /// A new session. Its word goes into the cookie.
    fn open(&self, person: i64, admin: bool) -> String {
        let word = random_word(43);
        let mut sessions = self.lock();
        let now = Instant::now();
        sessions.retain(|_, s| s.ends > now);
        if sessions.len() >= MOST_SESSIONS {
            sessions.clear();
        }
        let session = Session {
            person,
            admin,
            form: random_word(32),
            ends: now + SESSION,
        };
        sessions.insert(keys::hash(&word), session);
        word
    }

    fn get(&self, word: &str) -> Option<Session> {
        let session = self.lock().get(&keys::hash(word)).cloned()?;
        Some(session).filter(|s| s.ends > Instant::now())
    }

    /// Gives a session's forms another word, so that one sent twice counts
    /// once.
    fn renew_forms(&self, word: &str) {
        if let Some(session) = self.lock().get_mut(&keys::hash(word)) {
            session.form = random_word(32);
        }
    }
}

/// The cookies' names. `__Host-` makes a browser refuse one that another
/// host of the same domain has set; it takes the prefix only over https, and
/// http is there for trying the gateway on one's own machine.
fn cookie_name(app: &App, name: &str) -> String {
    match app.is_https() {
        true => format!("__Host-zerg-{name}"),
        false => format!("zerg-{name}"),
    }
}

fn cookie<'a>(app: &App, headers: &'a HeaderMap, name: &str) -> Option<&'a str> {
    let name = cookie_name(app, name);
    headers
        .get_all(header::COOKIE)
        .iter()
        .filter_map(|line| line.to_str().ok())
        .flat_map(|line| line.split(';'))
        .filter_map(|pair| pair.trim().split_once('='))
        .find(|(n, _)| *n == name)
        .map(|(_, value)| value)
}

fn set_cookie(app: &App, name: &str, value: &str, seconds: u64) -> HeaderValue {
    let secure = if app.is_https() { "; Secure" } else { "" };
    HeaderValue::from_str(&format!(
        "{}={value}; Path=/; Max-Age={seconds}; HttpOnly; SameSite=Lax{secure}",
        cookie_name(app, name)
    ))
    .expect("cookies here are made of plain words")
}

fn session(app: &App, headers: &HeaderMap) -> Option<Session> {
    app.sessions.get(cookie(app, headers, "session")?)
}

// ---- signing in ----

#[derive(Deserialize)]
struct Goal {
    next: Option<String>,
}

/// A page of this gateway to go to after signing in: nothing that could be
/// read as an address elsewhere, or break out of a cookie.
fn next_page(next: Option<&str>) -> &str {
    let plain = |c: char| c.is_ascii_alphanumeric() || "/-_".contains(c);
    next.filter(|n| n.starts_with('/') && !n.contains("//") && n.chars().all(plain))
        .unwrap_or("/")
}

async fn login(State(app): State<Arc<App>>, Query(goal): Query<Goal>) -> Response {
    let begun = match app.login.begin().await {
        Ok(begun) => begun,
        Err(e) => return login_failed(&e),
    };
    let kept = format!(
        "{}.{}.{}.{}",
        begun.state,
        begun.nonce,
        begun.verifier,
        next_page(goal.next.as_deref())
    );
    let mut response = Redirect::to(&begun.url).into_response();
    response.headers_mut().insert(
        header::SET_COOKIE,
        set_cookie(&app, "login", &kept, SIGNING_IN.into()),
    );
    response
}

#[derive(Deserialize)]
struct Back {
    code: Option<String>,
    state: Option<String>,
    iss: Option<String>,
    error: Option<String>,
}

async fn callback(
    State(app): State<Arc<App>>,
    headers: HeaderMap,
    Query(back): Query<Back>,
) -> Response {
    // The cookie ties the answer to the browser that asked: an answer some
    // other browser got, or none, finds no match.
    let kept: Vec<&str> = cookie(&app, &headers, "login")
        .unwrap_or("")
        .splitn(4, '.')
        .collect();
    let [state, nonce, verifier, next] = kept[..] else {
        return begin_again();
    };
    if state.is_empty() || back.state.as_deref() != Some(state) {
        return begin_again();
    }
    if back
        .iss
        .as_deref()
        .is_some_and(|iss| iss != app.login.issuer())
    {
        return login_failed("the answer is from another login");
    }
    if let Some(error) = back.error {
        // What the login says itself, a word like access_denied.
        return login_failed(&format!("the login answered {error:?}"));
    }
    let Some(code) = back.code else {
        return begin_again();
    };
    let signed_in = match app.login.finish(&code, verifier, nonce).await {
        Ok(signed_in) => signed_in,
        Err(e) => return login_failed(&e),
    };
    let person = match app.store.signed_in(&signed_in.who).await {
        Ok(person) => person,
        Err(e) => return failed(&e),
    };
    let word = app.sessions.open(person, signed_in.admin);
    let mut response = Redirect::to(next_page(Some(next))).into_response();
    let headers = response.headers_mut();
    headers.append(
        header::SET_COOKIE,
        set_cookie(&app, "session", &word, SESSION.as_secs()),
    );
    headers.append(header::SET_COOKIE, set_cookie(&app, "login", "", 0));
    response
}

fn begin_again() -> Response {
    let text = "This sign-in took too long, or was begun in another window.";
    notice(StatusCode::BAD_REQUEST, "Sign in again", text)
}

fn login_failed(why: &str) -> Response {
    log::warn(format!("a sign-in failed: {why}"));
    let text = "The company's login could not sign you in here. The gateway's log says why.";
    notice(StatusCode::BAD_GATEWAY, "Not signed in", text)
}

fn failed(e: &crate::store::Error) -> Response {
    log::error(e);
    let text = "The gateway cannot reach its database. Try again shortly.";
    notice(StatusCode::SERVICE_UNAVAILABLE, "Not now", text)
}

fn notice(status: StatusCode, title: &str, text: &str) -> Response {
    let body = html! {
        h1 { (title) }
        p { (text) }
        p { a href="/login" { "Sign in" } " · " a href="/" { "Your key" } }
    };
    (status, page(title, None, body)).into_response()
}

/// Lets administrators on; sends whoever is not signed in to sign in, and
/// tells anyone else that the page is not for them.
async fn administrators_only(
    State(app): State<Arc<App>>,
    request: Request,
    next: Next,
) -> Response {
    match session(&app, request.headers()) {
        Some(session) if session.admin => next.run(request).await,
        Some(_) => notice(
            StatusCode::FORBIDDEN,
            "Not for you",
            "Only administrators see this page. The company's login says who is one.",
        ),
        None if request.method() == Method::GET => {
            let path = next_page(Some(request.uri().path()));
            Redirect::to(&format!("/login?next={path}")).into_response()
        }
        None => begin_again(),
    }
}

// ---- drawing ----

fn page(title: &str, session: Option<(&Session, &str)>, body: Html) -> Html {
    html! {
        (DOCTYPE)
        html lang="en" {
            head {
                meta charset="utf-8";
                meta name="viewport" content="width=device-width, initial-scale=1";
                title { (title) " · Model gateway" }
                link rel="stylesheet" href="/style.css";
            }
            body {
                @if let Some((session, name)) = session {
                    nav {
                        a href="/" { "Your key" }
                        @if session.admin {
                            a href="/admin" { "This month" }
                            a href="/admin/people" { "People" }
                            a href="/admin/calls" { "Audit" }
                            a href="/admin/acts" { "Administrators' record" }
                        }
                        span.who { (name) }
                    }
                }
                (body)
            }
        }
    }
}

/// `1234567` as `1,234,567`.
fn number(n: i64) -> String {
    let digits = n.unsigned_abs().to_string();
    let mut out = String::new();
    for (i, d) in digits.chars().enumerate() {
        if i > 0 && (digits.len() - i).is_multiple_of(3) {
            out.push(',');
        }
        out.push(d);
    }
    if n < 0 {
        out.insert(0, '-');
    }
    out
}

fn of_quota(used: i64, limit: Limit) -> String {
    match limit {
        Limit::Unlimited => format!("{} tokens, no limit", number(used)),
        Limit::Tokens(limit) => {
            let percent = (used as f64 / limit.max(1) as f64 * 100.0).round();
            format!("{} of {} tokens ({percent}%)", number(used), number(limit))
        }
    }
}

/// What the pages need of the configuration, whether or not there is one.
struct View {
    zone: TimeZone,
    month: Date,
}

impl View {
    fn new(app: &App) -> View {
        let now = Timestamp::now();
        match app.live.config() {
            Some(config) => View {
                month: config.quotas.month(now),
                zone: config.quotas.zone.clone(),
            },
            None => View {
                month: now.to_zoned_datetime(TimeZone::UTC).date().first_of_month(),
                zone: TimeZone::UTC,
            },
        }
    }

    fn time(&self, at: Timestamp) -> String {
        at.to_zoned_datetime(self.zone.clone())
            .strftime("%Y-%m-%d %H:%M:%S")
            .to_string()
    }

    fn day(&self, at: Timestamp) -> String {
        at.to_zoned_datetime(self.zone.clone())
            .strftime("%Y-%m-%d")
            .to_string()
    }
}

/// What the database gave, or a page that says it did not.
macro_rules! or_fail {
    ($asked:expr) => {
        match $asked {
            Ok(got) => got,
            Err(e) => return failed(&e),
        }
    };
}

// ---- a person's own page ----

async fn home(State(app): State<Arc<App>>, headers: HeaderMap) -> Response {
    let Some(session) = session(&app, &headers) else {
        let body = html! {
            h1 { "Model gateway" }
            p {
                "One address for the models the company uses. "
                "Sign in with the company's login to get your key."
            }
            p { a href="/login" { "Sign in" } }
        };
        return page("Sign in", None, body).into_response();
    };
    let view = View::new(&app);
    let Some(person) = or_fail!(app.store.person(session.person, view.month).await) else {
        return begin_again();
    };
    let config = app.live.config();
    let department = match &config {
        Some(config) => {
            let quotas = &config.quotas;
            let of = quotas.department(&person.departments);
            let used = or_fail!(app.store.used(of, view.month).await);
            Some((
                quotas.name(of).to_string(),
                of_quota(used, quotas.limit(of)),
            ))
        }
        None => None,
    };
    let good = person.key.as_ref().filter(|k| k.is_good());
    let body = html! {
        h1 { "Your key" }
        @if person.stopped_at.is_some() {
            p.bad { "An administrator has stopped your account. No key of yours works." }
        } @else {
            @match (&person.key, good) {
                (_, Some(key)) => p {
                    code { (key.start) "…" }
                    " · made " (view.day(key.made_at))
                    " · ends " (view.day(key.ends_at))
                    @if let Some(at) = key.used_at { " · last used " (view.time(at)) }
                },
                (Some(key), None) => p { "Your key " code { (key.start) "…" } " " (ended(&view, key)) "." },
                (None, None) => p { "You have none yet." },
            }
            form method="post" action="/key" {
                input type="hidden" name="form" value=(session.form);
                button { @if good.is_some() { "Replace it" } @else { "Make a key" } }
            }
            @if good.is_some() {
                " "
                form method="post" action="/key/revoke" {
                    input type="hidden" name="form" value=(session.form);
                    button { "Revoke it" }
                }
                p.quiet { "A new key ends the one before it at once, and is shown once." }
            }
        }
        @if let Some(config) = &config {
            h2 { "Models" }
            table {
                tr { th { "Name" } th { "Is now" } }
                @for (name, alias) in &config.aliases {
                    tr { td { code { (name) } } td { (alias.supplier.name) " " (alias.model) } }
                }
            }
            (how_to_use(&app, "<your key>", config.aliases.keys()))
            h2 { "This month" }
            p { "You: " (number(person.tokens)) " tokens in " (number(person.calls)) " calls." }
            @if let Some((name, used)) = department {
                p { "Your department, " (name) ": " (used) "." }
            }
            p.quiet {
                "Each call is recorded: who, when, which model, how many tokens, and how it ended. "
                @if config.audit.keep_content {
                    "Prompts and answers are kept too, for "
                    (config.audit.keep_content_days) " days, and administrators can read them."
                } @else {
                    "Prompts and answers are not kept."
                }
            }
        }
    };
    page("Your key", Some((&session, &person.name)), body).into_response()
}

fn how_to_use<'a>(app: &App, key: &str, aliases: impl Iterator<Item = &'a String>) -> Html {
    let url = &app.public_url;
    html! {
        h2 { "Use it" }
        p { "Programs that speak OpenAI's protocol:" }
        pre { "OPENAI_BASE_URL=" (url) "/v1\nOPENAI_API_KEY=" (key) }
        p { "Programs that speak Anthropic's:" }
        pre { "ANTHROPIC_BASE_URL=" (url) "\nANTHROPIC_AUTH_TOKEN=" (key) }
        p {
            "Where a program asks for a model, name one of these:"
            @for alias in aliases { " " code { (alias) } }
        }
    }
}

fn ended(view: &View, key: &crate::store::Key) -> String {
    match (&key.revoked_at, &key.revoked_by) {
        (Some(at), Some(by)) => format!("was revoked by {by} on {}", view.day(*at)),
        _ => format!("ended on {}", view.day(key.ends_at)),
    }
}

#[derive(Deserialize)]
struct FormWord {
    form: String,
}

/// The session a form was posted from, if the form is one it was given.
fn posted(app: &App, headers: &HeaderMap, form: &str) -> Result<Session, Response> {
    match session(app, headers) {
        Some(session) if session.form == form => Ok(session),
        _ => Err(notice(
            StatusCode::BAD_REQUEST,
            "Not done",
            "This page was open for too long, or its button was pressed twice. Nothing was \
             changed: go back to the page and press it again.",
        )),
    }
}

async fn new_key(
    State(app): State<Arc<App>>,
    headers: HeaderMap,
    Form(form): Form<FormWord>,
) -> Response {
    let session = match posted(&app, &headers, &form.form) {
        Ok(session) => session,
        Err(refused) => return refused,
    };
    if let Some(word) = cookie(&app, &headers, "session") {
        app.sessions.renew_forms(word);
    }
    let config = app.live.config();
    let days = config.as_ref().map_or(90, |c| c.key_days);
    let key = NewKey::make();
    if !or_fail!(app.store.give_key(session.person, &key, days).await) {
        return Redirect::to("/").into_response();
    }
    let body = html! {
        h1 { "Your new key" }
        p { "Copy it now. It is not kept here, and is not shown again." }
        pre.key { (key.text) }
        p { "It works for " (days) " days. Whoever has it calls in your name: do not share it, "
            "and revoke it here if someone else has seen it." }
        @if let Some(config) = &config { (how_to_use(&app, &key.text, config.aliases.keys())) }
        p { a href="/" { "Done" } }
    };
    page("Your new key", None, body).into_response()
}

async fn revoke_key(
    State(app): State<Arc<App>>,
    headers: HeaderMap,
    Form(form): Form<FormWord>,
) -> Response {
    let session = match posted(&app, &headers, &form.form) {
        Ok(session) => session,
        Err(refused) => return refused,
    };
    or_fail!(app.store.revoke(session.person).await);
    Redirect::to("/").into_response()
}

// ---- administrators ----

/// The session of an administrator's request, and the name to show. The
/// route lets nobody else through.
async fn administrator(app: &App, headers: &HeaderMap) -> Result<(Session, String), Response> {
    let Some(session) = session(app, headers).filter(|s| s.admin) else {
        return Err(begin_again());
    };
    match app.store.person(session.person, View::new(app).month).await {
        Ok(Some(person)) => Ok((session, person.name)),
        Ok(None) => Err(begin_again()),
        Err(e) => Err(failed(&e)),
    }
}

async fn overview(State(app): State<Arc<App>>, headers: HeaderMap) -> Response {
    let (session, name) = match administrator(&app, &headers).await {
        Ok(it) => it,
        Err(refused) => return refused,
    };
    let view = View::new(&app);
    let state = app.live.state();
    let mut departments: BTreeMap<String, (i64, i64)> = BTreeMap::new();
    for (department, tokens, people) in or_fail!(app.store.departments(view.month).await) {
        departments.insert(department, (tokens, people));
    }
    if let Some(config) = &state.config {
        for department in config.quotas.named() {
            departments.entry(department.to_string()).or_default();
        }
    }
    let body = html! {
        h1 { (view.month.strftime("%B %Y")) }
        @if let Some(problem) = &state.problem {
            p.bad {
                "gateway.yaml has a mistake: " (problem) ". "
                @if state.config.is_some() { "The configuration read before stays in use." }
                @else { "No call can be served until it is right." }
            }
        }
        @if let Some(config) = &state.config {
            div.scroll { table {
                tr {
                    th { "Department" } th { "Known to the login as" }
                    th.n { "People" } th.n { "Used" } th.n { "Quota" } th {}
                }
                @for (department, (tokens, people)) in &departments {
                    (department_row(&config.quotas, department, *tokens, *people))
                }
            } }
            p.quiet {
                "A person in several departments counts for the first that has a quota of its own."
            }
            h2 { "Models" }
            div.scroll { table {
                tr { th { "Alias" } th { "Supplier" } th { "Model" } th { "Protocols" } }
                @for (name, alias) in &config.aliases {
                    tr {
                        td { code { (name) } }
                        td { (alias.supplier.name) }
                        td { (alias.model) }
                        td {
                            @match (&alias.supplier.openai, &alias.supplier.anthropic) {
                                (Some(_), Some(_)) => "OpenAI's, Anthropic's",
                                (Some(_), None) => "OpenAI's",
                                _ => "Anthropic's",
                            }
                        }
                    }
                }
            } }
            p.quiet {
                "From gateway.yaml, as it was read at " (view.time(state.read_at)) ". "
                "Prompts and answers are "
                @if config.audit.keep_content {
                    "kept for " (config.audit.keep_content_days) " days."
                } @else { "not kept." }
            }
        }
    };
    page("This month", Some((&session, &name)), body).into_response()
}

fn department_row(quotas: &Quotas, department: &str, tokens: i64, people: i64) -> Html {
    let limit = quotas.limit(department);
    let over = matches!(limit, Limit::Tokens(limit) if tokens >= limit);
    html! {
        tr {
            td { (quotas.name(department)) }
            td { code { (department) } }
            td.n { (number(people)) }
            td.n { (number(tokens)) }
            td.n { @match limit { Limit::Tokens(n) => (number(n)), Limit::Unlimited => "no limit" } }
            td {
                @if over { span.bad { "used up" } " " }
                a href=(calls_of(department)) { "calls" }
            }
        }
    }
}

/// The address of the audit with only the calls of one department.
fn calls_of(department: &str) -> String {
    let asked = Asked {
        department: match department {
            "" => Quotas::NONE.to_string(),
            named => named.to_string(),
        },
        ..Asked::default()
    };
    asked.address("/admin/calls", None)
}

#[derive(Deserialize)]
struct Search {
    #[serde(default)]
    q: String,
}

async fn people(
    State(app): State<Arc<App>>,
    headers: HeaderMap,
    Query(search): Query<Search>,
) -> Response {
    let (session, name) = match administrator(&app, &headers).await {
        Ok(it) => it,
        Err(refused) => return refused,
    };
    let view = View::new(&app);
    let found = or_fail!(app.store.people(&search.q, view.month).await);
    let body = html! {
        h1 { "People" }
        p.quiet { "Everyone who has signed in here. Two hundred at most are shown." }
        form.filter method="get" action="/admin/people" {
            label { "Name, address or department" input name="q" value=(search.q); }
            button { "Find" }
        }
        div.scroll { table {
            tr {
                th { "Name" } th { "Departments" } th { "Key" } th { "Last used" }
                th.n { "Tokens this month" } th.n { "Calls" } th {}
            }
            @for person in &found { (person_row(&view, &session, person)) }
        } }
    };
    page("People", Some((&session, &name)), body).into_response()
}

fn person_row(view: &View, session: &Session, person: &Person) -> Html {
    let button = |act: &str, label: &str| {
        html! {
            form method="post" action={ "/admin/people/" (person.id) "/" (act) } {
                input type="hidden" name="form" value=(session.form);
                button { (label) }
            }
            " "
        }
    };
    let good = person.key.as_ref().is_some_and(|k| k.is_good());
    html! {
        tr {
            td { (person.name) br; span.quiet { (person.email) } }
            td { (person.departments.join(", ")) }
            td {
                @match &person.key {
                    None => "none",
                    Some(key) if good => { code { (key.start) "…" } br; span.quiet { "ends " (view.day(key.ends_at)) } },
                    Some(key) => { code { (key.start) "…" } br; span.quiet { (ended(view, key)) } },
                }
            }
            td {
                @if let Some(at) = person.key.as_ref().and_then(|k| k.used_at) { (view.time(at)) }
                br; span.quiet { "signed in " (view.day(person.signed_in_at)) }
            }
            td.n { (number(person.tokens)) }
            td.n { (number(person.calls)) }
            td {
                @if let Some(at) = person.stopped_at {
                    span.bad { "stopped " (view.day(at)) } " "
                    (button("start", "Let in again"))
                } @else {
                    @if good { (button("revoke", "Revoke the key")) }
                    (button("stop", "Stop"))
                }
                a href={ "/admin/calls?person=" (person.id) } { "calls" }
            }
        }
    }
}

async fn act_on_person(
    State(app): State<Arc<App>>,
    Path((id, act)): Path<(i64, String)>,
    headers: HeaderMap,
    Form(form): Form<FormWord>,
) -> Response {
    let session = match posted(&app, &headers, &form.form) {
        Ok(session) => session,
        Err(refused) => return refused,
    };
    let deed = match act.as_str() {
        "revoke" => Deed::RevokeKey,
        "stop" => Deed::Stop,
        "start" => Deed::Start,
        _ => return nothing_here().await.into_response(),
    };
    or_fail!(app.store.administer(Some(session.person), deed, id).await);
    Redirect::to("/admin/people").into_response()
}

/// The audit's filter as a page's address has it. A form sends every field,
/// empty ones too.
#[derive(Default, Deserialize)]
#[serde(default)]
struct Asked {
    person: String,
    department: String,
    alias: String,
    result: String,
    from: String,
    to: String,
    before: String,
}

impl Asked {
    fn filter(&self, view: &View) -> Filter {
        let text = |s: &str| Some(s.trim().to_string()).filter(|s| !s.is_empty());
        let day = |s: &str, more: i64| {
            let day: Date = s.trim().parse().ok()?;
            let day = day.checked_add(jiff::Span::new().days(more)).ok()?;
            Some(day.to_zoned_datetime(view.zone.clone()).ok()?.timestamp())
        };
        Filter {
            person: self.person.trim().parse().ok(),
            // The department without a name is asked for by what it is shown as.
            department: text(&self.department).map(|d| {
                if d == Quotas::NONE {
                    String::new()
                } else {
                    d
                }
            }),
            alias: text(&self.alias),
            result: text(&self.result),
            from: day(&self.from, 0),
            to: day(&self.to, 1),
            before: self.before.trim().parse().ok(),
        }
    }

    /// The address of a page with this filter.
    fn address(&self, page: &str, before: Option<i64>) -> String {
        let mut query = url::form_urlencoded::Serializer::new(String::new());
        for (name, value) in [
            ("person", &self.person),
            ("department", &self.department),
            ("alias", &self.alias),
            ("result", &self.result),
            ("from", &self.from),
            ("to", &self.to),
        ] {
            if !value.is_empty() {
                query.append_pair(name, value);
            }
        }
        if let Some(before) = before {
            query.append_pair("before", &before.to_string());
        }
        format!("{page}?{}", query.finish())
    }
}

const RESULTS: [&str; 6] = ["ok", "cut", "failed", "refused", "interrupted", "running"];

async fn calls(
    State(app): State<Arc<App>>,
    headers: HeaderMap,
    Query(asked): Query<Asked>,
) -> Response {
    const PAGE: i64 = 100;
    let (session, name) = match administrator(&app, &headers).await {
        Ok(it) => it,
        Err(refused) => return refused,
    };
    let view = View::new(&app);
    let found = or_fail!(app.store.calls(&asked.filter(&view), PAGE).await);
    let more = found
        .last()
        .filter(|_| found.len() as i64 == PAGE)
        .map(|c| c.id);
    let body = html! {
        h1 { "Audit" }
        form.filter method="get" action="/admin/calls" {
            input type="hidden" name="person" value=(asked.person);
            label { "Department" input name="department" value=(asked.department); }
            label { "Model" input name="alias" value=(asked.alias); }
            label { "Result"
                select name="result" {
                    option value="" { "any" }
                    @for result in RESULTS {
                        option value=(result) selected[asked.result == result] { (result) }
                    }
                }
            }
            label { "From" input type="date" name="from" value=(asked.from); }
            label { "To" input type="date" name="to" value=(asked.to); }
            button { "Find" }
            a href=(asked.address("/admin/calls.csv", None)) { "All of these as CSV" }
        }
        @if !asked.person.is_empty() {
            p { "One person's calls only. " a href="/admin/calls" { "Everyone's" } }
        }
        div.scroll { table {
            tr {
                th { "Call" } th { "When" } th { "Who" } th { "Department" } th { "Model" }
                th { "Result" } th.n { "Input" } th.n { "of it cached" } th.n { "Output" }
                th.n { "Seconds" }
            }
            @for call in &found { (call_row(&view, call)) }
        } }
        @if let Some(before) = more {
            p { a href=(asked.address("/admin/calls", Some(before))) { "Older" } }
        }
        p.quiet { "Token counts marked ~ are estimates: the call ended before its supplier had counted." }
    };
    page("Audit", Some((&session, &name)), body).into_response()
}

fn call_row(view: &View, call: &Call) -> Html {
    let mark = if call.estimated { "~" } else { "" };
    html! {
        tr {
            td { a href={ "/admin/calls/" (call.id) } { (call.id) } }
            td.when { (view.time(call.at)) }
            td {
                @match &call.name { Some(name) => (name), None => span.quiet { "unknown" } }
            }
            td { (call.department) }
            td {
                @if let Some(alias) = &call.alias { code { (alias) } }
                @if let Some(model) = &call.model { br; span.quiet { (model) } }
            }
            td {
                (call.result)
                @if let Some(reason) = &call.reason { ": " (reason) }
                @if call.times > 1 { " (" (call.times) " times in a minute)" }
            }
            td.n { (mark) (number(call.usage.input)) }
            td.n { (number(call.usage.cached)) }
            td.n { (mark) (number(call.usage.output)) }
            td.n { @if let Some(ms) = call.took_ms { (format!("{:.1}", ms as f64 / 1000.0)) } }
        }
    }
}

async fn one_call(
    State(app): State<Arc<App>>,
    Path(id): Path<i64>,
    headers: HeaderMap,
) -> Response {
    let (session, name) = match administrator(&app, &headers).await {
        Ok(it) => it,
        Err(refused) => return refused,
    };
    let view = View::new(&app);
    let Some(call) = or_fail!(app.store.call(id).await) else {
        return nothing_here().await.into_response();
    };
    let content = match call.has_content {
        true => {
            // Whoever reads what someone wrote is written down first.
            or_fail!(
                app.store
                    .act(
                        session.person,
                        "read the content of a call of",
                        call.person,
                        Some(id)
                    )
                    .await
            );
            or_fail!(app.store.content(id).await)
        }
        false => None,
    };
    let text = |bytes: &[u8]| String::from_utf8_lossy(bytes).into_owned();
    let body = html! {
        h1 { "Call " (call.id) }
        table {
            @for (what, value) in COLUMNS.iter().zip(cells(&view, &call)) {
                @if !value.is_empty() { tr { th { (what) } td { (value) } } }
            }
        }
        @if let Some(content) = content {
            @if content.cut { p.quiet { "Longer than is kept: only the beginning is here." } }
            h2 { "Request" }
            pre.long { (text(&content.request)) }
            h2 { "Answer" }
            pre.long { (text(&content.answer)) }
        } @else {
            p.quiet { "The prompt and the answer were not kept." }
        }
    };
    page(&format!("Call {id}"), Some((&session, &name)), body).into_response()
}

/// The columns of the audit, as the CSV names them.
const COLUMNS: [&str; 20] = [
    "call",
    "when",
    "name",
    "email",
    "key",
    "department",
    "operation",
    "streamed",
    "alias",
    "supplier",
    "model",
    "result",
    "reason",
    "status",
    "input_tokens",
    "cached_tokens",
    "output_tokens",
    "estimated",
    "milliseconds",
    "times",
];

/// A call under those columns.
fn cells(view: &View, call: &Call) -> [String; 20] {
    let text = |s: &Option<String>| s.clone().unwrap_or_default();
    [
        call.id.to_string(),
        call.at
            .to_zoned_datetime(view.zone.clone())
            .strftime("%FT%T%:z")
            .to_string(),
        text(&call.name),
        text(&call.email),
        text(&call.key),
        call.department.clone(),
        call.operation.clone(),
        call.streamed.to_string(),
        text(&call.alias),
        text(&call.supplier),
        text(&call.model),
        call.result.clone(),
        text(&call.reason),
        call.status.map(|s| s.to_string()).unwrap_or_default(),
        call.usage.input.to_string(),
        call.usage.cached.to_string(),
        call.usage.output.to_string(),
        call.estimated.to_string(),
        call.took_ms.map(|ms| ms.to_string()).unwrap_or_default(),
        call.times.to_string(),
    ]
}

/// A line of CSV. A spreadsheet runs a cell that starts with one of `=+-@`
/// as a formula, and a program can call its model anything: such a cell
/// gets an apostrophe before it.
fn csv_line(cells: impl IntoIterator<Item = String>) -> String {
    let cells: Vec<String> = cells
        .into_iter()
        .map(|cell| {
            let cell = match cell.starts_with(['=', '+', '-', '@']) {
                true => format!("'{cell}"),
                false => cell,
            };
            match cell.contains([',', '"', '\n', '\r']) {
                true => format!("\"{}\"", cell.replace('"', "\"\"")),
                false => cell,
            }
        })
        .collect();
    cells.join(",") + "\r\n"
}

async fn calls_csv(
    State(app): State<Arc<App>>,
    headers: HeaderMap,
    Query(asked): Query<Asked>,
) -> Response {
    const PIECE: i64 = 1000;
    let (session, _) = match administrator(&app, &headers).await {
        Ok(it) => it,
        Err(refused) => return refused,
    };
    or_fail!(
        app.store
            .act(session.person, "took the audit as CSV", None, None)
            .await
    );
    let filter = asked.filter(&View::new(&app));
    // Read and sent a piece at a time: an audit can be longer than memory.
    let pieces = futures_util::stream::try_unfold(
        (app, Some(filter), true),
        |(app, filter, first)| async move {
            let Some(mut filter) = filter else {
                return Ok(None);
            };
            let view = View::new(&app);
            let found = app.store.calls(&filter, PIECE).await.map_err(|e| {
                log::error(&e);
                std::io::Error::other("the database went away")
            })?;
            let mut piece = String::new();
            if first {
                // Without this mark Excel takes the names in it for another
                // encoding than UTF-8.
                piece.push('\u{feff}');
                piece += &csv_line(COLUMNS.map(String::from));
            }
            for call in &found {
                piece += &csv_line(cells(&view, call));
            }
            filter.before = found.last().map(|c| c.id);
            let next = (found.len() as i64 == PIECE).then_some(filter);
            Ok::<_, std::io::Error>(Some((piece, (app, next, false))))
        },
    );
    (
        [
            (header::CONTENT_TYPE, "text/csv; charset=utf-8"),
            (
                header::CONTENT_DISPOSITION,
                "attachment; filename=\"calls.csv\"",
            ),
        ],
        Body::from_stream(pieces),
    )
        .into_response()
}

async fn acts(State(app): State<Arc<App>>, headers: HeaderMap) -> Response {
    let (session, name) = match administrator(&app, &headers).await {
        Ok(it) => it,
        Err(refused) => return refused,
    };
    let view = View::new(&app);
    let acts = or_fail!(app.store.acts().await);
    let body = html! {
        h1 { "Administrators' record" }
        p.quiet { "What administrators did here, the last five hundred things." }
        div.scroll { table {
            tr { th { "When" } th { "Who" } th { "What" } }
            @for act in &acts {
                tr {
                    td.when { (view.time(act.at)) }
                    td { (act.by.as_deref().unwrap_or("the command line")) }
                    td {
                        (act.act) " " (act.person.as_deref().unwrap_or(""))
                        @if let Some(call) = act.call { " (call " (call) ")" }
                    }
                }
            }
        } }
    };
    page("Administrators' record", Some((&session, &name)), body).into_response()
}

pub async fn nothing_here() -> (StatusCode, Html) {
    let body = html! {
        h1 { "Nothing here" }
        p { a href="/" { "Your key" } }
    };
    (StatusCode::NOT_FOUND, page("Nothing here", None, body))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn only_pages_of_this_gateway_come_after_signing_in() {
        for (asked, next) in [
            (None, "/"),
            (Some("/admin/people"), "/admin/people"),
            (Some("//elsewhere.example"), "/"),
            (Some("/\\elsewhere.example"), "/"),
            (Some("https://elsewhere.example"), "/"),
            (Some("/a;b"), "/"),
            (Some("/a?b=/c"), "/"),
        ] {
            assert_eq!(next_page(asked), next, "{asked:?}");
        }
    }

    #[test]
    fn numbers_are_grouped() {
        assert_eq!(number(0), "0");
        assert_eq!(number(999), "999");
        assert_eq!(number(1000), "1,000");
        assert_eq!(number(1234567), "1,234,567");
        assert_eq!(of_quota(5, Limit::Tokens(1000)), "5 of 1,000 tokens (1%)");
        assert_eq!(of_quota(1000, Limit::Unlimited), "1,000 tokens, no limit");
    }

    #[test]
    fn a_cell_is_never_a_formula() {
        let cells = ["=1+1", "@x", "a,b", "say \"hi\"", "plain"].map(String::from);
        assert_eq!(
            csv_line(cells),
            "'=1+1,'@x,\"a,b\",\"say \"\"hi\"\"\",plain\r\n"
        );
    }

    #[test]
    fn a_session_ends_and_its_forms_change() {
        let sessions = Sessions::default();
        let word = sessions.open(7, false);
        let before = sessions.get(&word).unwrap();
        assert_eq!((before.person, before.admin), (7, false));
        assert!(sessions.get("another").is_none());
        sessions.renew_forms(&word);
        assert_ne!(sessions.get(&word).unwrap().form, before.form);
        sessions.lock().values_mut().for_each(|s| {
            s.ends = Instant::now();
        });
        assert!(sessions.get(&word).is_none());
        sessions.open(8, true);
        assert_eq!(sessions.lock().len(), 1, "sessions that ended are dropped");
    }
}
