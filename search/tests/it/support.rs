// SPDX-License-Identifier: BSD-3-Clause
//! What the tests stand on: the engine itself, a login that gives out tokens,
//! and a source whose documents and readers a test can change.

use std::collections::BTreeMap;
use std::future::Future;
use std::path::PathBuf;
use std::process::{Child, Command, Stdio};
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};

use async_trait::async_trait;
use aws_lc_rs::rand::SystemRandom;
use aws_lc_rs::signature::{EcdsaKeyPair, ECDSA_P256_SHA256_FIXED_SIGNING};
use axum::routing::get;
use axum::{Json, Router};
use jsonwebtoken::jwk::Jwk;
use jsonwebtoken::{Algorithm, EncodingKey, Header};
use serde_json::{json, Value};
use tokio::net::TcpListener;
use tokio::task::JoinHandle;
use zerg_search::access::{Access, Names};
use zerg_search::api::{router, Api};
use zerg_search::config;
use zerg_search::extract::plain::markdown;
use zerg_search::id::Name;
use zerg_search::index::Index;
use zerg_search::login::{Login, Person};
use zerg_search::search::Service;
use zerg_search::service::serve;
use zerg_search::source::{Document, Item, Look, Source, SourceError};
use zerg_search::sync::Followed;

/// Fails a test that hangs.
pub async fn within<T>(seconds: u64, work: impl Future<Output = T>) -> T {
    tokio::time::timeout(Duration::from_secs(seconds), work)
        .await
        .unwrap_or_else(|_| panic!("not done in {seconds} seconds"))
}

/// A client that gives up in time.
pub fn http() -> reqwest::Client {
    reqwest::Client::builder()
        .timeout(Duration::from_secs(30))
        .build()
        .unwrap()
}

/// How long a test waits for what must happen; the machine may be busy.
const PATIENCE: Duration = Duration::from_secs(300);

/// Asks again until the answer is as wanted.
pub async fn until<F: Future<Output = Value>>(
    what: &str,
    ask: impl Fn() -> F,
    wanted: impl Fn(&Value) -> bool,
) -> Value {
    let begun = Instant::now();
    loop {
        let answer = ask().await;
        if wanted(&answer) {
            return answer;
        }
        assert!(
            begun.elapsed() < PATIENCE,
            "waited in vain until {what}: {answer:#}"
        );
        tokio::time::sleep(Duration::from_millis(50)).await;
    }
}

pub fn free_port() -> u16 {
    let socket = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
    socket.local_addr().unwrap().port()
}

/// The engine, on a port and with a data directory of its own.
pub struct Engine {
    child: Child,
    data: PathBuf,
    /// Removes it when the engine is gone.
    _temporary: Option<tempfile::TempDir>,
    pub url: String,
}

pub const KEY: &str = "a-key-for-tests-only";

impl Engine {
    pub async fn start() -> Engine {
        let temporary = tempfile::tempdir().unwrap();
        Engine::over(temporary.path().into(), Some(temporary)).await
    }

    /// Over an index that is there already, or in an empty directory.
    pub async fn over(data: PathBuf, temporary: Option<tempfile::TempDir>) -> Engine {
        let program = std::env::var("ZERG_SEARCH_ENGINE")
            .expect("ZERG_SEARCH_ENGINE names the engine's program: see README.md");
        let address = format!("127.0.0.1:{}", free_port());
        let child = Command::new(program)
            .args(["--no-analytics", "--env", "production", "--master-key", KEY])
            .args(["--http-addr", &address])
            .args([
                "--max-indexing-threads",
                "2",
                "--max-indexing-memory",
                "1GiB",
            ])
            .current_dir(&data)
            .stdout(Stdio::null())
            .stderr(Stdio::null())
            .spawn()
            .expect("the engine starts");
        let engine = Engine {
            child,
            data,
            _temporary: temporary,
            url: format!("http://{address}"),
        };
        let health = format!("{}/health", engine.url);
        let http = http();
        let ready = || async {
            http.get(&health)
                .send()
                .await
                .is_ok_and(|answer| answer.status().is_success())
        };
        within(60, async {
            while !ready().await {
                tokio::time::sleep(Duration::from_millis(50)).await;
            }
        })
        .await;
        engine
    }

    pub fn client(&self) -> zerg_search::engine::Engine {
        zerg_search::engine::Engine::new(&self.url, KEY.into()).unwrap()
    }

    pub fn process(&self) -> u32 {
        self.child.id()
    }

    pub fn data(&self) -> &std::path::Path {
        &self.data
    }

    pub async fn index(&self) -> Index {
        Index::open(self.client(), "documents").await.unwrap()
    }
}

impl Drop for Engine {
    fn drop(&mut self) {
        let _ = self.child.kill();
        let _ = self.child.wait();
    }
}

/// A key pair the test login signs with.
pub struct Signer {
    pub id: String,
    pub key: EncodingKey,
    pub algorithm: Algorithm,
}

impl Signer {
    pub fn elliptic(id: &str) -> Signer {
        let pair =
            EcdsaKeyPair::generate_pkcs8(&ECDSA_P256_SHA256_FIXED_SIGNING, &SystemRandom::new());
        Signer {
            id: id.into(),
            key: EncodingKey::from_ec_der(pair.unwrap().as_ref()),
            algorithm: Algorithm::ES256,
        }
    }

    pub fn rsa(id: &str) -> Signer {
        use aws_lc_rs::encoding::AsDer;
        use aws_lc_rs::rsa::{KeyPair, KeySize};
        let pair = KeyPair::generate(KeySize::Rsa2048).unwrap();
        let der: aws_lc_rs::encoding::Pkcs8V1Der = pair.as_der().unwrap();
        // The key itself is inside a wrapper of 26 bytes that names its kind.
        Signer {
            id: id.into(),
            key: EncodingKey::from_rsa_der(&der.as_ref()[26..]),
            algorithm: Algorithm::RS256,
        }
    }

    pub fn public(&self) -> Jwk {
        let mut key = Jwk::from_encoding_key(&self.key, self.algorithm).unwrap();
        key.common.key_id = Some(self.id.clone());
        key
    }

    pub fn sign(&self, claims: &Value) -> String {
        let mut header = Header::new(self.algorithm);
        header.kid = Some(self.id.clone());
        jsonwebtoken::encode(&header, claims, &self.key).unwrap()
    }
}

pub fn now() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap()
        .as_secs()
}

/// A login: an OpenID Connect provider as far as this service sees one.
pub struct Provider {
    pub issuer: String,
    /// The key it signs with now.
    pub signer: Signer,
    /// The keys it publishes.
    pub published: Arc<Mutex<Vec<Jwk>>>,
    /// How often it was asked for them.
    pub asked: Arc<AtomicUsize>,
    task: JoinHandle<()>,
}

impl Provider {
    pub async fn start(signer: Signer) -> Provider {
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let issuer = format!("http://{}/realm", listener.local_addr().unwrap());
        let published = Arc::new(Mutex::new(vec![signer.public()]));
        let asked = Arc::new(AtomicUsize::new(0));
        let discovery = json!({ "issuer": issuer, "jwks_uri": format!("{issuer}/keys") });
        let keys = {
            let (published, asked) = (published.clone(), asked.clone());
            move || {
                asked.fetch_add(1, Ordering::SeqCst);
                let answer = Json(json!({ "keys": *published.lock().unwrap() }));
                async { answer }
            }
        };
        let app = Router::new()
            .route(
                "/realm/.well-known/openid-configuration",
                get(Json(discovery)),
            )
            .route("/realm/keys", get(keys));
        let task = tokio::spawn(async { axum::serve(listener, app).await.unwrap() });
        Provider {
            issuer,
            signer,
            published,
            asked,
            task,
        }
    }

    pub fn config(&self) -> config::Login {
        config::Login {
            issuer: self.issuer.clone(),
            audience: vec!["portal".into()],
            jwks_url: None,
            person_claim: "sub".into(),
            groups_claim: "groups".into(),
        }
    }

    pub fn claims(&self, person: &str, groups: &[&str]) -> Value {
        json!({
            "iss": self.issuer, "aud": "portal", "sub": person, "groups": groups,
            "iat": now(), "exp": now() + 300,
        })
    }

    pub fn token(&self, person: &str, groups: &[&str]) -> String {
        self.signer.sign(&self.claims(person, groups))
    }

    /// Nobody answers there any more.
    pub async fn stop(&mut self) {
        self.task.abort();
        let _ = (&mut self.task).await;
    }
}

impl Drop for Provider {
    fn drop(&mut self) {
        self.task.abort();
    }
}

/// A source in memory. Its groups are those of the login.
#[derive(Clone, Default)]
pub struct Shelf(Arc<Mutex<Papers>>);

#[derive(Default)]
struct Papers {
    papers: BTreeMap<String, Paper>,
    /// How often anything was changed.
    changes: u64,
    down: bool,
    read: Vec<String>,
}

struct Paper {
    title: String,
    /// Markdown.
    text: String,
    version: u64,
    access: Arc<Access>,
}

/// Lets in these groups.
pub fn groups(names: &[&str]) -> Access {
    Access {
        allow: names
            .iter()
            .map(|name| Name::new("shelf", "group", name))
            .collect(),
        ..Access::default()
    }
}

impl Shelf {
    pub fn put(&self, id: &str, title: &str, text: &str, access: Access) {
        let mut shelf = self.0.lock().unwrap();
        shelf.changes += 1;
        let paper = Paper {
            title: title.into(),
            text: text.into(),
            version: shelf.changes,
            access: Arc::new(access),
        };
        shelf.papers.insert(id.into(), paper);
    }

    pub fn set_access(&self, id: &str, access: Access) {
        self.set_access_of([id.to_string()], access);
    }

    /// Of all of these at once: a look sees all of it or nothing.
    pub fn set_access_of(&self, ids: impl IntoIterator<Item = String>, access: Access) {
        let mut shelf = self.0.lock().unwrap();
        shelf.changes += 1;
        let access = Arc::new(access);
        for id in ids {
            shelf.papers.get_mut(&id).unwrap().access = access.clone();
        }
    }

    pub fn remove(&self, id: &str) {
        let mut shelf = self.0.lock().unwrap();
        shelf.changes += 1;
        shelf.papers.remove(id).unwrap();
    }

    /// Whether looking at it fails.
    pub fn set_down(&self, down: bool) {
        self.0.lock().unwrap().down = down;
    }

    /// What was read since last asked.
    pub fn read_since(&self) -> Vec<String> {
        std::mem::take(&mut self.0.lock().unwrap().read)
    }
}

#[async_trait]
impl Source for Shelf {
    async fn look(&self) -> Result<Look, SourceError> {
        let shelf = self.0.lock().unwrap();
        if shelf.down {
            return Err(SourceError::Down("the shelf is locked".into()));
        }
        let items = shelf.papers.iter().map(|(id, paper)| Item {
            reference: id.clone(),
            version: paper.version.to_string(),
            updated_at: None,
            access: paper.access.clone(),
        });
        Ok(Look {
            items: Some(items.collect()),
            note: None,
        })
    }

    async fn read(&self, item: &Item) -> Result<Option<Document>, SourceError> {
        let mut shelf = self.0.lock().unwrap();
        shelf.read.push(item.reference.clone());
        Ok(shelf.papers.get(&item.reference).map(|paper| Document {
            title: paper.title.clone(),
            url: Some(format!("https://shelf.example.com/{}", item.reference)),
            blocks: markdown(&paper.text),
            problem: None,
        }))
    }

    fn names(&self, person: &Person) -> Names {
        let mut names: Names = person
            .groups
            .iter()
            .map(|group| Name::new("shelf", "group", group))
            .collect();
        names.insert(Name::new("shelf", "person", &person.id));
        names
    }
}

/// A connector to the shelf, which says what is there when that has changed.
struct Watched {
    shelf: Shelf,
    seen: Mutex<Option<u64>>,
}

#[async_trait]
impl Source for Watched {
    async fn look(&self) -> Result<Look, SourceError> {
        let (down, changes) = {
            let shelf = self.shelf.0.lock().unwrap();
            (shelf.down, shelf.changes)
        };
        if !down && *self.seen.lock().unwrap() == Some(changes) {
            return Ok(Look {
                items: None,
                note: None,
            });
        }
        let look = self.shelf.look().await?;
        *self.seen.lock().unwrap() = Some(changes);
        Ok(look)
    }

    async fn read(&self, item: &Item) -> Result<Option<Document>, SourceError> {
        self.shelf.read(item).await
    }

    fn names(&self, person: &Person) -> Names {
        self.shelf.names(person)
    }
}

/// The whole service over one source, with its HTTP interface.
pub struct World {
    pub engine: Engine,
    pub provider: Provider,
    pub shelf: Shelf,
    pub url: String,
    http: reqwest::Client,
    every: Duration,
    hide_after: Duration,
    api: Option<Arc<Api>>,
    following: Option<JoinHandle<()>>,
    answering: Option<JoinHandle<()>>,
}

impl World {
    pub async fn start(shelf: Shelf) -> World {
        World::hiding_after(shelf, Duration::from_secs(300)).await
    }

    pub async fn hiding_after(shelf: Shelf, hide_after: Duration) -> World {
        let engine = Engine::start().await;
        World::with(engine, Duration::from_millis(100), shelf, hide_after).await
    }

    pub async fn with(
        engine: Engine,
        every: Duration,
        shelf: Shelf,
        hide_after: Duration,
    ) -> World {
        let mut world = World {
            engine,
            provider: Provider::start(Signer::elliptic("1")).await,
            shelf,
            url: String::new(),
            http: http(),
            every,
            hide_after,
            api: None,
            following: None,
            answering: None,
        };
        world.restart().await;
        world
    }

    /// Starts the service again over the same engine, as after an upgrade.
    pub async fn restart(&mut self) {
        self.stop().await;
        let login = Login::new(self.provider.config(), self.http.clone());
        let api = Arc::new(Api::new(login));
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        self.url = format!("http://{}", listener.local_addr().unwrap());
        let index = self.engine.index().await;
        let watched = Watched {
            shelf: self.shelf.clone(),
            seen: Mutex::new(None),
        };
        let source = Followed::new("shelf", Box::new(watched), self.every);
        let hide_after = self.hide_after;
        let app = router(api.clone());
        self.api = Some(api.clone());
        self.following = Some(tokio::spawn(async move {
            serve(index, vec![source], hide_after, &api).await.unwrap();
        }));
        self.answering = Some(tokio::spawn(async {
            axum::serve(listener, app).await.unwrap()
        }));
        let ready = || async {
            let answer = self
                .http
                .get(format!("{}/healthz", self.url))
                .send()
                .await
                .unwrap();
            answer.json().await.unwrap()
        };
        until("the service is ready", ready, |answer: &Value| {
            answer["status"] == "ok"
        })
        .await;
    }

    pub async fn stop(&mut self) {
        self.stop_following().await;
        if let Some(task) = self.answering.take() {
            task.abort();
            let _ = task.await;
        }
    }

    /// The source is left alone; what is known goes on being searched.
    pub async fn stop_following(&mut self) {
        if let Some(task) = self.following.take() {
            task.abort();
            let _ = task.await;
        }
    }

    pub fn service(&self) -> Arc<Service> {
        self.api
            .as_ref()
            .and_then(|api| api.service.get())
            .expect("it runs")
            .clone()
    }

    pub async fn until_indexed(&self, many: usize) {
        let count = || async { json!(self.service().catalog.read().unwrap().len()) };
        until(&format!("{many} documents are indexed"), count, |count| {
            *count == many
        })
        .await;
    }

    /// The answer to a request, whatever its status.
    pub async fn post(&self, path: &str, token: &str, body: Value) -> (u16, Value) {
        let url = format!("{}{path}", self.url);
        let request = self.http.post(url).bearer_auth(token).json(&body);
        let answer = request.send().await.unwrap();
        (answer.status().as_u16(), answer.json().await.unwrap())
    }

    /// What someone in these groups finds.
    pub async fn search(&self, groups: &[&str], query: &str) -> Value {
        let token = self.provider.token("someone", groups);
        let body = json!({ "query": query, "limit": 50 });
        let (status, answer) = self.post("/v1/search", &token, body).await;
        assert_eq!(status, 200, "{answer:#}");
        answer
    }

    /// The passages someone in these groups gets.
    pub async fn ask(&self, groups: &[&str], question: &str) -> Value {
        let token = self.provider.token("someone", groups);
        let body = json!({ "query": question, "limit": 5 });
        let (status, answer) = self.post("/v1/questions", &token, body).await;
        assert_eq!(status, 200, "{answer:#}");
        answer
    }

    /// Waits until someone in these groups finds as many documents.
    pub async fn until_found(&self, groups: &[&str], query: &str, many: usize) -> Value {
        until(
            &format!("{groups:?} find {many} documents for {query:?}"),
            || self.search(groups, query),
            |answer| answer["results"].as_array().unwrap().len() == many,
        )
        .await
    }
}

impl Drop for World {
    fn drop(&mut self) {
        self.following
            .iter()
            .chain(&self.answering)
            .for_each(JoinHandle::abort);
    }
}
