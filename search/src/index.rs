// SPDX-License-Identifier: BSD-3-Clause
//! What the engine holds, and how it is written and asked.
//!
//! One index holds every passage of every document. A passage carries the
//! folded text that is searched (see [`crate::fold`]), the original where it
//! differs, and its document's readers. The first passage of a document also
//! carries what the service must know about the document as a whole; so the
//! engine's index is the only store there is, and after a restart the service
//! reads its [`crate::catalog`] back from it. A second, tiny index keeps a
//! note for each source.

use std::collections::BTreeSet;
use std::time::Duration;

use futures_util::future::try_join_all;
use serde::{Deserialize, Serialize};
use serde_json::{json, Value};

use crate::access::{list, Access};
use crate::engine::{Engine, EngineError, Task};
use crate::extract::Problem;
use crate::fold::fold;
use crate::id::{DocId, Name};
use crate::passage::Passage;
use crate::words::STOP_WORDS;

/// Raised whenever what is indexed changes: another folding, other passages,
/// other fields. An index of another format is emptied and built again.
const FORMAT: u32 = 1;

/// The engine works through tasks in order, and a change of readers must not
/// wait long behind new text: so a write is kept to this many bytes, and the
/// next one is not sent before the last is done. A few MiB would not be done
/// much sooner: they hold most of the common words already, and each word's
/// list, which grows with the index, is written anew. It would only take many
/// more of them to read everything for the first time.
const MOST_BYTES: usize = 24 << 20;
/// Passages in one write that only changes their readers.
pub const MOST_RECORDS: usize = 5000;
/// Requests to the engine at once, for one search.
const REQUESTS: usize = 4;
/// How long the engine may take over one write.
const PATIENCE: Duration = Duration::from_secs(600);

#[derive(Clone)]
pub struct Index {
    engine: Engine,
    passages: String,
    notes: String,
}

/// What the service knows about a document as a whole.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Head {
    /// What its source calls it.
    pub reference: String,
    /// Changes when the text does.
    pub version: String,
    pub title: String,
    pub url: Option<String>,
    /// RFC 3339, in UTC.
    pub updated_at: Option<String>,
    pub passages: u32,
    pub problem: Option<Problem>,
}

/// A document as the engine keeps it.
pub struct Stored {
    pub id: DocId,
    pub source: String,
    pub head: Head,
    pub access: Access,
}

#[derive(Serialize)]
struct Record<'a> {
    id: String,
    doc: DocId,
    n: usize,
    source: &'a str,
    title: String,
    headings: String,
    text: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    shown: Option<Shown<'a>>,
    #[serde(skip_serializing_if = "Option::is_none")]
    page: Option<u32>,
    grant: &'a BTreeSet<Name>,
    deny: &'a BTreeSet<Name>,
    allow: &'a BTreeSet<Name>,
    #[serde(skip_serializing_if = "Option::is_none")]
    head: Option<&'a Head>,
}

/// The original of what is searched, where folding changed it.
#[derive(Serialize)]
struct Shown<'a> {
    headings: &'a [String],
    text: &'a str,
}

/// A passage the engine found.
#[derive(Debug, Deserialize)]
pub struct Found {
    pub doc: DocId,
    pub n: u32,
    title: String,
    headings: String,
    text: String,
    shown: Option<OwnShown>,
    pub page: Option<u32>,
    /// What the engine thinks of it, from 0 to 1.
    #[serde(rename = "_rankingScore")]
    pub score: f64,
}

#[derive(Debug, Deserialize)]
struct OwnShown {
    headings: Vec<String>,
    text: String,
}

/// What stands between the headings above a passage where they are searched.
const BETWEEN_HEADINGS: &str = "\n";

impl Found {
    /// The passage as it was written. It has as many characters as the text
    /// that was searched.
    pub fn text(&self) -> &str {
        self.shown.as_ref().map_or(&self.text, |shown| &shown.text)
    }

    pub fn headings(&self) -> Vec<String> {
        match &self.shown {
            Some(shown) => shown.headings.clone(),
            None if self.headings.is_empty() => Vec::new(),
            None => self
                .headings
                .split(BETWEEN_HEADINGS)
                .map(str::to_string)
                .collect(),
        }
    }

    /// What was searched, in folded form: the title, the headings, the text.
    pub fn searched(&self) -> [&str; 3] {
        [&self.title, &self.headings, &self.text]
    }
}

/// A question to the engine.
#[derive(Debug, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct Query<'a> {
    pub q: &'a str,
    pub filter: &'a str,
    pub limit: usize,
    /// `doc`: one passage a document, its best.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub distinct: Option<&'static str>,
    pub matching_strategy: &'static str,
}

#[derive(Debug, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct Answer {
    pub hits: Vec<Found>,
    pub estimated_total_hits: usize,
}

impl Index {
    /// Makes the index ready, building it if it is missing or of another
    /// format.
    pub async fn open(engine: Engine, name: &str) -> Result<Index, EngineError> {
        let index = Index {
            engine,
            passages: name.to_string(),
            notes: format!("{name}-notes"),
        };
        index
            .create(&index.notes, json!({ "searchableAttributes": [] }))
            .await?;
        if index.note("format").await? != Some(FORMAT.to_string()) {
            tracing::info!("building the index anew");
            index.remove(&index.passages).await?;
            index.remove(&index.notes).await?;
            index
                .create(&index.notes, json!({ "searchableAttributes": [] }))
                .await?;
        }
        index.create(&index.passages, settings()).await?;
        index.keep_note("format", &FORMAT.to_string()).await?;
        Ok(index)
    }

    async fn create(&self, uid: &str, settings: Value) -> Result<(), EngineError> {
        let known: Result<Value, _> = self.engine.get(&format!("/indexes/{uid}")).await;
        match known {
            Ok(_) => {}
            Err(EngineError::Refused { status, .. }) if status == 404 => {
                let body = json!({ "uid": uid, "primaryKey": "id" });
                let task = self.engine.post("/indexes", &body).await?;
                self.engine.finish(task, PATIENCE).await?;
            }
            Err(error) => return Err(error),
        }
        let path = format!("/indexes/{uid}/settings");
        let task = self
            .engine
            .call(reqwest::Method::PATCH, &path, Some(&settings))
            .await?;
        self.engine.finish(task, PATIENCE).await
    }

    async fn remove(&self, uid: &str) -> Result<(), EngineError> {
        let path = format!("/indexes/{uid}");
        let task = self
            .engine
            .call(reqwest::Method::DELETE, &path, None::<&()>)
            .await?;
        match self.engine.finish(task, PATIENCE).await {
            Err(EngineError::Failed { code, .. }) if code == "index_not_found" => Ok(()),
            done => done,
        }
    }

    /// Every document the engine holds.
    pub async fn stored(&self) -> Result<Vec<Stored>, EngineError> {
        #[derive(Deserialize)]
        struct Page {
            results: Vec<First>,
        }
        #[derive(Deserialize)]
        struct First {
            doc: DocId,
            source: String,
            head: Head,
            #[serde(flatten)]
            access: Access,
        }
        const AT_ONCE: usize = 1000;
        let mut out = Vec::new();
        loop {
            let body = json!({
                "filter": "n = 0",
                "fields": ["doc", "source", "head", "grant", "deny", "allow"],
                "offset": out.len(),
                "limit": AT_ONCE,
            });
            let path = format!("/indexes/{}/documents/fetch", self.passages);
            let page: Page = self.engine.post(&path, &body).await?;
            let last = page.results.len() < AT_ONCE;
            out.extend(page.results.into_iter().map(|first| Stored {
                id: first.doc,
                source: first.source,
                head: first.head,
                access: first.access,
            }));
            if last {
                return Ok(out);
            }
        }
    }

    /// Changes who may read these documents, given with their number of
    /// passages. All of them go into one write.
    pub async fn set_access(&self, changes: &[(DocId, u32, Access)]) -> Result<(), EngineError> {
        let records = changes.iter().flat_map(|(doc, passages, access)| {
            (0..*passages).map(move |n| {
                json!({
                    "id": passage_id(*doc, n as usize),
                    "grant": access.grant,
                    "deny": access.deny,
                    "allow": access.allow,
                })
            })
        });
        let records: Vec<Value> = records.collect();
        // Without `skipCreation` a passage deleted meanwhile would come back
        // as an empty one.
        let path = format!("/indexes/{}/documents?skipCreation=true", self.passages);
        let task = self
            .engine
            .call(reqwest::Method::PUT, &path, Some(&records))
            .await?;
        self.engine.finish(task, PATIENCE).await
    }

    pub async fn delete(&self, documents: &[DocId]) -> Result<(), EngineError> {
        self.delete_where(&format!("doc IN {}", list(documents)))
            .await
    }

    /// Deletes what sources that are no longer configured have left.
    pub async fn keep_only(&self, sources: &[&str]) -> Result<(), EngineError> {
        self.delete_where(&format!("source NOT IN {}", list(sources)))
            .await
    }

    async fn delete_where(&self, filter: &str) -> Result<(), EngineError> {
        let path = format!("/indexes/{}/documents/delete", self.passages);
        let task: Task = self
            .engine
            .post(&path, &json!({ "filter": filter }))
            .await?;
        self.engine.finish(task, PATIENCE).await
    }

    pub async fn write(&self, batch: Batch) -> Result<(), EngineError> {
        if !batch.shrunk.is_empty() {
            let path = format!("/indexes/{}/documents/delete-batch", self.passages);
            let task = self.engine.post(&path, &batch.shrunk).await?;
            self.engine.finish(task, PATIENCE).await?;
        }
        if !batch.records.is_empty() {
            let path = format!("/indexes/{}/documents", self.passages);
            let task = self.engine.post(&path, &batch.records).await?;
            self.engine.finish(task, PATIENCE).await?;
        }
        Ok(())
    }

    /// The answers, in the order of the queries. The engine works through the
    /// queries of one request one after another, so they go in several.
    pub async fn search(&self, queries: &[Query<'_>]) -> Result<Vec<Answer>, EngineError> {
        let in_one = queries.len().div_ceil(REQUESTS).max(1);
        let parts = queries.chunks(in_one).map(|part| self.ask(part));
        Ok(try_join_all(parts).await?.into_iter().flatten().collect())
    }

    async fn ask(&self, queries: &[Query<'_>]) -> Result<Vec<Answer>, EngineError> {
        #[derive(Serialize)]
        #[serde(rename_all = "camelCase")]
        struct Body<'a> {
            index_uid: &'a str,
            #[serde(flatten)]
            query: &'a Query<'a>,
            attributes_to_retrieve: [&'static str; 7],
            show_ranking_score: bool,
        }
        #[derive(Deserialize)]
        struct Answers {
            results: Vec<Answer>,
        }
        let bodies: Vec<Body> = queries
            .iter()
            .map(|query| Body {
                index_uid: &self.passages,
                query,
                attributes_to_retrieve: ["doc", "n", "title", "headings", "text", "shown", "page"],
                show_ranking_score: true,
            })
            .collect();
        let answers: Answers = self
            .engine
            .post("/multi-search", &json!({ "queries": bodies }))
            .await?;
        Ok(answers.results)
    }

    /// What was last kept under this name.
    pub async fn note(&self, name: &str) -> Result<Option<String>, EngineError> {
        #[derive(Deserialize)]
        struct Note {
            note: String,
        }
        let path = format!("/indexes/{}/documents/{name}", self.notes);
        match self.engine.get::<Note>(&path).await {
            Ok(kept) => Ok(Some(kept.note)),
            Err(EngineError::Refused { status, .. }) if status == 404 => Ok(None),
            Err(error) => Err(error),
        }
    }

    pub async fn keep_note(&self, name: &str, note: &str) -> Result<(), EngineError> {
        let path = format!("/indexes/{}/documents", self.notes);
        let task = self
            .engine
            .post(&path, &json!([{ "id": name, "note": note }]))
            .await?;
        self.engine.finish(task, PATIENCE).await
    }

    pub async fn healthy(&self) -> bool {
        self.engine.get::<Value>("/health").await.is_ok()
    }
}

/// Documents on their way into the index.
#[derive(Default)]
pub struct Batch {
    records: Vec<Value>,
    /// Passages of longer versions, which are no more.
    shrunk: Vec<String>,
    bytes: usize,
}

impl Batch {
    /// `had`: how many passages the engine holds of the document now.
    pub fn add(
        &mut self,
        id: DocId,
        source: &str,
        head: &Head,
        access: &Access,
        passages: &[Passage],
        had: u32,
    ) {
        for (n, passage) in passages.iter().enumerate() {
            let headings = passage.headings.join(BETWEEN_HEADINGS);
            let (text, folded_headings) = (fold(&passage.text), fold(&headings));
            let same = text == passage.text && folded_headings == headings;
            let record = Record {
                id: passage_id(id, n),
                doc: id,
                n,
                source,
                title: fold(&head.title),
                headings: folded_headings,
                text,
                shown: (!same).then_some(Shown {
                    headings: &passage.headings,
                    text: &passage.text,
                }),
                page: passage.page,
                grant: &access.grant,
                deny: &access.deny,
                allow: &access.allow,
                head: (n == 0).then_some(head),
            };
            self.bytes += passage.text.len() * 2 + 500;
            self.records
                .push(serde_json::to_value(&record).expect("a record is plain data"));
        }
        self.shrunk
            .extend((passages.len()..had as usize).map(|n| passage_id(id, n)));
    }

    pub fn is_full(&self) -> bool {
        self.bytes >= MOST_BYTES
    }
}

fn passage_id(doc: DocId, n: usize) -> String {
    format!("{doc}-{n}")
}

fn settings() -> Value {
    json!({
        // The order is the order of weight.
        "searchableAttributes": ["title", "headings", "text"],
        "filterableAttributes": [{
            "attributePatterns": ["doc", "n", "source", "grant", "deny", "allow"],
            "features": {
                "facetSearch": false,
                "filter": { "equality": true, "comparison": false },
            },
        }],
        // Or a text of characters that Japanese also uses is taken for it.
        "localizedAttributes": [{ "attributePatterns": ["*"], "locales": ["cmn"] }],
        "stopWords": STOP_WORDS,
        // Most of what a write costs, but without it the engine takes a text in
        // quotes for its words in any order.
        "proximityPrecision": "byWord",
        // 2026 is not a misspelt 2025.
        "typoTolerance": { "disableOnNumbers": true },
        "facetSearch": false,
        // It is also where counting stops, and which of two words is rarer
        // would not be known. How far one can page is limited in `api`.
        "pagination": { "maxTotalHits": 1_000_000_000 },
    })
}
