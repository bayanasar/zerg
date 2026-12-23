// SPDX-License-Identifier: BSD-3-Clause
//! The bucket connector, with a stand-in for the store.

use std::collections::BTreeMap;
use std::path::{Path, PathBuf};
use std::sync::{Arc, Mutex};
use std::time::Duration;

use axum::extract::State;
use axum::http::{header, StatusCode, Uri};
use axum::response::{IntoResponse, Response};
use axum::Router;
use percent_encoding::{percent_decode_str, utf8_percent_encode, AsciiSet, NON_ALPHANUMERIC};
use tokio::net::TcpListener;
use zerg_search::config;
use zerg_search::extract::{Extractor, Limits, Problem};
use zerg_search::login::Person;
use zerg_search::passage::Block;
use zerg_search::source::s3::S3;
use zerg_search::source::{Document, Item, Source, SourceError};

use crate::support::{http, within};

type Shared = Arc<Mutex<Store>>;

#[derive(Default)]
struct Store {
    objects: BTreeMap<String, Vec<u8>>,
    /// Requests for these keys get this status.
    failing: BTreeMap<String, u16>,
    /// Objects on one page of the listing.
    page: usize,
    /// Written to these files while the next listings are read, one each.
    meanwhile: Vec<(PathBuf, String)>,
}

fn tag(bytes: &[u8]) -> String {
    let sum = bytes
        .iter()
        .fold(0_u64, |sum, byte| (sum * 31 + u64::from(*byte)) % (1 << 40));
    format!("\"{sum}\"")
}

/// A key as stores write it into a listing when asked for `encoding-type=url`.
fn encoded(key: &str) -> String {
    const LEFT: &AsciiSet = &NON_ALPHANUMERIC
        .remove(b'-')
        .remove(b'.')
        .remove(b'_')
        .remove(b'/')
        .remove(b' ');
    let encoded = utf8_percent_encode(key, LEFT).to_string();
    encoded.replace(' ', "+")
}

async fn serve(State(store): State<Shared>, uri: Uri) -> Response {
    let mut store = store.lock().unwrap();
    let decode = |text: &str| percent_decode_str(text).decode_utf8().unwrap().into_owned();
    let parameters: BTreeMap<String, String> = uri
        .query()
        .unwrap_or("")
        .split('&')
        .filter_map(|pair| pair.split_once('='))
        .map(|(name, value)| (decode(name), decode(value)))
        .collect();
    if !parameters.contains_key("X-Amz-Signature") {
        return StatusCode::FORBIDDEN.into_response();
    }
    let key = decode(uri.path().strip_prefix("/documents").unwrap());
    let key = key.strip_prefix('/').unwrap_or("").to_string();
    if let Some(status) = store.failing.get(&key) {
        return StatusCode::from_u16(*status).unwrap().into_response();
    }
    if !key.is_empty() {
        return match store.objects.get(&key) {
            Some(bytes) => ([(header::ETAG, tag(bytes))], bytes.clone()).into_response(),
            None => StatusCode::NOT_FOUND.into_response(),
        };
    }
    if let Some((path, text)) = store.meanwhile.pop() {
        std::fs::write(path, text).unwrap();
    }
    let prefix = parameters.get("prefix").cloned().unwrap_or_default();
    let after = parameters
        .get("continuation-token")
        .cloned()
        .unwrap_or_default();
    let rest: Vec<(&String, &Vec<u8>)> = store
        .objects
        .iter()
        .filter(|(key, _)| key.starts_with(&prefix) && **key > after)
        .collect();
    let mut list = String::new();
    for (key, bytes) in rest.iter().take(store.page) {
        list += &format!(
            "<Contents><Key>{}</Key><ETag>{}</ETag><Size>{}</Size><LastModified>2026-12-01T00:00:00.000Z</LastModified></Contents>",
            encoded(key),
            tag(bytes),
            bytes.len()
        );
    }
    let more = rest.len() > store.page;
    let next = if more {
        let last = rest[store.page - 1].0;
        let last = last.replace('&', "&amp;").replace('<', "&lt;");
        format!("<NextContinuationToken>{last}</NextContinuationToken>")
    } else {
        String::new()
    };
    assert_eq!(parameters["encoding-type"], "url");
    format!(
        "<?xml version=\"1.0\"?><ListBucketResult xmlns=\"http://s3.amazonaws.com/doc/2006-03-01/\"><Name>documents</Name><EncodingType>url</EncodingType><KeyCount>{}</KeyCount><MaxKeys>{}</MaxKeys><IsTruncated>{more}</IsTruncated>{next}{list}</ListBucketResult>",
        rest.len().min(store.page),
        store.page
    )
    .into_response()
}

struct Here {
    store: Shared,
    config: config::S3,
    files: tempfile::TempDir,
}

const READERS: &str = "rules:\n- prefix: handbook/\n  groups: [staff]\n- prefix: hr/\n  groups: [hr]\n- prefix: hr/forms/\n  everyone: true\n";

async fn start(objects: &[(&str, &[u8])]) -> Here {
    let objects = objects
        .iter()
        .map(|(key, bytes)| (key.to_string(), bytes.to_vec()));
    let store = Arc::new(Mutex::new(Store {
        objects: objects.collect(),
        page: 2,
        ..Store::default()
    }));
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let endpoint = format!("http://{}", listener.local_addr().unwrap());
    let app = Router::new().fallback(serve).with_state(store.clone());
    tokio::spawn(async { axum::serve(listener, app).await.unwrap() });
    let files = tempfile::tempdir().unwrap();
    let file = |name: &str, text: &str| -> PathBuf {
        let path = files.path().join(name);
        std::fs::write(&path, text).unwrap();
        path
    };
    let config = config::S3 {
        name: "files".into(),
        endpoint,
        region: "us-east-1".into(),
        bucket: "documents".into(),
        bucket_in_host: false,
        access_key_file: file("access", "id\n"),
        secret_key_file: file("secret", "secret\n"),
        prefix: String::new(),
        link: Some("https://files.example.com/browse/{key}?view=1".into()),
        readers_file: file("readers.yaml", READERS),
        every_seconds: 60,
    };
    Here {
        store,
        config,
        files,
    }
}

impl Here {
    fn connect(&self) -> S3 {
        let limits = Limits {
            time: Duration::from_secs(20),
            memory: 1 << 30,
        };
        let program = PathBuf::from(env!("CARGO_BIN_EXE_zerg-search"));
        let extractor = Arc::new(Extractor::new(program, limits, 2));
        S3::new(&self.config, http(), extractor, 1000).unwrap()
    }

    fn readers(&self) -> &Path {
        &self.config.readers_file
    }
}

async fn look(files: &S3) -> Vec<Item> {
    within(30, files.look()).await.unwrap().items.unwrap()
}

fn sees(files: &S3, items: &[Item], groups: &[&str]) -> Vec<String> {
    let person = Person {
        id: "ada".into(),
        groups: groups.iter().map(|group| group.to_string()).collect(),
    };
    let names = files.names(&person);
    let items = items.iter().filter(|item| item.access.lets_in(&names));
    items.map(|item| item.reference.clone()).collect()
}

async fn read(files: &S3, items: &[Item], key: &str) -> Result<Option<Document>, SourceError> {
    files
        .read(items.iter().find(|item| item.reference == key).unwrap())
        .await
}

#[tokio::test]
async fn files_are_listed_with_their_readers() {
    let here = start(&[
        ("handbook/.DS_Store", b"x"),
        ("handbook/../hr/pay.xlsx", b"x"),
        ("handbook/travel & food.md", b"x"),
        ("handbook/~$travel.docx", b"x"),
        ("hr/", b""),
        ("hr/forms/leave.docx", b"x"),
        ("hr/pay.xlsx", b"x"),
        ("other.txt", b"x"),
    ])
    .await;
    let files = here.connect();
    let items = look(&files).await;
    // Of `handbook/../hr/pay.xlsx` a request would get `hr/pay.xlsx`.
    assert_eq!(items.len(), 4);
    assert_eq!(
        sees(&files, &items, &["staff"]),
        ["handbook/travel & food.md", "hr/forms/leave.docx"]
    );
    assert_eq!(
        sees(&files, &items, &["hr"]),
        ["hr/forms/leave.docx", "hr/pay.xlsx"]
    );
    assert_eq!(sees(&files, &items, &[]), ["hr/forms/leave.docx"]);

    // The rules are read again at every look.
    std::fs::write(here.readers(), "rules:\n- prefix: hr/\n  groups: [staff]\n").unwrap();
    let items = look(&files).await;
    assert_eq!(
        sees(&files, &items, &["staff"]),
        ["hr/forms/leave.docx", "hr/pay.xlsx"]
    );
    assert_eq!(sees(&files, &items, &["hr"]), [""; 0]);
    // And when they cannot be read, there is no look: after a while nothing
    // of this source is searched.
    for broken in [
        "rules: 1",
        "rules:\n- prefix: a\n- prefix: a\n",
        "rules:\n- prefx: a\n",
    ] {
        std::fs::write(here.readers(), broken).unwrap();
        assert!(
            matches!(files.look().await, Err(SourceError::Down(_))),
            "{broken}"
        );
    }
    std::fs::remove_file(here.readers()).unwrap();
    assert!(matches!(files.look().await, Err(SourceError::Down(_))));
    here.files.close().unwrap();
}

#[tokio::test]
async fn files_are_read_and_changes_noticed() {
    let big = vec![b'a'; 2000];
    let here = start(&[
        ("handbook/差旅 1.md", "# 上限\n\n每晚八百元".as_bytes()),
        ("handbook/broken.docx", b"not a document"),
        ("handbook/photo.jpg", b"\xFF\xD8"),
        ("handbook/big.txt", &big),
    ])
    .await;
    let files = here.connect();
    let items = look(&files).await;
    let folder = Block::Heading {
        level: 0,
        text: "handbook".into(),
    };
    let page = read(&files, &items, "handbook/差旅 1.md")
        .await
        .unwrap()
        .unwrap();
    assert_eq!(page.title, "差旅 1.md");
    let link = "https://files.example.com/browse/handbook/%E5%B7%AE%E6%97%85%201.md?view=1";
    assert_eq!(page.url.as_deref(), Some(link));
    let heading = Block::Heading {
        level: 1,
        text: "上限".into(),
    };
    assert_eq!(
        page.blocks,
        [folder.clone(), heading, Block::Text("每晚八百元".into())]
    );
    // These are found by their names.
    for (key, problem) in [
        ("handbook/broken.docx", Some(Problem::Unreadable)),
        ("handbook/photo.jpg", None),
        ("handbook/big.txt", Some(Problem::TooLarge)),
    ] {
        let page = read(&files, &items, key).await.unwrap().unwrap();
        assert_eq!(
            (page.problem, &page.blocks),
            (problem, &vec![folder.clone()]),
            "{key}"
        );
    }

    let version = |items: &[Item], key: &str| {
        items
            .iter()
            .find(|item| item.reference == key)
            .map(|item| item.version.clone())
    };
    let old = version(&items, "handbook/photo.jpg");
    let change = |key: &str, bytes: Option<&[u8]>| {
        let mut store = here.store.lock().unwrap();
        match bytes {
            Some(bytes) => store.objects.insert(key.into(), bytes.into()),
            None => store.objects.remove(key),
        };
    };
    change("handbook/photo.jpg", Some(b"\xFF\xD9"));
    change("handbook/big.txt", None);
    let now = look(&files).await;
    assert_ne!(version(&now, "handbook/photo.jpg"), old);
    assert_eq!(version(&now, "handbook/big.txt"), None);
    // Listed a moment ago and gone by now.
    assert!(read(&files, &items, "handbook/big.txt")
        .await
        .unwrap()
        .is_none());
}

/// A file and its rule can change together. Neither the old text with the new
/// rule nor the new text with the old rule is ever handed over.
#[tokio::test]
async fn a_file_and_its_rule_are_from_one_moment() {
    let here = start(&[("handbook/plan.md", b"for all")]).await;
    let files = here.connect();
    let items = look(&files).await;
    // Replaced since the look, perhaps for other readers.
    let secret = b"for some".to_vec();
    let replace = |bytes: Vec<u8>| {
        let mut store = here.store.lock().unwrap();
        store.objects.insert("handbook/plan.md".into(), bytes)
    };
    replace(secret);
    let read_now = read(&files, &items, "handbook/plan.md").await;
    assert!(read_now.unwrap().is_none());
    let items = look(&files).await;
    let read_now = read(&files, &items, "handbook/plan.md").await;
    assert!(read_now.unwrap().is_some());

    // The rules change while the bucket is listed: it is listed again.
    let closed = "rules:\n- prefix: handbook/\n  groups: [hr]\n";
    let meanwhile = |text: &str| {
        let mut store = here.store.lock().unwrap();
        store.meanwhile.push((here.readers().into(), text.into()));
    };
    meanwhile(closed);
    let items = look(&files).await;
    assert_eq!(sees(&files, &items, &["staff"]), [""; 0]);
    assert_eq!(sees(&files, &items, &["hr"]), ["handbook/plan.md"]);
    // But not for ever.
    for text in [READERS, closed, READERS] {
        meanwhile(text);
    }
    let error = within(30, files.look()).await.err().unwrap();
    assert!(matches!(error, SourceError::Down(_)), "{error}");
}

#[tokio::test]
async fn a_store_that_does_not_answer_is_down() {
    let here = start(&[("handbook/a.txt", b"x"), ("handbook/b.txt", b"y")]).await;
    let files = here.connect();
    let items = look(&files).await;
    let fail = |key: &str, status: u16| {
        here.store.lock().unwrap().failing = BTreeMap::from([(key.to_string(), status)]);
    };
    fail("handbook/a.txt", 403);
    // One file refused is that file's trouble,
    assert!(matches!(
        read(&files, &items, "handbook/a.txt").await,
        Err(SourceError::Document(_))
    ));
    assert!(read(&files, &items, "handbook/b.txt").await.is_ok());
    fail("handbook/a.txt", 503);
    assert!(matches!(
        read(&files, &items, "handbook/a.txt").await,
        Err(SourceError::Down(_))
    ));
    // the bucket refused is the source's.
    for status in [403, 404, 500, 503] {
        fail("", status);
        assert!(
            matches!(files.look().await, Err(SourceError::Down(_))),
            "{status}"
        );
    }
}

/// Only what is below the configured place, however the listing is paged.
#[tokio::test]
async fn a_prefix_is_kept_to() {
    let names: Vec<String> = (0..7).map(|i| format!("handbook/{i}.txt")).collect();
    let mut objects: Vec<(&str, &[u8])> = names
        .iter()
        .map(|name| (name.as_str(), &b"x"[..]))
        .collect();
    objects.push(("hr/pay.xlsx", b"x"));
    let mut here = start(&objects).await;
    here.config.prefix = "handbook/".into();
    let items = look(&here.connect()).await;
    let found: Vec<&String> = items.iter().map(|item| &item.reference).collect();
    assert_eq!(found, names.iter().collect::<Vec<_>>());
}
