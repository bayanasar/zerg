// SPDX-License-Identifier: BSD-3-Clause
//! Files in an S3 bucket.
//!
//! A bucket knows no people, so who may read which file is said by a file of
//! rules on the server ([`Readers`]), which is read again at every look. It
//! is deliberately not kept in the bucket: whoever can write there could let
//! himself in. A file that no rule covers is found by nobody.
//!
//! Every look lists the bucket. A changed object has another entity tag, and
//! an object that is no longer listed is gone.

use std::collections::BTreeSet;
use std::io::{Seek, Write};
use std::path::PathBuf;
use std::sync::Arc;
use std::time::Duration;

use async_trait::async_trait;
use percent_encoding::{percent_decode_str, utf8_percent_encode, AsciiSet, NON_ALPHANUMERIC};
use rusty_s3::actions::{ListObjectsV2, S3Action};
use rusty_s3::{Bucket, Credentials, UrlStyle};
use serde::Deserialize;

use super::{unreachable, Document, Item, Look, Source, SourceError};
use crate::access::{Access, Names};
use crate::config;
use crate::extract::{Extractor, Kind, Problem};
use crate::id::Name;
use crate::login::Person;
use crate::passage::Block;

/// How long a signed address is good for.
const SIGNED_FOR: Duration = Duration::from_secs(900);

/// What is escaped in a link: all but letters, digits, `-._~` and the slash.
const ESCAPED: &AsciiSet = &NON_ALPHANUMERIC
    .remove(b'-')
    .remove(b'.')
    .remove(b'_')
    .remove(b'~')
    .remove(b'/');

pub struct S3 {
    name: Arc<str>,
    http: reqwest::Client,
    bucket: Bucket,
    credentials: Credentials,
    prefix: String,
    link: Option<String>,
    readers_file: PathBuf,
    extractor: Arc<Extractor>,
    largest: u64,
}

/// Who may read which files: the rules file. `readers.example.yaml` explains
/// it.
#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
struct Readers {
    rules: Vec<Rule>,
}

#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
struct Rule {
    prefix: String,
    #[serde(default)]
    groups: BTreeSet<String>,
    #[serde(default)]
    people: BTreeSet<String>,
    #[serde(default)]
    everyone: bool,
}

impl Readers {
    fn parse(text: &str) -> Result<Readers, String> {
        let readers: Readers = serde_norway::from_str(text).map_err(|error| error.to_string())?;
        let mut seen = BTreeSet::new();
        for rule in &readers.rules {
            if !seen.insert(&rule.prefix) {
                return Err(format!("two rules for the prefix {:?}", rule.prefix));
            }
        }
        Ok(readers)
    }

    /// Each rule with the readers it gives, the longest prefix first: the
    /// first that fits a file decides.
    fn by_length(self, source: &str) -> Vec<(String, Arc<Access>)> {
        let mut rules: Vec<(String, Arc<Access>)> = self
            .rules
            .into_iter()
            .map(|rule| {
                let groups = rule
                    .groups
                    .iter()
                    .map(|group| Name::new(source, "group", group));
                let people = rule
                    .people
                    .iter()
                    .map(|person| Name::new(source, "person", person));
                let mut allow: BTreeSet<Name> = groups.chain(people).collect();
                if rule.everyone {
                    allow.insert(everyone(source));
                }
                let access = Access {
                    allow,
                    ..Access::default()
                };
                (rule.prefix, Arc::new(access))
            })
            .collect();
        rules.sort_by_key(|(prefix, _)| std::cmp::Reverse(prefix.len()));
        rules
    }
}

fn everyone(source: &str) -> Name {
    Name::new(source, "everyone", "")
}

impl S3 {
    pub fn new(
        config: &config::S3,
        http: reqwest::Client,
        extractor: Arc<Extractor>,
        largest: u64,
    ) -> Result<S3, String> {
        let endpoint = config
            .endpoint
            .parse()
            .map_err(|error| format!("{}: {error}", config.endpoint))?;
        let style = if config.bucket_in_host {
            UrlStyle::VirtualHost
        } else {
            UrlStyle::Path
        };
        let bucket = Bucket::new(
            endpoint,
            style,
            config.bucket.clone(),
            config.region.clone(),
        )
        .map_err(|error| format!("bucket {}: {error}", config.bucket))?;
        Ok(S3 {
            name: config.name.as_str().into(),
            http,
            bucket,
            credentials: Credentials::new(
                config::secret(&config.access_key_file)?,
                config::secret(&config.secret_key_file)?,
            ),
            prefix: config.prefix.clone(),
            link: config.link.clone(),
            readers_file: config.readers_file.clone(),
            extractor,
            largest,
        })
    }

    async fn readers(&self) -> Result<Vec<(String, Arc<Access>)>, SourceError> {
        let path = self.readers_file.display();
        let text = tokio::fs::read_to_string(&self.readers_file)
            .await
            .map_err(|error| SourceError::Down(format!("{path}: {error}")))?;
        let readers =
            Readers::parse(&text).map_err(|error| SourceError::Down(format!("{path}: {error}")))?;
        Ok(readers.by_length(&self.name))
    }

    /// The title a file is shown with is its name.
    fn title(key: &str) -> &str {
        key.rsplit('/').next().unwrap_or(key)
    }

    fn link(&self, key: &str) -> Option<String> {
        let link = self.link.as_ref()?;
        Some(link.replace("{key}", &utf8_percent_encode(key, ESCAPED).to_string()))
    }

    /// Every file with its readers by these rules.
    async fn items(&self, readers: &[(String, Arc<Access>)]) -> Result<Vec<Item>, SourceError> {
        let nobody = Arc::new(Access::default());
        let mut items = Vec::new();
        let mut next: Option<String> = None;
        loop {
            let mut list = self.bucket.list_objects_v2(Some(&self.credentials));
            if !self.prefix.is_empty() {
                list.with_prefix(self.prefix.as_str());
            }
            if let Some(next) = &next {
                list.with_continuation_token(next.as_str());
            }
            let answer = self.http.get(list.sign(SIGNED_FOR)).send().await;
            let response = answer.map_err(|error| unreachable("listing the bucket", error))?;
            if !response.status().is_success() {
                let status = response.status();
                return Err(SourceError::Down(format!("listing the bucket: {status}")));
            }
            let text = response.text().await;
            let text = text.map_err(|error| unreachable("listing the bucket", error))?;
            let page = ListObjectsV2::parse_response(&text)
                .map_err(|error| SourceError::Down(format!("listing the bucket: {error}")))?;
            for object in page.contents {
                if is_litter(&object.key) || !has_address(&self.bucket, &object.key) {
                    continue;
                }
                let modified = object.last_modified.unwrap_or_default();
                let size = object.size.unwrap_or(0);
                let rule = readers
                    .iter()
                    .find(|(prefix, _)| object.key.starts_with(prefix));
                items.push(Item {
                    version: format!(
                        "{}{size}/{modified}",
                        version_of(object.etag.unwrap_or_default().as_bytes())
                    ),
                    updated_at: modified.parse().ok(),
                    access: rule.map_or(&nobody, |(_, access)| access).clone(),
                    reference: object.key,
                });
            }
            next = page.next_continuation_token;
            if next.is_none() {
                return Ok(items);
            }
        }
    }

    /// The object in a file without a name, or `None` if it is gone or no
    /// longer the one that was listed: that one's readers may be others.
    async fn fetch(
        &self,
        item: &Item,
    ) -> Result<Option<Result<std::fs::File, Problem>>, SourceError> {
        let key = &item.reference;
        let url = self
            .bucket
            .get_object(Some(&self.credentials), key)
            .sign(SIGNED_FOR);
        let answer = self.http.get(url).send().await;
        let mut response = answer.map_err(|error| unreachable("reading a file", error))?;
        match response.status().as_u16() {
            200 => {}
            404 => return Ok(None),
            status @ (401 | 403 | 500) => {
                return Err(SourceError::Document(format!("reading a file: {status}")));
            }
            status => return Err(SourceError::Down(format!("reading a file: {status}"))),
        }
        let tag = response.headers().get(reqwest::header::ETAG);
        if tag.is_some_and(|tag| !item.version.starts_with(&version_of(tag.as_bytes()))) {
            tracing::warn!(source = %self.name, document = key, "changed since it was listed");
            return Ok(None);
        }
        let mut file = tempfile::tempfile()
            .map_err(|error| SourceError::Down(format!("no room for a file: {error}")))?;
        let mut size = 0;
        while let Some(bytes) = response
            .chunk()
            .await
            .map_err(|error| unreachable("reading a file", error))?
        {
            // Whatever size the listing gave.
            size += bytes.len() as u64;
            if size > self.largest {
                return Ok(Some(Err(Problem::TooLarge)));
            }
            file.write_all(&bytes)
                .map_err(|error| SourceError::Down(format!("no room for a file: {error}")))?;
        }
        file.rewind()
            .map_err(|error| SourceError::Down(error.to_string()))?;
        Ok(Some(Ok(file)))
    }
}

/// Whether an address can name this object and no other. In an address `.`
/// and `..` lead to another place, as in a file system: asked for
/// `handbook/../hr/pay.xlsx`, the store would hand over `hr/pay.xlsx`, and it
/// would be indexed for the readers of `handbook/`.
fn has_address(bucket: &Bucket, key: &str) -> bool {
    let decoded = |url: &str| percent_decode_str(url).collect::<Vec<u8>>();
    let own = decoded(bucket.object_url(key).path());
    let mut expected = decoded(bucket.base_url().path());
    expected.extend(key.bytes());
    !key.is_empty() && own == expected
}

/// How the version of an object with this tag begins. The tag's quotes are
/// there or not, depending on who writes them.
fn version_of(tag: &[u8]) -> String {
    let tag = String::from_utf8_lossy(tag);
    format!("{}/", tag.trim_start_matches("W/").trim_matches('"'))
}

/// Leftovers that programs drop beside documents.
fn is_litter(key: &str) -> bool {
    let name = S3::title(key);
    name.is_empty() || name.starts_with('.') || name.starts_with("~$") || name == "Thumbs.db"
}

#[async_trait]
impl Source for S3 {
    async fn look(&self) -> Result<Look, SourceError> {
        // The rules must be the same before and after the listing. If they are
        // not, a file and its rule may both have changed in between, and which
        // rule was meant for which file cannot be told.
        for _ in 0..3 {
            let readers = self.readers().await?;
            let items = self.items(&readers).await?;
            if self.readers().await? == readers {
                return Ok(Look {
                    items: Some(items),
                    note: None,
                });
            }
        }
        let path = self.readers_file.display();
        Err(SourceError::Down(format!("{path}: it keeps changing")))
    }

    async fn read(&self, item: &Item) -> Result<Option<Document>, SourceError> {
        let key = &item.reference;
        let mut document = Document {
            title: S3::title(key).to_string(),
            url: self.link(key),
            blocks: Vec::new(),
            problem: None,
        };
        // The folder says something about the file, and is above its text.
        if let Some((folder, _)) = key.rsplit_once('/') {
            document.blocks.push(Block::Heading {
                level: 0,
                text: folder.to_string(),
            });
        }
        // Pictures, archives and the like are found by name.
        let Some(kind) = Kind::of(key) else {
            return Ok(Some(document));
        };
        let file = match self.fetch(item).await? {
            None => return Ok(None),
            Some(Err(problem)) => {
                document.problem = Some(problem);
                return Ok(Some(document));
            }
            Some(Ok(file)) => file,
        };
        let read = self.extractor.read(kind, file).await.map_err(|error| {
            let what = "cannot start the process that reads files";
            SourceError::Down(format!("{what}: {error}"))
        })?;
        match read {
            Ok(extract) => {
                document.blocks.extend(extract.title.map(Block::Text));
                document.blocks.extend(extract.blocks);
                document.problem = extract.cut.then_some(Problem::Cut);
            }
            Err(problem) => document.problem = Some(problem),
        }
        Ok(Some(document))
    }

    fn names(&self, person: &Person) -> Names {
        let mut names: Names = person
            .groups
            .iter()
            .map(|group| Name::new(&self.name, "group", group))
            .collect();
        names.insert(Name::new(&self.name, "person", &person.id));
        names.insert(everyone(&self.name));
        names
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    const EXAMPLE: &str = include_str!("../../readers.example.yaml");

    fn readers(key: &str) -> Arc<Access> {
        let rules = Readers::parse(EXAMPLE).unwrap().by_length("files");
        let rule = rules
            .into_iter()
            .find(|(prefix, _)| key.starts_with(prefix));
        rule.map(|(_, access)| access).unwrap_or_default()
    }

    fn person(id: &str, groups: &[&str]) -> Names {
        let mut names: Names = groups
            .iter()
            .map(|g| Name::new("files", "group", g))
            .collect();
        names.insert(Name::new("files", "person", id));
        names.insert(everyone("files"));
        names
    }

    #[test]
    fn the_longest_prefix_decides_alone() {
        let staff = person("1", &["staff"]);
        let hr = person("2", &["hr"]);
        assert!(readers("handbook/travel.docx").lets_in(&staff));
        assert!(!readers("hr/salaries.xlsx").lets_in(&staff));
        assert!(readers("hr/salaries.xlsx").lets_in(&hr));
        assert!(!readers("handbook/travel.docx").lets_in(&hr));
        assert!(readers("hr/forms/leave.docx").lets_in(&person("3", &[])));
        assert!(readers("board/minutes.pdf").lets_in(&person("8d0a5c1e", &[])));
        assert!(!readers("board/minutes.pdf").lets_in(&staff));
        // No rule: nobody, not even everyone.
        assert!(!readers("other.txt").lets_in(&staff));
    }

    #[test]
    fn a_mistake_in_the_rules_is_not_guessed_at() {
        for bad in [
            "rules: [{prefix: a, group: [x]}]",
            "rules: [{groups: [x]}]",
            "rules: [{prefix: a, everyone: true}, {prefix: a, groups: [x]}]",
            "",
        ] {
            assert!(Readers::parse(bad).is_err(), "{bad}");
        }
    }

    #[test]
    fn a_key_that_leads_elsewhere_is_left_out() {
        let endpoint = "http://objects:9000/s3".parse().unwrap();
        let bucket = Bucket::new(endpoint, UrlStyle::Path, "documents", "r").unwrap();
        for key in [
            "handbook/../hr/pay.xlsx",
            "a/./b",
            "../other/x",
            "..",
            "a/..",
            "",
        ] {
            assert!(!has_address(&bucket, key), "{key}");
        }
        for key in [
            "a//b",
            "/a",
            "%2e%2e/x",
            "預算 1.xlsx",
            "a?b#c",
            "..\\hr\\x",
            "a/..b",
            "a+b&c=d",
        ] {
            assert!(has_address(&bucket, key), "{key}");
        }
    }

    #[test]
    fn litter_is_left_out() {
        for key in ["a/", "a/.DS_Store", "~$report.docx", "x/Thumbs.db"] {
            assert!(is_litter(key), "{key}");
        }
        assert!(!is_litter("a/report.docx"));
    }
}
