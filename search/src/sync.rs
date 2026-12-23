// SPDX-License-Identifier: BSD-3-Clause
//! Keeping the index like its sources.
//!
//! Each source is followed by one task, which does one thing after another:
//! it looks at the source, tells the engine of other readers and of what is
//! gone, and until the next look is due it reads documents that are new or
//! changed. A text and its readers go together: a document is written with the
//! readers of the look that found this version of it, and a source does not
//! hand over a version that is newer than the look. What changes after a look
//! is seen by the next.

use std::collections::hash_map::Entry::Occupied;
use std::collections::{HashMap, HashSet, VecDeque};
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

use futures_util::future::join_all;

use crate::access::Access;
use crate::catalog::Entry;
use crate::engine::EngineError;
use crate::extract::Problem;
use crate::id::DocId;
use crate::index::{Batch, Head};
use crate::passage::split;
use crate::search::Service;
use crate::source::{Item, Source, SourceError};

/// Documents read at once.
const AT_ONCE: usize = 4;
/// A document that cannot be read is asked for again after this long, twice
/// as long each time, up to an hour.
const RETRY: Duration = Duration::from_secs(30);
const LONGEST_RETRY: Duration = Duration::from_secs(3600);

/// A source and how fresh the service's knowledge of it is.
pub struct Followed {
    pub name: Arc<str>,
    pub source: Box<dyn Source>,
    pub every: Duration,
    /// When the last look began that was applied in full.
    seen: Mutex<Option<Instant>>,
}

impl Followed {
    pub fn new(name: &str, source: Box<dyn Source>, every: Duration) -> Followed {
        Followed {
            name: name.into(),
            source,
            every,
            seen: Mutex::new(None),
        }
    }

    /// Whether what is known about who may read what is recent enough to
    /// search by.
    pub fn is_open(&self, hide_after: Duration) -> bool {
        self.seen
            .lock()
            .unwrap()
            .is_some_and(|at| at.elapsed() < hide_after)
    }
}

/// What one source's task has in hand.
#[derive(Default)]
struct Work {
    to_read: VecDeque<Item>,
    /// Documents that could not be read, and when to try again.
    waiting: Vec<(Item, Instant)>,
    /// How long each of those was last left alone, by reference.
    pauses: HashMap<String, Duration>,
    /// The connector's note, until the engine has taken it.
    note: Option<String>,
}

/// Follows a source for as long as the service runs.
pub async fn follow(service: Arc<Service>, at: usize) {
    let followed = &service.sources[at];
    let mut work = Work::default();
    let mut next_look = Instant::now();
    let mut failing = false;
    loop {
        if Instant::now() >= next_look {
            let due = Instant::now() + followed.every;
            let looked = look(&service, followed, &mut work).await;
            // However long looking takes, there is time for the rest between.
            next_look = due.max(Instant::now() + followed.every / 2);
            match looked {
                Ok(()) if failing => {
                    tracing::info!(source = %followed.name, "can be read again");
                    failing = false;
                }
                Ok(()) => {}
                Err(error) => {
                    tracing::warn!(source = %followed.name, "cannot be read: {error}");
                    failing = true;
                }
            }
        }
        // Also when the look failed: the engine may have, last time.
        match catch_up(&service, followed, &mut work, next_look).await {
            Ok(true) => {}
            // The rest after the next look, which must not wait for it.
            Ok(false) => continue,
            Err(error) => {
                tracing::warn!(source = %followed.name, "{error}");
                tokio::time::sleep_until(next_look.into()).await;
                continue;
            }
        }
        let now = Instant::now();
        let mut i = 0;
        while i < work.waiting.len() {
            if work.waiting[i].1 <= now {
                let (item, _) = work.waiting.swap_remove(i);
                work.to_read.push_front(item);
            } else {
                i += 1;
            }
        }
        if work.to_read.is_empty() || !read(&service, followed, &mut work, next_look).await {
            tokio::time::sleep_until(next_look.into()).await;
        }
    }
}

async fn look(service: &Service, followed: &Followed, work: &mut Work) -> Result<(), SourceError> {
    let begun = Instant::now();
    let look = followed.source.look().await?;
    if let Some(items) = look.items {
        work.take(service.catalog.write().unwrap().take(&followed.name, items));
    }
    work.note = look.note.or(work.note.take());
    // From here on the catalog knows who may read what as it was when the look
    // began.
    *followed.seen.lock().unwrap() = Some(begun);
    Ok(())
}

/// Tells the engine what the looks have shown, before it is given any new
/// text. False: it was time for the next look before all was done.
async fn catch_up(
    service: &Service,
    followed: &Followed,
    work: &mut Work,
    until: Instant,
) -> Result<bool, EngineError> {
    if !service.settle(&followed.name, until).await? {
        return Ok(false);
    }
    if let Some(note) = &work.note {
        let name = note_name(&followed.name);
        service.index.keep_note(&name, note).await?;
        work.note = None;
    }
    Ok(true)
}

impl Work {
    /// Goes by what the latest look says is to be read.
    fn take(&mut self, to_read: Vec<Item>) {
        let mut to_read: HashMap<String, Item> = to_read
            .into_iter()
            .map(|item| (item.reference.clone(), item))
            .collect();
        // What is waiting goes on waiting unless it has changed, but with its
        // readers as they are now.
        self.waiting
            .retain_mut(|(item, _)| match to_read.entry(item.reference.clone()) {
                Occupied(new) if new.get().version == item.version => {
                    *item = new.remove();
                    true
                }
                _ => false,
            });
        let waiting: HashSet<&str> = self
            .waiting
            .iter()
            .map(|(item, _)| item.reference.as_str())
            .collect();
        self.pauses
            .retain(|reference, _| waiting.contains(reference.as_str()));
        // A document without readers is found by nobody: it is read when it
        // has some. The latest first.
        let mut to_read: Vec<Item> = to_read
            .into_values()
            .filter(|item| *item.access != Access::default())
            .collect();
        to_read.sort_unstable_by(|a, b| {
            (b.updated_at, &b.reference).cmp(&(a.updated_at, &a.reference))
        });
        self.to_read = to_read.into();
    }
}

/// Where a source's note is kept.
pub fn note_name(source: &str) -> String {
    format!("source-{source}")
}

/// Reads documents and writes them to the engine, until enough for one write
/// is together or the next look is due. False: the source wants to be left
/// alone until then.
async fn read(service: &Service, followed: &Followed, work: &mut Work, until: Instant) -> bool {
    let mut batch = Batch::default();
    let mut read: Vec<(Item, DocId, Entry)> = Vec::new();
    let mut go_on = true;
    while go_on && !batch.is_full() && Instant::now() < until && !work.to_read.is_empty() {
        let some: Vec<Item> = work
            .to_read
            .drain(..AT_ONCE.min(work.to_read.len()))
            .collect();
        let answers = join_all(some.iter().map(|item| followed.source.read(item))).await;
        for (item, answer) in some.into_iter().zip(answers) {
            match answer {
                Ok(Some(document)) => {
                    let (passages, more) = split(&document.title, &document.blocks);
                    let head = Head {
                        reference: item.reference.clone(),
                        version: item.version.clone(),
                        title: document.title,
                        url: document.url,
                        updated_at: item.updated_at.map(|at| format!("{at:.0}")),
                        passages: passages.len() as u32,
                        problem: document.problem.or(more.then_some(Problem::Cut)),
                    };
                    if let Some(problem) = head.problem {
                        tracing::warn!(source = %followed.name, document = head.reference, "{problem}");
                    }
                    let id = DocId::new(&followed.name, &head.reference);
                    let had = service.catalog.read().unwrap().passages(id);
                    batch.add(id, &followed.name, &head, &item.access, &passages, had);
                    let entry = Entry {
                        source: followed.name.clone(),
                        head,
                        access: item.access.clone(),
                    };
                    work.pauses.remove(&item.reference);
                    read.push((item, id, entry));
                }
                // Gone, or changed again. The next look will say so too.
                Ok(None) => {}
                Err(SourceError::Later) => {
                    work.to_read.push_back(item);
                    go_on = false;
                }
                Err(SourceError::Down(error)) => {
                    tracing::warn!(source = %followed.name, "cannot be read: {error}");
                    work.to_read.push_back(item);
                    go_on = false;
                }
                Err(SourceError::Document(error)) => {
                    tracing::warn!(source = %followed.name, document = item.reference, "{error}");
                    let pause = work.pauses.entry(item.reference.clone()).or_default();
                    *pause = (*pause * 2).clamp(RETRY, LONGEST_RETRY);
                    work.waiting.push((item, Instant::now() + *pause));
                }
            }
        }
    }
    if !read.is_empty() {
        match service.index.write(batch).await {
            Ok(()) => {
                tracing::info!(source = %followed.name, documents = read.len(), "indexed");
                let mut catalog = service.catalog.write().unwrap();
                for (_, id, entry) in read {
                    catalog.put(id, entry);
                }
            }
            Err(error) => {
                tracing::warn!(source = %followed.name, "{error}");
                work.to_read.extend(read.into_iter().map(|(item, ..)| item));
                go_on = false;
            }
        }
    }
    go_on
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::id::Name;

    fn item(reference: &str, version: &str, reader: Option<&str>) -> Item {
        let allow = reader.map(|group| Name::new("files", "group", group));
        Item {
            reference: reference.into(),
            version: version.into(),
            updated_at: None,
            access: Arc::new(Access {
                allow: allow.into_iter().collect(),
                ..Access::default()
            }),
        }
    }

    #[test]
    fn what_could_not_be_read_waits_until_it_changes() {
        let later = Instant::now() + RETRY;
        let mut work = Work::default();
        for reference in ["same", "edited", "gone", "closed"] {
            work.waiting.push((item(reference, "1", Some("hr")), later));
            work.pauses.insert(reference.into(), RETRY);
        }
        work.take(vec![
            item("same", "1", Some("staff")),
            item("edited", "2", Some("hr")),
            item("closed", "2", None),
            item("new", "1", Some("hr")),
        ]);
        let [(waiting, at)] = &work.waiting[..] else {
            panic!("{:?}", work.waiting);
        };
        // With its readers as they are now.
        assert_eq!((waiting.reference.as_str(), *at), ("same", later));
        assert_eq!(waiting.access, item("", "", Some("staff")).access);
        let to_read: Vec<&str> = work
            .to_read
            .iter()
            .map(|item| item.reference.as_str())
            .collect();
        assert_eq!(to_read, ["new", "edited"]);
        assert_eq!(work.pauses.keys().collect::<Vec<_>>(), ["same"]);
    }
}
