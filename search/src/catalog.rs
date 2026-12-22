// SPDX-License-Identifier: BSD-3-Clause
//! Every document the service knows, in memory.
//!
//! The engine finds passages; the catalog says what document they are from
//! and who may read it. It is always ahead of the engine: when a document's
//! readers change or it is deleted, the catalog is told first and the engine
//! after, and until the engine has caught up the document counts as
//! *unsettled*. So a change of permissions takes effect the moment the
//! service learns of it, however busy the engine is.

use std::collections::{HashMap, HashSet};
use std::sync::Arc;

use crate::access::{Access, Names};
use crate::id::DocId;
use crate::index::{Head, Stored};
use crate::source::Item;

#[derive(Default)]
pub struct Catalog {
    documents: HashMap<DocId, Entry>,
    /// Documents, by source, for which the engine may still hold other
    /// readers than the catalog, or passages of a deleted one.
    unsettled: HashMap<DocId, Arc<str>>,
}

#[derive(Clone)]
pub struct Entry {
    pub source: Arc<str>,
    pub head: Head,
    pub access: Arc<Access>,
}

/// What the engine must be told to catch up.
#[derive(Default)]
pub struct Unsettled {
    pub gone: Vec<DocId>,
    /// With the number of passages.
    pub access: Vec<(DocId, u32, Access)>,
}

impl Catalog {
    pub fn restore(stored: Vec<Stored>) -> Catalog {
        let documents = stored.into_iter().map(|document| {
            let mut head = document.head;
            if head.problem.is_some() {
                // With other limits, a newer version of this service or a
                // less busy machine it may go better: every start tries again.
                head.version.clear();
            }
            let entry = Entry {
                source: document.source.into(),
                head,
                access: Arc::new(document.access),
            };
            (document.id, entry)
        });
        Catalog {
            documents: documents.collect(),
            unsettled: HashMap::new(),
        }
    }

    pub fn len(&self) -> usize {
        self.documents.len()
    }

    pub fn is_empty(&self) -> bool {
        self.documents.is_empty()
    }

    /// Takes over what a look at a source found: forgets what is gone, takes
    /// the readers as they are now, and returns what has to be read.
    pub fn take(&mut self, source: &Arc<str>, items: Vec<Item>) -> Vec<Item> {
        let mut there = HashSet::with_capacity(items.len());
        let mut to_read = Vec::new();
        for item in items {
            let id = DocId::new(source, &item.reference);
            there.insert(id);
            match self.documents.get_mut(&id) {
                Some(entry) => {
                    if entry.access != item.access {
                        entry.access = item.access.clone();
                        self.unsettled.insert(id, source.clone());
                    }
                    if entry.head.version != item.version {
                        to_read.push(item);
                    }
                }
                None => to_read.push(item),
            }
        }
        let gone: Vec<DocId> = self
            .documents
            .iter()
            .filter(|(id, entry)| entry.source == *source && !there.contains(id))
            .map(|(id, _)| *id)
            .collect();
        for id in gone {
            self.documents.remove(&id);
            self.unsettled.insert(id, source.clone());
        }
        to_read
    }

    pub fn passages(&self, id: DocId) -> u32 {
        self.documents
            .get(&id)
            .map_or(0, |entry| entry.head.passages)
    }

    /// The engine now holds this document with exactly this text and these
    /// readers.
    pub fn put(&mut self, id: DocId, entry: Entry) {
        self.unsettled.remove(&id);
        self.documents.insert(id, entry);
    }

    pub fn unsettled(&self, source: &str) -> Unsettled {
        let mut out = Unsettled::default();
        for id in self
            .unsettled
            .iter()
            .filter(|(_, of)| &***of == source)
            .map(|(id, _)| id)
        {
            match self.documents.get(id) {
                Some(entry) => out
                    .access
                    .push((*id, entry.head.passages, (*entry.access).clone())),
                None => out.gone.push(*id),
            }
        }
        out
    }

    /// The engine has caught up with these.
    pub fn settled(&mut self, done: impl IntoIterator<Item = DocId>) {
        for id in done {
            self.unsettled.remove(&id);
        }
    }

    /// Documents that the engine might still find for these people, or count,
    /// though they may not read them.
    pub fn withheld(&self, who: &Names) -> Vec<DocId> {
        let may_read = |id: &DocId| {
            self.documents
                .get(id)
                .is_some_and(|e| e.access.lets_in(who))
        };
        self.unsettled
            .keys()
            .filter(|id| !may_read(id))
            .copied()
            .collect()
    }

    /// The document a passage is from, if these people may read it and the
    /// passage is still part of it.
    pub fn readable(&self, id: DocId, passage: u32, who: &Names) -> Option<&Entry> {
        let entry = self.documents.get(&id)?;
        (passage < entry.head.passages && entry.access.lets_in(who)).then_some(entry)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::extract::Problem;
    use crate::id::Name;

    fn staff() -> Names {
        Names::from([Name::new("wiki", "role", "staff")])
    }

    fn open_to_staff() -> Arc<Access> {
        Arc::new(Access {
            allow: staff(),
            ..Access::default()
        })
    }

    fn item(reference: &str, version: &str, access: Arc<Access>) -> Item {
        Item {
            reference: reference.into(),
            version: version.into(),
            updated_at: None,
            access,
        }
    }

    fn entry(source: &Arc<str>, reference: &str, version: &str) -> (DocId, Entry) {
        let head = Head {
            reference: reference.into(),
            version: version.into(),
            title: "t".into(),
            url: None,
            updated_at: None,
            passages: 2,
            problem: None,
        };
        let entry = Entry {
            source: source.clone(),
            head,
            access: open_to_staff(),
        };
        (DocId::new(source, reference), entry)
    }

    fn catalog(source: &Arc<str>) -> Catalog {
        let mut catalog = Catalog::default();
        for reference in ["1", "2", "3"] {
            let (id, entry) = entry(source, reference, "a");
            catalog.put(id, entry);
        }
        catalog
    }

    #[test]
    fn a_look_says_what_to_read_and_what_is_gone() {
        let wiki: Arc<str> = "wiki".into();
        let mut catalog = catalog(&wiki);
        let (other, elsewhere) = entry(&"files".into(), "1", "a");
        catalog.put(other, elsewhere);
        let to_read = catalog.take(
            &wiki,
            vec![
                item("1", "a", open_to_staff()),
                item("2", "b", open_to_staff()),
                item("4", "a", open_to_staff()),
            ],
        );
        let to_read: Vec<&str> = to_read.iter().map(|item| item.reference.as_str()).collect();
        assert_eq!(to_read, ["2", "4"]);
        let unsettled = catalog.unsettled("wiki");
        assert_eq!(unsettled.gone, [DocId::new("wiki", "3")]);
        assert!(unsettled.access.is_empty());
        // Another source's documents are not this one's to remove.
        assert!(catalog.readable(other, 0, &staff()).is_some());
    }

    #[test]
    fn a_lost_permission_counts_at_once_and_stays_withheld_until_settled() {
        let wiki: Arc<str> = "wiki".into();
        let mut catalog = catalog(&wiki);
        let (one, two) = (DocId::new("wiki", "1"), DocId::new("wiki", "2"));
        assert!(catalog.withheld(&staff()).is_empty());
        // 1 closed to all, 2 as before, 3 gone.
        catalog.take(
            &wiki,
            vec![
                item("1", "a", Arc::default()),
                item("2", "a", open_to_staff()),
            ],
        );
        assert!(catalog.readable(one, 0, &staff()).is_none());
        assert!(catalog.readable(two, 0, &staff()).is_some());
        let withheld: HashSet<DocId> = catalog.withheld(&staff()).into_iter().collect();
        assert_eq!(withheld, HashSet::from([one, DocId::new("wiki", "3")]));
        let unsettled = catalog.unsettled("wiki");
        assert_eq!(unsettled.access.len(), 1);
        let done = unsettled.access.iter().map(|(id, ..)| *id);
        catalog.settled(done.chain(unsettled.gone));
        assert!(catalog.withheld(&staff()).is_empty());
        assert!(catalog.readable(one, 0, &staff()).is_none());
    }

    #[test]
    fn what_could_not_be_read_is_tried_again_after_a_start() {
        let wiki: Arc<str> = "wiki".into();
        let stored = [("1", None), ("2", Some(Problem::TooSlow))].map(|(reference, problem)| {
            let (id, entry) = entry(&wiki, reference, "a");
            Stored {
                id,
                source: "wiki".into(),
                head: Head {
                    problem,
                    ..entry.head
                },
                access: Access::default(),
            }
        });
        let mut catalog = Catalog::restore(stored.into());
        let look = ["1", "2"].map(|reference| item(reference, "a", open_to_staff()));
        let to_read = catalog.take(&wiki, look.into());
        assert_eq!(to_read.len(), 1);
        assert_eq!(to_read[0].reference, "2");
    }

    #[test]
    fn a_passage_beyond_the_end_is_not_shown() {
        let wiki: Arc<str> = "wiki".into();
        let catalog = catalog(&wiki);
        let one = DocId::new("wiki", "1");
        assert!(catalog.readable(one, 1, &staff()).is_some());
        assert!(catalog.readable(one, 2, &staff()).is_none());
        assert!(catalog
            .readable(DocId::new("wiki", "9"), 0, &staff())
            .is_none());
    }
}
