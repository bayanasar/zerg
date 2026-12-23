// SPDX-License-Identifier: BSD-3-Clause
//! Where documents come from.
//!
//! A source is a place that keeps documents and decides who may read them: a
//! wiki, a bucket of files. For each kind there is a connector, which
//! implements [`Source`]. It answers three questions: what is there now, what
//! does this document say, and by which names is this person let in. The
//! service compares the first answer with what it holds and does the rest,
//! the same for all of them: reads what is new or changed, changes the
//! readers of what is not, and removes what is gone.

pub mod bookstack;
pub mod s3;

use std::sync::Arc;

use async_trait::async_trait;
use jiff::Timestamp;

use crate::access::{Access, Names};
use crate::extract::Problem;
use crate::login::Person;
use crate::passage::Block;

/// One document, as a look at its source shows it.
#[derive(Debug, Clone)]
pub struct Item {
    /// What the source calls it, for good.
    pub reference: String,
    /// Changes whenever the text, the title or the address does.
    pub version: String,
    pub updated_at: Option<Timestamp>,
    /// Who may read it, the source's whole rule. When it could not be read it
    /// lets nobody in; the connector then asks again at its next look.
    pub access: Arc<Access>,
}

/// What a look found.
pub struct Look {
    /// Every document there is, not only the changed ones: what is missing is
    /// gone. `None` when nothing at all has changed since the last look.
    pub items: Option<Vec<Item>>,
    /// What the connector wants to be told when it starts again, so that it
    /// can go on from here. It is kept once the look has been acted on.
    pub note: Option<String>,
}

/// A document's text, and what it is shown with.
#[derive(Debug)]
pub struct Document {
    pub title: String,
    /// Where a person opens it.
    pub url: Option<String>,
    pub blocks: Vec<Block>,
    pub problem: Option<Problem>,
}

#[derive(Debug, thiserror::Error)]
pub enum SourceError {
    /// The source cannot be read now, whatever is asked of it.
    #[error("{0}")]
    Down(String),
    /// This document cannot be read now.
    #[error("{0}")]
    Document(String),
    /// Not now: what the source allows is kept for the next look.
    #[error("the source's limit of requests is almost reached")]
    Later,
}

#[async_trait]
pub trait Source: Send + Sync {
    /// Looks at the source again. The look must end with the readers of every
    /// document known as they were when it began or later: how long ago that
    /// was decides whether the source can still be searched. The readers and
    /// the version of a document must be from one moment: old readers with a
    /// newer text, or the other way round, would show it to the wrong people.
    async fn look(&self) -> Result<Look, SourceError>;

    /// Reads a document, in the version of the item. `None`: it is gone, or
    /// another by now, which the next look will say.
    async fn read(&self, item: &Item) -> Result<Option<Document>, SourceError>;

    /// The names this person is let in by here, from what the last look saw.
    /// It must not wait for the source: it is asked at every search.
    fn names(&self, person: &Person) -> Names;
}

/// Limits a request can run into are the same everywhere.
pub(crate) fn unreachable(what: &str, error: reqwest::Error) -> SourceError {
    // The address can hold a signature.
    SourceError::Down(format!("{what}: {}", chain(&error.without_url())))
}

/// The error with its causes: the outermost alone says little.
pub(crate) fn chain(error: &dyn std::error::Error) -> String {
    let mut out = error.to_string();
    let mut cause = error.source();
    while let Some(inner) = cause {
        out.push_str(": ");
        out.push_str(&inner.to_string());
        cause = inner.source();
    }
    out
}
