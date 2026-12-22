// SPDX-License-Identifier: BSD-3-Clause
//! Answering a person: search and questions.

use std::collections::{HashMap, HashSet};
use std::ops::Range;
use std::sync::RwLock;
use std::time::{Duration, Instant};

use serde::Serialize;

use crate::access::{filter, list, Names};
use crate::catalog::{Catalog, Entry};
use crate::engine::EngineError;
use crate::fold::fold;
use crate::id::DocId;
use crate::index::{Found, Index, Query, MOST_RECORDS};
use crate::login::Person;
use crate::sync::Followed;
use crate::words;

/// Everything the service is made of.
pub struct Service {
    pub index: Index,
    pub catalog: RwLock<Catalog>,
    pub sources: Vec<Followed>,
    /// A source not read for this long is not searched.
    pub hide_after: Duration,
}

/// Characters of text in a search result.
const SNIPPET: usize = 160;
/// Documents left out by name while the engine catches up with a change of
/// permissions. After a change to more of them the names alone would keep the
/// engine busy; then only the last look at every result keeps them out, and
/// for that minute there may be fewer results than there could be.
const MOST_WITHHELD: usize = 1000;
/// Each of these costs the engine a search. A question of 100 Chinese
/// characters has about 30 different words.
const MOST_WEIGHED: usize = 64;
/// So many passages are compared at a time for each word: enough for a page
/// of results and one more.
const ROUND: usize = 25;
/// How soon it stops to matter that a passage repeats a word, and how much
/// that it is long: what search engines commonly set for this.
const SATURATION: f64 = 1.2;
const LENGTH_COUNTS: f64 = 0.75;
/// Bytes in a passage of middling length.
const MIDDLING: f64 = 800.0;
/// A word in the title or the headings counts like so many in the text.
const ABOVE: f64 = 2.0;
/// A question counts as answerable when its best passage scores this much.
/// How well that works is in README.md.
const ENOUGH: f64 = 0.1;

#[derive(Debug, Serialize)]
pub struct Results {
    pub query: String,
    pub results: Vec<ResultItem>,
    /// Whether there are more after these.
    pub more: bool,
    /// Sources that are not searched at the moment.
    pub unavailable: Vec<String>,
    pub took_ms: u128,
}

/// One document that was found, with its best passage.
#[derive(Debug, Serialize)]
pub struct ResultItem {
    pub doc_id: DocId,
    /// The part of the passage around the words that were found.
    pub snippet: String,
    pub highlight: Vec<[usize; 2]>,
    pub score: f64,
    pub source: Origin,
}

#[derive(Debug, Serialize)]
pub struct Passages {
    pub query: String,
    pub passages: Vec<PassageItem>,
    /// Whether the first passage holds enough of the question for an answer
    /// to be likely.
    pub answerable: bool,
    pub unavailable: Vec<String>,
    pub took_ms: u128,
}

#[derive(Debug, Serialize)]
pub struct PassageItem {
    pub passage_id: String,
    pub doc_id: DocId,
    pub text: String,
    pub highlight: Vec<[usize; 2]>,
    pub score: f64,
    pub source: Origin,
}

/// Where a text is from.
#[derive(Debug, Serialize)]
pub struct Origin {
    /// The source's name in the configuration.
    pub name: String,
    pub title: String,
    pub heading_path: Vec<String>,
    pub page: Option<u32>,
    pub url: Option<String>,
    pub updated_at: Option<String>,
}

/// A word someone looks for.
#[derive(Default)]
struct Word {
    word: String,
    /// Whether more of it may follow, as at the end of what is being typed.
    unfinished: bool,
    /// In how many passages it is, of those this person may read.
    count: usize,
    /// The rarer, the more.
    weight: f64,
}

/// A passage that was found.
struct Hit {
    found: Found,
    /// How well it matches, from 0 to 1.
    score: f64,
    /// Where the words are in its text: from the first character up to but
    /// not including the last, counted in characters.
    highlight: Vec<[usize; 2]>,
}

/// What one person can be shown at this moment.
struct Reach {
    names: Names,
    /// `None`: nothing at all.
    filter: Option<String>,
    unavailable: Vec<String>,
}

impl Service {
    fn reach(&self, person: &Person) -> Reach {
        let (open, closed): (Vec<&Followed>, Vec<&Followed>) = self
            .sources
            .iter()
            .partition(|source| source.is_open(self.hide_after));
        let names: Names = open
            .iter()
            .flat_map(|source| source.source.names(person))
            .collect();
        let mut filter = filter(&names, open.iter().map(|source| &*source.name));
        let withheld = self.catalog.read().unwrap().withheld(&names);
        if let (Some(filter), 1..=MOST_WITHHELD) = (&mut filter, withheld.len()) {
            filter.push_str(" AND doc NOT IN ");
            filter.push_str(&list(withheld));
        }
        Reach {
            names,
            filter,
            unavailable: closed
                .iter()
                .map(|source| source.name.to_string())
                .collect(),
        }
    }

    /// Documents that match, one entry each.
    pub async fn search(
        &self,
        person: &Person,
        query: &str,
        limit: usize,
        offset: usize,
    ) -> Result<Results, EngineError> {
        let begun = Instant::now();
        let reach = self.reach(person);
        let mut hits = Vec::new();
        if let Some(filter) = &reach.filter {
            let text = fold(query);
            // One more than is asked for says whether there are more.
            let many = offset + limit + 1;
            hits = if words::plain(&text) == text {
                self.best(&text, filter, many, Some("doc")).await?
            } else {
                self.literally(&text, filter, many).await?
            };
        }
        let catalog = self.catalog.read().unwrap();
        let mut seen = HashSet::new();
        let mut results: Vec<ResultItem> = hits
            .iter()
            .filter(|hit| seen.insert(hit.found.doc))
            .filter_map(|hit| {
                let found = &hit.found;
                // The engine has filtered already. This is the second look,
                // at what is known now.
                let entry = catalog.readable(found.doc, found.n, &reach.names)?;
                let (snippet, highlight) = snippet(found.text(), &hit.highlight);
                Some(ResultItem {
                    doc_id: found.doc,
                    snippet,
                    highlight,
                    score: hit.score,
                    source: origin(found, entry),
                })
            })
            .skip(offset)
            .take(limit + 1)
            .collect();
        let more = results.len() > limit;
        results.truncate(limit);
        Ok(Results {
            query: query.to_string(),
            results,
            more,
            unavailable: reach.unavailable,
            took_ms: begun.elapsed().as_millis(),
        })
    }

    /// The passages that say most about a question.
    pub async fn question(
        &self,
        person: &Person,
        question: &str,
        limit: usize,
    ) -> Result<Passages, EngineError> {
        let begun = Instant::now();
        let reach = self.reach(person);
        let mut hits = Vec::new();
        if let Some(filter) = &reach.filter {
            // The space says that its last word is a whole one.
            let text = fold(&words::plain(question)) + " ";
            hits = self.best(&text, filter, limit, None).await?;
        }
        let catalog = self.catalog.read().unwrap();
        let passages: Vec<PassageItem> = hits
            .into_iter()
            .filter_map(|hit| {
                let found = &hit.found;
                let entry = catalog.readable(found.doc, found.n, &reach.names)?;
                Some(PassageItem {
                    passage_id: format!("{}-{}", found.doc, found.n),
                    doc_id: found.doc,
                    text: found.text().to_string(),
                    score: hit.score,
                    source: origin(found, entry),
                    highlight: hit.highlight,
                })
            })
            .take(limit)
            .collect();
        Ok(Passages {
            query: question.to_string(),
            answerable: passages.first().is_some_and(|best| best.score >= ENOUGH),
            passages,
            unavailable: reach.unavailable,
            took_ms: begun.elapsed().as_millis(),
        })
    }

    /// The engine's own answer to a text with quotes or dashes in it, which
    /// it understands.
    async fn literally(
        &self,
        text: &str,
        filter: &str,
        many: usize,
    ) -> Result<Vec<Hit>, EngineError> {
        let words = words::cut(text).into_iter().map(|word| Word {
            word,
            ..Word::default()
        });
        let words: Vec<Word> = words.collect();
        if words.is_empty() {
            return Ok(Vec::new());
        }
        let query = Query {
            q: text,
            filter,
            limit: many,
            distinct: Some("doc"),
            matching_strategy: "last",
        };
        let answers = self.index.search(&[query]).await?;
        let hits = answers.into_iter().flat_map(|answer| answer.hits);
        Ok(hits
            .map(|found| Hit {
                score: found.score,
                highlight: compare(&found, &words, &HashSet::new()).1,
                found,
            })
            .collect())
    }

    /// The passages that hold most of a text's words, the best first.
    ///
    /// The engine cannot do this alone. It goes by the order of the words: it
    /// does without some at the end if it must, but never without the first,
    /// and looks for ten at most. But a question does not begin with the word
    /// that matters, and no one knows which of its words the answer uses. So
    /// the engine is asked once for each of the ten rarest words, with this
    /// one first and the more common ones after it: a passage is found by the
    /// rarest of the words it holds. What comes back is compared here.
    async fn best(
        &self,
        text: &str,
        filter: &str,
        many: usize,
        distinct: Option<&'static str>,
    ) -> Result<Vec<Hit>, EngineError> {
        let words = self.weigh(text, filter).await?;
        let nowhere = words.iter().take_while(|word| word.count == 0).count();
        let known = &words[nowhere..words.len().min(nowhere + words::MOST)];
        if known.is_empty() {
            // Without a word to look for, the engine would return everything.
            return Ok(Vec::new());
        }
        let turned = (0..known.len()).map(|first| {
            if known[first].unfinished {
                // Only the last word of a query is taken for a beginning.
                return known[first].word.clone();
            }
            let in_turn = known[first..].iter().chain(&known[..first]);
            in_turn.map(|word| format!("{} ", word.word)).collect()
        });
        let turned: Vec<String> = turned.collect();
        let queries: Vec<Query> = turned
            .iter()
            .map(|q| Query {
                q,
                filter,
                limit: many.next_multiple_of(ROUND),
                distinct,
                matching_strategy: "last",
            })
            .collect();
        let answers = self.index.search(&queries).await?;
        // Each passage with the first round it is in, and with the words it
        // was found by in that round. Those of later rounds do not count: how
        // many rounds there are depends on how many results are asked for.
        let mut found: HashMap<(DocId, u32), (usize, Found, HashSet<usize>)> = HashMap::new();
        for (word, answer) in (nowhere..).zip(answers) {
            for (place, hit) in answer.hits.into_iter().enumerate() {
                let round = place / ROUND;
                let known = found.entry((hit.doc, hit.n));
                let (first, _, by) = known.or_insert_with(|| (round, hit, HashSet::new()));
                if round < *first {
                    *first = round;
                    by.clear();
                }
                if round == *first {
                    by.insert(word);
                }
            }
        }
        let mut hits: Vec<(usize, Hit)> = found
            .into_values()
            .map(|(round, found, by)| {
                let (score, highlight) = compare(&found, &words, &by);
                let hit = Hit {
                    found,
                    score,
                    highlight,
                };
                (round, hit)
            })
            .collect();
        // By rounds, so that the first results are the same however many are
        // asked for, and nobody misses one between two pages.
        hits.sort_unstable_by(|(round, a), (other, b)| {
            let by_score = b.score.total_cmp(&a.score);
            let by_place = || (a.found.doc, a.found.n).cmp(&(b.found.doc, b.found.n));
            round.cmp(other).then(by_score).then_with(by_place)
        });
        Ok(hits.into_iter().map(|(_, hit)| hit).collect())
    }

    /// The words of a folded text, the rarest first. How rare a word is goes
    /// by the passages this person may read: the engine could go by all of
    /// them, but then the order of the results would tell something about the
    /// others.
    async fn weigh(&self, text: &str, filter: &str) -> Result<Vec<Word>, EngineError> {
        let mut words = words::cut(text);
        words.truncate(MOST_WEIGHED);
        let Some(last) = words.last() else {
            return Ok(Vec::new());
        };
        let unfinished = text.ends_with(last.as_str());
        let last = words.len() - 1;
        let mut counted: Vec<String> = words.iter().map(|word| format!("{word} ")).collect();
        if unfinished {
            counted[last].pop();
        }
        // No word at all is in every passage.
        counted.push(String::new());
        let queries: Vec<Query> = counted
            .iter()
            .map(|q| Query {
                q,
                filter,
                limit: 0,
                distinct: None,
                matching_strategy: "all",
            })
            .collect();
        let answers = self.index.search(&queries).await?;
        let counts: Vec<usize> = answers
            .iter()
            .map(|answer| answer.estimated_total_hits)
            .collect();
        let all = counts.last().copied().unwrap_or(0) as f64;
        let mut out: Vec<Word> = words
            .into_iter()
            .zip(counts)
            .enumerate()
            .map(|(at, (word, count))| Word {
                word,
                unfinished: unfinished && at == last,
                count,
                // As search engines have weighed words since Okapi.
                weight: (((all - count as f64).max(0.0) + 0.5) / (count as f64 + 0.5)).ln_1p(),
            })
            .collect();
        out.sort_by_key(|word| word.count);
        Ok(out)
    }

    /// Brings the engine up to what the catalog knows about a source, a part
    /// at a time. False: the time was up before all was done.
    pub async fn settle(&self, source: &str, until: Instant) -> Result<bool, EngineError> {
        let unsettled = self.catalog.read().unwrap().unsettled(source);
        // All of these: if one comes back, nothing of the old one may be left.
        for gone in unsettled.gone.chunks(1000) {
            self.index.delete(gone).await?;
            let done = gone.iter().copied();
            self.catalog.write().unwrap().settled(done);
        }
        let mut access = &unsettled.access[..];
        while !access.is_empty() {
            let mut passages = 0;
            let fits = access.iter().take_while(|(_, more, _)| {
                passages += *more as usize;
                passages <= MOST_RECORDS
            });
            let (some, rest) = access.split_at(fits.count().max(1));
            self.index.set_access(some).await?;
            let done = some.iter().map(|(id, ..)| *id);
            self.catalog.write().unwrap().settled(done);
            access = rest;
            if Instant::now() >= until {
                break;
            }
        }
        Ok(access.is_empty())
    }
}

/// How much of the words a passage holds, from 0 to 1, and where in its text.
/// `by`: which of them the engine found it by.
///
/// This is BM25, as a part of what a passage could reach: a word counts for
/// more the rarer it is, the more often it is there, though ever less so, and
/// the shorter the passage. The engine has nothing like it.
fn compare(found: &Found, words: &[Word], by: &HashSet<usize>) -> (f64, Vec<[usize; 2]>) {
    let [title, headings, text] = found.searched().map(words::small);
    let long = 1.0 - LENGTH_COUNTS + LENGTH_COUNTS * text.len() as f64 / MIDDLING;
    let (mut held, mut all) = (0.0, 0.0);
    let mut places = Vec::new();
    for (at, word) in words.iter().enumerate() {
        let places_in = |part| words::places(part, &word.word, word.unfinished);
        let here = places_in(&text);
        let above = [&title, &headings].into_iter();
        let above = above.filter(|part| !places_in(part).is_empty()).count();
        let mut times = here.len() as f64 + ABOVE * above as f64;
        if times == 0.0 && by.contains(&at) {
            // Misspelt, or in a form that only the engine knows.
            times = 0.5;
        }
        held += word.weight * times / (times + SATURATION * long);
        all += word.weight;
        places.extend(here);
    }
    let score = if all > 0.0 { held / all } else { 0.0 };
    (score, in_characters(&text, places))
}

/// Places given in bytes, in order and in characters, those that touch as one.
fn in_characters(text: &str, mut places: Vec<Range<usize>>) -> Vec<[usize; 2]> {
    places.sort_unstable_by_key(|place| (place.start, place.end));
    let mut out: Vec<[usize; 2]> = Vec::new();
    let (mut at, mut characters) = (0, 0);
    let mut end = 0;
    for place in places {
        if place.end <= end {
            continue;
        }
        let from = place.start.max(end);
        let mut character = |byte: usize| {
            characters += text[at..byte].chars().count();
            at = byte;
            characters
        };
        let (first, last) = (character(from), character(place.end));
        end = place.end;
        match out.last_mut() {
            Some(before) if before[1] == first => before[1] = last,
            _ => out.push([first, last]),
        }
    }
    out
}

fn origin(found: &Found, entry: &Entry) -> Origin {
    let head = &entry.head;
    Origin {
        name: entry.source.to_string(),
        title: head.title.clone(),
        heading_path: found.headings(),
        page: found.page,
        url: head.url.clone(),
        updated_at: head.updated_at.clone(),
    }
}

/// The part of the text that holds most of what was found, with where that is
/// in it.
fn snippet(text: &str, highlight: &[[usize; 2]]) -> (String, Vec<[usize; 2]>) {
    let characters: Vec<char> = text.chars().collect();
    if characters.len() <= SNIPPET {
        return (text.to_string(), highlight.to_vec());
    }
    let inside = |start: usize| {
        let end = start + SNIPPET;
        highlight
            .iter()
            .filter(move |[from, to]| *from >= start && *to <= end)
    };
    // A little of what comes before the first word found.
    let lead = SNIPPET / 8;
    let start = highlight
        .iter()
        .map(|[from, _]| from.saturating_sub(lead).min(characters.len() - SNIPPET))
        .max_by_key(|start| (inside(*start).count(), std::cmp::Reverse(*start)))
        .unwrap_or(0);
    let end = start + SNIPPET;
    let mut out = String::new();
    let mut shift = 0;
    if start > 0 {
        out.push('…');
        shift = 1;
    }
    out.extend(&characters[start..end]);
    if end < characters.len() {
        out.push('…');
    }
    let highlight = inside(start)
        .map(|[from, to]| [from - start + shift, to - start + shift])
        .collect();
    (out, highlight)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn places_are_counted_in_characters_and_joined() {
        let text = "報銷上限 vpn 上限";
        let places = |words: &[&str]| {
            let places = words.iter().flat_map(|w| words::places(text, w, false));
            in_characters(text, places.collect())
        };
        assert_eq!(places(&["vpn", "上限", "報銷"]), [[0, 4], [5, 8], [9, 11]]);
        // One inside another, and one that begins inside another.
        assert_eq!(places(&["報銷上", "銷", "上限"]), [[0, 4], [9, 11]]);
        assert_eq!(places(&[]), [[0; 2]; 0]);
    }

    #[test]
    fn a_snippet_shows_where_most_was_found() {
        let text = format!(
            "上限{}住宿费上限八百元{}",
            "甲".repeat(300),
            "乙".repeat(300)
        );
        let (short, highlight) = snippet(&text, &[[0, 2], [302, 305], [305, 307]]);
        assert_eq!(short.chars().count(), SNIPPET + 2);
        let shown: Vec<String> = highlight
            .iter()
            .map(|[from, to]| short.chars().skip(*from).take(to - from).collect())
            .collect();
        assert_eq!(shown, ["住宿费", "上限"]);
        assert_eq!(snippet("短", &[[0, 1]]), ("短".into(), vec![[0, 1]]));
        let (start, none) = snippet(&"字".repeat(500), &[]);
        assert!(!start.starts_with('…') && start.ends_with('…') && none.is_empty());
    }
}
