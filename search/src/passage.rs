// SPDX-License-Identifier: BSD-3-Clause
//! A document as blocks of text, and the passages it is searched by.
//!
//! What a person finds, and what a question gets back, is a passage: a few
//! paragraphs of one section, not a whole document. That is also what keeps
//! long documents searchable to the end, since the engine reads only the
//! first part of a very long text.

use serde::{Deserialize, Serialize};

/// A piece of a document, in reading order.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum Block {
    /// A heading, 1 for the highest level.
    Heading { level: u8, text: String },
    /// A paragraph, a list item, a listing.
    Text(String),
    /// A table by rows. The first row is repeated above every passage that
    /// continues the table, so that its columns keep their names.
    Table(Vec<String>),
    /// What follows is on this page, slide or sheet, counted from 1.
    Page(u32),
}

/// What is indexed and returned: some text of one section of a document.
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct Passage {
    /// The headings above it, the highest first.
    pub headings: Vec<String>,
    pub page: Option<u32>,
    pub text: String,
}

/// No passage is longer than this many bytes: about 500 Chinese characters or
/// 250 English words.
const FULL: usize = 1500;
/// A paragraph longer than this is cut, at the end of a sentence if it has
/// one.
const LONGEST: usize = 900;
/// More passages than this of one document are not indexed.
pub const MOST: usize = 5000;

/// Cuts a document into passages. The second value says whether the document
/// had more of them than are kept.
pub fn split(title: &str, blocks: &[Block]) -> (Vec<Passage>, bool) {
    let mut cut = Cut::default();
    for block in blocks {
        match block {
            Block::Heading { level, text } => cut.heading(title, *level, &tidy(text)),
            Block::Page(page) => cut.page(*page),
            Block::Text(text) => {
                for piece in pieces(&tidy(text)) {
                    cut.add(piece);
                }
            }
            Block::Table(rows) => {
                let head = rows.first().map(|row| tidy(row)).unwrap_or_default();
                let head = pieces(&head).first().copied().unwrap_or_default();
                for (i, row) in rows.iter().enumerate() {
                    let row = tidy(row);
                    if cut.close_if_full(row.len()) && i > 0 {
                        cut.add(head);
                    }
                    for piece in pieces(&row) {
                        cut.add(piece);
                    }
                }
            }
        }
        if cut.done.len() > MOST {
            break;
        }
    }
    cut.close();
    cut.keep_last_heading();
    // A document with a title and no text is still found by its title.
    if cut.done.is_empty() {
        cut.done.push(Passage::default());
    }
    let more = cut.done.len() > MOST;
    cut.done.truncate(MOST);
    (cut.done, more)
}

#[derive(Default)]
struct Cut {
    done: Vec<Passage>,
    open: Passage,
    /// Headings above the open passage, with their levels.
    path: Vec<(u8, String)>,
    /// The last heading has had no text yet.
    bare_heading: bool,
}

impl Cut {
    fn heading(&mut self, title: &str, level: u8, text: &str) {
        if text.is_empty() {
            return;
        }
        self.close();
        let deeper = self.path.last().is_some_and(|(last, _)| level > *last);
        if !deeper {
            self.keep_last_heading();
        }
        self.path.retain(|(above, _)| *above < level);
        // Many documents repeat their title as their first heading.
        if text != title.trim() {
            self.path.push((level, text.to_string()));
            self.bare_heading = true;
        }
    }

    fn page(&mut self, page: u32) {
        self.close();
        self.open.page = Some(page);
    }

    fn add(&mut self, text: &str) {
        if text.is_empty() {
            return;
        }
        self.close_if_full(text.len());
        if !self.open.text.is_empty() {
            self.open.text.push('\n');
        }
        self.open.text.push_str(text);
        self.bare_heading = false;
    }

    /// Closes the open passage if it has no room for this many bytes more.
    fn close_if_full(&mut self, more: usize) -> bool {
        let full = !self.open.text.is_empty() && self.open.text.len() + 1 + more > FULL;
        if full {
            self.close();
        }
        full
    }

    fn close(&mut self) {
        let page = self.open.page;
        let text = std::mem::take(&mut self.open.text);
        if !text.is_empty() {
            self.push(page, text);
        }
        self.open.page = page;
    }

    /// A heading with nothing under it is worth finding too.
    fn keep_last_heading(&mut self) {
        if std::mem::take(&mut self.bare_heading) {
            if let Some((_, text)) = self.path.last().cloned() {
                self.push(self.open.page, text);
            }
        }
    }

    fn push(&mut self, page: Option<u32>, text: String) {
        self.done.push(Passage {
            headings: self.path.iter().map(|(_, text)| text.clone()).collect(),
            page,
            text,
        });
    }
}

/// Runs of spaces as one, runs of empty lines as none, no control characters.
fn tidy(text: &str) -> String {
    let mut out = String::with_capacity(text.len());
    for line in text.lines() {
        let words = line
            .split(|c: char| c.is_whitespace() || c.is_control())
            .filter(|word| !word.is_empty());
        let mut first = true;
        for word in words {
            if !first {
                out.push(' ');
            } else if !out.is_empty() {
                out.push('\n');
            }
            first = false;
            out.push_str(word);
        }
    }
    out
}

/// The text whole if it is short enough, else in pieces that end where a
/// sentence does, or a line, or a word, or at worst anywhere.
fn pieces(mut text: &str) -> Vec<&str> {
    let mut out = Vec::new();
    while text.len() > LONGEST {
        let limit = (0..=LONGEST)
            .rev()
            .find(|i| text.is_char_boundary(*i))
            .unwrap_or(0);
        let head = &text[..limit];
        let after = |ends: &[char]| {
            let mut last = None;
            for (i, c) in head.char_indices() {
                let end = i + c.len_utf8();
                // A full stop ends a sentence only before a space: not in 3.2.
                let ends_here = c != '.' || text[end..].starts_with(char::is_whitespace);
                if ends.contains(&c) && ends_here && end > LONGEST / 3 {
                    last = Some(end);
                }
            }
            last
        };
        let end = after(&['。', '！', '？', '；', '!', '?', ';', '.', '\n'])
            .or_else(|| after(&['，', '、', ',', ' ']))
            .unwrap_or(limit);
        out.push(text[..end].trim());
        text = text[end..].trim_start();
    }
    if !text.is_empty() {
        out.push(text);
    }
    out
}

#[cfg(test)]
mod tests {
    use super::*;

    fn heading(level: u8, text: &str) -> Block {
        Block::Heading {
            level,
            text: text.into(),
        }
    }

    fn text(text: &str) -> Block {
        Block::Text(text.into())
    }

    #[test]
    fn a_passage_knows_the_headings_above_it() {
        let blocks = [
            heading(1, "差旅报销办法"),
            text("总则。"),
            heading(2, "第三章"),
            heading(3, "3.2 审批"),
            text("主管审批。"),
            heading(2, "第四章"),
            text("附则。"),
        ];
        let (passages, more) = split("差旅报销办法", &blocks);
        let got: Vec<(Vec<&str>, &str)> = passages
            .iter()
            .map(|p| {
                (
                    p.headings.iter().map(String::as_str).collect(),
                    p.text.as_str(),
                )
            })
            .collect();
        assert_eq!(
            got,
            [
                (vec![], "总则。"),
                (vec!["第三章", "3.2 审批"], "主管审批。"),
                (vec!["第四章"], "附则。"),
            ]
        );
        assert!(!more);
    }

    #[test]
    fn a_heading_without_text_is_kept_and_so_is_an_empty_document() {
        let (passages, _) = split("t", &[heading(2, "Printers"), heading(2, "Scanners")]);
        let texts: Vec<_> = passages.iter().map(|p| p.text.as_str()).collect();
        assert_eq!(texts, ["Printers", "Scanners"]);
        let (passages, _) = split("t", &[]);
        assert_eq!(passages, [Passage::default()]);
    }

    #[test]
    fn long_text_is_cut_at_sentences_and_nothing_is_lost() {
        let sentence = "员工出差的住宿费每晚上限为八百元，超过部分须经部门主管审批。";
        let long = sentence.repeat(100);
        let (passages, _) = split("t", &[text(&long)]);
        assert!(passages.len() > 3);
        for p in &passages {
            assert!(p.text.len() <= FULL, "{}", p.text.len());
            assert!(p.text.ends_with('。'), "{}", p.text);
        }
        let joined: String = passages.iter().map(|p| p.text.replace('\n', "")).collect();
        assert_eq!(joined, long);
    }

    #[test]
    fn text_without_sentences_is_cut_anyway() {
        let (passages, _) = split("t", &[text(&"字".repeat(5000)), text(&"x".repeat(5000))]);
        let chars: usize = passages
            .iter()
            .map(|p| p.text.replace('\n', "").chars().count())
            .sum();
        assert_eq!(chars, 10_000);
        assert!(passages.iter().all(|p| p.text.len() <= FULL));
        // A version number is not the end of a sentence.
        let long = format!("{} v1.35 {}", "word ".repeat(100), "word ".repeat(200));
        assert!(pieces(&long).iter().all(|p| !p.ends_with("v1.")));
    }

    #[test]
    fn a_long_table_keeps_its_column_names() {
        let mut rows = vec!["部門 | 項目 | 金額".to_string()];
        rows.extend((0..200).map(|i| format!("部門{i} | 差旅費 | {i}00")));
        let (passages, _) = split("t", &[Block::Table(rows)]);
        assert!(passages.len() > 2);
        for p in &passages {
            assert_eq!(p.text.lines().next(), Some("部門 | 項目 | 金額"));
        }
        assert_eq!(
            passages
                .iter()
                .filter(|p| p.text.contains("部門199 "))
                .count(),
            1
        );
        // Column names or rows without end do not make a passage without end.
        let (passages, _) = split("t", &[Block::Table(vec!["name | ".repeat(500); 9])]);
        assert!(passages.iter().all(|p| p.text.len() <= FULL));
    }

    #[test]
    fn pages_are_told_apart() {
        let blocks = [
            Block::Page(1),
            text("one"),
            Block::Page(2),
            text("two"),
            text("more"),
        ];
        let (passages, _) = split("t", &blocks);
        let got: Vec<_> = passages.iter().map(|p| (p.page, p.text.as_str())).collect();
        assert_eq!(got, [(Some(1), "one"), (Some(2), "two\nmore")]);
    }

    #[test]
    fn an_endless_document_is_cut_off_and_says_so() {
        let blocks: Vec<Block> = (0..MOST + 5).map(|i| Block::Page(i as u32)).collect();
        let blocks: Vec<Block> = blocks.into_iter().flat_map(|p| [p, text("x")]).collect();
        let (passages, more) = split("t", &blocks);
        assert_eq!((passages.len(), more), (MOST, true));
    }
}
