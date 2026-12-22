// SPDX-License-Identifier: BSD-3-Clause
//! Text out of PDF. A PDF holds lines, not paragraphs, and Chinese lines
//! break in the middle of words: lines are joined again before the text is
//! indexed, or those words would not be found. A PDF that is only pictures
//! of pages has no text; nothing here reads pictures.

use pdf_oxide::PdfDocument;

use super::child::Budget;
use super::{Extract, Problem};
use crate::passage::Block;

pub(super) fn read(file: Vec<u8>, mut budget: Budget) -> Result<Extract, Problem> {
    let document = PdfDocument::from_bytes(file).map_err(|_| Problem::Unreadable)?;
    // Many protected files open without a password, and only then forbid
    // things that do not matter here.
    if document.is_encrypted()
        && !document.is_authenticated()
        && !document.authenticate(b"").unwrap_or(false)
    {
        return Err(Problem::Password);
    }
    let pages = document.page_count().map_err(|_| Problem::Unreadable)?;
    let mut extract = Extract::default();
    let mut read = 0;
    for page in 0..pages {
        let Ok(text) = document.extract_text(page) else {
            extract.cut = true;
            continue;
        };
        read += 1;
        if !budget.spend(text.len()) {
            extract.cut = true;
            break;
        }
        let paragraphs = join(&text);
        if !paragraphs.is_empty() {
            extract.blocks.push(Block::Page(page as u32 + 1));
            extract
                .blocks
                .extend(paragraphs.into_iter().map(Block::Text));
        }
    }
    if read == 0 && pages > 0 {
        return Err(Problem::Unreadable);
    }
    Ok(extract)
}

/// The lines of a page as paragraphs. A line goes on into the next one when it
/// reaches (almost) as far as the widest line and ends no sentence.
fn join(page: &str) -> Vec<String> {
    let lines = || page.lines().map(str::trim).filter(|line| !line.is_empty());
    let widest = lines().map(width).max().unwrap_or(0);
    let mut out: Vec<String> = Vec::new();
    let mut goes_on = false;
    for line in lines() {
        match out.last_mut() {
            Some(open) if goes_on => {
                let (before, after) = (open.chars().next_back(), line.chars().next());
                let hyphenated = before == Some('-')
                    && after.is_some_and(char::is_lowercase)
                    && open.chars().rev().nth(1).is_some_and(char::is_alphabetic);
                if hyphenated {
                    open.pop();
                } else if !before.is_some_and(is_wide) && !after.is_some_and(is_wide) {
                    open.push(' ');
                }
                open.push_str(line);
            }
            _ => out.push(line.to_string()),
        }
        let ends = line.ends_with(['。', '！', '？', '；', '：', '.', '!', '?', ';', ':']);
        goes_on = !ends && width(line) * 3 >= widest * 2;
    }
    out
}

fn width(line: &str) -> usize {
    line.chars().map(|c| if is_wide(c) { 2 } else { 1 }).sum()
}

/// Characters written without spaces between words.
fn is_wide(c: char) -> bool {
    matches!(c, '\u{2E80}'..='\u{9FFF}' | '\u{F900}'..='\u{FAFF}' | '\u{FF00}'..='\u{FF60}' | '\u{20000}'..='\u{3FFFF}')
        && !matches!(c, '\u{3130}'..='\u{318F}')
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn words_broken_across_lines_are_whole_again() {
        let page = "第三章 差旅報銷\n\n超過部分須經部門主管審批後方可報銷，住宿費每晚上限為八百元，超過部分須經部門主\n\n管審批後方可報銷。\n交通費憑票實報實銷，Kubernetes 叢\n集不在此列。";
        let paragraphs = join(page);
        assert_eq!(paragraphs[0], "第三章 差旅報銷");
        assert!(
            paragraphs[1].contains("部門主管審批後方可報銷。"),
            "{paragraphs:?}"
        );
    }

    #[test]
    fn english_lines_are_joined_with_a_space_and_hyphens_taken_out() {
        let page = "The hotel limit is 800 per night; anything above it needs an appro-\nval by the manager of the department, who answers within three\nworking days.\nShort line\nNext";
        assert_eq!(
            join(page),
            [
                "The hotel limit is 800 per night; anything above it needs an approval by the manager of the department, who answers within three working days.",
                "Short line",
                "Next"
            ]
        );
    }
}
