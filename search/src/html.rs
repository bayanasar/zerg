// SPDX-License-Identifier: BSD-3-Clause
//! The text of an HTML page, as blocks.
//!
//! The page is read once from beginning to end by the parser's tokenizer, and
//! no tree is built: however deep a hostile page nests its elements, reading
//! it takes no more stack and no more than a constant amount of extra memory.

use std::cell::RefCell;

use html5ever::tendril::StrTendril;
use html5ever::tokenizer::states::RawKind;
use html5ever::tokenizer::{
    BufferQueue, Tag, TagKind, Token, TokenSink, TokenSinkResult, Tokenizer, TokenizerOpts,
};

use crate::passage::Block;

/// The page's `<title>`, if it has one, and its text.
pub fn read(html: &str) -> (Option<String>, Vec<Block>) {
    let tokenizer = Tokenizer::new(Sink::default(), TokenizerOpts::default());
    let input = BufferQueue::default();
    input.push_back(StrTendril::from(html));
    let _ = tokenizer.feed(&input);
    tokenizer.end();
    let mut page = tokenizer.sink.0.into_inner();
    // What was being read when the page ended, in a table or outside one.
    if page.tables > 0 {
        page.end_table();
    }
    page.flush();
    let title = page.title.trim();
    ((!title.is_empty()).then(|| title.to_string()), page.blocks)
}

#[derive(Default)]
struct Sink(RefCell<Page>);

#[derive(Default)]
struct Page {
    title: String,
    blocks: Vec<Block>,
    /// The paragraph, heading or table cell being read.
    text: String,
    heading: Option<u8>,
    /// What is being read is an item of a list.
    item: bool,
    preformatted: bool,
    raw: Raw,
    /// How many tables are open. Those inside another are read as its text.
    tables: usize,
    rows: Vec<String>,
    /// Cells of the row being read.
    cells: usize,
}

/// Elements whose content is not markup.
#[derive(Default, PartialEq)]
enum Raw {
    #[default]
    None,
    Title,
    Text,
    Dropped,
}

impl TokenSink for Sink {
    type Handle = ();

    fn process_token(&self, token: Token, _line: u64) -> TokenSinkResult<()> {
        let mut page = self.0.borrow_mut();
        match token {
            Token::CharacterTokens(text) => page.characters(&text),
            Token::TagToken(tag) => return page.tag(&tag),
            _ => {}
        }
        TokenSinkResult::Continue
    }
}

impl Page {
    fn characters(&mut self, text: &str) {
        match self.raw {
            Raw::Dropped => {}
            Raw::Title => self.title.push_str(text),
            _ if self.preformatted => self.text.push_str(text),
            // Outside a listing a line break is only a space.
            _ => self
                .text
                .extend(text.chars().map(|c| if c == '\n' { ' ' } else { c })),
        }
    }

    fn tag(&mut self, tag: &Tag) -> TokenSinkResult<()> {
        let name: &str = &tag.name;
        let start = tag.kind == TagKind::StartTag;
        self.raw = Raw::None;
        if start {
            let (raw, kind) = match name {
                // The page's own, not one inside a drawing further down.
                "title" if self.blocks.is_empty() && self.text.trim().is_empty() => {
                    (Raw::Title, RawKind::Rcdata)
                }
                "title" => (Raw::Dropped, RawKind::Rcdata),
                "textarea" => (Raw::Text, RawKind::Rcdata),
                "script" => (Raw::Dropped, RawKind::ScriptData),
                "style" | "iframe" | "noembed" | "noframes" | "noscript" => {
                    (Raw::Dropped, RawKind::Rawtext)
                }
                _ => (Raw::None, RawKind::Rcdata),
            };
            if raw != Raw::None {
                self.raw = raw;
                return TokenSinkResult::RawData(kind);
            }
        }
        match name {
            "table" if start => {
                if self.tables == 0 {
                    self.flush();
                }
                self.tables += 1;
            }
            "table" => {
                if self.tables == 1 {
                    self.end_table();
                }
                self.tables = self.tables.saturating_sub(1);
            }
            "tr" if self.tables == 1 && start => self.end_row(),
            "td" | "th" if self.tables == 1 && start => {
                if self.cells > 0 {
                    self.text.push_str(" | ");
                }
                self.cells += 1;
            }
            // Above the table, or it would be taken for the column names.
            "caption" if self.tables == 1 => self.flush(),
            "br" => self.text.push(if self.tables > 0 { ' ' } else { '\n' }),
            _ if self.tables > 0 => {
                if is_block(name) {
                    self.text.push(' ');
                }
            }
            "h1" | "h2" | "h3" | "h4" | "h5" | "h6" => {
                self.flush();
                self.heading = start.then(|| name.as_bytes()[1] - b'0');
            }
            "pre" => {
                self.flush();
                self.preformatted = start;
            }
            "li" => {
                self.flush();
                self.item = start;
            }
            _ if is_block(name) => self.flush(),
            _ => {}
        }
        TokenSinkResult::Continue
    }

    /// Ends the paragraph or heading being read.
    fn flush(&mut self) {
        let heading = self.heading.take();
        let text = std::mem::take(&mut self.text);
        if text.trim().is_empty() {
            return;
        }
        let item = std::mem::take(&mut self.item);
        self.blocks.push(match heading {
            Some(level) => Block::Heading { level, text },
            None if item => Block::Text(format!("- {}", text.trim_start())),
            None => Block::Text(text),
        });
    }

    fn end_row(&mut self) {
        self.cells = 0;
        let row = std::mem::take(&mut self.text);
        if row.contains(|c: char| !c.is_whitespace() && c != '|') {
            self.rows.push(row);
        }
    }

    fn end_table(&mut self) {
        self.end_row();
        let rows = std::mem::take(&mut self.rows);
        if !rows.is_empty() {
            self.blocks.push(Block::Table(rows));
        }
    }
}

/// Elements that begin a new line. The rest run on inside one.
fn is_block(name: &str) -> bool {
    matches!(
        name,
        "address"
            | "article"
            | "aside"
            | "blockquote"
            | "body"
            | "caption"
            | "dd"
            | "details"
            | "div"
            | "dl"
            | "dt"
            | "fieldset"
            | "figcaption"
            | "figure"
            | "footer"
            | "form"
            | "head"
            | "header"
            | "hr"
            | "html"
            | "li"
            | "main"
            | "nav"
            | "ol"
            | "p"
            | "pre"
            | "section"
            | "summary"
            | "td"
            | "th"
            | "tr"
            | "ul"
    )
}

#[cfg(test)]
mod tests {
    use super::*;

    fn text(text: &str) -> Block {
        Block::Text(text.into())
    }

    #[test]
    fn a_page_becomes_headings_paragraphs_lists_and_tables() {
        let (title, blocks) = read(
            "<!doctype html><html><head><title>差旅 &amp; 报销</title><style>p{color:red}</style></head>
            <body><h1 id=x>差旅<b>报销</b>办法</h1><p>每晚上限<br>八百元 &lt;800&gt;</p>
            <ul><li>first<li><p>second</p></ul>
            <table><caption>表一</caption><thead><tr><th></th><th>上限</th></tr></thead>
            <tr><td></td><td></td></tr>
            <tr><td><p>经理</p></td><td>1200<table><tr><td>x</td></tr></table></td></tr></table>
            <script>if (a < b) alert('<p>no</p>')</script><pre>a\n  b</pre>end",
        );
        assert_eq!(title.as_deref(), Some("差旅 & 报销"));
        let tidy = |block: &Block| match block {
            Block::Text(t) => t.trim().to_string(),
            Block::Heading { level, text } => format!("h{level} {text}"),
            Block::Table(rows) => rows
                .iter()
                .map(|r| r.split_whitespace().collect::<Vec<_>>().join(" "))
                .collect::<Vec<_>>()
                .join(" / "),
            Block::Page(_) => unreachable!(),
        };
        let got: Vec<String> = blocks.iter().map(tidy).collect();
        assert_eq!(
            got,
            [
                "h1 差旅报销办法",
                "每晚上限\n八百元 <800>",
                "- first",
                "- second",
                "表一",
                "| 上限 / 经理 | 1200 x",
                "a\n  b",
                "end"
            ]
        );
    }

    #[test]
    fn broken_and_hostile_pages_are_read_as_far_as_they_go() {
        assert_eq!(read("").1, []);
        assert_eq!(
            read("<h2>open").1,
            [Block::Heading {
                level: 2,
                text: "open".into()
            }]
        );
        assert_eq!(read("a<script>never closed <p>b").1, [text("a")]);
        assert_eq!(
            read("<table><tr><td>open").1,
            [Block::Table(vec!["open".into()])]
        );
        let deep = format!(
            "{}core{}",
            "<div><table><tr><td>".repeat(50_000),
            "</table>".repeat(9)
        );
        let (_, blocks) = read(&deep);
        assert!(matches!(&blocks[..], [Block::Table(rows)] if rows[0].trim() == "core"));
    }
}
