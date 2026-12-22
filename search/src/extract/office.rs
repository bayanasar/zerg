// SPDX-License-Identifier: BSD-3-Clause
//! Text out of Office files, old and new. What the author hid or deleted
//! (hidden text, hidden sheets and slides, deletions under review) is left
//! out: nobody expects to see it in a search result.

use office_oxide::ir::{inline_to_text, Element, List, Section, Table};
use office_oxide::limits::Limits;
use office_oxide::options::{OnIncomplete, ParseOptions};
use office_oxide::{Document, DocumentFormat};

use super::child::{size, Budget};
use super::{Extract, Kind, Problem};
use crate::passage::Block;

/// Lists and text boxes inside each other are followed this far.
const DEEPEST: usize = 16;

pub(super) fn read(kind: Kind, file: Vec<u8>, mut budget: Budget) -> Result<Extract, Problem> {
    let format = match kind {
        Kind::Docx => DocumentFormat::Docx,
        Kind::Xlsx => DocumentFormat::Xlsx,
        Kind::Pptx => DocumentFormat::Pptx,
        Kind::Doc => DocumentFormat::Doc,
        Kind::Xls => DocumentFormat::Xls,
        Kind::Ppt => DocumentFormat::Ppt,
        _ => return Err(Problem::Unreadable),
    };
    // A compound file is what an old Office file is, but also what a new one
    // becomes when it is protected by a password.
    let modern = matches!(kind, Kind::Docx | Kind::Xlsx | Kind::Pptx);
    if modern && file.starts_with(b"\xD0\xCF\x11\xE0") && holds(&file, "EncryptedPackage") {
        return Err(Problem::Password);
    }
    let mut options = ParseOptions::default();
    options.limits = Limits::strict();
    options.on_incomplete = OnIncomplete::Report;
    options.include_hidden_text = false;
    options.include_deleted_text = false;
    options.lazy_pictures = true;
    let document = Document::from_reader_with(std::io::Cursor::new(file), format, &options)
        .map_err(|_| Problem::Unreadable)?;
    let mut extract = Extract {
        cut: document.damage().iter().any(|damage| damage.is_loss()),
        ..Extract::default()
    };
    let slides = matches!(format, DocumentFormat::Pptx | DocumentFormat::Ppt);
    for (i, section) in document.to_ir().sections.iter().enumerate() {
        if section.hidden {
            continue;
        }
        let mut blocks = Vec::new();
        if slides {
            blocks.push(Block::Page(i as u32 + 1));
        }
        section_blocks(section, &mut blocks);
        for block in blocks {
            if !budget.spend(size(&block)) {
                extract.cut = true;
                return Ok(extract);
            }
            extract.blocks.push(block);
        }
    }
    Ok(extract)
}

/// Whether a compound file has a part of this name.
fn holds(file: &[u8], name: &str) -> bool {
    let name: Vec<u8> = name.encode_utf16().flat_map(u16::to_le_bytes).collect();
    file.windows(name.len()).any(|window| window == name)
}

fn section_blocks(section: &Section, out: &mut Vec<Block>) {
    // A sheet's name or a slide's title.
    if let Some(title) = &section.title {
        out.push(Block::Heading {
            level: 1,
            text: title.clone(),
        });
    }
    elements(&section.elements, 0, out);
    if let Some(notes) = &section.speaker_notes {
        elements(notes, 0, out);
    }
}

fn elements(list: &[Element], depth: usize, out: &mut Vec<Block>) {
    if depth > DEEPEST {
        return;
    }
    for element in list {
        match element {
            Element::Heading(heading) => out.push(Block::Heading {
                level: heading.level.clamp(1, 6),
                text: inline_to_text(&heading.content),
            }),
            Element::Paragraph(paragraph) => {
                let text = inline_to_text(&paragraph.content);
                if !text.trim().is_empty() {
                    out.push(Block::Text(text));
                }
            }
            Element::Table(table) => out.push(Block::Table(rows(table, depth))),
            Element::List(list) => items(list, depth, out),
            Element::TextBox(text_box) => elements(&text_box.content, depth + 1, out),
            Element::Footnote(note) | Element::Endnote(note) => {
                elements(&note.content, depth + 1, out);
            }
            Element::CodeBlock(code) => out.push(Block::Text(code.content.clone())),
            // Breaks, pictures and shapes.
            _ => {}
        }
    }
}

fn items(list: &List, depth: usize, out: &mut Vec<Block>) {
    for item in &list.items {
        let text = flat(&item.content, depth + 1);
        if !text.is_empty() {
            out.push(Block::Text(format!("- {text}")));
        }
        if let Some(nested) = &item.nested {
            if depth < DEEPEST {
                items(nested, depth + 1, out);
            }
        }
    }
}

fn rows(table: &Table, depth: usize) -> Vec<String> {
    let mut out = Vec::new();
    for row in &table.rows {
        let cells: Vec<String> = row
            .cells
            .iter()
            .map(|cell| flat(&cell.content, depth + 1))
            .collect();
        if cells.iter().any(|cell| !cell.is_empty()) {
            out.push(cells.join(" | "));
        }
    }
    out
}

/// Everything inside, on one line.
fn flat(list: &[Element], depth: usize) -> String {
    let mut blocks = Vec::new();
    elements(list, depth, &mut blocks);
    let mut out = String::new();
    for block in blocks {
        let text = match block {
            Block::Heading { text, .. } | Block::Text(text) => text,
            Block::Table(rows) => rows.join(" "),
            Block::Page(_) => continue,
        };
        for word in text.split_whitespace() {
            if !out.is_empty() {
                out.push(' ');
            }
            out.push_str(word);
        }
    }
    out
}
