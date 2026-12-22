// SPDX-License-Identifier: BSD-3-Clause
//! Files that are text already.

use crate::passage::Block;

/// The bytes as text. What is not UTF-8 is most likely an older Chinese
/// encoding, which is guessed from the text itself.
pub fn decode(bytes: &[u8]) -> String {
    if let Some((encoding, mark)) = encoding_rs::Encoding::for_bom(bytes) {
        return encoding
            .decode_without_bom_handling(&bytes[mark..])
            .0
            .into_owned();
    }
    if let Ok(text) = std::str::from_utf8(bytes) {
        return text.to_string();
    }
    let mut detector = chardetng::EncodingDetector::new(chardetng::Iso2022JpDetection::Deny);
    detector.feed(bytes, true);
    let encoding = detector.guess(None, chardetng::Utf8Detection::Deny);
    encoding.decode_without_bom_handling(bytes).0.into_owned()
}

/// Paragraphs, set apart by empty lines.
pub fn paragraphs(text: &str) -> Vec<Block> {
    let mut out = Vec::new();
    let mut open = String::new();
    for line in text.lines().chain([""]) {
        if line.trim().is_empty() {
            if !open.is_empty() {
                out.push(Block::Text(std::mem::take(&mut open)));
            }
        } else {
            if !open.is_empty() {
                open.push('\n');
            }
            open.push_str(line);
        }
    }
    out
}

/// The same, with Markdown's `#` headings. Everything else in Markdown reads
/// well enough as it is.
pub fn markdown(text: &str) -> Vec<Block> {
    let mut out = Vec::new();
    let mut body = String::new();
    let mut fence = None;
    for line in text.lines() {
        let trimmed = line.trim_start();
        let mark = ["```", "~~~"]
            .into_iter()
            .find(|mark| trimmed.starts_with(mark));
        if mark.is_some() && (fence.is_none() || fence == mark) {
            fence = if fence.is_none() { mark } else { None };
        }
        let level = trimmed.bytes().take_while(|b| *b == b'#').count();
        let heading = fence.is_none()
            && (1..=6).contains(&level)
            && trimmed[level..].starts_with([' ', '\t']);
        if heading {
            out.append(&mut paragraphs(&std::mem::take(&mut body)));
            out.push(Block::Heading {
                level: level as u8,
                text: trimmed[level..]
                    .trim()
                    .trim_end_matches('#')
                    .trim_end()
                    .to_string(),
            });
        } else {
            body.push_str(line);
            body.push('\n');
        }
    }
    out.append(&mut paragraphs(&body));
    out
}

/// One row a line; the first names the columns.
pub fn rows(text: &str) -> Vec<Block> {
    let rows: Vec<String> = text
        .lines()
        .filter(|line| !line.trim().is_empty())
        .map(|line| line.replace('\t', " | "))
        .collect();
    if rows.is_empty() {
        Vec::new()
    } else {
        vec![Block::Table(rows)]
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn older_chinese_encodings_are_recognised() {
        let simplified = "员工出差的住宿费每晚上限为八百元，超过部分须经部门主管审批。";
        let traditional = "員工出差的住宿費每晚上限為八百元，超過部分須經部門主管審批。";
        let gbk = encoding_rs::GBK.encode(simplified).0;
        let big5 = encoding_rs::BIG5.encode(traditional).0;
        assert_eq!(decode(&gbk), simplified);
        assert_eq!(decode(&big5), traditional);
        assert_eq!(decode(traditional.as_bytes()), traditional);
        let mut utf16 = vec![0xFF, 0xFE];
        utf16.extend(simplified.encode_utf16().flat_map(u16::to_le_bytes));
        assert_eq!(decode(&utf16), simplified);
        // Bytes that are no text at all still give no error.
        decode(&[0x80, 0xFF, 0x00, 0xC3, 0x28]);
    }

    #[test]
    fn markdown_headings_are_headings_except_in_listings() {
        let blocks =
            markdown("# 安装\n\nfirst\nsecond\n\n```sh\n# not a heading\n```\n## Use ##\n#tag");
        assert_eq!(
            blocks,
            [
                Block::Heading {
                    level: 1,
                    text: "安装".into()
                },
                Block::Text("first\nsecond".into()),
                Block::Text("```sh\n# not a heading\n```".into()),
                Block::Heading {
                    level: 2,
                    text: "Use".into()
                },
                Block::Text("#tag".into()),
            ]
        );
    }

    #[test]
    fn rows_of_a_table() {
        assert_eq!(
            rows("a\tb\n\n1\t2\n"),
            [Block::Table(vec!["a | b".into(), "1 | 2".into()])]
        );
        assert_eq!(rows(" \n"), []);
    }
}
