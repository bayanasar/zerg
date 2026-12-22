// SPDX-License-Identifier: BSD-3-Clause
//! The words of a question, cut as the engine will cut it.
//!
//! The engine looks for the first ten words of a question and drops the
//! rest, and a Chinese question easily has more: 出差住宿费超过上限以后需要谁
//! 审批才能报销 has the words that matter at its end. With the engine's own
//! tokenizer the service sees the same words beforehand, and chooses the ten.

use std::collections::HashSet;
use std::ops::Range;
use std::sync::LazyLock;

use charabia::{Language, Tokenizer, TokenizerBuilder};

/// The most words the engine looks for.
pub const MOST: usize = 10;

/// Words that say nothing about a document, in folded form. The engine leaves
/// them out of the index, and a question of nothing else has no answer. Words
/// that are also something else stay in: IT, US, WHO, May, 关于.
#[rustfmt::skip]
pub const STOP_WORDS: &[&str] = &[
    // Chinese: particles, pronouns, question words.
    "的", "地", "得", "了", "着", "吗", "呢", "吧", "啊", "呀", "嘛", "哦",
    "是", "在", "和", "与", "及", "或", "跟", "而", "且", "但", "则", "即",
    "我", "你", "您", "他", "她", "它", "我们", "你们", "他们", "她们", "它们", "咱们",
    "这", "那", "这个", "那个", "这些", "那些", "这样", "那样", "这里", "那里",
    "哪", "哪个", "哪些", "哪里", "哪儿", "什么", "怎么", "怎样", "怎么样", "如何",
    "为什么", "为何", "多少", "几", "谁", "何时", "何处", "是否", "是不是",
    "有", "就", "都", "也", "还", "又", "很", "把", "被", "让", "给", "对", "从", "到",
    "向", "于", "以", "之", "其", "所", "要", "能", "会", "可以", "能否", "可否", "应该",
    "请", "请问", "想", "一下", "个",
    // English.
    "a", "an", "the", "of", "to", "in", "on", "at", "for", "from", "by", "with", "and", "or",
    "is", "are", "was", "were", "be", "been", "do", "does", "did", "can", "could", "should",
    "would", "shall", "i", "you", "he", "she", "we", "they", "my", "your", "our", "their",
    "this", "that", "these", "those", "what", "which", "when", "where", "why", "how", "if",
    "then", "than", "as", "there",
];

static NOTHING: LazyLock<HashSet<&'static str>> =
    LazyLock::new(|| STOP_WORDS.iter().copied().collect());

static TOKENIZER: LazyLock<Tokenizer<'static>> = LazyLock::new(|| {
    let mut builder = TokenizerBuilder::<Vec<u8>>::new();
    // As in the index's settings.
    builder.allow_list(&[Language::Cmn]);
    builder.into_tokenizer()
});

/// The words of a folded question, in its order, each once, without those
/// that say nothing. Of some characters the engine leaves nothing at all, such
/// as those that control a terminal.
pub fn cut(question: &str) -> Vec<String> {
    let mut seen = HashSet::new();
    TOKENIZER
        .tokenize(question)
        .filter(|token| !token.is_separator() && !token.lemma().is_empty())
        .filter(|token| !NOTHING.contains(token.lemma()))
        .filter(|token| seen.insert(token.lemma().to_string()))
        .map(|token| question[token.byte_start..token.byte_end].to_string())
        .collect()
}

/// A text in small letters, with as many characters as it had.
pub fn small(text: &str) -> String {
    let small = |c: char| {
        let mut small = c.to_lowercase();
        match (small.next(), small.next()) {
            (Some(small), None) => small,
            _ => c,
        }
    };
    text.chars().map(small).collect()
}

/// Where a word is in a text in small letters, in bytes. An English word is
/// looked for where a word begins, and may end otherwise there: approval,
/// approved, approvals. An unfinished one may go on in any way.
pub fn places(text: &str, word: &str, unfinished: bool) -> Vec<Range<usize>> {
    let word = small(word);
    let is_part = |c: char| c.is_ascii_alphanumeric();
    let english = word.chars().all(is_part);
    let letters = word.chars().all(|c| c.is_ascii_alphabetic());
    // How much of the word must be there, and how much else may follow.
    let (known, more) = match word.len() {
        length if unfinished || !english => (length, usize::MAX),
        length @ 6.. if letters => (length - 2, 4),
        length @ 4..=5 if letters => (length, 1),
        length => (length, 0),
    };
    let found = text.match_indices(&word[..known]);
    found
        .filter(|(at, _)| !english || !text[..*at].ends_with(is_part))
        .filter_map(|(at, _)| {
            let end = at + known;
            if !english || unfinished {
                return Some(at..end);
            }
            let rest = text[end..].find(|c: char| !is_part(c));
            let rest = rest.unwrap_or(text.len() - end);
            (rest <= more).then_some(at..end + rest)
        })
        .collect()
}

/// A question as nothing but words: in the engine's language quotes ask for
/// an exact phrase and a dash before a word leaves out what contains it.
pub fn plain(question: &str) -> String {
    let mut before = ' ';
    let mut out = String::with_capacity(question.len());
    for c in question.chars() {
        let syntax = c == '"' || (c == '-' && before.is_whitespace());
        out.push(if syntax { ' ' } else { c });
        before = c;
    }
    out
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_question_is_cut_into_the_words_that_matter() {
        assert_eq!(
            cut("出差的住宿费上限是多少？"),
            ["出差", "住宿", "费", "上限"]
        );
        assert_eq!(
            cut("How do I reset the VPN password for IT?"),
            ["reset", "VPN", "password", "IT"]
        );
        assert_eq!(cut("报销 报销 VPN vpn"), ["报销", "VPN"]);
        for nothing in ["", "？！", "的", "这是什么", "what is this", "   ", "\u{0}"] {
            assert_eq!(cut(nothing), [""; 0], "{nothing}");
        }
    }

    #[test]
    fn a_word_is_seen_in_its_other_forms_too() {
        let text = "the hotels of it, approved with the manager 2026. 上限为八百元，上限";
        let see = |word: &str| -> Vec<&str> {
            let places = places(text, word, false).into_iter();
            places.map(|place| &text[place]).collect()
        };
        assert_eq!(see("Approval"), ["approved"]);
        assert_eq!(see("Hotel"), ["hotels"]);
        assert_eq!(see("上限"), ["上限", "上限"]);
        // Not in "with", nor in 2026, nor in "manager".
        assert_eq!(see("IT"), ["it"]);
        for not in ["202", "man", "its", "agers", "住宿"] {
            assert_eq!(see(not), [""; 0], "{not}");
        }
        let begun = |word| places(text, word, true).len();
        assert_eq!((begun("man"), begun("202"), begun("ager")), (1, 1, 0));
    }

    #[test]
    fn small_letters_stand_where_the_large_ones_did() {
        for text in ["VPN Größe ΑΣ", "İstanbul", "報銷 K8s"] {
            assert_eq!(small(text).chars().count(), text.chars().count());
        }
        assert_eq!(small("VPN 報銷"), "vpn 報銷");
    }

    #[test]
    fn a_question_has_no_syntax() {
        assert_eq!(
            plain(r#"怎么用"双因素" -v 参数 A-1024"#),
            "怎么用 双因素   v 参数 A-1024"
        );
    }
}
