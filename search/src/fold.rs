// SPDX-License-Identifier: BSD-3-Clause
//! One form for both ways of writing Chinese.
//!
//! The engine cuts text into words with a dictionary that is mostly
//! Simplified, and only then folds variant characters, by a table that lacks
//! some common ones (權 and 权 stay apart). So Traditional words fall into
//! single characters, and a question in one script misses text in the other.
//! [`fold`] therefore runs before the engine, on every text and on every
//! question: Traditional becomes Simplified, full-width letters become plain
//! ones, and the look-alike radicals that PDF readers hand out become the
//! characters they stand for.
//!
//! It never changes the number of characters, so the place of a match in the
//! folded text is its place in the original, which is what people are shown.

use std::collections::HashMap;
use std::sync::LazyLock;

/// Open Chinese Convert's tables, Traditional to Simplified, version 1.4.2,
/// unchanged, Apache-2.0: see `data/opencc/LICENSE`.
const CHARACTERS: &str = include_str!("../data/opencc/TSCharacters.txt");
const PHRASES: &str = include_str!("../data/opencc/TSPhrases.txt");

/// Variants those tables leave alone, each before what it becomes.
const VARIANTS: &str = "敍叙 枱台 粧妆 糭粽 衞卫 砲炮 簷檐 痺痹 峯峰 羣群 牀床 祕秘 裏里 綫线";

/// Radicals before the characters they stand for, from Unicode's
/// EquivalentUnifiedIdeograph.txt. The Kangxi radicals and the compatibility
/// forms need no table here: Unicode's own decomposition covers them.
const RADICALS: &str = "\
    ⺁厂 ⺂乛 ⺃乚 ⺄乙 ⺅亻 ⺆冂 ⺇𠘨 ⺈刀 ⺉刂 ⺊卜 ⺋㔾 ⺌小 ⺍小 ⺎兀 ⺏尣 ⺐尢 ⺑𡯂 ⺒巳 ⺓幺 \
    ⺔彑 ⺕𫜹 ⺖忄 ⺗心 ⺘扌 ⺙攵 ⺛旡 ⺜日 ⺝月 ⺞歺 ⺟母 ⺠民 ⺡氵 ⺢氺 ⺣灬 ⺤爫 ⺥爫 ⺦丬 ⺧牛 \
    ⺨犭 ⺩王 ⺪𤴔 ⺫目 ⺬示 ⺭礻 ⺮𥫗 ⺯糹 ⺰纟 ⺱罓 ⺲罒 ⺳㓁 ⺴冗 ⺵𦉫 ⺶羊 ⺷𦍌 ⺸𦍋 ⺹耂 ⺺肀 \
    ⺻聿 ⺼肉 ⺽𦥑 ⺾艹 ⺿艹 ⻀艹 ⻁虎 ⻂衤 ⻃覀 ⻄西 ⻅见 ⻆角 ⻇𧢲 ⻈讠 ⻉贝 ⻊𧾷 ⻋车 ⻌辶 ⻍辶 \
    ⻎辶 ⻏邑 ⻐钅 ⻑長 ⻒镸 ⻓长 ⻔门 ⻕𨸏 ⻖阝 ⻗雨 ⻘青 ⻙韦 ⻚页 ⻛风 ⻜飞 ⻝食 ⻞𩙿 ⻟飠 ⻠饣 \
    ⻡𩠐 ⻢马 ⻣骨 ⻤鬼 ⻥鱼 ⻦鸟 ⻧卤 ⻨麦 ⻩黄 ⻪黾 ⻫斉 ⻬齐 ⻭歯 ⻮齿 ⻯竜 ⻰龙 ⻱龜 ⻲亀 ⻳龟";

struct Tables {
    characters: HashMap<char, char>,
    /// By first character; the longest phrase first.
    phrases: HashMap<char, Vec<Phrase>>,
}

/// What it is and what it becomes: as many characters.
type Phrase = (Vec<char>, Vec<char>);

static TABLES: LazyLock<Tables> = LazyLock::new(|| {
    // "key<TAB>value value ...": the first value is the usual one.
    let entries = |table: &'static str| {
        let lines = table.lines().filter(|line| !line.starts_with('#'));
        lines.filter_map(|line| {
            let (from, to) = line.split_once('\t')?;
            Some((from, to.split(' ').next()?))
        })
    };
    let pairs = |list: &'static str| {
        list.split_whitespace().filter_map(|pair| {
            let mut c = pair.chars();
            Some((c.next()?, c.next()?))
        })
    };
    let mut characters: HashMap<char, char> = entries(CHARACTERS)
        .filter_map(|(from, to)| Some((from.chars().next()?, to.chars().next()?)))
        .collect();
    characters.extend(pairs(VARIANTS));
    for (radical, stands_for) in pairs(RADICALS) {
        let simplified = characters.get(&stands_for).copied();
        characters.insert(radical, simplified.unwrap_or(stands_for));
    }
    let mut phrases: HashMap<char, Vec<Phrase>> = HashMap::new();
    for (from, to) in entries(PHRASES) {
        let (from, to): (Vec<char>, Vec<char>) = (from.chars().collect(), to.chars().collect());
        if from.len() == to.len() {
            phrases.entry(from[0]).or_default().push((from, to));
        }
    }
    for list in phrases.values_mut() {
        list.sort_by_key(|(from, _)| std::cmp::Reverse(from.len()));
    }
    Tables {
        characters,
        phrases,
    }
});

/// The text in the form it is indexed and asked in. It has exactly as many
/// characters as the original.
pub fn fold(text: &str) -> String {
    let plain: Vec<char> = text.chars().map(plain).collect();
    let mut out = String::with_capacity(text.len());
    let mut at = 0;
    while at < plain.len() {
        let c = plain[at];
        if c < RADICAL_FIRST {
            out.push(c);
            at += 1;
            continue;
        }
        let phrase = TABLES
            .phrases
            .get(&c)
            .and_then(|list| list.iter().find(|(from, _)| plain[at..].starts_with(from)));
        if let Some((from, to)) = phrase {
            out.extend(to);
            at += from.len();
        } else {
            out.push(TABLES.characters.get(&c).copied().unwrap_or(c));
            at += 1;
        }
    }
    out
}

/// The first character that can need folding.
const RADICAL_FIRST: char = '\u{2E80}';

/// Full-width, compatibility and radical forms as the plain character.
fn plain(c: char) -> char {
    match c {
        '\u{2F00}'..='\u{2FD5}'
        | '\u{3000}'
        | '\u{F900}'..='\u{FAFF}'
        | '\u{FF00}'..='\u{FFEF}'
        | '\u{2F800}'..='\u{2FA1F}' => {
            let (mut only, mut count) = (c, 0);
            unicode_normalization::char::decompose_compatible(c, |d| {
                only = d;
                count += 1;
            });
            if count == 1 {
                only
            } else {
                c
            }
        }
        _ => c,
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn traditional_becomes_simplified() {
        for (from, to) in [
            (
                "員工出差的住宿費須經部門主管審批後方可報銷",
                "员工出差的住宿费须经部门主管审批后方可报销",
            ),
            // Words, not characters: 計畫 is 计划, though 畫 alone is 画.
            ("計畫書的插畫", "计划书的插画"),
            ("瞭解與回覆", "了解与回复"),
            // Characters that have two Simplified forms keep the right one.
            ("乾隆年間的乾貨", "乾隆年间的干货"),
            (
                "權限、節點、備份、網絡、報銷",
                "权限、节点、备份、网络、报销",
            ),
            ("羣組裏的祕密", "群组里的秘密"),
        ] {
            assert_eq!(fold(from), to);
        }
    }

    #[test]
    fn simplified_and_english_stay() {
        for text in [
            "差旅报销办法 v1.35",
            "Kubernetes cluster, naïve café",
            "",
            "😀 emoji",
        ] {
            assert_eq!(fold(text), text);
        }
    }

    #[test]
    fn look_alikes_become_the_character() {
        assert_eq!(fold("Ｋ８ｓ　集羣（測試）"), "K8s 集群(测试)");
        // As copied out of a PDF: Kangxi and other radicals.
        assert_eq!(fold("⼯作⽇ ⻚⾯ ⻓度 ⻔禁"), "工作日 页面 长度 门禁");
        assert_eq!(fold("\u{F90A}"), "金");
    }

    #[test]
    fn the_number_of_characters_never_changes() {
        // Every character that any table names, and a long mixed run of them.
        let mut all: Vec<char> = TABLES.characters.keys().copied().collect();
        all.extend(
            TABLES
                .phrases
                .values()
                .flatten()
                .flat_map(|(f, _)| f.clone()),
        );
        all.extend(('\u{2E80}'..'\u{A000}').chain('\u{F900}'..'\u{10000}'));
        all.extend('\u{2F800}'..'\u{2FA20}');
        for c in &all {
            assert_eq!(fold(&c.to_string()).chars().count(), 1, "{c}");
        }
        let mut seed = 7_u64;
        let run: String = (0..200_000)
            .map(|_| {
                seed = seed
                    .wrapping_mul(6364136223846793005)
                    .wrapping_add(1442695040888963407);
                all[(seed >> 33) as usize % all.len()]
            })
            .collect();
        assert_eq!(fold(&run).chars().count(), 200_000);
    }

    #[test]
    fn folding_twice_changes_nothing_more() {
        let once = fold("計畫瞭解回覆乾隆羣組⻚⾯Ｋ８ｓ");
        assert_eq!(fold(&once), once);
    }
}
