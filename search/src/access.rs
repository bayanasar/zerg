// SPDX-License-Identifier: BSD-3-Clause
//! Who may read a document, and what a person is let in by.
//!
//! Every source has its own ways of letting people in: a wiki's roles, a
//! bucket's rules by group. A source states each document's readers as three
//! lists of [`Name`]s ([`Access`]), and tells which names a signed-in person
//! goes by. The rule that joins the two is here, once, in two forms: the
//! check [`Access::lets_in`], and [`filter`], the same rule in the engine's
//! filter language. The filter is what keeps a document out of the results,
//! their order and their number; the check then looks at every result again
//! before it is shown.
//!
//! Whatever is not known lets nobody in: a person without names finds
//! nothing, and a document whose readers could not be read has none.

use std::collections::BTreeSet;
use std::fmt;

use serde::{Deserialize, Serialize};

use crate::id::Name;

/// Everything a person is let in by, in all sources.
pub type Names = BTreeSet<Name>;

/// Who may read a document. The default lets nobody in.
#[derive(Debug, Clone, Default, PartialEq, Eq, Hash, Serialize, Deserialize)]
pub struct Access {
    /// Lets in, whatever `deny` says.
    #[serde(default)]
    pub grant: BTreeSet<Name>,
    /// Keeps out, whatever `allow` says.
    #[serde(default)]
    pub deny: BTreeSet<Name>,
    #[serde(default)]
    pub allow: BTreeSet<Name>,
}

impl Access {
    pub fn lets_in(&self, who: &Names) -> bool {
        let any = |list: &BTreeSet<Name>| list.iter().any(|name| who.contains(name));
        any(&self.grant) || (any(&self.allow) && !any(&self.deny))
    }
}

/// [`Access::lets_in`] in the engine's filter language, for documents of the
/// given sources only. `None` when nothing can be found, and the engine need
/// not be asked.
pub fn filter<'a>(who: &Names, sources: impl IntoIterator<Item = &'a str>) -> Option<String> {
    let sources = list(sources);
    if who.is_empty() || sources == "[]" {
        return None;
    }
    let who = list(who);
    Some(format!(
        "source IN {sources} AND (grant IN {who} OR (allow IN {who} AND deny NOT IN {who}))"
    ))
}

/// `[a,b]`. The values are hashes, or names of sources, which the
/// configuration holds to small letters, digits and dashes.
pub fn list<T: fmt::Display>(values: impl IntoIterator<Item = T>) -> String {
    let mut out = String::from("[");
    for value in values {
        if out.len() > 1 {
            out.push(',');
        }
        out.push('"');
        out.push_str(&value.to_string());
        out.push('"');
    }
    out.push(']');
    out
}

#[cfg(test)]
mod tests {
    use super::*;

    fn names(ids: &[&str]) -> Names {
        ids.iter().map(|id| Name::new("wiki", "role", id)).collect()
    }

    fn access(grant: &[&str], deny: &[&str], allow: &[&str]) -> Access {
        Access {
            grant: names(grant),
            deny: names(deny),
            allow: names(allow),
        }
    }

    #[test]
    fn a_grant_beats_a_denial_and_a_denial_beats_an_allowance() {
        for (access, who, expected) in [
            (access(&[], &[], &["staff"]), &["staff"][..], true),
            (access(&[], &[], &["staff"]), &["guest"], false),
            (
                access(&[], &["temp"], &["staff"]),
                &["staff", "temp"],
                false,
            ),
            (
                access(&["lead"], &["temp"], &["staff"]),
                &["lead", "temp"],
                true,
            ),
            (access(&["lead"], &[], &[]), &["staff"], false),
            // Nothing known, nobody let in.
            (Access::default(), &["staff"], false),
            (access(&["lead"], &[], &["staff"]), &[], false),
        ] {
            assert_eq!(access.lets_in(&names(who)), expected, "{access:?} {who:?}");
        }
    }

    #[test]
    fn nobody_and_nowhere_need_no_question_to_the_engine() {
        assert_eq!(filter(&Names::new(), ["wiki"]), None);
        assert_eq!(filter(&names(&["staff"]), []), None);
        let one = Name::new("wiki", "role", "staff");
        assert_eq!(
            filter(&names(&["staff"]), ["files", "wiki"]).unwrap(),
            format!(
                r#"source IN ["files","wiki"] AND (grant IN ["{one}"] OR (allow IN ["{one}"] AND deny NOT IN ["{one}"]))"#
            )
        );
    }
}
