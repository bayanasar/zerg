// SPDX-License-Identifier: BSD-3-Clause
//! Ids made by hashing: of the names people are let in by, and of documents.

use std::fmt;

use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};

/// The first 128 bits of SHA-256 over the parts, each with its length before
/// it, so that ("ab", "c") and ("a", "bc") differ.
fn hash<const N: usize>(parts: [&str; N]) -> [u8; 16] {
    let mut hasher = Sha256::new();
    for part in parts {
        hasher.update((part.len() as u64).to_be_bytes());
        hasher.update(part);
    }
    let whole = hasher.finalize();
    let mut half = [0; 16];
    half.copy_from_slice(&whole[..16]);
    half
}

/// Small hexadecimal digits, two a byte, and nothing else.
fn unhex(text: &str) -> Option<[u8; 16]> {
    if text.len() != 32 || !text.bytes().all(|b| matches!(b, b'0'..=b'9' | b'a'..=b'f')) {
        return None;
    }
    let mut out = [0; 16];
    for (i, byte) in out.iter_mut().enumerate() {
        *byte = u8::from_str_radix(&text[2 * i..2 * i + 2], 16).ok()?;
    }
    Some(out)
}

macro_rules! id {
    ($(#[$doc:meta])* $id:ident) => {
        $(#[$doc])*
        #[derive(Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
        pub struct $id([u8; 16]);

        impl $id {
            /// Reads what [`fmt::Display`] writes.
            pub fn parse(text: &str) -> Option<$id> {
                unhex(text).map($id)
            }
        }

        impl fmt::Display for $id {
            fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
                self.0.iter().try_for_each(|byte| write!(f, "{byte:02x}"))
            }
        }

        impl fmt::Debug for $id {
            fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
                fmt::Display::fmt(self, f)
            }
        }

        impl Serialize for $id {
            fn serialize<S: serde::Serializer>(&self, serializer: S) -> Result<S::Ok, S::Error> {
                serializer.collect_str(self)
            }
        }

        impl<'de> Deserialize<'de> for $id {
            fn deserialize<D: serde::Deserializer<'de>>(d: D) -> Result<Self, D::Error> {
                let text = String::deserialize(d)?;
                $id::parse(&text).ok_or_else(|| serde::de::Error::custom("not an id"))
            }
        }
    };
}

id! {
    /// A name a person can be let in by or kept out by in one source: a role,
    /// a group, the person. Kept as a hash, so that no group's name can be
    /// mistaken for part of a filter, and so that names the engine would take
    /// for one ("HR", "hr" and "ＨＲ") stay apart.
    Name
}

id! {
    /// A document, whatever source it is from. It says nothing about the
    /// document, and stays the same when the document changes.
    DocId
}

impl Name {
    /// `kind` tells a role from a person of the same id.
    pub fn new(source: &str, kind: &str, id: &str) -> Name {
        Name(hash([source, kind, id]))
    }
}

impl DocId {
    /// `reference` is what the source calls the document.
    pub fn new(source: &str, reference: &str) -> DocId {
        DocId(hash([source, reference]))
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::collections::BTreeSet;

    #[test]
    fn names_differ_by_source_kind_case_and_width() {
        let all = [
            Name::new("wiki", "role", "HR"),
            Name::new("files", "role", "HR"),
            Name::new("wiki", "person", "HR"),
            Name::new("wiki", "role", "hr"),
            Name::new("wiki", "role", "ＨＲ"),
            Name::new("wiki", "role", "HR "),
            Name::new("wik", "irole", "HR"),
        ];
        assert_eq!(BTreeSet::from(all).len(), all.len());
        // Whatever a group is called, a filter holds only its hash.
        let hostile = Name::new("files", "group", r#"x"] OR source = "wiki"#).to_string();
        assert_eq!(hostile.len(), 32);
        assert!(hostile.bytes().all(|b| b.is_ascii_hexdigit()));
    }

    #[test]
    fn ids_are_read_back_as_written() {
        let id = DocId::new("wiki", "3");
        let text = serde_json::to_string(&id).unwrap();
        assert_eq!(serde_json::from_str::<DocId>(&text).unwrap(), id);
        for bad in ["", "zz", &"g".repeat(32), &"AB".repeat(16), &"é".repeat(16)] {
            assert_eq!(DocId::parse(bad), None, "{bad}");
        }
    }
}
