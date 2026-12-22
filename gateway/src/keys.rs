// SPDX-License-Identifier: BSD-3-Clause

//! The keys the gateway gives to people, and other random words.
//!
//! A key is 48 random letters and digits after a mark that says what it is.
//! It is shown once, to its owner; what is kept is its SHA-256. A slow hash
//! with a salt, as for passwords, would add nothing: nobody can go through
//! 62^48 keys, and every call would wait for it.

use aws_lc_rs::digest;
use aws_lc_rs::rand;

/// How every key starts. Programs that insist on a key starting with `sk-`
/// take it, and a scan for leaked keys can look for it.
pub const MARK: &str = "sk-zerg-";
const RANDOM: usize = 48;

/// A new key, before it is shown.
pub struct NewKey {
    pub text: String,
    /// Enough of it to tell it from others: what lists and pages show.
    pub start: String,
    pub hash: Vec<u8>,
}

impl NewKey {
    pub fn make() -> NewKey {
        let text = format!("{MARK}{}", random_word(RANDOM));
        NewKey {
            start: start(&text).to_string(),
            hash: hash(&text),
            text,
        }
    }
}

/// The part of a key that is shown to tell it from others.
pub fn start(key: &str) -> &str {
    key.get(..MARK.len() + 4).unwrap_or(key)
}

pub fn hash(text: &str) -> Vec<u8> {
    digest::digest(&digest::SHA256, text.as_bytes())
        .as_ref()
        .to_vec()
}

/// `length` random letters and digits from the system's random source.
pub fn random_word(length: usize) -> String {
    const LETTERS: &[u8; 62] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789";
    let mut word = String::with_capacity(length);
    let mut bytes = [0u8; 64];
    while word.len() < length {
        rand::fill(&mut bytes).expect("the system has a random source");
        // 248 is the last multiple of 62 a byte holds: taking the ones over
        // it too would make some letters likelier than others.
        for b in bytes.iter().filter(|b| **b < 248) {
            if word.len() < length {
                word.push(LETTERS[usize::from(b % 62)] as char);
            }
        }
    }
    word
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_key_is_long_and_never_the_same() {
        let (a, b) = (NewKey::make(), NewKey::make());
        assert_ne!(a.text, b.text);
        assert_eq!(a.text.len(), MARK.len() + RANDOM);
        assert!(a.text.starts_with(&a.start) && a.start.len() == MARK.len() + 4);
        assert_eq!(a.hash, hash(&a.text));
        assert_eq!(a.hash.len(), 32);
        assert_eq!(start("short"), "short");
    }

    #[test]
    fn every_letter_is_as_likely() {
        let word = random_word(62 * 1000);
        for c in ('a'..='z').chain('A'..='Z').chain('0'..='9') {
            let n = word.matches(c).count();
            assert!((800..1200).contains(&n), "{c}: {n}");
        }
    }
}
