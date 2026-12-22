// SPDX-License-Identifier: BSD-3-Clause

//! Secrets the gateway holds for others: the suppliers' keys, the
//! database's password, its own secret at the login.

use std::borrow::Cow;
use std::fmt;
use std::fs;
use std::path::Path;
use std::sync::Arc;

use memchr::memmem;

/// What stands where a secret was.
const REMOVED: &[u8] = b"[removed]";

/// A secret in memory. It cannot be printed by accident: it has no
/// `Display`, and its `Debug` does not show it.
#[derive(Clone, PartialEq, Eq)]
pub struct Secret(Arc<str>);

impl Secret {
    /// A secret as it was read, without the line end an editor leaves.
    pub fn new(text: &str) -> Result<Secret, String> {
        let text = text.trim();
        if text.is_empty() {
            return Err("it is empty".into());
        }
        Ok(Secret(text.into()))
    }

    /// The secret a file holds. The error does not name the file: whoever
    /// asked says which setting named it, in case a secret was pasted where
    /// a file's name belongs.
    pub fn read(path: &Path) -> Result<Secret, String> {
        let text = fs::read(path).map_err(|e| format!("the file it names cannot be read: {e}"))?;
        let text = String::from_utf8(text).map_err(|_| "the file it names is not text")?;
        Secret::new(&text).map_err(|e| format!("the file it names holds no secret: {e}"))
    }

    pub fn expose(&self) -> &str {
        &self.0
    }

    /// `bytes` with the secret taken out, wherever it stands.
    pub fn scrub<'a>(&self, bytes: &'a [u8]) -> Cow<'a, [u8]> {
        let secret = self.0.as_bytes();
        let mut found = memmem::find_iter(bytes, secret).peekable();
        if found.peek().is_none() {
            return Cow::Borrowed(bytes);
        }
        let mut out = Vec::with_capacity(bytes.len());
        let mut from = 0;
        for at in found {
            out.extend_from_slice(&bytes[from..at]);
            out.extend_from_slice(REMOVED);
            from = at + secret.len();
        }
        out.extend_from_slice(&bytes[from..]);
        Cow::Owned(out)
    }
}

impl fmt::Debug for Secret {
    fn fmt(&self, f: &mut fmt::Formatter) -> fmt::Result {
        f.write_str("Secret")
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_secret_is_not_printed() {
        let secret = Secret::new("sk-0123456789\n").unwrap();
        assert_eq!(secret.expose(), "sk-0123456789");
        assert_eq!(format!("{secret:?}"), "Secret");
        assert!(Secret::new(" \n").is_err());
    }

    #[test]
    fn a_secret_is_taken_out_wherever_it_stands() {
        let secret = Secret::new("sk-0123456789").unwrap();
        assert!(matches!(secret.scrub(b"nothing here"), Cow::Borrowed(_)));
        assert_eq!(
            secret
                .scrub(b"sk-0123456789 and \"sk-0123456789\", sk-012345678")
                .as_ref(),
            b"[removed] and \"[removed]\", sk-012345678"
        );
    }

    #[test]
    fn an_unreadable_file_is_not_named() {
        let e = Secret::read(Path::new("/nonexistent/sk-0123456789")).unwrap_err();
        assert!(!e.contains("sk-"), "{e}");
    }
}
