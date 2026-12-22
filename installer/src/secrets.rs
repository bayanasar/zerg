// SPDX-License-Identifier: BSD-3-Clause

//! The install's secrets: one file each in `secrets/`, readable by its owner
//! only. Most are made here, from the operating system's random source, the
//! first time they are needed and never again, since the services' data
//! depends on them. The ids and secrets of the login's clients come from the
//! login, which makes them; until it has, they are not there.

use std::collections::BTreeMap;
use std::fs;
use std::path::{Path, PathBuf};

use crate::files::{self, make_private_dir, Mode};
use crate::manifest::{Secret, SecretFormat};

/// What stands in a message where a secret was.
const HIDDEN: &str = "[hidden]";

pub struct Secrets {
    dir: PathBuf,
    values: BTreeMap<String, String>,
}

/// The names of the two secrets of the login's client `key`.
pub fn client_id(key: &str) -> String {
    format!("login-client-{key}-id")
}

pub fn client_secret(key: &str) -> String {
    format!("login-client-{key}-secret")
}

impl Secrets {
    /// Reads the secrets in `dir`, and makes those of `needed` that are
    /// missing. Returns how many were made, too.
    pub fn open(dir: &Path, needed: &[&Secret]) -> Result<(Secrets, usize), String> {
        make_private_dir(dir)?;
        let mut secrets = Secrets {
            dir: dir.to_path_buf(),
            values: BTreeMap::new(),
        };
        for path in files::walk(dir) {
            let Some(name) = path.file_name().and_then(|n| n.to_str()) else {
                continue;
            };
            // Not one of ours: a part left by a run that was stopped.
            if name.starts_with('.') {
                continue;
            }
            let at = |e: std::io::Error| format!("{}: {e}", path.display());
            let text = fs::read_to_string(&path).map_err(at)?;
            // An editor ends a file with a new line; no secret has one.
            let value = text.strip_suffix('\n').unwrap_or(&text);
            if value.is_empty() || value.contains(['\n', '\r']) {
                return Err(format!(
                    "{}: a secret is one line, and this is not; put back what it was, for the services know no other",
                    path.display()
                ));
            }
            secrets.values.insert(name.to_string(), value.to_string());
        }
        // Used from now on, and perhaps made by a run that was stopped
        // before it had them all on the disk.
        files::keep_names(dir)?;
        dir.parent().map_or(Ok(()), files::keep_names)?;
        let mut made = 0;
        for s in needed {
            if !secrets.values.contains_key(&s.name) {
                secrets.keep(&s.name, &generate(s)?)?;
                made += 1;
            }
        }
        Ok((secrets, made))
    }

    pub fn get(&self, name: &str) -> Option<&str> {
        self.values.get(name).map(String::as_str)
    }

    /// Keeps a secret: on the disk first, so that one that was used is
    /// never one that was lost.
    pub fn keep(&mut self, name: &str, value: &str) -> Result<(), String> {
        files::write(&self.dir.join(name), value, Mode::Private)?;
        self.values.insert(name.to_string(), value.to_string());
        Ok(())
    }

    /// `text` with every secret in it hidden: what other programs print
    /// goes through here before a person or a file sees it.
    pub fn hide(&self, text: &str) -> String {
        // The longest first: one that holds another goes whole.
        let mut values: Vec<&str> = self
            .values
            .iter()
            // An id says which client it is, and opens nothing.
            .filter(|(name, _)| !(name.starts_with("login-client-") && name.ends_with("-id")))
            .map(|(_, v)| v.as_str())
            .filter(|v| v.len() >= 8)
            .collect();
        values.sort_by_key(|v| std::cmp::Reverse(v.len()));
        values
            .into_iter()
            .fold(text.to_string(), |t, v| t.replace(v, HIDDEN))
    }
}

/// A name no other install has. It is not a secret.
pub fn new_id() -> Result<String, String> {
    let mut bytes = [0u8; 16];
    getrandom::fill(&mut bytes).map_err(|e| format!("random source: {e}"))?;
    Ok(bytes.iter().map(|b| format!("{b:02x}")).collect())
}

/// A new secret, from the operating system's random source.
fn generate(s: &Secret) -> Result<String, String> {
    match s.format {
        SecretFormat::Alnum => {
            const ALNUM: &[u8] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789";
            let n = s.length.unwrap_or(32);
            let mut out = String::with_capacity(n);
            // 248 is the largest multiple of 62 a byte holds: bytes above
            // it are dropped, so every character is as likely as another.
            let mut buf = [0u8; 64];
            while out.len() < n {
                getrandom::fill(&mut buf).map_err(|e| format!("random source: {e}"))?;
                for b in buf {
                    if b < 248 && out.len() < n {
                        out.push(ALNUM[usize::from(b % 62)] as char);
                    }
                }
            }
            Ok(out)
        }
        SecretFormat::LaravelKey => {
            let mut key = [0u8; 32];
            getrandom::fill(&mut key).map_err(|e| format!("random source: {e}"))?;
            Ok(format!("base64:{}", base64(&key)))
        }
    }
}

fn base64(bytes: &[u8]) -> String {
    const T: &[u8] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";
    let mut out = String::new();
    for chunk in bytes.chunks(3) {
        let b = [
            chunk[0],
            *chunk.get(1).unwrap_or(&0),
            *chunk.get(2).unwrap_or(&0),
        ];
        let n = (u32::from(b[0]) << 16) | (u32::from(b[1]) << 8) | u32::from(b[2]);
        for i in 0..4 {
            if i <= chunk.len() {
                out.push(T[((n >> (18 - 6 * i)) & 63) as usize] as char);
            } else {
                out.push('=');
            }
        }
    }
    out
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::files::Scratch;

    fn alnum(name: &str) -> Secret {
        Secret {
            name: name.into(),
            format: SecretFormat::Alnum,
            length: Some(40),
        }
    }

    #[test]
    fn secrets_have_their_format() {
        let v = generate(&alnum("x")).unwrap();
        assert_eq!(v.len(), 40);
        assert!(v.chars().all(|c| c.is_ascii_alphanumeric()));
        assert_ne!(v, generate(&alnum("x")).unwrap());
        let k = generate(&Secret {
            name: "k".into(),
            format: SecretFormat::LaravelKey,
            length: None,
        })
        .unwrap();
        assert!(k.starts_with("base64:"));
        assert_eq!(k.len(), "base64:".len() + 44);
        assert_eq!(base64(b"Man"), "TWFu");
        assert_eq!(base64(b"Ma"), "TWE=");
        assert_eq!(base64(b"M"), "TQ==");
    }

    #[test]
    fn a_secret_is_made_once_and_kept() {
        let dir = Scratch::new("secrets-once");
        let dir = dir.join("secrets");
        let (first, made) = Secrets::open(&dir, &[&alnum("a")]).unwrap();
        assert_eq!(made, 1);
        let (mut again, made) = Secrets::open(&dir, &[&alnum("a"), &alnum("b")]).unwrap();
        assert_eq!(made, 1);
        assert_eq!(first.get("a"), again.get("a"));
        assert_eq!(first.get("b"), None);
        // One the login made is kept the same way.
        again
            .keep(&client_secret("wiki"), "from-the-login")
            .unwrap();
        let (last, made) = Secrets::open(&dir, &[]).unwrap();
        assert_eq!(made, 0);
        assert_eq!(last.get(&client_secret("wiki")), Some("from-the-login"));
    }

    /// Lost with the power, a secret that a service already has would lock
    /// the install out of it.
    #[cfg(unix)]
    #[test]
    fn a_secret_is_on_the_disk_before_it_is_used() {
        let scratch = Scratch::new("secrets-kept");
        let dir = scratch.join("secrets");
        let kept = |dir: &Path, name: &str| {
            let is = |(d, names): &(PathBuf, Vec<String>)| d == dir && names.contains(&name.into());
            files::KEPT.take().iter().any(is)
        };
        let (mut s, _) = Secrets::open(&dir, &[&alnum("a")]).unwrap();
        assert!(kept(&dir, "a"));
        s.keep("b", "from-the-login").unwrap();
        assert!(kept(&dir, "b"));
        // A run may be stopped between a name and its keeping. The next
        // one finds the secret there, and uses it.
        Secrets::open(&dir, &[]).unwrap();
        assert!(kept(&dir, "b"));
        Secrets::open(&dir, &[]).unwrap();
        assert!(kept(&scratch, "secrets"));
    }

    #[test]
    fn a_file_that_is_not_a_secret_is_not_taken_for_one() {
        let dir = Scratch::new("secrets-odd");
        fs::write(dir.join("a"), "two\nlines").unwrap();
        let err = Secrets::open(&dir, &[]).err().unwrap();
        assert!(err.contains("one line"), "{err}");
        assert!(!err.contains("two"), "{err}");
        fs::write(dir.join("a"), "from an editor\n").unwrap();
        fs::write(dir.join(".b.part"), "").unwrap();
        let (s, _) = Secrets::open(&dir, &[]).unwrap();
        assert_eq!(s.get("a"), Some("from an editor"));
    }

    #[test]
    fn messages_lose_every_secret() {
        let dir = Scratch::new("secrets-hide");
        let (mut s, _) = Secrets::open(&dir, &[]).unwrap();
        s.keep("long", "abcdefgh-ijklmnop").unwrap();
        s.keep("inside-it", "abcdefgh").unwrap();
        s.keep(&client_id("wiki"), "app_0123456789").unwrap();
        s.keep(&client_secret("wiki"), "9876543210").unwrap();
        assert_eq!(
            s.hide("x abcdefgh-ijklmnop y abcdefgh z 9876543210 app_0123456789"),
            "x [hidden] y [hidden] z [hidden] app_0123456789"
        );
    }
}
