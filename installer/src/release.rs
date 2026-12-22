// SPDX-License-Identifier: BSD-3-Clause

//! What this program installs. A release that was loaded from its bundle
//! lies in a directory of its own, with this program in `bin/` and the
//! stack manifest beside that; there the manifest names every image, the
//! login's too. Any other build goes by the manifest it was built with.

use std::fs;
use std::path::Path;

use crate::manifest::Manifest;

/// The stack manifest's name in a release's directory.
const STACK: &str = "stack.yaml";

/// The manifest that this program goes by.
pub fn manifest() -> Result<Manifest, String> {
    // Where it is itself, and not a link to it.
    let program = std::env::current_exe()
        .and_then(fs::canonicalize)
        .map_err(|e| format!("where this program is could not be read: {e}"))?;
    manifest_of(&program)
}

fn manifest_of(program: &Path) -> Result<Manifest, String> {
    let dir = program
        .parent()
        .filter(|bin| bin.ends_with("bin"))
        .and_then(Path::parent)
        .filter(|dir| dir.join(STACK).exists());
    match dir {
        Some(dir) => loaded(dir),
        None => Ok(Manifest::base()),
    }
}

/// The manifest of the release in `dir`.
fn loaded(dir: &Path) -> Result<Manifest, String> {
    let path = dir.join(STACK);
    let at = |e: String| format!("{}: {e}", path.display());
    let text = fs::read_to_string(&path).map_err(|e| at(e.to_string()))?;
    Manifest::from_yaml(&text).map_err(at)
}

#[cfg(test)]
pub(crate) mod tests {
    use super::*;
    use crate::answers::Answers;
    use crate::files::Scratch;

    /// The login's image in the release made here.
    pub(crate) const LAIR: &str = "registry.example/lair:1.0";

    /// A release's directory, whose manifest names the login's image too.
    fn release(name: &str) -> Scratch {
        let dir = Scratch::new(name);
        let source = include_str!("../../stack/base.yaml");
        let login = "      - name: lair\n";
        assert_eq!(source.matches(login).count(), 1);
        let (image, tag) = LAIR.split_once(':').unwrap();
        let named = format!("{login}        image: {image}\n        tag: \"{tag}\"\n");
        fs::write(dir.join(STACK), source.replace(login, &named)).unwrap();
        dir
    }

    pub(crate) fn of_a_release(name: &str) -> Manifest {
        manifest_of(&release(name).join("bin/zerg")).unwrap()
    }

    #[test]
    fn a_program_in_a_release_goes_by_its_manifest() {
        let dir = release("release-loaded");
        let missing = |m: &Manifest| -> Vec<String> {
            let a = Answers::default();
            m.images_missing(&a).map(String::from).collect()
        };
        assert_eq!(
            missing(&manifest_of(&dir.join("bin/zerg")).unwrap()),
            [""; 0]
        );
        assert_eq!(missing(&Manifest::base()), ["lair"]);
        // Any other place has nothing to say.
        for program in ["zerg", "debug/zerg", "elsewhere/bin/zerg"] {
            let other = manifest_of(&dir.join(program)).unwrap();
            assert_eq!(other, Manifest::base(), "{program}");
        }
        assert_eq!(manifest().unwrap(), Manifest::base());
    }

    #[test]
    fn a_releases_manifest_that_cannot_be_read_is_not_replaced() {
        let dir = release("release-broken");
        fs::write(dir.join(STACK), "version: 7\n").unwrap();
        let err = manifest_of(&dir.join("bin/zerg")).unwrap_err();
        assert!(err.contains("stack.yaml: "), "{err}");
    }
}
