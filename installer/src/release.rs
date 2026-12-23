// SPDX-License-Identifier: BSD-3-Clause

//! What this program installs. A release lies in a directory of its own,
//! with this program in `bin/` and the stack manifests beside that, one for
//! each edition, which name every image, the login's and pub's too. Which
//! image each name stands for says its digest there, or, when the release
//! was loaded from a bundle, the list of what that held: its signature was
//! checked before any of it was put there. Any other build goes by the
//! manifests it was built with.

use std::fs;
use std::path::Path;

use serde::Deserialize;

use crate::answers::Tier;
use crate::manifest::{Bundled, Manifest};

/// The names of the stack manifests and of the list, in a release's
/// directory.
const STACK: &str = "stack.yaml";
const HOME: &str = "stack-home.yaml";
const LIST: &str = "bundle.json";
const FORMAT: &str = "zerg-bundle/1";

/// The list, as far as it is read here.
#[derive(Deserialize)]
struct List {
    format: String,
    parts: Vec<Part>,
}

#[derive(Deserialize)]
struct Part {
    /// An image's repository, and its tag.
    name: String,
    version: String,
    digest: String,
    /// Only an image has it.
    image: Option<Image>,
}

#[derive(Deserialize)]
struct Image {
    config: String,
}

impl Part {
    fn bundled(&self) -> Option<Bundled> {
        let named = format!("{}:{}", self.name, self.version);
        let start = self.digest.strip_prefix("sha256:")?.get(..12)?;
        Some(Bundled {
            name: format!("{named}-{start}"),
            named,
            ids: vec![self.digest.clone(), self.image.as_ref()?.config.clone()],
        })
    }
}

fn stack(tier: Tier) -> &'static str {
    match tier {
        Tier::Base => STACK,
        Tier::Home => HOME,
    }
}

/// The manifest of that edition, which this program goes by.
pub fn manifest(tier: Tier) -> Result<Manifest, String> {
    // Where it is itself, and not a link to it.
    let program = std::env::current_exe()
        .and_then(fs::canonicalize)
        .map_err(|e| format!("where this program is could not be read: {e}"))?;
    manifest_of(&program, tier)
}

/// The manifest of whichever edition there is: what they have in common, as
/// what reads the backups, is the same.
pub fn any() -> Result<Manifest, String> {
    manifest(Tier::Base).or_else(|e| manifest(Tier::Home).map_err(|_| e))
}

fn manifest_of(program: &Path, tier: Tier) -> Result<Manifest, String> {
    let dir = program
        .parent()
        .filter(|bin| bin.ends_with("bin"))
        .and_then(Path::parent)
        .filter(|dir| [STACK, HOME, LIST].iter().any(|f| dir.join(f).exists()));
    match (dir, tier) {
        (Some(dir), _) => loaded(dir, tier),
        (None, Tier::Base) => Ok(Manifest::base()),
        (None, Tier::Home) => Ok(Manifest::home()),
    }
}

/// The manifest of the release in `dir`, with every image held to be the one
/// the release was made with.
fn loaded(dir: &Path, tier: Tier) -> Result<Manifest, String> {
    let stack = stack(tier);
    let at = |name: &str, e: String| format!("{}: {e}", dir.join(name).display());
    let read = |name: &str| fs::read_to_string(dir.join(name)).map_err(|e| at(name, e.to_string()));
    if tier == Tier::Home && !dir.join(stack).exists() {
        let dir = dir.display();
        return Err(format!(
            "this release has no home edition: there is no {stack} in {dir}"
        ));
    }
    let mut manifest = Manifest::from_yaml(&read(stack)?).map_err(|e| at(stack, e))?;
    if manifest.tier != tier.name() {
        let what = format!("it is of the {} edition", manifest.tier);
        return Err(at(stack, what));
    }
    let images = match dir.join(LIST).exists() {
        true => bundled(&read(LIST)?).map_err(|e| at(LIST, e))?,
        false => Vec::new(),
    };
    for c in manifest.services.iter_mut().flat_map(|s| &mut s.containers) {
        let Some((image, tag)) = c.image.as_ref().zip(c.tag.as_ref()) else {
            continue;
        };
        let named = format!("{image}:{tag}");
        c.bundled = images.iter().find(|b| b.named == named).cloned();
        if c.bundled.is_none() && c.digest.is_none() {
            return Err(at(
                stack,
                format!("{named} has no digest, and is not in a {LIST} beside it: this release is not whole"),
            ));
        }
    }
    Ok(manifest)
}

/// The images of the list.
fn bundled(list: &str) -> Result<Vec<Bundled>, String> {
    let list: List = serde_json::from_str(list).map_err(|e| e.to_string())?;
    if list.format != FORMAT {
        return Err(format!("its format is {:?}, and not {FORMAT}", list.format));
    }
    Ok(list.parts.iter().filter_map(Part::bundled).collect())
}

#[cfg(test)]
pub(crate) mod tests {
    use serde_json::json;
    use sha2::{Digest, Sha256};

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
        let stack = source.replace(login, &named);
        fs::write(dir.join(STACK), &stack).unwrap();
        let mut parts =
            vec![json!({"kind": "stack", "name": STACK, "version": "1.0", "digest": id("stack")})];
        for (_, c) in Manifest::from_yaml(&stack).unwrap().containers() {
            if let Some((image, tag)) = c.image.as_ref().zip(c.tag.as_ref()) {
                let named = format!("{image}:{tag}");
                parts.push(json!({
                    "kind": "image", "name": image, "version": tag, "licence": c.licence,
                    "digest": id(&named), "size": 1,
                    "image": {"config": id(&format!("the config of {named}")), "layers": [], "unpacked": 1},
                }));
            }
        }
        let list = json!({"format": FORMAT, "name": "zerg", "parts": parts, "members": []});
        fs::write(dir.join(LIST), list.to_string()).unwrap();
        dir
    }

    /// An id of its own for each thing.
    pub(crate) fn id(of: &str) -> String {
        let hex: String = Sha256::digest(of)
            .iter()
            .map(|b| format!("{b:02x}"))
            .collect();
        format!("sha256:{hex}")
    }

    pub(crate) fn of_a_release(name: &str) -> Manifest {
        manifest_of(&release(name).join("bin/zerg"), Tier::Base).unwrap()
    }

    #[test]
    fn a_program_in_a_release_goes_by_its_manifest() {
        let dir = release("release-loaded");
        let missing = |m: &Manifest| -> Vec<String> {
            let a = Answers::default();
            m.images_missing(&a).map(String::from).collect()
        };
        assert_eq!(
            missing(&manifest_of(&dir.join("bin/zerg"), Tier::Base).unwrap()),
            [""; 0]
        );
        assert_eq!(missing(&Manifest::base()), ["lair"]);
        // Any other place has nothing to say.
        for program in ["zerg", "debug/zerg", "elsewhere/bin/zerg"] {
            let other = manifest_of(&dir.join(program), Tier::Base).unwrap();
            assert_eq!(other, Manifest::base(), "{program}");
        }
        assert_eq!(manifest(Tier::Base).unwrap(), Manifest::base());
        assert_eq!(manifest(Tier::Home).unwrap(), Manifest::home());
    }

    #[test]
    fn a_release_has_a_home_edition_only_if_it_brought_one() {
        let dir = release("release-home");
        let program = dir.join("bin/zerg");
        let e = manifest_of(&program, Tier::Home).unwrap_err();
        assert!(e.contains("this release has no home edition"), "{e}");

        let source = include_str!("../../stack/home.yaml");
        let at = "        role: gateway\n";
        let named = format!("{at}        image: registry.example/pub\n        tag: \"1.0\"\n");
        let stack = source.replacen(at, &named, 1);
        fs::write(dir.join(HOME), &stack).unwrap();
        let text = fs::read_to_string(dir.join(LIST)).unwrap();
        let mut list: serde_json::Value = serde_json::from_str(&text).unwrap();
        let pubs = json!({
            "kind": "image", "name": "registry.example/pub", "version": "1.0",
            "digest": id("pub"), "image": {"config": id("the config of pub")},
        });
        let kavita = json!({
            "kind": "image", "name": "docker.io/jvmilazz0/kavita", "version": "0.9.1",
            "digest": id("kavita"), "image": {"config": id("the config of kavita")},
        });
        // Everything else a home runs is in the base tier's list already.
        for (part, missing) in [
            (pubs, "registry.example/pub:1.0 has no digest"),
            (kavita, "docker.io/jvmilazz0/kavita:0.9.1 has no digest"),
        ] {
            let e = manifest_of(&program, Tier::Home).unwrap_err();
            assert!(e.contains(missing), "{e}");
            list["parts"].as_array_mut().unwrap().push(part);
            fs::write(dir.join(LIST), list.to_string()).unwrap();
        }
        let m = manifest_of(&program, Tier::Home).unwrap();
        assert_eq!(m.images_missing(&Answers::of(Tier::Home)).count(), 0);
        assert_eq!(
            Manifest::home()
                .images_missing(&m.default_answers())
                .count(),
            1
        );

        // Neither passes for the other.
        fs::write(dir.join(STACK), &stack).unwrap();
        let e = manifest_of(&program, Tier::Base).unwrap_err();
        assert!(e.contains("it is of the home edition"), "{e}");
    }

    #[test]
    fn a_bundles_image_has_a_name_of_its_own_and_its_ids() {
        let m = of_a_release("release-images");
        let a = Answers::default();
        let image = |c: &str| m.image(m.container(c).unwrap().1, &a).unwrap();
        let name = format!("{LAIR}-{}", &id(LAIR)[7..19]);
        assert_eq!(image("lair"), name);
        assert_eq!(image("lair-migrate"), name);
        let lair = m.container("lair").unwrap().1;
        assert_eq!(
            lair.bundled,
            Some(Bundled {
                named: LAIR.into(),
                name,
                ids: vec![id(LAIR), id(&format!("the config of {LAIR}"))],
            })
        );
        // One the person names is theirs.
        let mut a = Answers::default();
        a.images.insert("lair".into(), LAIR.into());
        assert_eq!(m.image(lair, &a).as_deref(), Some(LAIR));
    }

    #[test]
    fn a_release_without_a_bundle_has_the_digests_in_its_manifest() {
        let dir = release("release-pinned");
        fs::remove_file(dir.join(LIST)).unwrap();
        let stack = fs::read_to_string(dir.join(STACK)).unwrap();
        let pin = format!("digest: {}", id("one"));
        let stack = stack.replace("digest: null", &pin).replace(
            &format!("tag: \"{}\"\n", LAIR.split_once(':').unwrap().1),
            &format!("tag: \"1.0\"\n        {pin}\n"),
        );
        fs::write(dir.join(STACK), stack).unwrap();
        let m = manifest_of(&dir.join("bin/zerg"), Tier::Base).unwrap();
        for (_, c) in m.containers() {
            let image = m.image(c, &Answers::default()).unwrap();
            assert!(image.ends_with(&id("one")), "{image}");
        }
    }

    #[test]
    fn a_release_that_is_not_whole_is_not_taken_for_another_build() {
        let dir = release("release-broken");
        let err = || manifest_of(&dir.join("bin/zerg"), Tier::Base).unwrap_err();
        let list = fs::read_to_string(dir.join(LIST)).unwrap();
        let with = |text: &str| fs::write(dir.join(LIST), text).unwrap();
        with(&list.replace("bundle/1", "bundle/2"));
        assert!(err().contains("zerg-bundle/2"), "{}", err());
        with(&list.replace("docker.io/library/caddy", "docker.io/library/coddy"));
        assert!(err().contains("docker.io/library/caddy:"), "{}", err());
        assert!(err().contains("has no digest"), "{}", err());
        with("{");
        assert!(err().contains("bundle.json: "), "{}", err());
        fs::remove_file(dir.join(LIST)).unwrap();
        assert!(err().contains("has no digest"), "{}", err());
        with(&list);
        fs::write(dir.join(STACK), "version: 7\n").unwrap();
        assert!(err().contains("stack.yaml: "), "{}", err());
        fs::remove_file(dir.join(STACK)).unwrap();
        assert!(err().contains("stack.yaml: "), "{}", err());
    }
}
