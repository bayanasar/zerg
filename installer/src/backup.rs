// SPDX-License-Identifier: BSD-3-Clause

//! Backups, and making an install again from one.
//!
//! The backup container takes one every day by itself. Each is a whole
//! install at one moment: the services' data, a dump of every database, the
//! login's master key, and the install's own directory with its secrets.
//! restic encrypts it, and two keys open it: the install's own, which is one
//! of its secrets, and the recovery passphrase, which a person chose and
//! which is kept nowhere on the machine.

use std::path::{Path, PathBuf};
use std::process::Command;
use std::time::Duration;

use serde::Deserialize;

use crate::answers::Answers;
use crate::apply;
use crate::engine::{Docker, Engine};
use crate::facts::scrub;
use crate::install::{self, Install, State};
use crate::manifest::{Manifest, Role};
use crate::process::{self, Failure, Group, Output};
use crate::secrets::Secrets;

/// The script in the backup container.
const SCRIPT: &str = "/zerg/backup.sh";
/// What the recovery passphrase's key is called in the repository.
const RECOVERY: &str = "recovery";
/// A passphrase is guessed at on a copy of the backups, with no one there to
/// count the tries.
const SHORTEST: usize = 12;
const RESTORE_LIMIT: Duration = Duration::from_secs(24 * 60 * 60);

/// Takes a backup now, for a caller that holds the install's lock.
pub fn now(engine: &dyn Engine, secrets: &Secrets, container: &str) -> Result<(), String> {
    if taken(engine, container)? && !begun(engine, container)? {
        look_again(engine, container)?;
    }
    script(engine, secrets, container, "now")
}

/// Takes the first of new backups: where there are none, or no longer any.
pub fn begin(engine: &dyn Engine, secrets: &Secrets, container: &str) -> Result<(), String> {
    if taken(engine, container)? {
        look_again(engine, container)?;
    }
    script(engine, secrets, container, "new")
}

/// A container sees the disks that were connected when it started. Without
/// this, one that came back would still be missing, and new backups would go
/// to where another disk has since been put, under it.
fn look_again(engine: &dyn Engine, container: &str) -> Result<(), String> {
    let out = engine.restart(container)?;
    match out.ok() {
        true => Ok(()),
        false => Err(format!(
            "{container} could not be started again: {}",
            scrub(out.stderr.trim())
        )),
    }
}

/// Runs the backup container's script. It says itself what went wrong.
fn script(
    engine: &dyn Engine,
    secrets: &Secrets,
    container: &str,
    what: &str,
) -> Result<(), String> {
    let out = engine.exec(container, &["sh", SCRIPT, what, "locked"], b"")?;
    match out.ok() {
        true => Ok(()),
        false => Err(secrets.hide(&scrub(out.stderr.trim()))),
    }
}

/// Whether there are backups in the backup directory.
pub fn begun(engine: &dyn Engine, container: &str) -> Result<bool, String> {
    there(engine, container, "/backup/restic/config")
}

/// Whether this install has taken one.
pub fn taken(engine: &dyn Engine, container: &str) -> Result<bool, String> {
    there(engine, container, "/state/last")
}

fn there(engine: &dyn Engine, container: &str, path: &str) -> Result<bool, String> {
    let out = engine.exec(container, &["test", "-e", path], b"")?;
    match out.code {
        Some(0) => Ok(true),
        Some(1) if out.stderr.trim().is_empty() => Ok(false),
        _ => Err(format!(
            "the backups could not be looked at: {}",
            scrub(out.stderr.trim())
        )),
    }
}

/// What is wrong with the backups, if something is: the last one failed, or
/// it is late.
pub fn wrong(engine: &dyn Engine, container: &str) -> Result<Option<String>, String> {
    let out = engine.exec(container, &["sh", SCRIPT, "health"], b"")?;
    let said = scrub(out.stdout.trim());
    match out.ok() {
        true => Ok(None),
        false if said.is_empty() => Err(scrub(out.stderr.trim())),
        false => Ok(Some(said)),
    }
}

#[derive(Deserialize)]
#[serde(rename_all = "camelCase")]
struct Key {
    id: String,
    user_name: String,
}

/// What restic says is wrong. Asked for JSON, it says that in JSON too.
fn complaint(stderr: &str) -> String {
    #[derive(Deserialize)]
    struct Said {
        message: String,
    }
    let last = stderr.trim().lines().last().unwrap_or_default();
    let said = serde_json::from_str::<Said>(last).map(|s| s.message);
    let said = said.as_deref().unwrap_or(last);
    scrub(said.lines().next().unwrap_or_default())
}

/// The repository's keys that are a recovery passphrase's.
fn recovery_keys(engine: &dyn Engine, container: &str) -> Result<Vec<String>, String> {
    let out = engine.exec(container, &["restic", "key", "list", "--json"], b"")?;
    let unread = |why: String| format!("the backups' keys could not be read: {why}");
    if !out.ok() {
        return Err(unread(complaint(&out.stderr)));
    }
    let keys: Vec<Key> = serde_json::from_str(&out.stdout).map_err(|e| unread(e.to_string()))?;
    Ok(keys
        .into_iter()
        .filter(|k| k.user_name == RECOVERY)
        .map(|k| k.id)
        .collect())
}

/// Whether a recovery passphrase opens the backups.
pub fn has_passphrase(engine: &dyn Engine, container: &str) -> Result<bool, String> {
    Ok(!recovery_keys(engine, container)?.is_empty())
}

/// Has the backups open with `passphrase`, and no longer with the one before.
pub fn set_passphrase(
    engine: &dyn Engine,
    container: &str,
    passphrase: &str,
) -> Result<(), String> {
    let old = recovery_keys(engine, container)?;
    let run = |command: &[&str], input: &[u8]| -> Result<(), String> {
        let out = engine.exec(container, command, input)?;
        match out.ok() {
            true => Ok(()),
            false => Err(format!(
                "the recovery passphrase could not be set: {}",
                scrub(out.stderr.trim())
            )),
        }
    };
    // The new one first: there is no moment with neither.
    run(
        &[
            "restic",
            "key",
            "add",
            "--user",
            RECOVERY,
            "--host",
            "zerg",
            "--new-password-file",
            "/dev/stdin",
        ],
        passphrase.as_bytes(),
    )?;
    for id in old {
        run(&["restic", "key", "remove", &id], b"")?;
    }
    Ok(())
}

/// A recovery passphrase as it is kept: without what is around it, and long
/// enough.
pub fn passphrase(typed: &str) -> Result<String, String> {
    let p = typed.trim();
    if p.chars().count() < SHORTEST {
        return Err(format!("it must be {SHORTEST} characters or more"));
    }
    if p.contains(char::is_control) {
        return Err("it must be one line".into());
    }
    Ok(p.to_string())
}

/// What to restore, and where to.
pub struct Restore {
    /// The backup directory, or the repository in it.
    pub from: PathBuf,
    pub snapshot: String,
    /// The new install's directory.
    pub dir: PathBuf,
    /// Where the answers in the backup are not to be followed.
    pub data_dir: Option<String>,
    pub backup_dir: Option<String>,
    pub project: Option<String>,
    /// restic's image, if not the one the release names.
    pub image: Option<String>,
    pub manifest: Manifest,
}

/// Runs in restic's image: finds the repository, with the passphrase that is
/// the first line of its input, and does what the arguments say.
const RESTORE: &str = r#"
set -eu
IFS= read -r RESTIC_PASSWORD
export RESTIC_PASSWORD
RESTIC_REPOSITORY=/from
[ -e /from/config ] || RESTIC_REPOSITORY=/from/restic
export RESTIC_REPOSITORY
[ -e "$RESTIC_REPOSITORY/config" ] || { echo "there are no backups in that directory" >&2; exit 1; }
# The backups are only read: no lock is written beside them, and no cache.
restic() { command restic --no-lock --no-cache --quiet "$@"; }
case $1 in
  list) restic snapshots --compact ;;
  answers) restic dump "$2" /install/answers.yaml ;;
  all)
    # A disk of its own has a lost+found, new as it is.
    [ -z "$(ls -A /to/data | grep -vx lost+found)" ] || { echo "the data directory is not empty" >&2; exit 1; }
    chmod 700 /to/data
    restic restore "$2:/install" --target /to/install --exclude /.lock --exclude /history
    chown -R "$3" /to/install
    restic restore "$2:/data" --target /to/data ;;
esac
"#;

impl Restore {
    /// The backups there are, for a person to choose from.
    pub fn list(&self, passphrase: &str) -> Result<String, String> {
        self.run(passphrase, &[], &["list"]).map(|o| o.stdout)
    }

    /// Makes the install again. It starts nothing: that is `zerg apply`'s.
    pub fn restore(&self, passphrase: &str, say: &dyn Fn(&str)) -> Result<(), String> {
        let install = Install::open(&self.dir, || {})?;
        for name in [install::ANSWERS, "compose.yaml", "secrets"] {
            if install.dir().join(name).exists() {
                return Err(format!(
                    "{} holds an install already: restore into a new directory",
                    install.dir().display()
                ));
            }
        }
        let text = self
            .run(passphrase, &[], &["answers", &self.snapshot])?
            .stdout;
        let mut answers = Answers::from_yaml(&text)?;
        let backed_up_to = answers.backup_dir.clone();
        if let Some(d) = &self.data_dir {
            answers.data_dir = d.clone();
        }
        // Unless it is said otherwise, the new install goes on with the
        // backups it is made from.
        answers.backup_dir = match &self.backup_dir {
            Some(d) => d.clone(),
            None => self.found()?,
        };
        if let Some(p) = &self.project {
            answers.project = p.clone();
        }
        answers.check()?;
        let running = Docker::new(install.dir(), &answers.project).seen()?;
        if let Some(c) = running.first() {
            return Err(format!(
                "the install {} runs on this machine, from {}: stop it first, or give this one another name, as in `--project {}-trial`, to try the backup beside it",
                answers.project, c.dir, answers.project
            ));
        }

        say(&format!(
            "Restoring into {} and {}",
            install.dir().display(),
            answers.data_dir
        ));
        let to_install = format!("{}:/to/install", install.dir().display());
        let to_data = format!("{}:/to/data", answers.data_dir);
        let owner = owner(install.dir())?;
        self.run(
            passphrase,
            &[&to_install, &to_data],
            &["all", &self.snapshot, &owner],
        )?;

        install.keep_answers(&answers)?;
        // The network was picked for the machine this ran on. The passphrase
        // opens these backups; those in another directory are not begun yet.
        let state = install.state()?;
        install.keep_state(&State {
            network: None,
            recovery: self
                .backup_dir
                .is_none()
                .then(|| answers.backup_dir.clone()),
            ..state
        })?;
        if answers.backup_dir != backed_up_to {
            say(&format!("Backups will be kept in {}", answers.backup_dir));
        }
        Ok(())
    }

    /// The backup directory the repository is in: `from`, or its parent when
    /// it names the repository itself.
    fn found(&self) -> Result<String, String> {
        let from =
            std::path::absolute(&self.from).map_err(|e| format!("{}: {e}", self.from.display()))?;
        let dir = match from.file_name() {
            Some(name) if name == "restic" => from.parent().unwrap_or(Path::new("/")),
            _ => &from,
        };
        Ok(dir.to_string_lossy().into_owned())
    }

    fn run(&self, passphrase: &str, mounts: &[&str], args: &[&str]) -> Result<Output, String> {
        let from =
            std::path::absolute(&self.from).map_err(|e| format!("{}: {e}", self.from.display()))?;
        if !from.is_dir() {
            return Err(format!("{} is not a directory", from.display()));
        }
        let manifest = &self.manifest;
        let (_, restic) = manifest
            .with_role(Role::Backup)
            .expect("a validated manifest");
        let image = match &self.image {
            Some(image) => image.clone(),
            None => manifest
                .image(restic, &Answers::default())
                .expect("the manifest names it"),
        };
        let project = self.project.as_deref().unwrap_or("zerg");
        let engine = Docker::new(&self.dir, project);
        let bundled = self.image.is_none().then_some(restic.bundled.as_ref());
        if let Some(bundled) = bundled.flatten() {
            if let Some(other) = apply::find(&engine, bundled)? {
                return Err(format!(
                    "not the image of this release, which reads the backups:\n{other}\nWhat to do: {}",
                    apply::LOAD
                ));
            }
        } else if engine.image_id(&image)?.is_none() {
            let out = engine.pull(&image)?;
            if !out.ok() {
                return Err(format!(
                    "{image}, which reads the backups, could not be downloaded: {}",
                    scrub(out.stderr.trim())
                ));
            }
        }
        let mut c = Command::new("docker");
        c.args(["run", "--rm", "--interactive", "--network", "none"])
            .args(["--pull", "never"])
            .args(["--memory", "2g", "--log-driver", "none"])
            .args(["--name", &format!("{project}-restore")])
            .arg("--volume")
            .arg(format!("{}:/from:ro", from.display()));
        for m in mounts {
            c.args(["--volume", m]);
        }
        c.args(["--entrypoint", "sh", &image, "-c", RESTORE, "restore"])
            .args(args);
        let input = format!("{passphrase}\n");
        let out =
            process::run(c, input.as_bytes(), RESTORE_LIMIT, Group::Shared).map_err(
                |f| match f {
                    Failure::Missing => "Docker is not installed".to_string(),
                    Failure::TimedOut(_) => "the restore had not ended after a day".to_string(),
                    Failure::Other(e) => e,
                },
            )?;
        if out.ok() {
            return Ok(out);
        }
        let said = scrub(out.stderr.trim());
        Err(match said.contains("wrong password") {
            true => "the passphrase does not open these backups".into(),
            false => format!("the backups could not be read: {said}"),
        })
    }
}

/// Who owns `dir`, as `uid:gid`: what is restored into it is theirs.
#[cfg(unix)]
fn owner(dir: &Path) -> Result<String, String> {
    use std::os::unix::fs::MetadataExt;
    let m = std::fs::metadata(dir).map_err(|e| format!("{}: {e}", dir.display()))?;
    Ok(format!("{}:{}", m.uid(), m.gid()))
}

#[cfg(not(unix))]
fn owner(_: &Path) -> Result<String, String> {
    Err("a restore needs a Unix file system".into())
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::fake::{answers, blueprint, Fake};
    use crate::files::Scratch;

    #[test]
    fn a_disk_that_was_connected_again_is_seen() {
        const NOW: &str = "exec restic sh /zerg/backup.sh now locked";
        let dir = Scratch::new("backup-disk");
        let (secrets, _) = Secrets::open(&dir.join("secrets"), &[]).unwrap();
        let engine = Fake::new(&blueprint(&answers()));
        begin(&engine, &secrets, "restic").unwrap();
        now(&engine, &secrets, "restic").unwrap();
        assert!(!engine.log().contains(&"restart restic".to_string()));

        // It was not there when the container started.
        engine.world().backups = false;
        let e = now(&engine, &secrets, "restic").unwrap_err();
        assert!(e.contains("gone"), "{e}");
        engine.world().connected = true;
        engine.log();
        now(&engine, &secrets, "restic").unwrap();
        assert_eq!(engine.log(), ["restart restic", NOW]);

        // Another disk in its place is where the new backups go.
        begin(&engine, &secrets, "restic").unwrap();
        assert_eq!(engine.log()[0], "restart restic");
    }

    #[test]
    fn what_restic_says_in_json_is_told_in_words() {
        let json = r#"{"message_type":"exit_error","code":10,"message":"Fatal: no repository\nIs there one at\n/backup"}"#;
        assert_eq!(complaint(json), "Fatal: no repository");
        assert_eq!(
            complaint("one\nFatal: it is locked\n"),
            "Fatal: it is locked"
        );
        assert_eq!(complaint(""), "");
    }

    #[test]
    fn a_passphrase_is_long_enough_and_one_line() {
        assert_eq!(
            passphrase("  correct horse battery \n").as_deref(),
            Ok("correct horse battery")
        );
        assert_eq!(
            passphrase("一二三四五六七八九十甲乙")
                .unwrap()
                .chars()
                .count(),
            12
        );
        assert!(passphrase("           short ").is_err());
        assert!(passphrase("two lines\nof words").is_err());
    }

    fn restore(from: &str, dir: &Path) -> Restore {
        Restore {
            from: from.into(),
            snapshot: "latest".into(),
            dir: dir.into(),
            data_dir: None,
            backup_dir: None,
            project: None,
            image: None,
            manifest: Manifest::base(),
        }
    }

    #[test]
    fn the_backups_are_where_the_person_said() {
        let found = |from: &str| restore(from, Path::new("x")).found().unwrap();
        assert_eq!(found("/mnt/disk/zerg"), "/mnt/disk/zerg");
        assert_eq!(found("/mnt/disk/zerg/restic"), "/mnt/disk/zerg");
    }

    #[test]
    fn an_install_is_not_restored_over() {
        for there in [install::ANSWERS, "compose.yaml", "secrets"] {
            let dir = Scratch::new("restore-over");
            std::fs::write(dir.join(there), "mine").unwrap();
            let e = restore("/nothing", &dir).restore("x", &|_| {}).unwrap_err();
            assert!(e.contains("holds an install already"), "{there}: {e}");
            assert_eq!(std::fs::read_to_string(dir.join(there)).unwrap(), "mine");
        }
    }

    /// The script that runs in restic's image, here with its directories in
    /// one of the test's own and a stand-in for restic.
    #[cfg(unix)]
    #[test]
    fn data_is_not_restored_over() {
        use std::os::unix::fs::PermissionsExt;
        let dir = Scratch::new("restore-data");
        for d in ["bin", "from", "to/install", "to/data"] {
            std::fs::create_dir_all(dir.join(d)).unwrap();
        }
        std::fs::write(dir.join("from/config"), "").unwrap();
        let log = dir.join("log");
        std::fs::write(&log, "").unwrap();
        let restic = dir.join("bin/restic");
        let stand_in = format!(
            "#!/bin/sh\necho \"$RESTIC_PASSWORD: $*\" >> {}\n",
            log.display()
        );
        std::fs::write(&restic, stand_in).unwrap();
        std::fs::set_permissions(&restic, std::fs::Permissions::from_mode(0o700)).unwrap();
        let here = dir.display().to_string();
        let script = ["/from", "/to/"].iter().fold(RESTORE.to_string(), |s, d| {
            s.replace(d, &format!("{here}{d}"))
        });
        let run = || {
            let path = std::env::var("PATH").unwrap();
            let mut c = Command::new("sh");
            c.args(["-c", &script, "restore", "all", "latest"])
                .arg(owner(&dir).unwrap())
                .env("PATH", format!("{here}/bin:{path}"));
            process::run(c, b"the passphrase\n", Duration::from_secs(60), Group::Own).unwrap()
        };

        std::fs::write(dir.join("to/data/theirs"), "x").unwrap();
        let out = run();
        assert!(!out.ok());
        assert_eq!(out.stderr.trim(), "the data directory is not empty");
        assert_eq!(std::fs::read_to_string(&log).unwrap(), "");

        std::fs::remove_file(dir.join("to/data/theirs")).unwrap();
        std::fs::create_dir(dir.join("to/data/lost+found")).unwrap();
        let out = run();
        assert!(out.ok(), "{}", out.stderr);
        let asked = std::fs::read_to_string(&log).unwrap();
        let of = |what: &str| asked.lines().filter(|l| l.contains(what)).count();
        assert_eq!(of("the passphrase: "), 2, "{asked}");
        assert_eq!((of("latest:/install"), of("latest:/data")), (1, 1));
        let mode = std::fs::metadata(dir.join("to/data"))
            .unwrap()
            .permissions();
        assert_eq!(mode.mode() & 0o777, 0o700);
    }
}
