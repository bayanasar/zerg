// SPDX-License-Identifier: BSD-3-Clause

//! The directory of an install: what the installer keeps there beside the
//! rendered files, and who may change it now.
//!
//! - `answers.yaml`: what the person answered.
//! - `state.json`: what the installer settled once by itself, or must
//!   remember from one run to the next.
//! - `history/current.json`, `good.json`, `before.json`: what was applied
//!   last, the last that came up whole, and the one before that.
//!
//! None of them holds a secret; those are in `secrets/` alone.

use std::fs;
use std::path::{Path, PathBuf};

use serde::{de::DeserializeOwned, Deserialize, Serialize};

use crate::answers::Answers;
use crate::blueprint::Blueprint;
use crate::files::{self, make_private_dir, Mode};
use crate::home::Remembered;
use crate::network::Subnet;

pub const ANSWERS: &str = "answers.yaml";
const STATE: &str = "state.json";
const LOCK: &str = ".lock";
const STATE_VERSION: u32 = 1;

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct State {
    pub version: u32,
    /// The internal network, picked once: its addresses are in the
    /// services' settings.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub network: Option<Subnet>,
    /// What it marks its data directory with, and the directory it marked.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub id: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub data_dir: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub first_admin: Option<FirstAdmin>,
    /// The backup directory whose backups the recovery passphrase opens.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub recovery: Option<String>,
    /// Of a home alone.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub home: Option<Remembered>,
}

impl Default for State {
    fn default() -> State {
        State {
            version: STATE_VERSION,
            network: None,
            id: None,
            data_dir: None,
            first_admin: None,
            recovery: None,
            home: None,
        }
    }
}

impl State {
    /// Whether a recovery passphrase was set for the backups in this
    /// directory.
    pub fn opens(&self, backup_dir: &str) -> bool {
        self.recovery.as_deref() == Some(backup_dir)
    }
}

/// The first administrator, once the login has made them one.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct FirstAdmin {
    /// Their id at the login.
    pub member: String,
    /// They were given the link to choose their password with, or need
    /// none.
    pub link_shown: bool,
}

/// Something that was applied.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
pub enum Which {
    /// Last, whether or not it came up.
    Current,
    /// Last of those that came up whole.
    Good,
    /// Before the last good one.
    Before,
}

impl Which {
    fn file(self) -> &'static str {
        match self {
            Which::Current => "history/current.json",
            Which::Good => "history/good.json",
            Which::Before => "history/before.json",
        }
    }
}

pub struct Install {
    dir: PathBuf,
    /// Held as long as this is: one run at a time changes an install, and
    /// none does while a backup reads it, which takes the same lock.
    lock: fs::File,
}

impl Drop for Install {
    fn drop(&mut self) {
        // Closing the file is not enough: a program that is being started at
        // that moment has it as well, until it runs.
        let _ = self.lock.unlock();
    }
}

impl Install {
    /// The install in `dir`, once no other run is at work in it. `waiting`
    /// is called if there is one to wait for.
    pub fn open(dir: &Path, waiting: impl FnOnce()) -> Result<Install, String> {
        let dir = std::path::absolute(dir).map_err(|e| format!("{}: {e}", dir.display()))?;
        files::make_dir(&dir)?;
        let path = dir.join(LOCK);
        let at = |e: std::io::Error| format!("{}: {e}", path.display());
        let mut options = fs::OpenOptions::new();
        options.read(true).write(true).create(true).truncate(false);
        #[cfg(unix)]
        std::os::unix::fs::OpenOptionsExt::mode(&mut options, 0o600);
        let lock = options.open(&path).map_err(|e| match e.kind() {
            std::io::ErrorKind::PermissionDenied => format!(
                "{}: run zerg as the user who installed it, or with sudo",
                at(e)
            ),
            _ => at(e),
        })?;
        match lock.try_lock() {
            Ok(()) => {}
            Err(fs::TryLockError::WouldBlock) => {
                waiting();
                lock.lock().map_err(at)?;
            }
            Err(fs::TryLockError::Error(e)) => return Err(at(e)),
        }
        Ok(Install { dir, lock })
    }

    pub fn dir(&self) -> &Path {
        &self.dir
    }

    pub fn answers(&self) -> Result<Answers, String> {
        answers(&self.dir)?.ok_or_else(|| {
            format!(
                "there is no {ANSWERS} in {}: `zerg setup` asks the questions and writes it",
                self.dir.display()
            )
        })
    }

    pub fn keep_answers(&self, a: &Answers) -> Result<(), String> {
        files::write(&self.dir.join(ANSWERS), &a.to_yaml(), Mode::Private).map(|_| ())
    }

    /// Closes what is the installer's alone, and was left open: an answers
    /// file written by hand, or a secret put back with an editor, is as
    /// open as that person's files are.
    pub fn close(&self) -> Result<(), String> {
        open_to_others(&self.dir)
            .iter()
            .try_for_each(|p| files::close(p))
    }

    pub fn state(&self) -> Result<State, String> {
        let state: State = match read_json(&self.dir.join(STATE))? {
            Some(s) => s,
            None => return Ok(State::default()),
        };
        if state.version != STATE_VERSION {
            return Err(format!(
                "{STATE} is of version {}, and this zerg reads {STATE_VERSION}: use the zerg that installed it, or a later one",
                state.version
            ));
        }
        Ok(state)
    }

    pub fn keep_state(&self, s: &State) -> Result<(), String> {
        self.write_json(STATE, s)
    }

    pub fn applied(&self, which: Which) -> Result<Option<Blueprint>, String> {
        read_json(&self.dir.join(which.file()))
    }

    pub fn keep_current(&self, b: &Blueprint) -> Result<(), String> {
        self.write_json(Which::Current.file(), b)
    }

    /// What was applied last came up whole. The one before it is kept, for
    /// `zerg rollback`.
    pub fn keep_good(&self, b: &Blueprint) -> Result<(), String> {
        match self.applied(Which::Good)? {
            Some(good) if good == *b => return Ok(()),
            Some(good) => self.write_json(Which::Before.file(), &good)?,
            None => {}
        }
        self.write_json(Which::Good.file(), b)
    }

    /// Makes `a` the answers again. Those that were, if they differ, are set
    /// aside, in the file it returns.
    pub fn put_back(&self, a: &Answers) -> Result<Option<PathBuf>, String> {
        let aside = match answers(&self.dir)? {
            Some(now) if now != *a => {
                let path = self.dir.join("history/answers-set-aside.yaml");
                make_private_dir(&self.dir.join("history"))?;
                files::write(&path, &now.to_yaml(), Mode::Private)?;
                Some(path)
            }
            _ => None,
        };
        self.keep_answers(a)?;
        Ok(aside)
    }

    fn write_json(&self, name: &str, value: &impl Serialize) -> Result<(), String> {
        let path = self.dir.join(name);
        if name.contains('/') {
            make_private_dir(path.parent().expect("a file is in a directory"))?;
        }
        let text = serde_json::to_string_pretty(value).expect("it serialises") + "\n";
        files::write(&path, &text, Mode::Private).map(|_| ())
    }
}

/// What to do about data that is not where the answers say.
pub fn to_move(install: &Path, from: &str, to: &str) -> String {
    format!(
        "the data is in {from}, and the answers now say {to}. To move it: stop the services with `docker compose down` in {}, move all of the directory there (as root, keeping owners), and run `zerg apply` again",
        install.display()
    )
}

/// What the installer keeps in `dir` for itself alone, and others may read
/// or write.
pub fn open_to_others(dir: &Path) -> Vec<PathBuf> {
    let mut mine = vec![dir.join(ANSWERS), dir.join(STATE)];
    for private in ["secrets", "env", "history"].map(|d| dir.join(d)) {
        // Closed, no one gets to what is in it; its files are closed too,
        // for the day it is copied elsewhere.
        mine.extend(files::walk(&private));
        mine.push(private);
    }
    mine.retain(|p| files::others_may(p));
    mine
}

/// The answers in `dir`, if there are any.
pub fn answers(dir: &Path) -> Result<Option<Answers>, String> {
    let path = dir.join(ANSWERS);
    match fs::read_to_string(&path) {
        Ok(text) => Answers::from_yaml(&text).map(Some),
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => Ok(None),
        Err(e) => Err(format!("{}: {e}", path.display())),
    }
}

fn read_json<T: DeserializeOwned>(path: &Path) -> Result<Option<T>, String> {
    let at = |e: String| format!("{}: {e}", path.display());
    match fs::read_to_string(path) {
        Ok(text) => serde_json::from_str(&text)
            .map(Some)
            .map_err(|e| at(e.to_string())),
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => Ok(None),
        Err(e) => Err(at(e.to_string())),
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::fake::{answers as some_answers, blueprint};
    use crate::files::Scratch;

    fn dir(name: &str) -> Scratch {
        Scratch::new(&format!("install-{name}"))
    }

    fn open(dir: &Path) -> Install {
        Install::open(dir, || panic!("no other run")).unwrap()
    }

    #[test]
    fn an_install_is_let_go_whoever_else_has_its_lock_file() {
        let d = dir("let-go");
        let install = Install::open(&d, || panic!("no other run")).unwrap();
        // As a program has it that is just being started.
        let started = install.lock.try_clone().unwrap();
        drop(install);
        Install::open(&d, || panic!("it was let go")).unwrap();
        drop(started);
    }

    #[test]
    fn one_run_at_a_time() {
        let d = dir("lock");
        let first = open(&d);
        let (told, tell) = std::sync::mpsc::channel();
        let path = d.to_path_buf();
        let second = std::thread::spawn(move || {
            Install::open(&path, || told.send("waits").unwrap()).unwrap();
            told.send("runs").unwrap();
        });
        let limit = std::time::Duration::from_secs(60);
        assert_eq!(tell.recv_timeout(limit), Ok("waits"));
        assert!(tell.try_recv().is_err(), "the first is still at work");
        drop(first);
        assert_eq!(tell.recv_timeout(limit), Ok("runs"));
        second.join().unwrap();
    }

    #[test]
    fn the_last_good_one_and_the_one_before_it_are_kept() {
        let d = dir("good");
        let i = open(&d);
        let with = |tag: &str| {
            let mut a = some_answers();
            a.images
                .insert("lair".into(), format!("registry.example/lair:{tag}"));
            blueprint(&a)
        };
        let (one, two, three) = (with("1"), with("2"), with("3"));
        assert_eq!(i.applied(Which::Good), Ok(None));
        i.keep_current(&one).unwrap();
        i.keep_good(&one).unwrap();
        // The same again is no other one.
        i.keep_good(&one).unwrap();
        assert_eq!(i.applied(Which::Before), Ok(None));
        i.keep_good(&two).unwrap();
        i.keep_current(&three).unwrap();
        assert_eq!(i.applied(Which::Current), Ok(Some(three)));
        assert_eq!(i.applied(Which::Good), Ok(Some(two)));
        assert_eq!(i.applied(Which::Before), Ok(Some(one)));
    }

    #[test]
    fn answers_are_put_back_and_those_that_were_set_aside() {
        let d = dir("answers");
        let i = open(&d);
        assert!(i.answers().unwrap_err().contains("zerg setup"));
        let before = some_answers();
        let mut now = some_answers();
        now.data_dir = "/mnt/elsewhere".into();
        i.keep_answers(&now).unwrap();
        let aside = i.put_back(&before).unwrap().expect("they differ");
        assert_eq!(i.answers(), Ok(before.clone()));
        let kept = Answers::from_yaml(&fs::read_to_string(aside).unwrap()).unwrap();
        assert_eq!(kept, now);
        assert_eq!(i.put_back(&before), Ok(None));
    }

    #[test]
    fn a_state_of_another_version_is_not_guessed_at() {
        let d = dir("state");
        let i = open(&d);
        assert_eq!(i.state(), Ok(State::default()));
        let state = State {
            recovery: Some("/mnt/backup".into()),
            first_admin: Some(FirstAdmin {
                member: "mem_1".into(),
                link_shown: false,
            }),
            ..State::default()
        };
        i.keep_state(&state).unwrap();
        assert_eq!(i.state(), Ok(state));
        fs::write(d.join(STATE), "{\"version\": 2}").unwrap();
        assert!(i.state().unwrap_err().contains("version 2"));
    }

    #[cfg(unix)]
    #[test]
    fn what_is_kept_is_for_no_one_else_to_read() {
        use std::os::unix::fs::PermissionsExt;
        let d = dir("modes");
        let i = open(&d);
        i.keep_answers(&some_answers()).unwrap();
        i.keep_state(&State::default()).unwrap();
        i.keep_good(&blueprint(&some_answers())).unwrap();
        for f in files::walk(&d) {
            let mode = fs::metadata(&f).unwrap().permissions().mode();
            assert_eq!(mode & 0o777, 0o600, "{}", f.display());
        }
    }
}
