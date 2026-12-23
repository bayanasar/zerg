// SPDX-License-Identifier: BSD-3-Clause

//! Writing the install's files. A file is written beside its place and then
//! put there in one step, so a reader, or a machine that lost power, sees
//! the old text or the new and never a part of either. Once it is written
//! it is on the disk, and so is its name: what was made from it since does
//! not outlive it. A file that already holds the text is not touched at
//! all: running the installer again changes nothing.

use std::fs;
use std::io::Write as _;
use std::path::{Path, PathBuf};

/// Who may read a file.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Mode {
    /// Its owner only: anything with a secret in it.
    Private,
    /// Everyone on the machine. The containers read their configuration as
    /// users of their own, so this is set outright and not left to the
    /// umask, which a hardened machine sets to hide new files.
    Public,
}

impl Mode {
    #[cfg(unix)]
    fn bits(self) -> u32 {
        match self {
            Mode::Private => 0o600,
            Mode::Public => 0o644,
        }
    }
}

/// Makes `dir`, and its parents.
pub fn make_dir(dir: &Path) -> Result<(), String> {
    make(dir, &mut fs::DirBuilder::new())
}

fn make(dir: &Path, with: &mut fs::DirBuilder) -> Result<(), String> {
    let new: Vec<&Path> = dir
        .ancestors()
        .take_while(|d| !d.as_os_str().is_empty() && !d.exists())
        .collect();
    with.recursive(true)
        .create(dir)
        .map_err(|e| format!("{}: {e}", dir.display()))?;
    new.into_iter()
        .filter_map(Path::parent)
        .try_for_each(keep_names)
}

/// Makes `dir`, and its parents, readable by its owner only.
pub fn make_private_dir(dir: &Path) -> Result<(), String> {
    let mut b = fs::DirBuilder::new();
    #[cfg(unix)]
    std::os::unix::fs::DirBuilderExt::mode(&mut b, 0o700);
    make(dir, &mut b)?;
    // One that was there before with wider permissions is narrowed.
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        let at = |e: std::io::Error| format!("{}: {e}", dir.display());
        if fs::metadata(dir).map_err(at)?.permissions().mode() & 0o777 != 0o700 {
            fs::set_permissions(dir, fs::Permissions::from_mode(0o700)).map_err(at)?;
        }
    }
    Ok(())
}

/// Whether this program may do everything on the machine.
#[cfg(unix)]
pub fn is_root() -> bool {
    me().0 == 0
}

#[cfg(not(unix))]
pub fn is_root() -> bool {
    false
}

/// Who runs this program, as `(uid, gid)`: the owner of what it just made,
/// since what asks the system itself is not in the standard library.
#[cfg(target_os = "linux")]
fn me() -> (u32, u32) {
    use std::os::unix::fs::MetadataExt;
    fs::metadata("/proc/self").map_or((0, 0), |m| (m.uid(), m.gid()))
}

/// An install runs on Linux alone, and nothing is to run as root: elsewhere
/// this only has to answer, and [`whose_is`] makes nobody of it.
#[cfg(all(unix, not(target_os = "linux")))]
fn me() -> (u32, u32) {
    (0, 0)
}

/// Whose a folder of a household's files is, as `uid:gid`: its owner's, or
/// for one that is not there yet, that of what it will be in. Nothing in a
/// container is to run as root: where root is all there is to find, it is
/// who ran this with sudo, or nobody of the machine's.
#[cfg(unix)]
pub fn whose(folder: &Path) -> String {
    let sudo = |name: &str| std::env::var(name).ok()?.parse::<u32>().ok();
    let asked = sudo("SUDO_UID").zip(sudo("SUDO_GID"));
    whose_is(folder, asked.unwrap_or_else(me))
}

#[cfg(unix)]
fn whose_is(folder: &Path, asked: (u32, u32)) -> String {
    use std::os::unix::fs::MetadataExt;
    let there = folder.ancestors().find_map(|d| fs::metadata(d).ok());
    anyone_but_root(there.map(|m| (m.uid(), m.gid())), asked)
}

/// The first of the two that is not root.
#[cfg(unix)]
fn anyone_but_root(there: Option<(u32, u32)>, asked: (u32, u32)) -> String {
    /// Of no account that a system gives out, or another container here has.
    const NOBODYS: (u32, u32) = (10005, 10005);
    let (uid, gid) = [there, Some(asked)]
        .into_iter()
        .flatten()
        .find(|(uid, _)| *uid != 0)
        .unwrap_or(NOBODYS);
    format!("{uid}:{gid}")
}

#[cfg(not(unix))]
pub fn whose(_: &Path) -> String {
    "1000:1000".into()
}

/// Has `path` hold `text`, readable as `mode` says. Returns whether that
/// changed anything.
pub fn write(path: &Path, text: &str, mode: Mode) -> Result<bool, String> {
    let at = |e: std::io::Error| format!("{}: {e}", path.display());
    if fs::read(path).is_ok_and(|now| now == text.as_bytes()) && has_mode(path, mode) {
        return Ok(false);
    }
    let part = part_of(path);
    // One left by a run that was stopped is of no use to anyone.
    let _ = fs::remove_file(&part);
    let mut options = fs::OpenOptions::new();
    options.write(true).create_new(true);
    #[cfg(unix)]
    std::os::unix::fs::OpenOptionsExt::mode(&mut options, 0o600);
    let mut file = options.open(&part).map_err(at)?;
    let written = file
        .write_all(text.as_bytes())
        .and_then(|()| widen(&file, mode))
        .and_then(|()| file.sync_all())
        .and_then(|()| fs::rename(&part, path));
    if let Err(e) = written {
        let _ = fs::remove_file(&part);
        return Err(at(e));
    }
    path.parent().map_or(Ok(()), keep_names)?;
    Ok(true)
}

/// Has the names that are in `dir` now outlast a power cut. A file that is
/// on the disk whole is lost all the same when the directory it was put in
/// is still to be written.
#[cfg(unix)]
pub fn keep_names(dir: &Path) -> Result<(), String> {
    let dir = match dir.as_os_str().is_empty() {
        true => Path::new("."),
        false => dir,
    };
    match fs::File::open(dir).and_then(|d| d.sync_all()) {
        // Some file systems cannot be told to, and say so.
        Err(e) if e.kind() != std::io::ErrorKind::InvalidInput => {
            return Err(format!("{}: {e}", dir.display()))
        }
        _ => {}
    }
    #[cfg(test)]
    KEPT.with_borrow_mut(|k| k.push((dir.to_path_buf(), names(dir))));
    Ok(())
}

#[cfg(not(unix))]
pub fn keep_names(_: &Path) -> Result<(), String> {
    Ok(())
}

#[cfg(test)]
thread_local! {
    /// The directories `keep_names` was asked to keep, with the names each
    /// had then: no test can cut the power.
    pub(crate) static KEPT: std::cell::RefCell<Vec<(PathBuf, Vec<String>)>> =
        const { std::cell::RefCell::new(Vec::new()) };
}

#[cfg(test)]
fn names(dir: &Path) -> Vec<String> {
    let mut names: Vec<String> = fs::read_dir(dir)
        .unwrap()
        .map(|e| e.unwrap().file_name().to_string_lossy().into_owned())
        .collect();
    names.sort();
    names
}

/// Where a file is written before it is put in its place.
fn part_of(path: &Path) -> PathBuf {
    let mut name = std::ffi::OsString::from(".");
    name.push(path.file_name().unwrap_or_default());
    name.push(".part");
    path.with_file_name(name)
}

#[cfg(unix)]
fn widen(file: &fs::File, mode: Mode) -> std::io::Result<()> {
    use std::os::unix::fs::PermissionsExt;
    file.set_permissions(fs::Permissions::from_mode(mode.bits()))
}

#[cfg(not(unix))]
fn widen(_: &fs::File, _: Mode) -> std::io::Result<()> {
    Ok(())
}

#[cfg(unix)]
fn has_mode(path: &Path, mode: Mode) -> bool {
    use std::os::unix::fs::PermissionsExt;
    fs::metadata(path).is_ok_and(|m| m.permissions().mode() & 0o777 == mode.bits())
}

#[cfg(not(unix))]
fn has_mode(_: &Path, _: Mode) -> bool {
    true
}

/// Whether users of the machine other than its owner may do anything with
/// `path`.
#[cfg(unix)]
pub fn others_may(path: &Path) -> bool {
    use std::os::unix::fs::PermissionsExt;
    fs::metadata(path).is_ok_and(|m| m.permissions().mode() & 0o077 != 0)
}

#[cfg(not(unix))]
pub fn others_may(_: &Path) -> bool {
    false
}

/// Leaves `path`, a file or a directory, to its owner alone.
#[cfg(unix)]
pub fn close(path: &Path) -> Result<(), String> {
    use std::os::unix::fs::PermissionsExt;
    let mode = if path.is_dir() { 0o700 } else { 0o600 };
    fs::set_permissions(path, fs::Permissions::from_mode(mode))
        .map_err(|e| format!("{}: {e}", path.display()))
}

#[cfg(not(unix))]
pub fn close(_: &Path) -> Result<(), String> {
    Ok(())
}

/// The files under `dir`, at any depth, sorted. None when it is not there.
pub fn walk(dir: &Path) -> Vec<PathBuf> {
    let mut found = Vec::new();
    let Ok(entries) = fs::read_dir(dir) else {
        return found;
    };
    for e in entries.flatten() {
        let p = e.path();
        match e.file_type() {
            Ok(t) if t.is_dir() => found.extend(walk(&p)),
            Ok(_) => found.push(p),
            Err(_) => {}
        }
    }
    found.sort();
    found
}

/// A new empty directory for a test, removed when the test is done with it.
#[cfg(test)]
pub(crate) struct Scratch(PathBuf);

#[cfg(test)]
impl Scratch {
    pub fn new(name: &str) -> Scratch {
        let dir = std::env::temp_dir().join(format!("zerg-{name}-{}", std::process::id()));
        let _ = fs::remove_dir_all(&dir);
        fs::create_dir_all(&dir).unwrap();
        Scratch(dir)
    }
}

#[cfg(test)]
impl std::ops::Deref for Scratch {
    type Target = Path;
    fn deref(&self) -> &Path {
        &self.0
    }
}

#[cfg(test)]
impl Drop for Scratch {
    fn drop(&mut self) {
        let _ = fs::remove_dir_all(&self.0);
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn the_same_text_again_touches_nothing() {
        let dir = Scratch::new("files-same");
        let p = dir.join("a");
        assert!(write(&p, "one", Mode::Public).unwrap());
        let before = fs::metadata(&p).unwrap().modified().unwrap();
        std::thread::sleep(std::time::Duration::from_millis(20));
        assert!(!write(&p, "one", Mode::Public).unwrap());
        assert_eq!(fs::metadata(&p).unwrap().modified().unwrap(), before);
        assert!(write(&p, "two", Mode::Public).unwrap());
        assert_eq!(fs::read_to_string(&p).unwrap(), "two");
        // Nothing is left beside it.
        assert_eq!(walk(&dir), [p]);
    }

    #[cfg(unix)]
    #[test]
    fn modes_are_what_was_asked_whatever_was_there() {
        use std::os::unix::fs::PermissionsExt;
        let dir = Scratch::new("files-mode");
        let mode = |p: &Path| fs::metadata(p).unwrap().permissions().mode() & 0o777;
        let set = |p: &Path, m| fs::set_permissions(p, fs::Permissions::from_mode(m)).unwrap();
        let p = dir.join("secret");
        write(&p, "x", Mode::Private).unwrap();
        assert_eq!(mode(&p), 0o600);
        // The same text, but others were let in: narrowed again.
        set(&p, 0o644);
        assert!(write(&p, "x", Mode::Private).unwrap());
        assert_eq!(mode(&p), 0o600);
        // A public file is readable though the umask would have hidden it.
        set(&p, 0o600);
        assert!(write(&p, "x", Mode::Public).unwrap());
        assert_eq!(mode(&p), 0o644);

        let d = dir.join("secrets");
        fs::create_dir(&d).unwrap();
        set(&d, 0o755);
        make_private_dir(&d).unwrap();
        assert_eq!(mode(&d), 0o700);
    }

    /// The directories kept since this was last asked, with their names.
    #[cfg(unix)]
    fn kept() -> Vec<(PathBuf, Vec<String>)> {
        KEPT.take()
    }

    #[cfg(unix)]
    #[test]
    fn a_name_is_kept_once_it_is_there() {
        let dir = Scratch::new("files-kept");
        let names = |all: &[&str]| all.iter().map(|n| n.to_string()).collect::<Vec<_>>();
        kept();
        write(&dir.join("a"), "one", Mode::Private).unwrap();
        // After it has its name, and not while it has the other.
        assert_eq!(kept(), [(dir.to_path_buf(), names(&["a"]))]);

        let deep = dir.join("x/y");
        make_private_dir(&deep).unwrap();
        assert_eq!(
            kept(),
            [
                (dir.join("x"), names(&["y"])),
                (dir.to_path_buf(), names(&["a", "x"])),
            ]
        );
        make_dir(&deep).unwrap();
        assert_eq!(kept(), [], "there was nothing new");
        // Here, without a word before it, is a directory too.
        keep_names(Path::new("")).unwrap();
        assert_eq!(kept()[0].0, Path::new("."));
        assert!(keep_names(&dir.join("nowhere")).is_err());
    }

    #[test]
    fn a_part_left_behind_is_in_no_ones_way() {
        let dir = Scratch::new("files-part");
        let p = dir.join("a");
        fs::write(part_of(&p), "half").unwrap();
        write(&p, "whole", Mode::Private).unwrap();
        assert_eq!(fs::read_to_string(&p).unwrap(), "whole");
        assert!(!part_of(&p).exists());
    }

    #[cfg(unix)]
    #[test]
    fn a_folder_is_its_owners_or_that_of_what_it_will_be_in() {
        use std::os::unix::fs::MetadataExt;
        let dir = Scratch::new("files-whose");
        let m = fs::metadata(&*dir).unwrap();
        let mine = format!("{}:{}", m.uid(), m.gid());
        if m.uid() != 0 {
            assert_eq!(whose_is(&dir, (7, 8)), mine);
            assert_eq!(whose_is(&dir.join("not/there/yet"), (7, 8)), mine);
        }
        // Root's: it is for who asked, and never for root.
        let of = anyone_but_root;
        assert_eq!(of(Some((5, 6)), (7, 8)), "5:6");
        assert_eq!(of(Some((0, 0)), (7, 8)), "7:8");
        assert_eq!(of(Some((0, 0)), (0, 0)), "10005:10005");
        assert_eq!(of(None, (0, 6)), "10005:10005");
    }
}
