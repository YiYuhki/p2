//! Private directories for the files external tools read and write. They hold
//! decrypted attachments, in a directory of their own below one that belongs to
//! this process ([`PREFIX`]*). The process holds a lock (flock) on it, so after
//! a crash the next one can tell it from the directory of a process that runs,
//! also one in another container that shares the file system. Leftovers of the
//! Go version are recognized too.

use std::fs::{DirBuilder, File};
use std::io;
use std::os::unix::fs::{DirBuilderExt, MetadataExt};
use std::path::{Path, PathBuf};
use std::sync::{Mutex, MutexGuard};
use std::time::{Duration, SystemTime};

use rustix::fs::{flock, FlockOperation, Mode, OFlags};

const PREFIX: &str = "secmail-conv-";
/// Names the directory until it is locked.
const NEW: &str = ".secmail-new-";
/// The age from which a directory that an older version made (which holds no
/// lock) is taken to be left over: no tool runs that long.
const STALE: Duration = Duration::from_secs(3600);

/// The directory of this process, while somebody uses it.
struct Base {
    dir: PathBuf,
    _lock: File,
    users: usize,
}

static BASE: Mutex<Option<Base>> = Mutex::new(None);

fn base() -> MutexGuard<'static, Option<Base>> {
    BASE.lock().unwrap_or_else(|e| e.into_inner())
}

/// An empty private directory, removed when it is dropped.
#[derive(Debug)]
pub(super) struct WorkDir(PathBuf);

fn make_dir(parent: &Path, prefix: &str) -> io::Result<PathBuf> {
    loop {
        let dir = parent.join(format!("{prefix}{:016x}", rand::random::<u64>()));
        match DirBuilder::new().mode(0o700).create(&dir) {
            Err(e) if e.kind() == io::ErrorKind::AlreadyExists => {}
            res => return res.map(|()| dir),
        }
    }
}

fn lock(dir: &Path) -> io::Result<(File, bool)> {
    let flags = OFlags::RDONLY | OFlags::DIRECTORY | OFlags::NOFOLLOW | OFlags::CLOEXEC;
    let f = File::from(rustix::fs::open(dir, flags, Mode::empty())?);
    let locked = flock(&f, FlockOperation::NonBlockingLockExclusive).is_ok();
    Ok((f, locked))
}

fn new_base(parent: &Path) -> io::Result<(PathBuf, File)> {
    let dir = make_dir(parent, NEW)?;
    let made = || {
        // Where the file system has no locks, `remove_stale` gets none either
        // and leaves the directory alone.
        let (f, _) = lock(&dir)?;
        let name = dir.file_name().and_then(|n| n.to_str()).unwrap_or("");
        let own = parent.join(format!("{PREFIX}{}", name.trim_start_matches(NEW)));
        std::fs::rename(&dir, &own)?;
        Ok((own, f))
    };
    made().inspect_err(|_: &io::Error| drop(std::fs::remove_dir(&dir)))
}

impl WorkDir {
    pub fn new() -> io::Result<WorkDir> {
        let mut b = base();
        if let Some(b) = b.as_mut() {
            if let Ok(dir) = make_dir(&b.dir, "") {
                b.users += 1;
                return Ok(WorkDir(dir));
            }
        }
        // (Also: somebody cleaned up /tmp.)
        let (own, lock) = new_base(&std::env::temp_dir())?;
        let users = b.as_ref().map_or(0, |b| b.users);
        let dir = make_dir(&own, "")?;
        *b = Some(Base {
            dir: own,
            _lock: lock,
            users: users + 1,
        });
        Ok(WorkDir(dir))
    }

    pub fn path(&self) -> &Path {
        &self.0
    }

    /// Writes a file into the directory.
    pub fn write(&self, name: &str, data: &[u8]) -> io::Result<PathBuf> {
        use std::io::Write;
        use std::os::unix::fs::OpenOptionsExt;
        let path = self.0.join(name);
        let mut o = std::fs::OpenOptions::new();
        let mut f = o.write(true).create_new(true).mode(0o600).open(&path)?;
        f.write_all(data)?;
        Ok(path)
    }
}

impl Drop for WorkDir {
    fn drop(&mut self) {
        // (A tool may have made directories nobody may enter.)
        if std::fs::remove_dir_all(&self.0).is_err() && self.0.exists() {
            open_up(&self.0);
            let _ = std::fs::remove_dir_all(&self.0);
        }
        let mut b = base();
        let Some(s) = b.as_mut() else { return };
        s.users -= 1;
        if s.users == 0 {
            let _ = std::fs::remove_dir(&s.dir);
            *b = None;
        }
    }
}

/// Lets this process enter every directory below `dir`.
fn open_up(dir: &Path) {
    use std::os::unix::fs::PermissionsExt;
    let mut todo = vec![dir.to_path_buf()];
    while let Some(d) = todo.pop() {
        let _ = std::fs::set_permissions(&d, std::fs::Permissions::from_mode(0o700));
        let entries = std::fs::read_dir(&d).into_iter().flatten().flatten();
        todo.extend(
            entries
                .filter(|e| e.file_type().is_ok_and(|t| t.is_dir()))
                .map(|e| e.path()),
        );
    }
}

/// Removes the directories of decrypted attachments that dead processes left
/// behind, and returns how many. For the start of the gateway.
pub fn remove_stale_temp() -> usize {
    remove_stale_in(&std::env::temp_dir())
}

fn remove_stale_in(parent: &Path) -> usize {
    let entries = std::fs::read_dir(parent).into_iter().flatten().flatten();
    entries
        .filter(|e| {
            let name = e.file_name();
            let name = name.to_string_lossy();
            (name.starts_with(PREFIX) || name.starts_with(NEW)) && remove_stale(&e.path())
        })
        .count()
}

fn remove_stale(dir: &Path) -> bool {
    let Ok(m) = std::fs::symlink_metadata(dir) else {
        return false;
    };
    if !m.is_dir() || m.uid() != rustix::process::geteuid().as_raw() {
        return false;
    }
    let Ok((_lock, true)) = lock(dir) else {
        return false; // its process runs
    };
    // Not locked: a directory of the present layout belongs to a dead process,
    // anything else only by its age.
    let age = m
        .modified()
        .ok()
        .and_then(|t| SystemTime::now().duration_since(t).ok());
    if !own_layout(dir) && age.unwrap_or_default() < STALE {
        return false;
    }
    std::fs::remove_dir_all(dir).is_ok()
}

/// A process directory (it holds directories only), which was locked before it
/// got its name. Older versions kept the files in it.
fn own_layout(dir: &Path) -> bool {
    let name = dir.file_name().unwrap_or_default().to_string_lossy();
    let Ok(entries) = std::fs::read_dir(dir) else {
        return false;
    };
    let kinds: Vec<bool> = entries
        .map(|e| e.and_then(|e| e.file_type()).is_ok_and(|t| t.is_dir()))
        .collect();
    name.starts_with(PREFIX) && !kinds.is_empty() && kinds.into_iter().all(|d| d)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn stale_directories_are_removed() {
        let tmp = make_dir(&std::env::temp_dir(), "secmail-test-").unwrap();
        let mk = |name: &str, old: bool, file: &str| {
            let f = tmp.join(name).join(file);
            std::fs::create_dir_all(f.parent().unwrap()).unwrap();
            std::fs::write(&f, "x").unwrap();
            if old {
                let then = SystemTime::now() - 2 * STALE;
                File::open(tmp.join(name))
                    .unwrap()
                    .set_modified(then)
                    .unwrap();
            }
            tmp.join(name)
        };
        let (mine, lock) = new_base(&tmp).unwrap();
        std::fs::create_dir(mine.join("1")).unwrap();
        let dead = mk("secmail-conv-1", false, "9/in.pdf");
        let old = mk("secmail-conv-2", true, "in.pdf");
        let new = mk("secmail-conv-3", false, "in.pdf");
        let foreign = mk("secmail-other", true, "in.pdf");
        std::os::unix::fs::symlink(&foreign, tmp.join("secmail-conv-4")).unwrap();
        assert_eq!(remove_stale_in(&tmp), 2);
        for (dir, there) in [
            (&mine, true),
            (&dead, false),
            (&old, false),
            (&new, true),
            (&foreign, true),
        ] {
            assert_eq!(dir.exists(), there, "{dir:?}");
        }
        drop(lock);
        // (A child that another test starts right now has the lock too, until
        // it runs its program.)
        let start = std::time::Instant::now();
        while remove_stale_in(&tmp) == 0 {
            assert!(start.elapsed().as_secs() < 10);
            std::thread::sleep(std::time::Duration::from_millis(10));
        }
        assert!(!mine.exists());
        std::fs::remove_dir_all(&tmp).unwrap();
    }

    #[test]
    fn work_directories_are_private_and_go_away() {
        let d = WorkDir::new().unwrap();
        let f = d.write("a", b"x").unwrap();
        assert_eq!(std::fs::metadata(&f).unwrap().mode() & 0o777, 0o600);
        assert_eq!(std::fs::metadata(d.path()).unwrap().mode() & 0o777, 0o700);
        let sub = d.path().join("closed/in");
        std::fs::create_dir_all(&sub).unwrap();
        use std::os::unix::fs::PermissionsExt;
        std::fs::set_permissions(sub.parent().unwrap(), std::fs::Permissions::from_mode(0o0))
            .unwrap();
        let path = d.path().to_path_buf();
        drop(d);
        assert!(!path.exists());
    }
}
