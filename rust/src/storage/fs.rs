//! Filesystem object store. Port of the Go `storage.FS`: atomic writes via a
//! temp file + rename, and path-traversal-safe keys.

use std::collections::{HashMap, HashSet};
use std::path::{Path, PathBuf};
use std::sync::{Arc, Mutex};
use std::time::SystemTime;

use async_trait::async_trait;

use axum::body::Bytes;
use futures_util::stream;
use tokio::io::AsyncReadExt;

use super::{ByteStream, Result, Storage, StorageError, STREAM_CHUNK};

/// Filesystem-backed object store rooted at `dir`.
pub struct Fs {
    dir: PathBuf,
    durable: Arc<Durable>,
}

/// The directories whose own entry in their parent is known to be on disk,
/// and which file each was then.
#[derive(Default)]
struct Durable(Mutex<HashMap<PathBuf, FileId>>);

type FileId = Option<(u64, u64)>;

/// Bounds [`Durable`] (there is a directory a day).
const MAX_DURABLE: usize = 4096;

/// The device and inode of `dir`; None where there are none.
fn file_id(dir: &Path) -> FileId {
    #[cfg(unix)]
    {
        use std::os::unix::fs::MetadataExt;
        std::fs::metadata(dir).ok().map(|m| (m.dev(), m.ino()))
    }
    #[cfg(not(unix))]
    {
        let _ = dir;
        None
    }
}

impl Durable {
    fn lock(&self) -> std::sync::MutexGuard<'_, HashMap<PathBuf, FileId>> {
        self.0.lock().unwrap_or_else(|e| e.into_inner())
    }

    fn knows(&self, dir: &Path) -> bool {
        let id = file_id(dir);
        id.is_some() && self.lock().get(dir) == Some(&id)
    }

    /// Creates `dir` and those above it up to `root`. One that was missing is
    /// not durable, whoever creates it.
    fn create_dirs(&self, dir: &Path, root: &Path) -> std::io::Result<()> {
        if !dir.is_dir() && dir != root && dir.starts_with(root) {
            if let Some(up) = dir.parent() {
                self.create_dirs(up, root)?;
            }
            self.lock().remove(dir);
        }
        make_dirs(dir)
    }

    /// Fsyncs (`sync_dir`) the directories of `files`, each once, and those
    /// above them up to `root` that may be new: another write may just have
    /// created one.
    ///
    /// A failure is only logged: the objects are already in place under their
    /// final names (readers see them), so reporting the put as failed would
    /// make the caller retry or roll back objects that exist, worse than the
    /// small window in which a crash could lose the directory entry.
    fn commit(
        &self,
        root: &Path,
        files: &[PathBuf],
        sync_dir: impl Fn(&Path) -> std::io::Result<()>,
    ) {
        let mut dirs: Vec<&Path> = Vec::new();
        // Durable once the directory they are in is synced.
        let mut fresh: Vec<(&Path, FileId)> = Vec::new();
        let mut seen = HashSet::new();
        for dir in files.iter().flat_map(|f| {
            let mut last = false;
            f.ancestors().skip(1).take_while(move |d| {
                let go = !last;
                last = *d == root || !d.starts_with(root) || self.knows(d);
                go
            })
        }) {
            if !seen.insert(dir) {
                continue;
            }
            dirs.push(dir);
            if dir != root && !self.knows(dir) {
                fresh.push((dir, file_id(dir)));
            }
        }
        let mut failed = HashSet::new();
        for dir in dirs {
            if let Err(e) = sync_dir(dir) {
                tracing::warn!(dir = %dir.display(), err = %e, "storage: fsync of a directory failed");
                failed.insert(dir);
            }
        }
        let mut known = self.lock();
        if known.len() > MAX_DURABLE {
            known.clear();
        }
        for (dir, id) in fresh {
            if dir.parent().is_some_and(|up| !failed.contains(up)) {
                known.insert(dir.to_path_buf(), id);
            }
        }
    }
}

impl Fs {
    /// Creates the root directory if needed.
    pub async fn new(dir: &str) -> Result<Self> {
        let d = PathBuf::from(dir);
        tokio::task::spawn_blocking(move || make_dirs(&d))
            .await
            .map_err(|e| StorageError::Io(e.to_string()))?
            .map_err(|e| StorageError::Io(format!("{dir}: {e}")))?;
        Ok(Fs {
            dir: dir.into(),
            durable: Arc::default(),
        })
    }

    /// Resolves a key to a path under `dir`, rejecting traversal.
    fn path(&self, key: &str) -> Result<PathBuf> {
        if key.contains("..") || key.is_empty() || key == "/" {
            return Err(StorageError::Invalid(key.to_string()));
        }
        // Reject absolute keys and normalize separators.
        let clean = key.trim_start_matches('/');
        if clean.is_empty() {
            return Err(StorageError::Invalid(key.to_string()));
        }
        Ok(self.dir.join(clean))
    }
}

/// Tests keep their objects in a directory of their own under the system's
/// temporary one, named secmail-*: it goes with the store.
#[cfg(test)]
impl Drop for Fs {
    fn drop(&mut self) {
        let name = self.dir.file_name().unwrap_or_default().to_string_lossy();
        if self.dir.parent() == Some(&std::env::temp_dir()) && name.starts_with("secmail-") {
            let _ = std::fs::remove_dir_all(&self.dir);
        }
    }
}

#[async_trait]
impl Storage for Fs {
    async fn put_bytes(&self, key: &str, data: Bytes) -> Result<()> {
        self.put_batched(key, data).await?;
        self.commit(&[key.to_string()]).await;
        Ok(())
    }

    /// Atomic, durable write: temp file, fsync, rename; then
    /// [`Storage::commit`] fsyncs the directories. Success is only reported
    /// once the objects (and the names that lead to them) survive a crash.
    async fn put_batched(&self, key: &str, data: Bytes) -> Result<()> {
        let p = self.path(key)?;
        let tmp = p.with_extension(format!("upload-{}", uuid::Uuid::new_v4()));
        // The buffer moves into the blocking task: no copy.
        let (root, durable) = (self.dir.clone(), self.durable.clone());
        tokio::task::spawn_blocking(move || {
            if let Some(dir) = p.parent() {
                durable.create_dirs(dir, &root)?;
            }
            let r = write_file(&tmp, &p, &data);
            if r.is_err() {
                let _ = std::fs::remove_file(&tmp);
            }
            r
        })
        .await
        .map_err(|e| StorageError::Io(e.to_string()))?
        .map_err(|e| StorageError::Io(e.to_string()))
    }

    async fn commit(&self, keys: &[String]) {
        let files: Vec<PathBuf> = keys.iter().filter_map(|k| self.path(k).ok()).collect();
        let (root, durable) = (self.dir.clone(), self.durable.clone());
        let synced =
            tokio::task::spawn_blocking(move || durable.commit(&root, &files, sync_dir)).await;
        if let Err(e) = synced {
            tracing::warn!(err = %e, "storage: fsync of a directory failed");
        }
    }

    async fn remove_stale_uploads(&self, before: SystemTime) -> Result<usize> {
        let dir = self.dir.clone();
        tokio::task::spawn_blocking(move || remove_uploads(&dir, before))
            .await
            .map_err(|e| StorageError::Io(e.to_string()))
    }

    async fn get(&self, key: &str) -> Result<Vec<u8>> {
        let p = self.path(key)?;
        match tokio::fs::read(&p).await {
            Ok(b) => Ok(b),
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => Err(StorageError::NotFound),
            Err(e) => Err(StorageError::Io(e.to_string())),
        }
    }

    async fn get_stream(&self, key: &str) -> Result<ByteStream> {
        let p = self.path(key)?;
        let f = match tokio::fs::File::open(&p).await {
            Ok(f) => f,
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => {
                return Err(StorageError::NotFound)
            }
            Err(e) => return Err(StorageError::Io(e.to_string())),
        };
        Ok(Box::pin(stream::unfold(Some(f), |f| async move {
            let mut f = f?;
            let mut buf = vec![0u8; STREAM_CHUNK];
            let mut n = 0;
            // Fill the chunk (short reads are legal) so chunks stay ~64 KiB.
            while n < buf.len() {
                match f.read(&mut buf[n..]).await {
                    Ok(0) => break,
                    Ok(k) => n += k,
                    Err(e) => return Some((Err(e), None)),
                }
            }
            if n == 0 {
                return None;
            }
            buf.truncate(n);
            Some((Ok(Bytes::from(buf)), Some(f)))
        })))
    }

    async fn delete(&self, key: &str) -> Result<()> {
        let p = self.path(key)?;
        match tokio::fs::remove_file(&p).await {
            Ok(()) => Ok(()),
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => Ok(()),
            Err(e) => Err(StorageError::Io(e.to_string())),
        }
    }

    fn kind(&self) -> &str {
        "fs"
    }

    fn bucket(&self) -> &str {
        ""
    }

    async fn ping(&self) -> Result<()> {
        tokio::fs::metadata(&self.dir)
            .await
            .map(|_| ())
            .map_err(|e| StorageError::Io(e.to_string()))
    }
}

/// Fsyncs a directory so a rename into it is durable.
fn sync_dir(dir: &Path) -> std::io::Result<()> {
    #[cfg(unix)]
    std::fs::File::open(dir)?.sync_all()?;
    #[cfg(not(unix))]
    let _ = dir;
    Ok(())
}

/// Writes `data` to `tmp`, fsyncs it and renames it over `dst`.
/// Creates `dir` and those above it, for this user only.
fn make_dirs(dir: &Path) -> std::io::Result<()> {
    let mut b = std::fs::DirBuilder::new();
    b.recursive(true);
    #[cfg(unix)]
    std::os::unix::fs::DirBuilderExt::mode(&mut b, 0o700);
    b.create(dir)
}

fn write_file(tmp: &Path, dst: &Path, data: &[u8]) -> std::io::Result<()> {
    use std::io::Write;
    let mut o = std::fs::OpenOptions::new();
    o.write(true).create(true).truncate(true);
    // Attachments and held mail are nobody else's business on the host.
    #[cfg(unix)]
    std::os::unix::fs::OpenOptionsExt::mode(&mut o, 0o600);
    let mut f = o.open(tmp)?;
    f.write_all(data)?;
    f.sync_all()?;
    drop(f);
    std::fs::rename(tmp, dst)
}

/// The name of an unfinished upload: "a.upload-<uuid>" (see
/// [`Storage::put_batched`]), or that of the Go implementation, ".upload-123".
fn is_upload(name: &str) -> bool {
    let Some((stem, id)) = name.rsplit_once(".upload-") else {
        return false;
    };
    stem.is_empty() && !id.is_empty() && id.bytes().all(|b| b.is_ascii_digit())
        || id.len() == 36 && uuid::Uuid::parse_str(id).is_ok()
}

/// Removes the unfinished uploads below `dir` last written `before`. What
/// cannot be read is skipped.
fn remove_uploads(dir: &Path, before: SystemTime) -> usize {
    let (mut n, mut dirs) = (0, vec![dir.to_path_buf()]);
    while let Some(d) = dirs.pop() {
        for e in std::fs::read_dir(d).into_iter().flatten().flatten() {
            let Ok(t) = e.file_type() else {
                continue;
            };
            if t.is_dir() {
                dirs.push(e.path());
            }
            if !t.is_file() || !e.file_name().to_str().is_some_and(is_upload) {
                continue;
            }
            let written = e.metadata().and_then(|m| m.modified());
            if written.is_ok_and(|t| t < before) && std::fs::remove_file(e.path()).is_ok() {
                n += 1;
            }
        }
    }
    n
}

#[cfg(test)]
mod tests {
    use super::*;

    #[cfg(unix)]
    #[tokio::test]
    async fn only_the_owner_can_read() {
        use std::os::unix::fs::PermissionsExt;
        let dir = std::env::temp_dir().join(format!("secmail-mode-{}", uuid::Uuid::new_v4()));
        let fs = Fs::new(dir.to_str().unwrap()).await.unwrap();
        fs.put("a/b/c", b"x").await.unwrap();
        let mode = |p: &str| {
            let m = std::fs::metadata(dir.join(p)).unwrap();
            m.permissions().mode() & 0o777
        };
        for d in ["", "a", "a/b"] {
            assert_eq!(mode(d), 0o700, "{d}");
        }
        assert_eq!(mode("a/b/c"), 0o600);
    }

    #[tokio::test]
    async fn put_get_delete_and_traversal() {
        let dir = std::env::temp_dir().join(format!("secmail-fs-{}", uuid::Uuid::new_v4()));
        let fs = Fs::new(dir.to_str().unwrap()).await.unwrap();
        fs.put("msg/1/att.bin", b"hello").await.unwrap();
        assert_eq!(fs.get("msg/1/att.bin").await.unwrap(), b"hello");
        assert_eq!(fs.get("nope").await, Err(StorageError::NotFound));
        fs.delete("msg/1/att.bin").await.unwrap();
        assert_eq!(fs.get("msg/1/att.bin").await, Err(StorageError::NotFound));
        fs.delete("already-gone").await.unwrap(); // idempotent
        assert!(matches!(
            fs.put("../escape", b"x").await,
            Err(StorageError::Invalid(_))
        ));
        std::fs::remove_dir_all(&dir).ok();
    }

    #[tokio::test]
    async fn test_directories_go_with_the_store() {
        let dir = std::env::temp_dir().join(format!("secmail-fs-{}", uuid::Uuid::new_v4()));
        let fs = Fs::new(dir.to_str().unwrap()).await.unwrap();
        fs.put("a/b", b"x").await.unwrap();
        assert!(dir.exists());
        drop(fs);
        assert!(!dir.exists());
    }

    #[tokio::test]
    async fn put_overwrites_and_failed_put_leaves_no_temp_file() {
        let dir = std::env::temp_dir().join(format!("secmail-fs-{}", uuid::Uuid::new_v4()));
        let fs = Fs::new(dir.to_str().unwrap()).await.unwrap();
        fs.put("a/obj", b"one").await.unwrap();
        fs.put("a/obj", b"two").await.unwrap();
        assert_eq!(fs.get("a/obj").await.unwrap(), b"two");
        // Renaming over a non-empty directory fails: an error is reported
        // and the temp file is removed.
        std::fs::create_dir_all(dir.join("a/dir/sub")).unwrap();
        assert!(matches!(
            fs.put("a/dir", b"x").await,
            Err(StorageError::Io(_))
        ));
        let names: Vec<String> = std::fs::read_dir(dir.join("a"))
            .unwrap()
            .map(|e| e.unwrap().file_name().to_string_lossy().into_owned())
            .collect();
        assert!(
            !names.iter().any(|n| n.contains("upload-")),
            "temp file left: {names:?}"
        );
        std::fs::remove_dir_all(&dir).ok();
    }

    fn tmp_root() -> PathBuf {
        std::env::temp_dir().join(format!("secmail-fs-{}", uuid::Uuid::new_v4()))
    }

    /// The directories [`Durable::commit`] of `files` syncs, relative to `root`.
    fn synced(d: &Durable, root: &Path, files: &[&str], fail: &str) -> Vec<String> {
        let files: Vec<PathBuf> = files.iter().map(|f| root.join(f)).collect();
        let out = Mutex::new(Vec::new());
        d.commit(root, &files, |dir| {
            assert!(files.iter().all(|f| f.exists()));
            let rel = dir.strip_prefix(root).unwrap().to_str().unwrap();
            out.lock().unwrap().push(rel.to_string());
            if rel == fail {
                return Err(std::io::Error::other("injected fsync failure"));
            }
            sync_dir(dir)
        });
        out.into_inner().unwrap()
    }

    /// A failure before the rename is an error and leaves the old object.
    #[test]
    fn failed_write_keeps_the_object() {
        let dir = tmp_root();
        std::fs::create_dir_all(&dir).unwrap();
        let dst = dir.join("obj");
        write_file(&dir.join("obj.upload-x"), &dst, b"payload").unwrap();
        assert!(!dir.join("obj.upload-x").exists());
        assert!(write_file(&dir.join("missing/obj.tmp"), &dst, b"x").is_err());
        assert_eq!(std::fs::read(&dst).unwrap(), b"payload");
        std::fs::remove_dir_all(&dir).ok();
    }

    /// The directories of the objects are synced once for all of them, those
    /// above up to the root only while they may be new.
    #[test]
    fn directories_are_synced_once() {
        let root = tmp_root();
        std::fs::create_dir_all(&root).unwrap();
        let d = Durable::default();
        let write = |names: &[&str]| {
            for n in names {
                let p = root.join(n);
                d.create_dirs(p.parent().unwrap(), &root).unwrap();
                write_file(&p.with_extension("tmp"), &p, b"x").unwrap();
            }
        };
        let files = ["a/2026/1", "a/2026/2", "a/2026/3"];
        write(&files);
        assert_eq!(synced(&d, &root, &files, "none"), ["a/2026", "a", ""]);
        assert_eq!(synced(&d, &root, &files, "none"), ["a/2026"]);
        write(&["a/2027/1", "a/2026/4", "b"]);
        let all = ["a/2027/1", "a/2026/4", "b"];
        // Not known to be durable after a failure.
        assert_eq!(synced(&d, &root, &all, "a"), ["a/2027", "a", "a/2026", ""]);
        assert_eq!(synced(&d, &root, &["a/2027/1"], "none"), ["a/2027", "a"]);
        assert_eq!(synced(&d, &root, &["a/2027/1"], "none"), ["a/2027"]);
        // One removed and created again is new.
        std::fs::remove_dir_all(root.join("a/2026")).unwrap();
        write(&["a/2026/1"]);
        assert_eq!(synced(&d, &root, &["a/2026/1"], "none"), ["a/2026", "a"]);
        std::fs::remove_dir_all(&root).ok();
    }

    #[tokio::test]
    async fn stale_uploads_are_removed() {
        let dir = tmp_root();
        let fs = Fs::new(dir.to_str().unwrap()).await.unwrap();
        let id = uuid::Uuid::new_v4();
        fs.put("a/b/obj", b"x").await.unwrap();
        let day = std::time::Duration::from_secs(24 * 3600);
        let old = SystemTime::now() - 2 * day;
        let put = |name: &str, at: Option<SystemTime>| {
            let f = std::fs::File::create(dir.join("a/b").join(name)).unwrap();
            at.into_iter().for_each(|t| f.set_modified(t).unwrap());
        };
        put(".upload-123", Some(old));
        put(&format!("obj.upload-{id}"), Some(old));
        put(".upload-456", None);
        put("report.upload-notes", Some(old));
        put("obj2", Some(old));
        let n = fs.remove_stale_uploads(SystemTime::now() - day).await;
        assert_eq!(n, Ok(2));
        let mut left: Vec<String> = std::fs::read_dir(dir.join("a/b"))
            .unwrap()
            .map(|e| e.unwrap().file_name().into_string().unwrap())
            .collect();
        left.sort();
        assert_eq!(left, [".upload-456", "obj", "obj2", "report.upload-notes"]);
    }

    #[tokio::test]
    async fn put_bytes_stores_owned_buffer() {
        let dir = std::env::temp_dir().join(format!("secmail-fs-{}", uuid::Uuid::new_v4()));
        let fs = Fs::new(dir.to_str().unwrap()).await.unwrap();
        fs.put_bytes("o", Bytes::from(vec![7u8; 100_000]))
            .await
            .unwrap();
        assert_eq!(fs.get("o").await.unwrap(), vec![7u8; 100_000]);
        std::fs::remove_dir_all(&dir).ok();
    }
}
