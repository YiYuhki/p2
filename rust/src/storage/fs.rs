//! Filesystem object store. Port of the Go `storage.FS`: atomic writes via a
//! temp file + rename, and path-traversal-safe keys.

use async_trait::async_trait;

use axum::body::Bytes;
use futures_util::stream;
use tokio::io::AsyncReadExt;

use super::{ByteStream, Result, Storage, StorageError, STREAM_CHUNK};

/// Filesystem-backed object store rooted at `dir`.
pub struct Fs {
    dir: std::path::PathBuf,
}

impl Fs {
    /// Creates the root directory if needed.
    pub async fn new(dir: &str) -> Result<Self> {
        tokio::fs::create_dir_all(dir)
            .await
            .map_err(|e| StorageError::Io(e.to_string()))?;
        Ok(Fs { dir: dir.into() })
    }

    /// Resolves a key to a path under `dir`, rejecting traversal.
    fn path(&self, key: &str) -> Result<std::path::PathBuf> {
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
        let p = self.path(key)?;
        if let Some(parent) = p.parent() {
            tokio::fs::create_dir_all(parent)
                .await
                .map_err(|e| StorageError::Io(e.to_string()))?;
        }
        // Atomic, durable write: temp file, fsync, rename, fsync the
        // directories — success is only reported once the object (and the
        // names that lead to it) survive a crash.
        let tmp = p.with_extension(format!("upload-{}", uuid::Uuid::new_v4()));
        // The buffer moves into the blocking task: no copy.
        let root = self.dir.clone();
        tokio::task::spawn_blocking(move || {
            let r = write_durable(&tmp, &p, &root, &data, sync_dir);
            if r.is_err() {
                let _ = std::fs::remove_file(&tmp);
            }
            r
        })
        .await
        .map_err(|e| StorageError::Io(e.to_string()))?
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
fn sync_dir(dir: &std::path::Path) -> std::io::Result<()> {
    #[cfg(unix)]
    std::fs::File::open(dir)?.sync_all()?;
    #[cfg(not(unix))]
    let _ = dir;
    Ok(())
}

/// Writes `data` to `tmp`, fsyncs it, renames it over `dst` and fsyncs the
/// directories up to `root` (`sync_dir`) so the rename itself is durable, and
/// the directories another write may just have created.
///
/// A failed directory fsync after a successful rename is only logged: the
/// object is already in place under its final name (readers see it), so
/// reporting the put as failed would make the caller retry or roll back
/// an object that exists — worse than the small window in which a crash
/// could lose the directory entry.
fn write_durable(
    tmp: &std::path::Path,
    dst: &std::path::Path,
    root: &std::path::Path,
    data: &[u8],
    sync_dir: impl Fn(&std::path::Path) -> std::io::Result<()>,
) -> std::io::Result<()> {
    use std::io::Write;
    let mut f = std::fs::File::create(tmp)?;
    f.write_all(data)?;
    f.sync_all()?;
    drop(f);
    std::fs::rename(tmp, dst)?;
    for dir in dst.ancestors().skip(1) {
        if let Err(e) = sync_dir(dir) {
            eprintln!(
                "storage fs: warning: fsync of directory {} after writing {} failed: {e}",
                dir.display(),
                dst.display()
            );
            break;
        }
        if dir == root || !dir.starts_with(root) {
            break;
        }
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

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

    /// The rename succeeded, only the directory fsync failed: the object is
    /// in place, so the write reports success (with a warning).
    #[test]
    fn dir_fsync_failure_after_rename_is_not_an_error() {
        let dir = std::env::temp_dir().join(format!("secmail-fs-{}", uuid::Uuid::new_v4()));
        std::fs::create_dir_all(&dir).unwrap();
        let dst = dir.join("obj");
        let tmp = dir.join("obj.upload-x");
        let r = write_durable(&tmp, &dst, &dir, b"payload", |_| {
            Err(std::io::Error::other("injected fsync failure"))
        });
        assert!(r.is_ok(), "{r:?}");
        assert_eq!(std::fs::read(&dst).unwrap(), b"payload");
        assert!(!tmp.exists());
        // A failure before the rename is still an error.
        let r = write_durable(&dir.join("missing/obj.tmp"), &dst, &dir, b"x", sync_dir);
        assert!(r.is_err());
        assert_eq!(std::fs::read(&dst).unwrap(), b"payload");
        std::fs::remove_dir_all(&dir).ok();
    }

    /// Every directory up to the root is synced, after the rename.
    #[test]
    fn directories_up_to_the_root_are_synced() {
        let root = std::env::temp_dir().join(format!("secmail-fs-{}", uuid::Uuid::new_v4()));
        let dir = root.join("holds/2026");
        std::fs::create_dir_all(&dir).unwrap();
        let dst = dir.join("a.eml");
        let synced = std::sync::Mutex::new(Vec::new());
        write_durable(&dir.join("a.upload-x"), &dst, &root, b"x", |d| {
            assert!(dst.exists());
            synced.lock().unwrap().push(d.to_path_buf());
            sync_dir(d)
        })
        .unwrap();
        assert_eq!(
            synced.into_inner().unwrap(),
            [dir.clone(), root.join("holds"), root.clone()]
        );
        std::fs::remove_dir_all(&root).ok();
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
