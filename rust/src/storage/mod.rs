//! Object storage for quarantined attachments and held messages. Port of the Go
//! `internal/storage`: an async `Storage` trait, a filesystem backend, an
//! S3 / MinIO backend and an at-rest AES-256-GCM encryption wrapper.

use std::pin::Pin;
use std::sync::Arc;

use async_trait::async_trait;
use axum::body::Bytes;
use futures_util::stream::{self, Stream, StreamExt};

mod creds;
pub mod encrypt;
pub mod fs;
pub mod s3;
mod sigv4;

pub use encrypt::Encryptor;
pub use fs::Fs;
pub use s3::S3;

#[derive(Debug, PartialEq, Eq)]
pub enum StorageError {
    NotFound,
    Invalid(String),
    Io(String),
}

impl std::fmt::Display for StorageError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            StorageError::NotFound => write!(f, "storage: not found"),
            StorageError::Invalid(k) => write!(f, "storage: invalid key {k:?}"),
            StorageError::Io(e) => write!(f, "storage: {e}"),
        }
    }
}
impl std::error::Error for StorageError {}

pub type Result<T> = std::result::Result<T, StorageError>;

/// A streamed object body. An `Err` item aborts the stream (e.g. a truncated
/// or tampered encrypted object); consumers must not treat what came before
/// it as a complete object.
pub type ByteStream = Pin<Box<dyn Stream<Item = std::io::Result<Bytes>> + Send>>;

/// Read size used by the streaming paths.
pub const STREAM_CHUNK: usize = 64 * 1024;

/// Object store. Writes take whole byte slices (attachments are bounded);
/// reads can be streamed with [`Storage::get_stream`] so large downloads are
/// not buffered in memory.
#[async_trait]
pub trait Storage: Send + Sync {
    /// Stores an owned buffer; backends may keep it without copying.
    async fn put_bytes(&self, key: &str, data: Bytes) -> Result<()>;
    /// Stores a borrowed slice (copied once into a [`Bytes`]).
    async fn put(&self, key: &str, data: &[u8]) -> Result<()> {
        self.put_bytes(key, Bytes::copy_from_slice(data)).await
    }
    async fn get(&self, key: &str) -> Result<Vec<u8>>;
    /// Streams an object. The default buffers [`Storage::get`]; backends
    /// override it to read incrementally. Lookup errors (not found, invalid
    /// key) are returned here, not as stream items.
    async fn get_stream(&self, key: &str) -> Result<ByteStream> {
        let data = self.get(key).await?;
        Ok(Box::pin(stream::once(async move { Ok(Bytes::from(data)) })))
    }
    async fn delete(&self, key: &str) -> Result<()>;
    /// [`Storage::put_bytes`] of an object of a [`Batch`]: what can be done
    /// once for all of them may be left to [`Storage::commit`].
    async fn put_batched(&self, key: &str, data: Bytes) -> Result<()> {
        self.put_bytes(key, data).await
    }
    /// Returns once the objects put with [`Storage::put_batched`] are durable.
    async fn commit(&self, _keys: &[String]) {}
    /// Removes what uploads cut short by a crash left before the given time;
    /// returns how many there were.
    async fn remove_stale_uploads(&self, _before: std::time::SystemTime) -> Result<usize> {
        Ok(0)
    }
    /// Backend type ("fs", "s3"; "fs+aes-gcm" when encrypted at rest), published
    /// in analysis jobs.
    fn kind(&self) -> &str;
    fn bucket(&self) -> &str;
    async fn ping(&self) -> Result<()>;
}

/// The configured storage, without encryption.
pub async fn open(cfg: &crate::config::Storage) -> Result<Arc<dyn Storage>> {
    if cfg.kind != "s3" {
        return Ok(Arc::new(Fs::new(cfg.dir()).await?));
    }
    let c = &cfg.s3;
    let s3 = S3::open(s3::Options {
        endpoint: c.endpoint.clone(),
        region: c.region.clone(),
        bucket: c.bucket.clone(),
        access_key: c.access_key.clone(),
        secret_key: c.secret_key.clone(),
        use_ssl: c.use_ssl,
    });
    Ok(Arc::new(s3.await?))
}

/// Stores the objects of one message: what makes them durable is done once for
/// all of them where the backend can (see [`Fs`]). None counts as stored until
/// [`Batch::commit`] returns; [`Batch::abort`] removes them.
pub struct Batch<'a> {
    s: &'a dyn Storage,
    keys: Vec<String>,
}

impl<'a> Batch<'a> {
    pub fn new(s: &'a dyn Storage) -> Self {
        Batch {
            s,
            keys: Vec::new(),
        }
    }

    pub async fn put(&mut self, key: &str, data: Bytes) -> Result<()> {
        self.s.put_batched(key, data).await?;
        self.keys.push(key.to_string());
        Ok(())
    }

    pub async fn commit(&self) {
        if !self.keys.is_empty() {
            self.s.commit(&self.keys).await;
        }
    }

    pub async fn abort(self) {
        for k in &self.keys {
            if let Err(e) = self.s.delete(k).await {
                tracing::warn!(key = %k, err = %e, "storage: cleanup: delete object");
            }
        }
    }
}

/// Wraps a [`Storage`] so object bodies are encrypted at rest with AES-256-GCM,
/// using the same framing as the Go `storage.Encrypted` (writes v2 with the
/// object key bound into the AAD; reads v1 and v2).
pub struct Encrypted {
    inner: Arc<dyn Storage>,
    enc: Encryptor,
    kind: String,
}

impl Encrypted {
    /// Wraps `inner`; `key` must be exactly 32 bytes.
    pub fn new(inner: Arc<dyn Storage>, key: &[u8]) -> Result<Self> {
        let enc = Encryptor::new(key).map_err(|e| StorageError::Invalid(e.to_string()))?;
        // Jobs advertise the wrapped kind ("fs+aes-gcm") so an analyzer that
        // reads the object store directly never mistakes ciphertext for the
        // attachment: it must use the content API (which decrypts).
        let kind = format!("{}{ENCRYPTED_KIND_SUFFIX}", inner.kind());
        Ok(Encrypted { inner, enc, kind })
    }
}

#[async_trait]
impl Storage for Encrypted {
    async fn put_bytes(&self, key: &str, data: Bytes) -> Result<()> {
        let ct = self.enc.encrypt(&data, key);
        drop(data);
        self.inner.put_bytes(key, Bytes::from(ct)).await
    }
    async fn put_batched(&self, key: &str, data: Bytes) -> Result<()> {
        let ct = self.enc.encrypt(&data, key);
        drop(data);
        self.inner.put_batched(key, Bytes::from(ct)).await
    }
    async fn commit(&self, keys: &[String]) {
        self.inner.commit(keys).await
    }
    async fn remove_stale_uploads(&self, before: std::time::SystemTime) -> Result<usize> {
        self.inner.remove_stale_uploads(before).await
    }
    async fn get(&self, key: &str) -> Result<Vec<u8>> {
        let ct = self.inner.get(key).await?;
        self.enc
            .decrypt(&ct, key)
            .map_err(|e| StorageError::Io(e.to_string()))
    }
    async fn get_stream(&self, key: &str) -> Result<ByteStream> {
        let inner = self.inner.get_stream(key).await?;
        Ok(decrypt_stream(inner, self.enc.stream_decryptor(key)))
    }
    async fn delete(&self, key: &str) -> Result<()> {
        self.inner.delete(key).await
    }
    fn kind(&self) -> &str {
        &self.kind
    }
    fn bucket(&self) -> &str {
        self.inner.bucket()
    }
    async fn ping(&self) -> Result<()> {
        self.inner.ping().await
    }
}

/// Appended to the backend kind published in analysis jobs when objects are
/// encrypted at rest (e.g. "fs+aes-gcm"): a direct reader would see
/// ciphertext and must fetch `content_url` instead.
pub const ENCRYPTED_KIND_SUFFIX: &str = "+aes-gcm";

/// Decrypts a framed ciphertext stream frame by frame. Ends with an error
/// item when the input stops before the final frame or fails authentication.
fn decrypt_stream(inner: ByteStream, dec: encrypt::StreamDecryptor) -> ByteStream {
    let io_err = |e: encrypt::Error| std::io::Error::other(e.to_string());
    Box::pin(stream::unfold(
        Some((inner, dec)),
        move |state| async move {
            let (mut inner, mut dec) = state?;
            loop {
                match dec.next_frame() {
                    Err(e) => return Some((Err(io_err(e)), None)),
                    Ok(Some(pt)) => {
                        if dec.is_done() {
                            // Final frame: emit it and stop (trailing bytes ignored).
                            return Some((Ok(Bytes::from(pt)), None));
                        }
                        if pt.is_empty() {
                            continue;
                        }
                        return Some((Ok(Bytes::from(pt)), Some((inner, dec))));
                    }
                    Ok(None) => {}
                }
                match inner.next().await {
                    Some(Ok(b)) => dec.push(&b),
                    Some(Err(e)) => return Some((Err(e), None)),
                    None => {
                        let e = dec.finish().err().unwrap_or(encrypt::Error::Truncated);
                        return Some((Err(io_err(e)), None));
                    }
                }
            }
        },
    ))
}

/// Collects a stream (tests and small objects).
pub async fn collect_stream(mut s: ByteStream) -> std::io::Result<Vec<u8>> {
    let mut out = Vec::new();
    while let Some(c) = s.next().await {
        out.extend_from_slice(&c?);
    }
    Ok(out)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[tokio::test]
    async fn streams_plain_and_encrypted_and_detects_truncation() {
        let dir = std::env::temp_dir().join(format!("secmail-encs-{}", uuid::Uuid::new_v4()));
        let fs: Arc<dyn Storage> = Arc::new(Fs::new(dir.to_str().unwrap()).await.unwrap());
        let enc = Encrypted::new(fs.clone(), &[7u8; 32]).unwrap();
        let plain: Vec<u8> = (0..(3 * STREAM_CHUNK + 123))
            .map(|i| (i % 253) as u8)
            .collect();
        enc.put("big", &plain).await.unwrap();
        fs.put("plain", &plain).await.unwrap();
        // Fs streams in bounded chunks.
        let mut s = fs.get_stream("plain").await.unwrap();
        let mut n = 0;
        let mut got = Vec::new();
        while let Some(c) = s.next().await {
            let c = c.unwrap();
            assert!(c.len() <= STREAM_CHUNK);
            got.extend_from_slice(&c);
            n += 1;
        }
        assert!(n >= 4);
        assert_eq!(got, plain);
        // Encrypted streams decrypt frame by frame.
        let s = enc.get_stream("big").await.unwrap();
        assert_eq!(collect_stream(s).await.unwrap(), plain);
        assert!(matches!(
            enc.get_stream("missing").await.err(),
            Some(StorageError::NotFound)
        ));
        // Truncate the ciphertext on disk: the stream yields data, then errors.
        let ct = fs.get("big").await.unwrap();
        fs.put("big", &ct[..ct.len() - 10]).await.unwrap();
        let s = enc.get_stream("big").await.unwrap();
        assert!(collect_stream(s).await.is_err(), "truncation must surface");
        // Drop the final frame entirely (cut on a frame boundary).
        let frame = 5 + STREAM_CHUNK + 16;
        fs.put("big", &ct[..16 + 3 * frame]).await.unwrap();
        let s = enc.get_stream("big").await.unwrap();
        assert!(collect_stream(s).await.is_err(), "missing final frame");
        std::fs::remove_dir_all(&dir).ok();
    }

    #[tokio::test]
    async fn encrypted_wrapper_roundtrips_and_stores_ciphertext() {
        let dir = std::env::temp_dir().join(format!("secmail-enc-{}", uuid::Uuid::new_v4()));
        let fs: Arc<dyn Storage> = Arc::new(Fs::new(dir.to_str().unwrap()).await.unwrap());
        let enc = Encrypted::new(fs.clone(), &[7u8; 32]).unwrap();
        let plain = b"top secret attachment bytes".repeat(5);
        enc.put("a/b.bin", &plain).await.unwrap();
        // Through the wrapper: plaintext back.
        assert_eq!(enc.get("a/b.bin").await.unwrap(), plain);
        // Directly on disk via the inner FS: ciphertext, not plaintext.
        let raw = fs.get("a/b.bin").await.unwrap();
        assert_ne!(raw, plain);
        // Jobs must not advertise a plain "fs" object for ciphertext.
        assert_eq!(fs.kind(), "fs");
        assert_eq!(enc.kind(), "fs+aes-gcm");
        // Swapping objects between keys on the backend is detected.
        enc.put("a/c.bin", b"other attachment").await.unwrap();
        fs.put("a/c.bin", &raw).await.unwrap();
        assert!(enc.get("a/c.bin").await.is_err());
        assert!(collect_stream(enc.get_stream("a/c.bin").await.unwrap())
            .await
            .is_err());
        std::fs::remove_dir_all(&dir).ok();
    }
}
