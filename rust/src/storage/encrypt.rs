//! At-rest object encryption with AES-256-GCM, a byte-for-byte port of the Go
//! `storage.Encrypted` framing so a ciphertext produced by either implementation
//! decrypts with the other.
//!
//! Wire format (streamed, never buffered whole):
//! ```text
//! magic[8]                           "SMENC\0\0\x02" (format v2)
//! prefix[8]                          random per-object nonce prefix
//! then repeated frames:
//!   final[1] ctlen[4 BE] ciphertext  nonce = prefix || uint32(counter)
//! ```
//! The last frame has final=1 (possibly empty); a stream that ends without one
//! is rejected as truncated. The AAD is the final byte followed by the object
//! key, so a dropped or reordered final frame fails authentication, and so
//! does an object copied or swapped to another key.
//!
//! Objects written before v2 have no magic (they start directly with the
//! prefix) and an AAD of the final byte only; they are still read. A v1
//! prefix equal to the magic has probability 2^-64.

use aes_gcm::aead::{Aead, KeyInit, Payload};
use aes_gcm::{Aes256Gcm, Nonce};

const ENC_CHUNK: usize = 64 * 1024;
const TAG_OVERHEAD: usize = 16;

/// Starts every v2 object (object key bound into the AAD).
pub const MAGIC: [u8; 8] = *b"SMENC\0\0\x02";

/// Frame AAD: the final byte, then (v2) the object key.
fn frame_aad(fb: u8, key: Option<&[u8]>) -> Vec<u8> {
    let key = key.unwrap_or_default();
    let mut a = Vec::with_capacity(1 + key.len());
    a.push(fb);
    a.extend_from_slice(key);
    a
}

/// Parses the object header: `None` when more input is needed, else the
/// nonce prefix, the header length and whether the object is v2.
fn parse_header(data: &[u8]) -> Option<([u8; 8], usize, bool)> {
    let first: [u8; 8] = data.get(..8)?.try_into().ok()?;
    if first != MAGIC {
        return Some((first, 8, false));
    }
    let prefix: [u8; 8] = data.get(8..16)?.try_into().ok()?;
    Some((prefix, 16, true))
}

#[derive(Debug, PartialEq, Eq)]
pub enum Error {
    BadKeyLength(usize),
    Truncated,
    OversizedFrame,
    Auth,
}

impl std::fmt::Display for Error {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Error::BadKeyLength(n) => {
                write!(f, "storage: encryption key must be 32 bytes, got {n}")
            }
            Error::Truncated => write!(f, "storage: encrypted stream truncated"),
            Error::OversizedFrame => write!(f, "storage: oversized encrypted frame"),
            Error::Auth => write!(f, "storage: authentication failed"),
        }
    }
}
impl std::error::Error for Error {}

/// AES-256-GCM object encryptor.
#[derive(Clone)]
pub struct Encryptor {
    cipher: Aes256Gcm,
}

impl Encryptor {
    /// `key` must be exactly 32 bytes.
    pub fn new(key: &[u8]) -> Result<Self, Error> {
        if key.len() != 32 {
            return Err(Error::BadKeyLength(key.len()));
        }
        let cipher = Aes256Gcm::new(key.into());
        Ok(Encryptor { cipher })
    }

    fn nonce(prefix: &[u8; 8], counter: u32) -> [u8; 12] {
        let mut n = [0u8; 12];
        n[..8].copy_from_slice(prefix);
        n[8..].copy_from_slice(&counter.to_be_bytes());
        n
    }

    /// Encrypts `plaintext` stored under object `key` into the v2 wire
    /// format. `prefix` is the random per-object nonce prefix (injected in
    /// tests; use [`Encryptor::encrypt`] for a random one).
    pub fn encrypt_with_prefix(&self, plaintext: &[u8], prefix: [u8; 8], key: &str) -> Vec<u8> {
        let mut out = Vec::with_capacity(plaintext.len() + 40);
        out.extend_from_slice(&MAGIC);
        out.extend_from_slice(&prefix);
        let mut counter: u32 = 0;
        let mut frame = |out: &mut Vec<u8>, chunk: &[u8], final_: bool| {
            let fb = if final_ { 1u8 } else { 0u8 };
            let nonce = Self::nonce(&prefix, counter);
            counter += 1;
            let ct = self
                .cipher
                .encrypt(
                    Nonce::from_slice(&nonce),
                    Payload {
                        msg: chunk,
                        aad: &frame_aad(fb, Some(key.as_bytes())),
                    },
                )
                .expect("gcm encrypt");
            out.push(fb);
            out.extend_from_slice(&(ct.len() as u32).to_be_bytes());
            out.extend_from_slice(&ct);
        };

        let len = plaintext.len();
        let mut pos = 0;
        loop {
            let end = (pos + ENC_CHUNK).min(len);
            let chunk = &plaintext[pos..end];
            let is_full = chunk.len() == ENC_CHUNK;
            if is_full && end < len {
                frame(&mut out, chunk, false);
                pos = end;
                continue;
            }
            if is_full && end == len {
                // Exactly filled: a non-final full frame then an empty final one.
                frame(&mut out, chunk, false);
                frame(&mut out, &[], true);
                break;
            }
            frame(&mut out, chunk, true);
            break;
        }
        out
    }

    /// Encrypts with a fresh random nonce prefix (v2, bound to `key`).
    pub fn encrypt(&self, plaintext: &[u8], key: &str) -> Vec<u8> {
        let mut prefix = [0u8; 8];
        rand::RngCore::fill_bytes(&mut rand::thread_rng(), &mut prefix);
        self.encrypt_with_prefix(plaintext, prefix, key)
    }

    /// Decrypts an object stored under `key` (v2, or v1 without the magic)
    /// back to plaintext.
    pub fn decrypt(&self, data: &[u8], key: &str) -> Result<Vec<u8>, Error> {
        let (prefix, mut pos, v2) = parse_header(data).ok_or(Error::Truncated)?;
        let aad_key = v2.then_some(key.as_bytes());
        let mut counter: u32 = 0;
        let mut out = Vec::new();
        loop {
            if pos + 5 > data.len() {
                return Err(Error::Truncated); // ended without a final frame
            }
            let fb = data[pos];
            let final_ = fb == 1;
            let ctlen =
                u32::from_be_bytes([data[pos + 1], data[pos + 2], data[pos + 3], data[pos + 4]])
                    as usize;
            pos += 5;
            if ctlen > ENC_CHUNK + TAG_OVERHEAD {
                return Err(Error::OversizedFrame);
            }
            if pos + ctlen > data.len() {
                return Err(Error::Truncated);
            }
            let ct = &data[pos..pos + ctlen];
            pos += ctlen;
            let nonce = Self::nonce(&prefix, counter);
            counter += 1;
            let pt = self
                .cipher
                .decrypt(
                    Nonce::from_slice(&nonce),
                    Payload {
                        msg: ct,
                        aad: &frame_aad(fb, aad_key),
                    },
                )
                .map_err(|_| Error::Auth)?;
            out.extend_from_slice(&pt);
            if final_ {
                break;
            }
        }
        Ok(out)
    }
}

/// Incremental decryptor for the framed wire format: feed ciphertext with
/// [`StreamDecryptor::push`] and take plaintext frames with
/// [`StreamDecryptor::next_frame`]. At most one frame (64 KiB) plus the unread
/// input is buffered, so an object is never held in memory whole.
pub struct StreamDecryptor {
    cipher: Aes256Gcm,
    buf: Vec<u8>,
    /// Object key (AAD of v2 objects).
    key: Vec<u8>,
    /// Nonce prefix and whether the object is v2, once the header is read.
    prefix: Option<([u8; 8], bool)>,
    counter: u32,
    done: bool,
}

impl StreamDecryptor {
    /// Appends ciphertext read from the underlying object.
    pub fn push(&mut self, data: &[u8]) {
        if !self.done {
            self.buf.extend_from_slice(data);
        }
    }

    /// Reports whether the final frame has been decrypted.
    pub fn is_done(&self) -> bool {
        self.done
    }

    /// Decrypts the next complete frame. `Ok(None)` means more input is needed
    /// (or the stream is done); errors are fatal.
    pub fn next_frame(&mut self) -> Result<Option<Vec<u8>>, Error> {
        if self.done {
            return Ok(None);
        }
        let mut pos = 0;
        let (prefix, v2) = match self.prefix {
            Some(p) => p,
            None => {
                let Some((p, hdr, v2)) = parse_header(&self.buf) else {
                    return Ok(None);
                };
                self.prefix = Some((p, v2));
                pos = hdr;
                (p, v2)
            }
        };
        if self.buf.len() < pos + 5 {
            self.buf.drain(..pos);
            return Ok(None);
        }
        let b = &self.buf[pos..];
        let fb = b[0];
        let ctlen = u32::from_be_bytes([b[1], b[2], b[3], b[4]]) as usize;
        if ctlen > ENC_CHUNK + TAG_OVERHEAD {
            return Err(Error::OversizedFrame);
        }
        if b.len() < 5 + ctlen {
            self.buf.drain(..pos);
            return Ok(None);
        }
        let nonce = Encryptor::nonce(&prefix, self.counter);
        self.counter += 1;
        let pt = self
            .cipher
            .decrypt(
                Nonce::from_slice(&nonce),
                Payload {
                    msg: &b[5..5 + ctlen],
                    aad: &frame_aad(fb, v2.then_some(self.key.as_slice())),
                },
            )
            .map_err(|_| Error::Auth)?;
        self.buf.drain(..pos + 5 + ctlen);
        if fb == 1 {
            self.done = true;
            self.buf = Vec::new();
        }
        Ok(Some(pt))
    }

    /// Called at end of input: errors unless the final frame was seen.
    pub fn finish(&self) -> Result<(), Error> {
        if self.done {
            Ok(())
        } else {
            Err(Error::Truncated)
        }
    }
}

impl Encryptor {
    /// Starts an incremental decryption of the object stored under `key`.
    pub fn stream_decryptor(&self, key: &str) -> StreamDecryptor {
        StreamDecryptor {
            cipher: self.cipher.clone(),
            buf: Vec::new(),
            key: key.as_bytes().to_vec(),
            prefix: None,
            counter: 0,
            done: false,
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    /// Object key the test objects are stored under.
    const K: &str = "attachments/obj-a";

    fn key() -> Vec<u8> {
        (0u8..32).collect()
    }

    fn pattern(n: usize) -> Vec<u8> {
        (0..n).map(|i| (i % 251) as u8).collect()
    }

    /// An object moved or copied to another key no longer authenticates
    /// (e.g. a clean attachment's body swapped under another attachment).
    #[test]
    fn swapped_object_key_fails() {
        let e = Encryptor::new(&key()).unwrap();
        for size in [0usize, 5, ENC_CHUNK + 3] {
            let ct = e.encrypt(&pattern(size), K);
            assert_eq!(e.decrypt(&ct, "attachments/obj-b"), Err(Error::Auth));
            assert_eq!(
                stream_decrypt(&e, &ct, 4096, "attachments/obj-b"),
                Err(Error::Auth)
            );
            assert_eq!(e.decrypt(&ct, K).unwrap(), pattern(size));
        }
    }

    /// Objects written by the Go implementation (fixtures generated with
    /// internal/storage/encrypt.go: v1 before the key-bound AAD, v2 after;
    /// key 0..32, object key [`K`], plaintext `i % 251`) decrypt here, and v2
    /// ones only under their own key.
    #[test]
    fn go_fixtures_decrypt() {
        let e = Encryptor::new(&key()).unwrap();
        let dir = concat!(env!("CARGO_MANIFEST_DIR"), "/testdata/storage/");
        let read = |f: &str| std::fs::read(format!("{dir}{f}")).unwrap();
        for (f, size, v2) in [
            ("go_v1.enc", ENC_CHUNK + 5, false),
            ("go_v2.enc", ENC_CHUNK + 5, true),
            ("go_v2_empty.enc", 0, true),
        ] {
            let ct = read(f);
            assert_eq!(ct[..8] == MAGIC, v2, "{f}");
            assert_eq!(e.decrypt(&ct, K).unwrap(), pattern(size), "{f}");
            assert_eq!(stream_decrypt(&e, &ct, 7, K).unwrap(), pattern(size), "{f}");
            // v1 has no key binding; v2 is bound to its key.
            let other = e.decrypt(&ct, "attachments/other");
            assert_eq!(other.is_ok(), !v2, "{f}");
        }
        // Same framing as Go: identical length for the same plaintext.
        assert_eq!(
            e.encrypt(&pattern(ENC_CHUNK + 5), K).len(),
            read("go_v2.enc").len()
        );
    }

    #[test]
    fn roundtrip_across_sizes() {
        let e = Encryptor::new(&key()).unwrap();
        for size in [
            0usize,
            1,
            100,
            ENC_CHUNK - 1,
            ENC_CHUNK,
            ENC_CHUNK + 1,
            3 * ENC_CHUNK,
            200 * 1024,
        ] {
            let plain: Vec<u8> = (0..size).map(|i| (i % 251) as u8).collect();
            let ct = e.encrypt(&plain, K);
            let back = e.decrypt(&ct, K).unwrap();
            assert_eq!(back, plain, "size {size}");
        }
    }

    #[test]
    fn at_rest_is_ciphertext() {
        let e = Encryptor::new(&key()).unwrap();
        let plain = b"the quick brown fox jumps over the lazy dog".repeat(10);
        let ct = e.encrypt(&plain, K);
        assert!(!ct
            .windows(plain.len().min(16))
            .any(|w| w == &plain[..plain.len().min(16)]));
        assert!(ct.len() > plain.len()); // framing + tags
    }

    #[test]
    fn tamper_fails() {
        let e = Encryptor::new(&key()).unwrap();
        let mut ct = e.encrypt(b"secret payload", K);
        let last = ct.len() - 1;
        ct[last] ^= 0x01;
        assert_eq!(e.decrypt(&ct, K), Err(Error::Auth));
    }

    #[test]
    fn wrong_key_fails() {
        let e = Encryptor::new(&key()).unwrap();
        let ct = e.encrypt(b"secret payload", K);
        let other = Encryptor::new(&[9u8; 32]).unwrap();
        assert_eq!(other.decrypt(&ct, K), Err(Error::Auth));
    }

    #[test]
    fn truncation_detected() {
        let e = Encryptor::new(&key()).unwrap();
        let ct = e.encrypt(&vec![7u8; ENC_CHUNK * 2], K);
        // Drop the final (empty) frame: cut after the first full frame's bytes.
        let truncated = &ct[..20];
        assert!(matches!(
            e.decrypt(truncated, K),
            Err(Error::Truncated | Error::Auth)
        ));
    }

    /// Feeds ciphertext in odd-sized pieces through the incremental decryptor.
    fn stream_decrypt(e: &Encryptor, ct: &[u8], piece: usize, key: &str) -> Result<Vec<u8>, Error> {
        let mut d = e.stream_decryptor(key);
        let mut out = Vec::new();
        for c in ct.chunks(piece.max(1)) {
            d.push(c);
            while let Some(pt) = d.next_frame()? {
                out.extend_from_slice(&pt);
            }
        }
        d.finish()?;
        Ok(out)
    }

    #[test]
    fn stream_decryptor_matches_decrypt() {
        let e = Encryptor::new(&key()).unwrap();
        for size in [0usize, 5, ENC_CHUNK, ENC_CHUNK + 7, 3 * ENC_CHUNK] {
            let plain: Vec<u8> = (0..size).map(|i| (i % 251) as u8).collect();
            let ct = e.encrypt(&plain, K);
            for piece in [1usize, 7, 4096, 1 << 20] {
                if piece == 1 && size > ENC_CHUNK {
                    continue; // slow; covered by 7
                }
                assert_eq!(
                    stream_decrypt(&e, &ct, piece, K).unwrap(),
                    plain,
                    "{size}/{piece}"
                );
            }
            // Any truncation is detected.
            if !ct.is_empty() {
                let cut = &ct[..ct.len() - 1];
                assert!(
                    stream_decrypt(&e, cut, 4096, K).is_err(),
                    "truncated {size}"
                );
            }
        }
        let other = Encryptor::new(&[9u8; 32]).unwrap();
        assert_eq!(
            stream_decrypt(&other, &e.encrypt(b"x", K), 64, K),
            Err(Error::Auth)
        );
    }

    #[test]
    fn bad_key_length() {
        assert_eq!(
            Encryptor::new(&[0u8; 16]).err(),
            Some(Error::BadKeyLength(16))
        );
    }

    #[test]
    fn deterministic_framing_with_fixed_prefix() {
        // Same key + prefix + plaintext -> identical bytes (matches Go framing).
        let e = Encryptor::new(&key()).unwrap();
        let p = [1u8; 8];
        let a = e.encrypt_with_prefix(b"hello", p, K);
        let b = e.encrypt_with_prefix(b"hello", p, K);
        assert_eq!(a, b);
        assert_eq!(&a[..8], &MAGIC); // v2 magic, then the nonce prefix
        assert_eq!(&a[8..16], &p);
        assert_eq!(e.decrypt(&a, K).unwrap(), b"hello");
    }
}
