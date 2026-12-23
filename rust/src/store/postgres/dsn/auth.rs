//! What a DSN asks of the authentication: `require_auth`, the channel binding
//! of SCRAM, and `sslkey` files with a password.

use aes::cipher::{BlockDecrypt, KeyInit};
use md5::{Digest, Md5};
use rustls::pki_types::pem::PemObject;
use rustls::pki_types::PrivateKeyDer;

const METHODS: &[&str] = &[
    "password",
    "md5",
    "gss",
    "sspi",
    "scram-sha-256",
    "oauth",
    "none",
];

/// `require_auth`: the ways of authentication the server may ask for, one bit
/// each (by [`METHODS`]).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Allowed(u8);

/// As libpq: a list of methods, or of `!method` for all but those.
pub fn require_auth(s: &str) -> Result<Allowed, String> {
    let all = (1 << METHODS.len()) - 1;
    let (mut named, mut not) = (0u8, None);
    for m in s.split(',').map(str::trim) {
        let (n, name) = m.strip_prefix('!').map_or((false, m), |m| (true, m));
        if *not.get_or_insert(n) != n {
            return Err("require_auth: methods with and without ! cannot be mixed".into());
        }
        let Some(i) = METHODS.iter().position(|m| *m == name) else {
            return Err(format!("invalid require_auth method: {name:?}"));
        };
        if named & (1 << i) != 0 {
            return Err(format!("require_auth: {name} is given more than once"));
        }
        named |= 1 << i;
    }
    Ok(Allowed(if not == Some(true) {
        all & !named
    } else {
        named
    }))
}

/// Watches what the server sends until it has said how to authenticate.
pub struct Watch {
    allowed: Allowed,
    /// The start of the message being received.
    head: Vec<u8>,
    /// Bytes of the message still to skip.
    skip: usize,
    done: bool,
}

impl Watch {
    pub fn new(allowed: Allowed) -> Self {
        Watch {
            allowed,
            head: Vec::new(),
            skip: 0,
            done: false,
        }
    }

    /// Must see the bytes before the client does: it would answer them.
    pub fn see(&mut self, bytes: &[u8]) -> Result<(), String> {
        for b in bytes {
            if self.done {
                break;
            }
            if self.skip > 0 {
                self.skip -= 1;
                continue;
            }
            self.head.push(*b);
            match self.head[..] {
                // The first request decides.
                [b'R', _, _, _, _, a, b, c, d] => {
                    self.done = true;
                    let method = match u32::from_be_bytes([a, b, c, d]) {
                        0 => 6,
                        3 => 0,
                        5 => 1,
                        7 => 2,
                        9 => 3,
                        10 => 4, // (SASL; the client does no other than SCRAM)
                        _ => return Err("unknown authentication request".into()),
                    };
                    if self.allowed.0 & (1 << method) == 0 {
                        return Err(format!(
                            "require_auth: the server asked for {:?}",
                            METHODS[method]
                        ));
                    }
                }
                [b'R', ..] => {}
                [_, a, b, c, d] => {
                    self.skip = (u32::from_be_bytes([a, b, c, d]) as usize).saturating_sub(4);
                    self.head.clear();
                }
                _ => {}
            }
        }
        Ok(())
    }
}

/// `tls-server-end-point` (RFC 5929): the hash of the certificate, by the hash
/// of its signature. None where that says none (Ed25519, RSA-PSS).
pub fn end_point(cert: &[u8]) -> Option<Vec<u8>> {
    use sha2::{Sha256, Sha384, Sha512};
    /// (tag, contents, what follows)
    fn tlv(d: &[u8]) -> Option<(u8, &[u8], &[u8])> {
        let (&tag, d) = d.split_first()?;
        let (&n, d) = d.split_first()?;
        let (len, d) = match n {
            0..=0x7f => (usize::from(n), d),
            0x81..=0x84 => {
                let (l, d) = d.split_at_checked(usize::from(n & 0x7f))?;
                (l.iter().fold(0, |a, b| a << 8 | usize::from(*b)), d)
            }
            _ => return None,
        };
        let (v, rest) = d.split_at_checked(len)?;
        Some((tag, v, rest))
    }
    let (_, body, _) = tlv(cert)?;
    let (_, _signed, rest) = tlv(body)?;
    let (_, alg, _) = tlv(rest)?;
    let (6, oid, _) = tlv(alg)? else { return None };
    const RSA: &[u8] = &[0x2a, 0x86, 0x48, 0x86, 0xf7, 0x0d, 1, 1];
    const ECDSA: &[u8] = &[0x2a, 0x86, 0x48, 0xce, 0x3d, 4];
    let bits = match (oid.strip_prefix(RSA), oid.strip_prefix(ECDSA)) {
        // (MD5 and SHA-1 count as SHA-256.)
        (Some([4 | 5 | 11]), _) | (_, Some([1] | [3, 2])) => 256,
        (Some([12]), _) | (_, Some([3, 3])) => 384,
        (Some([13]), _) | (_, Some([3, 4])) => 512,
        _ => return None,
    };
    Some(match bits {
        256 => Sha256::digest(cert).to_vec(),
        384 => Sha384::digest(cert).to_vec(),
        _ => Sha512::digest(cert).to_vec(),
    })
}

/// The private key of a PEM file, which may be encrypted the way of
/// `openssl rsa -aes256` (`Proc-Type: 4,ENCRYPTED`).
pub fn private_key(pem: &[u8], password: Option<&str>) -> Result<PrivateKeyDer<'static>, String> {
    let text = String::from_utf8_lossy(pem);
    if !text.contains("Proc-Type: 4,ENCRYPTED") {
        return PrivateKeyDer::from_pem_slice(pem).map_err(|e| format!("sslkey: {e}"));
    }
    let password = password.ok_or("sslkey is encrypted: sslpassword is missing")?;
    let bad = || "sslkey: malformed encrypted key".to_string();
    let mut lines = text
        .lines()
        .map(str::trim)
        .skip_while(|l| !(l.starts_with("-----BEGIN ") && l.ends_with("PRIVATE KEY-----")));
    let begin = lines.next().ok_or_else(bad)?;
    let (mut info, mut b64) = (None, String::new());
    for l in lines.take_while(|l| !l.starts_with("-----END")) {
        match l.split_once(':') {
            Some(("DEK-Info", v)) => info = v.trim().split_once(','),
            Some(_) => {}
            None => b64.push_str(l),
        }
    }
    let (cipher, iv) = info.ok_or_else(bad)?;
    let iv: Vec<u8> = (0..iv.len())
        .step_by(2)
        .map(|i| u8::from_str_radix(iv.get(i..i + 2)?, 16).ok())
        .collect::<Option<_>>()
        .ok_or_else(bad)?;
    use base64::Engine;
    let data = base64::engine::general_purpose::STANDARD
        .decode(b64)
        .map_err(|_| bad())?;
    let der = match cipher {
        "AES-128-CBC" => cbc::<aes::Aes128>(&data, password, &iv),
        "AES-192-CBC" => cbc::<aes::Aes192>(&data, password, &iv),
        "AES-256-CBC" => cbc::<aes::Aes256>(&data, password, &iv),
        "DES-EDE3-CBC" => cbc::<des::TdesEde3>(&data, password, &iv),
        "DES-CBC" => cbc::<des::Des>(&data, password, &iv),
        c => return Err(format!("sslkey: unknown cipher {c:?}")),
    }
    .ok_or("sslkey: cannot be decrypted (wrong sslpassword?)")?;
    let again = format!(
        "{begin}\n{}\n{}\n",
        base64::engine::general_purpose::STANDARD.encode(der),
        begin.replace("BEGIN", "END")
    );
    PrivateKeyDer::from_pem_slice(again.as_bytes())
        .map_err(|_| "sslkey: cannot be decrypted (wrong sslpassword?)".into())
}

/// CBC with the key OpenSSL makes of a password and the start of the IV.
fn cbc<C: BlockDecrypt + KeyInit>(data: &[u8], password: &str, iv: &[u8]) -> Option<Vec<u8>> {
    let size = C::block_size();
    if iv.len() != size || data.is_empty() || !data.len().is_multiple_of(size) {
        return None;
    }
    let (mut key, mut last) = (Vec::new(), Vec::new());
    while key.len() < C::key_size() {
        let mut h = Md5::new();
        h.update(&last);
        h.update(password.as_bytes());
        h.update(&iv[..8]);
        last = h.finalize().to_vec();
        key.extend_from_slice(&last);
    }
    let c = C::new_from_slice(&key[..C::key_size()]).ok()?;
    let mut out = Vec::with_capacity(data.len());
    let mut prev = iv;
    for block in data.chunks_exact(size) {
        let mut b = aes::cipher::Block::<C>::clone_from_slice(block);
        c.decrypt_block(&mut b);
        out.extend(b.iter().zip(prev).map(|(a, b)| a ^ b));
        prev = block;
    }
    let pad = usize::from(*out.last()?);
    if pad == 0
        || pad > size
        || out[out.len() - pad..]
            .iter()
            .any(|b| usize::from(*b) != pad)
    {
        return None;
    }
    out.truncate(out.len() - pad);
    Some(out)
}
