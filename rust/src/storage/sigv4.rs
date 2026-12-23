//! AWS Signature Version 4 for S3 requests with the headers signed.

use hmac::{Hmac, KeyInit, Mac};
use hyper::HeaderMap;
use sha2::{Digest, Sha256};

/// An access key; `token` for temporary credentials.
#[derive(Clone, PartialEq, Eq)]
pub struct Credentials {
    pub access_key: String,
    pub secret_key: String,
    pub token: String,
}

impl std::fmt::Debug for Credentials {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(f, "Credentials({})", self.access_key)
    }
}

pub fn hex(b: &[u8]) -> String {
    b.iter().map(|b| format!("{b:02x}")).collect()
}

pub fn sha256_hex(b: &[u8]) -> String {
    hex(&Sha256::digest(b))
}

fn hmac(key: &[u8], msg: &str) -> Vec<u8> {
    let mut m = Hmac::<Sha256>::new_from_slice(key).expect("any key length");
    m.update(msg.as_bytes());
    m.finalize().into_bytes().to_vec()
}

/// Percent-encodes everything but unreserved characters (and "/" unless
/// `slash`), as the signature requires.
pub fn uri_encode(s: &str, slash: bool) -> String {
    let mut out = String::with_capacity(s.len());
    for b in s.bytes() {
        match b {
            b'A'..=b'Z' | b'a'..=b'z' | b'0'..=b'9' | b'-' | b'.' | b'_' | b'~' => {
                out.push(b as char)
            }
            b'/' if !slash => out.push('/'),
            _ => out.push_str(&format!("%{b:02X}")),
        }
    }
    out
}

/// What is signed besides the headers.
pub struct Scope<'a> {
    pub method: &'a str,
    /// Path as sent (encoded once) and query as sent (sorted, encoded).
    pub path: &'a str,
    pub query: &'a str,
    /// The time as in `x-amz-date`: `20130524T000000Z`.
    pub date: &'a str,
    pub region: &'a str,
    pub service: &'a str,
    /// Hex SHA-256 of the body.
    pub payload: &'a str,
}

/// The value of the Authorization header; signs every header of `headers`.
pub fn authorization(c: &Credentials, s: &Scope, headers: &HeaderMap) -> String {
    let mut hs: Vec<(String, String)> = headers
        .keys()
        .map(|k| {
            let vals: Vec<String> = headers
                .get_all(k)
                .iter()
                .map(|v| String::from_utf8_lossy(v.as_bytes()).trim().to_string())
                .collect();
            (k.as_str().to_ascii_lowercase(), vals.join(","))
        })
        .collect();
    hs.sort();
    let signed = hs
        .iter()
        .map(|(k, _)| k.as_str())
        .collect::<Vec<_>>()
        .join(";");
    let list: String = hs.iter().map(|(k, v)| format!("{k}:{v}\n")).collect();
    let canonical = format!(
        "{}\n{}\n{}\n{list}\n{signed}\n{}",
        s.method, s.path, s.query, s.payload
    );
    let day = s.date.get(..8).unwrap_or(s.date);
    let scope = format!("{day}/{}/{}/aws4_request", s.region, s.service);
    let to_sign = format!(
        "AWS4-HMAC-SHA256\n{}\n{scope}\n{}",
        s.date,
        sha256_hex(canonical.as_bytes())
    );
    let mut key = format!("AWS4{}", c.secret_key).into_bytes();
    for part in [day, s.region, s.service, "aws4_request"] {
        key = hmac(&key, part);
    }
    format!(
        "AWS4-HMAC-SHA256 Credential={}/{scope},SignedHeaders={signed},Signature={}",
        c.access_key,
        hex(&hmac(&key, &to_sign))
    )
}

#[cfg(test)]
mod tests {
    use super::*;

    /// The examples of "Authenticating Requests: Using the Authorization
    /// Header (AWS Signature Version 4)" in the Amazon S3 API reference.
    #[test]
    fn aws_published_examples() {
        let c = Credentials {
            access_key: "AKIAIOSFODNN7EXAMPLE".into(),
            secret_key: "wJalrXUtnFEMI/K7MDENG/bPxRfiCYEXAMPLEKEY".into(),
            token: String::new(),
        };
        let empty = "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855";
        let put = sha256_hex(b"Welcome to Amazon S3.");
        assert_eq!(
            put,
            "44ce7dd67c959e0d3524ffac1771dfbba87d2b6b4b4e99e42034a8b803f8b072"
        );
        type Example<'a> = (
            &'a str,
            &'a str,
            &'a str,
            &'a str,
            &'a [(&'a str, &'a str)],
            &'a str,
            &'a str,
        );
        let examples: [Example; 4] = [
            (
                "GET",
                "/test.txt",
                "",
                empty,
                &[("range", "bytes=0-9")],
                "host;range;x-amz-content-sha256;x-amz-date",
                "f0e8bdb87c964420e857bd35b5d6ed310bd44f0170aba48dd91039c6036bdb41",
            ),
            (
                "PUT",
                "/test%24file.text",
                "",
                &put,
                &[
                    ("date", "Fri, 24 May 2013 00:00:00 GMT"),
                    ("x-amz-storage-class", "REDUCED_REDUNDANCY"),
                ],
                "date;host;x-amz-content-sha256;x-amz-date;x-amz-storage-class",
                "98ad721746da40c64f1a55b78f14c238d841ea1380cd77a1b5971af0ece108bd",
            ),
            (
                "GET",
                "/",
                "lifecycle=",
                empty,
                &[],
                "host;x-amz-content-sha256;x-amz-date",
                "fea454ca298b7da1c68078a5d1bdbfbbe0d65c699e0f91ac7a200a0136783543",
            ),
            (
                "GET",
                "/",
                "max-keys=2&prefix=J",
                empty,
                &[],
                "host;x-amz-content-sha256;x-amz-date",
                "34b48302e7b5fa45bde8084f4b7868a86f0a534bc59db6670ed5711ef69dc6f7",
            ),
        ];
        for (method, path, query, payload, extra, signed, want) in examples {
            let mut h = HeaderMap::new();
            h.insert("host", "examplebucket.s3.amazonaws.com".parse().unwrap());
            h.insert("x-amz-date", "20130524T000000Z".parse().unwrap());
            h.insert("x-amz-content-sha256", payload.parse().unwrap());
            for (k, v) in extra {
                h.insert(
                    hyper::header::HeaderName::from_bytes(k.as_bytes()).unwrap(),
                    v.parse().unwrap(),
                );
            }
            let s = Scope {
                method,
                path,
                query,
                date: "20130524T000000Z",
                region: "us-east-1",
                service: "s3",
                payload,
            };
            assert_eq!(
                authorization(&c, &s, &h),
                format!(
                    "AWS4-HMAC-SHA256 Credential=AKIAIOSFODNN7EXAMPLE/20130524/us-east-1/s3/aws4_request,\
                     SignedHeaders={signed},Signature={want}"
                )
            );
        }
        assert_eq!(uri_encode("/test$file.text", false), "/test%24file.text");
        assert_eq!(uri_encode("a/b c~한", true), "a%2Fb%20c~%ED%95%9C");
    }
}
