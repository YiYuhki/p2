//! End to end through the SMTP listener: what the gateway inspects is what
//! the next hop receives, as every parser reads it. Port of the Go
//! `internal/gateway/lineending_test.go`.

use std::sync::{Arc, Mutex};
use std::time::Duration;

use base64::Engine;
use secmail::dns::{Resolver, Static};
use secmail::gateway::{Backend, BackendOptions};
use secmail::processor::{AuthOptions, InboundProcessor, Options};
use secmail::store::{Memory, Store};
use tokio::io::{AsyncBufReadExt, AsyncReadExt, AsyncWriteExt, BufReader};
use tokio::net::{TcpListener, TcpStream};

const HEAD: &str =
    "From: a@attacker.org\r\nTo: u@example.com\r\nSubject: s\r\nMIME-Version: 1.0\r\n";
const EVIL: &str = "Content-Type: application/octet-stream; name=evil.exe\r\nContent-Disposition: attachment; filename=evil.exe\r\n\r\nMZEVIL\r\n";

struct Gateway {
    addr: String,
    relayed: Arc<Mutex<Vec<Vec<u8>>>>,
    store: Arc<Memory>,
    key: secmail::dkim::Signer,
    dns: Arc<dyn Resolver>,
    dir: std::path::PathBuf,
}

impl Drop for Gateway {
    fn drop(&mut self) {
        let _ = std::fs::remove_dir_all(&self.dir);
    }
}

/// An upstream that records every message exactly as sent (dots un-stuffed).
async fn upstream() -> (String, Arc<Mutex<Vec<Vec<u8>>>>) {
    let l = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = l.local_addr().unwrap().to_string();
    let got = Arc::new(Mutex::new(Vec::new()));
    let rec = got.clone();
    tokio::spawn(async move {
        while let Ok((mut s, _)) = l.accept().await {
            let rec = rec.clone();
            tokio::spawn(async move {
                let (r, mut w) = s.split();
                let mut r = BufReader::new(r);
                let _ = w.write_all(b"220 fake\r\n").await;
                let mut line = String::new();
                while r.read_line(&mut line).await.is_ok_and(|n| n > 0) {
                    if line.trim_end() == "DATA" {
                        let _ = w.write_all(b"354 go\r\n").await;
                        let mut b = Vec::new();
                        while !b.ends_with(b"\r\n.\r\n") {
                            match r.read_u8().await {
                                Ok(c) => b.push(c),
                                Err(_) => return,
                            }
                        }
                        b.truncate(b.len() - 3);
                        let mut out = Vec::new();
                        for l in b.split_inclusive(|&c| c == b'\n') {
                            out.extend_from_slice(l.strip_prefix(b".").unwrap_or(l));
                        }
                        rec.lock().unwrap().push(out);
                    }
                    let _ = w.write_all(b"250 ok\r\n").await;
                    line.clear();
                }
            });
        }
    });
    (addr, got)
}

/// The inbound proxy, DMARC enforced; attacker.org passes SPF from here.
async fn gateway() -> Gateway {
    use rsa::pkcs8::EncodePublicKey;
    let key = rsa::PrivateKey::new(&mut getrandom::SysRng, 1024).unwrap();
    let txt = format!(
        "v=DKIM1; k=rsa; p={}",
        base64::engine::general_purpose::STANDARD
            .encode(key.to_public_key().to_public_key_der().unwrap().as_bytes())
    );
    let dns: Arc<dyn Resolver> = Arc::new(
        Static::default()
            .with_txt("attacker.org", &["v=spf1 ip4:127.0.0.0/8 -all"])
            .with_txt("_dmarc.bank.example", &["v=DMARC1; p=reject"])
            .with_txt("_dmarc.nosub.example", &["v=DMARC1; p=reject; sp=none"])
            .with_txt("_dmarc.onlysub.example", &["v=DMARC1; p=none; sp=reject"])
            .with_txt("sel._domainkey.example.com", &[&txt]),
    );
    let t = Duration::from_secs(5);
    let dir = std::env::temp_dir().join(format!("secmail-path-{}", uuid::Uuid::new_v4()));
    let store = Arc::new(Memory::new());
    let service = secmail::service::Service::new(
        store.clone(),
        Arc::new(
            secmail::storage::Fs::new(dir.to_str().unwrap())
                .await
                .unwrap(),
        ),
        Arc::new(secmail::queue::Memory::new()),
        Arc::new(secmail::metrics::Metrics::new()),
        "https://sec.example.com".into(),
        Duration::from_secs(3600),
        "test-gw".into(),
        &[],
    )
    .with_rewrite(secmail::mimetree::Options {
        keep_inline_images: true,
        ..Default::default()
    });
    let proc = InboundProcessor::with_options(
        Some(Arc::new(service)),
        None,
        Options {
            hostname: "gw.example.com".into(),
            strip_original_dkim: true,
            auth: AuthOptions {
                spf: Some(Arc::new(secmail::spf::Checker::new(dns.clone(), t))),
                dkim: Some(dns.clone()),
                arc: None,
                dmarc: Some(Arc::new(secmail::dmarc::Evaluator::new(dns.clone(), t))),
                enforce_dmarc: true,
            },
            ..Default::default()
        },
    );
    let (up, relayed) = upstream().await;
    let backend = Arc::new(Backend::new(
        Arc::new(proc),
        BackendOptions {
            recipient_domains: vec!["example.com".into()],
            hostname: "gw.example.com".into(),
            upstream: secmail::smtpclient::Options {
                addr: up,
                timeout: t,
                ..Default::default()
            },
            ..Default::default()
        },
    ));
    let l = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = l.local_addr().unwrap().to_string();
    tokio::spawn(backend.serve(l));
    Gateway {
        addr,
        relayed,
        store,
        key: secmail::dkim::Signer::new("example.com", "sel", key),
        dns,
        dir,
    }
}

impl Gateway {
    /// Sends `msg` byte for byte and returns the reply code.
    async fn submit(&self, msg: &[u8]) -> u16 {
        async fn reply(r: &mut (impl AsyncBufReadExt + Unpin)) -> u16 {
            loop {
                let mut l = String::new();
                assert!(r.read_line(&mut l).await.unwrap() > 0, "connection closed");
                if l.as_bytes()[3] != b'-' {
                    return l[..3].parse().unwrap();
                }
            }
        }
        let mut s = TcpStream::connect(&self.addr).await.unwrap();
        let (r, mut w) = s.split();
        let mut r = BufReader::new(r);
        assert_eq!(reply(&mut r).await, 220);
        for (c, code) in [
            ("EHLO c", 250),
            ("MAIL FROM:<a@attacker.org>", 250),
            ("RCPT TO:<u@example.com>", 250),
            ("DATA", 354),
        ] {
            w.write_all(format!("{c}\r\n").as_bytes()).await.unwrap();
            assert_eq!(reply(&mut r).await, code, "{c}");
        }
        let mut wire = Vec::new();
        for l in msg.split_inclusive(|&c| c == b'\n') {
            if l.starts_with(b".") && (wire.is_empty() || wire.ends_with(b"\r\n")) {
                wire.push(b'.');
            }
            wire.extend_from_slice(l);
        }
        if !wire.ends_with(b"\r\n") {
            wire.extend_from_slice(b"\r\n");
        }
        wire.extend_from_slice(b".\r\n");
        w.write_all(&wire).await.unwrap();
        reply(&mut r).await
    }

    fn last(&self) -> Vec<u8> {
        self.relayed.lock().unwrap().last().unwrap().clone()
    }

    /// Names of every quarantined file so far.
    async fn quarantined(&self) -> Vec<String> {
        let at = chrono::Utc::now() + chrono::Duration::days(1);
        let atts = self
            .store
            .list_stale_pending(at, i32::MAX, 1000)
            .await
            .unwrap();
        atts.into_iter().map(|a| a.filename).collect()
    }
}

/// The header of every part the most lenient client would find: after every
/// line (CR, LF and CRLF end one) that starts with "--" and (the first 80
/// characters of) any boundary declared in the message, close delimiters
/// aside, up to the next empty line.
fn lenient_parts(msg: &[u8]) -> Vec<String> {
    let text = String::from_utf8_lossy(msg)
        .replace("\r\n", "\n")
        .replace('\r', "\n");
    let bounds: Vec<String> = text
        .lines()
        .filter_map(|l| l.split_once("boundary="))
        .map(|(_, b)| {
            let b = b.split(';').next().unwrap().trim_matches(['"', ' ']);
            format!("--{}", &b[..b.len().min(80)])
        })
        .collect();
    let (mut out, mut inside) = (Vec::<String>::new(), false);
    for l in text.lines() {
        if let Some(rest) = bounds.iter().find_map(|b| l.strip_prefix(b.as_str())) {
            inside = !rest.starts_with("--");
            if inside {
                out.push(String::new());
            }
        }
        inside &= !l.is_empty();
        if inside {
            let o = out.last_mut().unwrap();
            o.push_str(l);
            o.push('\n');
        }
    }
    out
}

/// Keeps a relayed message in $SECMAIL_DUMP_DIR, to look at it with another
/// MIME parser.
fn dump(name: &str, msg: &[u8]) {
    if let Ok(dir) = std::env::var("SECMAIL_DUMP_DIR") {
        let name = name.replace([' ', ',', '/'], "_");
        std::fs::write(format!("{dir}/{name}.eml"), msg).unwrap();
    }
}

#[tokio::test]
async fn inspected_bytes_are_relayed_bytes() {
    let mix = format!("{HEAD}Content-Type: multipart/mixed; boundary=B2\r\n\r\n");
    let text = "--B2\r\nContent-Type: text/plain\r\n\r\nhello";
    let html = "--B2\r\nContent-Type: text/html\r\n\r\n<p>x</p>";
    let pdf = "--B2\r\nContent-Type: application/pdf; name=a.pdf\r\n\r\n%PDF\r\n";
    let end = "--B2--\r\n";
    let (lf, cr) = (EVIL.replace("\r\n", "\n"), EVIL.replace("\r\n", "\r"));
    let long = "L".repeat(80);
    // (name, message, whether evil.exe must have been quarantined; else it
    // only has to stay out of every parser's parts)
    let mut cases: Vec<(String, String, bool)> = vec![
        ("text, bare LF".into(), format!("{mix}{text}\n--B2\n{lf}\r\n{end}"), true),
        ("text, bare CR".into(), format!("{mix}{text}\r--B2\r{cr}\r\n{end}"), true),
        ("html, bare LF, modified".into(), format!("{mix}{html}\n--B2\n{lf}\r\n{pdf}{end}"), true),
        ("html, bare CR, modified".into(), format!("{mix}{html}\r--B2\r{cr}\r\n{pdf}{end}"), true),
        (
            "header Content-Type behind CR".into(),
            format!("{HEAD}X: a\rContent-Type: multipart/mixed; boundary=B2\r\nContent-Type: text/plain\r\n\r\n--B2\r\n{EVIL}{end}"),
            true,
        ),
        (
            "part header behind CR".into(),
            format!("{mix}--B2\r\nX: a\rContent-Disposition: attachment; filename=evil.exe\r\nContent-Type: text/plain\r\n\r\nMZEVIL\r\n{end}"),
            true,
        ),
        (
            "NUL, part header".into(),
            format!("{mix}{text}\r\n--B2\r\nContent-Type: text/plain\r\nContent-Disposition\0: attachment; filename=evil.exe\r\n\r\nMZEVIL\r\n{end}"),
            true,
        ),
        (
            "NUL, part header value".into(),
            format!("{mix}{text}\r\n--B2\r\nContent-Type: text/plain\r\nContent-Disposition: attach\0ment; filename=evil.exe\r\n\r\nMZEVIL\r\n{end}"),
            true,
        ),
        ("epilogue".into(), format!("{mix}{text}\r\n{end}--B2\r\n{EVIL}{end}"), false),
        ("epilogue, bare CR".into(), format!("{mix}{text}\r\n{end}x\r--B2\r{cr}\r\n{end}"), false),
        (
            "80 characters".into(),
            format!("{mix}{text}\r\n--{long}Z\r\n{EVIL}{end}").replace("B2", &format!("{long}12345")),
            false,
        ),
    ];
    for (name, suffix) in [
        ("longer", "0"),
        ("space", " x"),
        ("colon", ":"),
        ("NUL", "\0"),
        ("form feed", "\x0c"),
    ] {
        let line = format!("--B2{suffix}\r\n{EVIL}");
        cases.push((
            format!("body, {name}"),
            format!("{mix}{text}\r\n{line}{end}"),
            false,
        ));
        cases.push((
            format!("body, modified, {name}"),
            format!("{mix}{html}\r\n{line}{pdf}{end}"),
            false,
        ));
        cases.push((
            format!("preamble, {name}"),
            format!("{mix}{line}{text}\r\n{end}"),
            false,
        ));
        cases.push((
            format!("epilogue, {name}"),
            format!("{mix}{text}\r\n{end}{line}"),
            false,
        ));
    }
    let mut failed = Vec::new();
    for (name, msg, quarantined) in cases {
        let gw = gateway().await;
        let code = gw.submit(msg.as_bytes()).await;
        if code != 250 {
            failed.push(format!("{name}: reply {code}"));
            continue;
        }
        let out = gw.last();
        dump(&format!("attack-{name}"), &out);
        let names = gw.quarantined().await;
        let shown = String::from_utf8_lossy(&out);
        if quarantined && (names.is_empty() || shown.contains("MZEVIL")) {
            failed.push(format!("{name}: not quarantined ({names:?})\n{shown:?}"));
        }
        if lenient_parts(&out).iter().any(|p| p.contains("evil.exe")) {
            failed.push(format!("{name}: a client can open evil.exe\n{shown:?}"));
        }
    }
    assert!(failed.is_empty(), "{}", failed.join("\n\n"));
}

/// Header fields behind a bare CR are fields to the checks too.
#[tokio::test]
async fn header_field_behind_bare_cr() {
    let gw = gateway().await;
    for m in [
        "X: a\rFrom: CEO <ceo@bank.example>\r\rX: b\r\nFrom: a@attacker.org\r\n\r\nhi\r\n",
        "X: a\nFrom: CEO <ceo@bank.example>\n\nX: b\r\nFrom: a@attacker.org\r\n\r\nhi\r\n",
        "X: a\rFrom: CEO <ceo@bank.example>\r\nFrom: a@attacker.org\r\n\r\nhi\r\n",
    ] {
        assert_eq!(gw.submit(m.as_bytes()).await, 550, "{m:?}");
    }
    let m = "X: a\rAuthentication-Results: gw.example.com; dmarc=pass forged\r\nFrom: a@attacker.org\r\n\r\nhi\r\n";
    assert_eq!(gw.submit(m.as_bytes()).await, 250);
    let out = String::from_utf8(gw.last()).unwrap();
    assert!(!out.contains("forged"), "{out}");
}

/// Dovecot drops a NUL in a header ("From\0:" is a From field): refused. One
/// in a body is not.
#[tokio::test]
async fn nul_in_header_is_rejected() {
    let gw = gateway().await;
    for h in [
        "Content-Type\0: multipart/mixed; boundary=B\r\n",
        "Content-Type: multi\0part/mixed; boundary=B\r\n",
        "From\0: ceo@bank.example\r\n",
        "Authentication-Results\0: gw.example.com; dmarc=pass\r\n",
        "Subject: a\0b\r\n",
        "X: a\r\0\r\n",
        "\0\r\n",
    ] {
        let m = format!("From: a@attacker.org\r\n{h}\r\nhi\r\n");
        assert_eq!(gw.submit(m.as_bytes()).await, 550, "{h:?}");
    }
    let body = "\r\nhi \0 there\r\n\r\n\0\r\n";
    let m = format!("From: a@attacker.org\r\nSubject: s\r\n{body}");
    assert_eq!(gw.submit(m.as_bytes()).await, 250);
    assert!(gw.last().ends_with(body.as_bytes()));
}

/// The organizational domain's sp= governs its subdomains (RFC 7489 §6.3).
#[tokio::test]
async fn dmarc_subdomain_policy() {
    let gw = gateway().await;
    for (from, code) in [
        ("a@nosub.example", 550),
        ("a@sub.nosub.example", 250),
        ("a@onlysub.example", 250),
        ("a@sub.onlysub.example", 550),
    ] {
        let m = format!("From: {from}\r\n\r\nhi\r\n");
        assert_eq!(gw.submit(m.as_bytes()).await, code, "{from}");
    }
}

/// Ordinary CRLF mail is relayed byte for byte and its DKIM signature
/// verifies at the gateway and at the next hop.
#[tokio::test]
async fn ordinary_mail_is_byte_exact() {
    let mut msgs: Vec<(String, Vec<u8>)> = Vec::new();
    let corpus = concat!(
        env!("CARGO_MANIFEST_DIR"),
        "/../internal/mimeproc/testdata/roundtrip"
    );
    for f in std::fs::read_dir(corpus).unwrap() {
        let f = f.unwrap();
        let name = f.file_name().into_string().unwrap();
        let mut b = std::fs::read(f.path()).unwrap();
        if name.starts_with("lf-only") {
            continue; // becomes CRLF
        }
        if !b.ends_with(b"\r\n") {
            b.extend_from_slice(b"\r\n"); // as DATA ends it
        }
        msgs.push((name, b));
    }
    assert!(msgs.len() > 5);
    let nested = |o: &str, i: &str| {
        format!(
            "{HEAD}Content-Type: multipart/mixed; boundary={o}\r\n\r\n--{o}\r\n\
Content-Type: multipart/alternative; boundary={i}\r\n\r\n--{i}\r\nContent-Type: text/plain\r\n\r\nx\r\n\
--{i}\r\nContent-Type: text/html\r\n\r\n<p>x</p>\r\n--{i}--\r\n\r\n\
--{o}\r\nContent-Type: text/plain\r\n\r\ny\r\n--{o}--\r\n"
        )
        .into_bytes()
    };
    msgs.push(("nested B2 B20".into(), nested("B2", "B20")));
    msgs.push(("nested B20 B2".into(), nested("B20", "B2")));
    msgs.push((
        "dots".into(),
        b"From: a@attacker.org\r\nSubject: s\r\n\r\n.\r\n..x\r\n.y\r\n\r\n\r\n".to_vec(),
    ));
    msgs.push((
        "footer".into(),
        format!("{HEAD}Content-Type: multipart/mixed; boundary=B\r\n\r\n--B \r\n\r\nx --B\r\n -- B\r\n--B-- \r\n\r\n-- \r\nfooter\r\n")
            .into_bytes(),
    ));
    let gw = gateway().await;
    for (name, raw) in msgs {
        let signed = gw.key.sign(&raw).unwrap();
        assert_eq!(gw.submit(&signed).await, 250, "{name}");
        let out = gw.last();
        dump(&format!("ordinary-{name}"), &out);
        let shown = String::from_utf8_lossy(&out);
        assert!(out.ends_with(&signed), "{name}: changed:\n{shown}");
        assert!(shown.contains("dkim=pass"), "{name}:\n{shown}");
        let v = secmail::dkim::verify(&out, gw.dns.as_ref()).await;
        assert!(
            v.iter()
                .any(|r| r.value == "pass" && r.domain == "example.com"),
            "{name}: {v:?}"
        );
    }
    assert!(gw.quarantined().await.is_empty());
}
