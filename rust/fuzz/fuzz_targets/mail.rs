//! Mail as it comes from the Internet: parsing, taking attachments out and
//! adding the banner never panic, and nothing is changed by accident.
#![no_main]

use libfuzzer_sys::fuzz_target;
use secmail::mimetree::{extract_with, insert_banner, parse, Banner, Options};

/// Line ends are CRLF only (others are normalized).
fn strict_crlf(v: &[u8]) -> bool {
    v.iter().enumerate().all(|(i, &b)| match b {
        b'\n' => i > 0 && v[i - 1] == b'\r',
        b'\r' => v.get(i + 1) == Some(&b'\n'),
        _ => true,
    })
}

fuzz_target!(|raw: &[u8]| {
    let strict = strict_crlf(raw);
    let mail = parse(raw);
    if strict {
        assert!(mail.to_bytes() == raw, "the round trip changed the mail");
    }
    for keep in [false, true] {
        let mut m = mail.clone();
        let opts = Options {
            keep_inline_images: keep,
            signed_passthrough: keep,
            ..Default::default()
        };
        if extract_with(&mut m, &opts, &|name| name.ends_with(".exe")).is_err() {
            continue;
        }
        insert_banner(
            &mut m,
            &Banner {
                text: "t".into(),
                html: "<b>h</b>".into(),
            },
        );
        let out = m.to_bytes();
        if strict {
            assert!(parse(&out).to_bytes() == out, "the result reads otherwise");
        }
    }
    let _ = secmail::mimeproc::parse(raw);
});
