//! The header of a download, made from a name the sender chose.
#![no_main]

use libfuzzer_sys::fuzz_target;
use secmail::portal::content_disposition;

fuzz_target!(|name: &str| {
    let d = content_disposition(name);
    let quoted = d.strip_prefix("attachment; filename=\"").expect("prefix");
    let (ascii, rest) = quoted.split_once('"').expect("end quote");
    assert!(ascii.bytes().all(|b| (0x20..0x7f).contains(&b)), "{d:?}");
    assert!(!ascii.is_empty() && !ascii.contains(['/', '\\']), "{d:?}");
    assert!(
        rest.is_empty() || rest.starts_with("; filename*=UTF-8''"),
        "{d:?}"
    );
    assert!(d.bytes().all(|b| (0x20..0x7f).contains(&b)), "{d:?}");
});
