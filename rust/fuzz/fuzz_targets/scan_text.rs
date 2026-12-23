//! Text of outgoing mail: the detectors never panic, and what they report is
//! masked.
#![no_main]

use std::sync::OnceLock;

use libfuzzer_sys::fuzz_target;
use secmail::dlp::{Options, Scanner};

static SCANNER: OnceLock<Scanner> = OnceLock::new();

fuzz_target!(|text: &str| {
    let scanner = SCANNER.get_or_init(|| Scanner::new(Options::default()).expect("scanner"));
    for f in scanner.scan_text("fuzz", text) {
        for s in &f.samples {
            let digits = s.bytes().filter(u8::is_ascii_digit).count();
            // (Masks are '*'; a phone number is shown in part.)
            let whole = s.len() >= 12 && 2 * digits >= s.len() && !s.contains(['*', ' ']);
            assert!(!(whole && text.contains(s.as_str())), "unmasked: {f:?}");
        }
    }
});
