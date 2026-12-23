//! Attachments of outgoing mail: the first byte picks the name (and with it
//! the format), the rest is the file. No panic, and no hang: a scan ends with
//! its time limit.
#![no_main]

use std::sync::OnceLock;
use std::time::{Duration, Instant};

use libfuzzer_sys::fuzz_target;
use secmail::dlp::{Options, Scanner};

const NAMES: &[&str] = &[
    "a.txt", "a.csv", "a.html", "a.rtf", "a.eml", "a.zip", "a.docx", "a.xlsx", "a.pptx", "a.odt",
    "a.hwpx", "a.gz", "a.tar", "a.bz2", "a.pdf", "a.hwp", "a.doc", "a.xls", "a.png", "a.jpg",
    "a.tif", "a.bin",
];
const TIME: Duration = Duration::from_secs(5);

static SCANNER: OnceLock<Scanner> = OnceLock::new();

/// A mail with the file as its attachment, as it is (binary).
fn mail(name: &str, file: &[u8]) -> Vec<u8> {
    let boundary = "=_fuzz_7f3a9c51";
    let mut m = format!(
        "From: a@example.com\r\nTo: b@example.net\r\nMIME-Version: 1.0\r\n\
         Content-Type: multipart/mixed; boundary=\"{boundary}\"\r\n\r\n--{boundary}\r\n\
         Content-Type: application/octet-stream\r\nContent-Transfer-Encoding: binary\r\n\
         Content-Disposition: attachment; filename=\"{name}\"\r\n\r\n"
    )
    .into_bytes();
    m.extend_from_slice(file);
    m.extend_from_slice(format!("\r\n--{boundary}--\r\n").as_bytes());
    m
}

fuzz_target!(
    init: {
        // A scanner that parses in child processes starts this program again:
        // that must not become another fuzzer.
        if std::env::var_os("SECMAIL_DLP_CHILD").is_some() {
            std::process::exit(1);
        }
    },
    |data: &[u8]| {
        let Some((&kind, file)) = data.split_first() else {
            return;
        };
        let scanner = SCANNER.get_or_init(|| {
            Scanner::new(Options {
                scan_attachments: true,
                scan_timeout: TIME,
                ..Default::default()
            })
            .expect("scanner")
        });
        let start = Instant::now();
        let _ = scanner.scan_message(&mail(NAMES[kind as usize % NAMES.len()], file));
        assert!(start.elapsed() < 3 * TIME, "took {:?}", start.elapsed());
    }
);
