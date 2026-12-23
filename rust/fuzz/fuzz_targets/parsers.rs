//! The parsers of PDFs, OLE files and pictures, which run in child processes
//! otherwise: no panic, and no hang. The format is what the data starts with.
#![no_main]

use std::time::{Duration, Instant};

use libfuzzer_sys::fuzz_target;

fuzz_target!(|data: &[u8]| {
    let start = Instant::now();
    secmail::dlp::parse_here(data);
    let took = start.elapsed();
    assert!(took < Duration::from_secs(10), "took {took:?}");
});
