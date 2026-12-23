//! One sender's huge attachments do not delay the mail of others: eight at a
//! time of a sender's 3.5 MB archives, 190 MB of text each, while 60 others
//! send ordinary mail.
//!
//! Measures: `cargo test --release --test dlp_share -- --ignored --nocapture`

use std::io::Write;
use std::sync::atomic::{AtomicBool, Ordering};
use std::time::{Duration, Instant};

use base64::Engine;
use secmail::dlp::{Options, Scanner};

fn mail(name: &str, data: &[u8]) -> Vec<u8> {
    let b64 = base64::engine::general_purpose::STANDARD.encode(data);
    format!(
        "From: a@b\r\nContent-Type: multipart/mixed; boundary=B\r\n\r\n--B\r\n\r\n안녕하세요\r\n--B\r\n\
         Content-Type: application/octet-stream; name=\"{name}\"\r\n\
         Content-Disposition: attachment; filename=\"{name}\"\r\nContent-Transfer-Encoding: base64\r\n\r\n{b64}\r\n--B--\r\n"
    )
    .into_bytes()
}

/// A zip of one entry that starts with a NUL.
fn zipped(name: &str, size: usize) -> Vec<u8> {
    let mut w = zip::ZipWriter::new(std::io::Cursor::new(Vec::new()));
    let opts = zip::write::SimpleFileOptions::default();
    w.start_file(name, opts).unwrap();
    let mut b = b"\0".to_vec();
    let mut n = 1u64;
    while b.len() < size {
        n = n
            .wrapping_mul(6364136223846793005)
            .wrapping_add(1442695040888963407);
        let word = format!("{:x} ", n >> 54);
        b.extend_from_slice(word.repeat(1 + (n >> 58) as usize).as_bytes());
        if b.len().is_multiple_of(7) {
            b.push(b'\n');
        }
    }
    w.write_all(&b).unwrap();
    w.finish().unwrap().into_inner()
}

#[test]
#[ignore = "takes a minute, in a release build"]
fn ordinary_mail_does_not_wait_for_a_large_sender() {
    let entry = std::env::var("ENTRY").unwrap_or("a.txt".into());
    let big = zipped(&entry, 190 << 20);
    println!("{} bytes of archive", big.len());
    let big = mail("big.zip", &big);
    let small = mail(
        "note.txt",
        "주문 12건, 확인 부탁드립니다\n".repeat(100).as_bytes(),
    );
    let s = Scanner::new(Options {
        scan_memory: 2 << 30,
        ..Default::default()
    })
    .unwrap();
    let stop = AtomicBool::new(false);
    let start = Instant::now();
    let mut times: Vec<Duration> = std::thread::scope(|t| {
        for _ in 0..8 {
            t.spawn(|| {
                while !stop.load(Ordering::Relaxed) {
                    let at = Instant::now();
                    let rep = s.scan_message_of("greedy@b", &big);
                    println!("large: {:?}, {:?}", at.elapsed(), rep.incomplete);
                }
            });
        }
        let others: Vec<_> = (0..60)
            .map(|i| {
                let (s, small) = (&s, &small);
                t.spawn(move || {
                    std::thread::sleep(Duration::from_millis(500 + 50 * i));
                    let mut times = Vec::new();
                    while start.elapsed() < Duration::from_secs(40) {
                        let at = Instant::now();
                        let rep = s.scan_message_of(&format!("user{i}@b"), small);
                        times.push(at.elapsed());
                        assert!(rep.incomplete.is_empty(), "{:?}", rep.incomplete);
                        std::thread::sleep(Duration::from_secs(5));
                    }
                    times
                })
            })
            .collect();
        let times = others.into_iter().flat_map(|o| o.join().unwrap()).collect();
        stop.store(true, Ordering::Relaxed);
        times
    });
    times.sort();
    let at = |p: usize| times[(times.len() - 1) * p / 100];
    println!(
        "{} mails: median {:?}, 95% {:?}, all {:?}",
        times.len(),
        at(50),
        at(95),
        at(100)
    );
    assert!(at(50) < Duration::from_secs(1), "{:?}", at(50));
}
