//! `kill -HUP` on the real binary: the reloadable settings change under an
//! open session, an invalid file changes nothing, and the process goes on.
#![cfg(unix)]

use std::io::{BufRead, BufReader, Read, Write};
use std::net::{TcpListener, TcpStream};
use std::process::{Child, Command, Stdio};
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

const ADMIN: &str = "admin-token-0123456789";

/// Kills the gateway when the test ends.
struct Gateway {
    child: Child,
    dir: std::path::PathBuf,
}

impl Drop for Gateway {
    fn drop(&mut self) {
        let _ = self.child.kill();
        let _ = self.child.wait();
        let _ = std::fs::remove_dir_all(&self.dir);
    }
}

fn free_port() -> u16 {
    let l = TcpListener::bind("127.0.0.1:0").unwrap();
    l.local_addr().unwrap().port()
}

/// A mail server that accepts everything and counts the messages with a
/// line "rrn ..." (not the notices).
fn next_hop() -> (String, Arc<Mutex<usize>>) {
    let l = TcpListener::bind("127.0.0.1:0").unwrap();
    let addr = l.local_addr().unwrap().to_string();
    let count = Arc::new(Mutex::new(0));
    let n = count.clone();
    std::thread::spawn(move || {
        for s in l.incoming() {
            let (mut w, n) = (s.unwrap(), n.clone());
            std::thread::spawn(move || {
                let r = BufReader::new(w.try_clone().unwrap());
                let _ = w.write_all(b"220 next\r\n");
                let (mut data, mut ours) = (false, false);
                for line in r.lines().map_while(Result::ok) {
                    if data && line != "." {
                        ours |= line.starts_with("rrn ");
                        continue;
                    }
                    if std::mem::take(&mut ours) {
                        *n.lock().unwrap() += 1;
                    }
                    data = line == "DATA";
                    let reply: &[u8] = if data { b"354 go\r\n" } else { b"250 ok\r\n" };
                    let _ = w.write_all(reply);
                }
            });
        }
    });
    (addr, count)
}

struct Smtp(BufReader<TcpStream>);

impl Smtp {
    fn connect(port: u16) -> Smtp {
        let s = TcpStream::connect(("127.0.0.1", port)).unwrap();
        s.set_read_timeout(Some(Duration::from_secs(20))).unwrap();
        let mut c = Smtp(BufReader::new(s));
        assert_eq!(c.reply(), 220);
        assert_eq!(c.cmd("EHLO test"), 250);
        c
    }

    fn reply(&mut self) -> u16 {
        loop {
            let mut line = String::new();
            self.0.read_line(&mut line).unwrap();
            assert!(line.len() > 3, "connection closed");
            if line.as_bytes()[3] != b'-' {
                return line[..3].parse().unwrap();
            }
        }
    }

    fn cmd(&mut self, line: &str) -> u16 {
        write!(self.0.get_mut(), "{line}\r\n").unwrap();
        self.reply()
    }

    fn send(&mut self, from: &str, to: &str, msg: &str) -> u16 {
        assert_eq!(self.cmd(&format!("MAIL FROM:<{from}>")), 250);
        assert_eq!(self.cmd(&format!("RCPT TO:<{to}>")), 250);
        assert_eq!(self.cmd("DATA"), 354);
        self.cmd(&format!("{msg}\r\n."))
    }
}

fn get(port: u16, path: &str) -> String {
    let Ok(mut s) = TcpStream::connect(("127.0.0.1", port)) else {
        return String::new();
    };
    let req = format!("GET {path} HTTP/1.1\r\nHost: x\r\nConnection: close\r\nAuthorization: Bearer {ADMIN}\r\n\r\n");
    s.write_all(req.as_bytes()).unwrap();
    let mut out = String::new();
    let _ = s.read_to_string(&mut out);
    out
}

fn wait_for(what: &str, log: &Mutex<String>, mut ok: impl FnMut() -> bool) {
    let t = Instant::now();
    while !ok() {
        let waited = t.elapsed();
        assert!(
            waited < Duration::from_secs(30),
            "{what}: {}",
            log.lock().unwrap()
        );
        std::thread::sleep(Duration::from_millis(50));
    }
}

#[test]
fn sighup_reloads_the_policy_under_open_sessions() {
    let dir = std::env::temp_dir().join(format!("secmail-hup-{}", std::process::id()));
    std::fs::create_dir_all(&dir).unwrap();
    let (next, delivered) = next_hop();
    let [smtp, outbound, portal, api] = [(); 4].map(|_| free_port());
    let config = |high: &str, exts: &str, link_ttl: &str| {
        format!(
            "smtp: {{listen: '127.0.0.1:{smtp}', hostname: gw.example.com, accepted_domains: [example.com]}}\n\
             upstream: {{addr: '{next}'}}\n\
             portal: {{listen: '127.0.0.1:{portal}', public_base_url: 'http://portal.test', link_ttl: {link_ttl}}}\n\
             internal_api: {{listen: '127.0.0.1:{api}', token: analyzer-token-0123456789, admin_token: {ADMIN}}}\n\
             storage: {{type: fs, fs: {{dir: '{}'}}}}\n\
             database: {{type: memory}}\n\
             dkim: {{verify_inbound: false}}\n\
             spf: {{verify_inbound: false}}\n\
             dmarc: {{verify_inbound: false, enforce: false}}\n\
             rewrite: {{blocked_extensions: [{exts}]}}\n\
             outbound: {{enabled: true, listen: '127.0.0.1:{outbound}', allowed_clients: [127.0.0.0/8], \
             sender_domains: [example.com], next_hop: {{addr: '{next}'}}}}\n\
             dlp: {{actions: {{high: {high}}}, admins: [sec@example.com], notify_from: gw@example.com}}\n",
            dir.join("objects").display()
        )
    };
    let path = dir.join("config.yaml");
    std::fs::write(&path, config("block", "exe", "24h")).unwrap();
    let mut child = Command::new(env!("CARGO_BIN_EXE_secmail"))
        .arg("-config")
        .arg(&path)
        .stdout(Stdio::piped())
        .spawn()
        .unwrap();
    let log = Arc::new(Mutex::new(String::new()));
    let (out, sink) = (child.stdout.take().unwrap(), log.clone());
    std::thread::spawn(move || {
        for line in BufReader::new(out).lines().map_while(Result::ok) {
            *sink.lock().unwrap() += &(line + "\n");
        }
    });
    let mut gw = Gateway {
        child,
        dir: dir.clone(),
    };
    let hup = |gw: &Gateway| {
        let pid = gw.child.id().to_string();
        assert!(Command::new("kill")
            .args(["-HUP", &pid])
            .status()
            .unwrap()
            .success());
    };
    let policy = || get(api, "/internal/v1/dlp/policy");
    let count = |s: &str| log.lock().unwrap().matches(s).count();
    wait_for("start", &log, || policy().contains(r#""High":"block""#));

    let rrn = "Subject: x\r\n\r\nrrn 900101-1234567";
    let mut c = Smtp::connect(outbound);
    assert_eq!(c.send("a@example.com", "b@ext.org", rrn), 550);
    // In the middle of a transaction.
    assert_eq!(c.cmd("MAIL FROM:<a@example.com>"), 250);

    std::fs::write(&path, config("notify", "exe, foo", "48h")).unwrap();
    hup(&gw);
    wait_for("reload", &log, || count("config reloaded") == 1);
    assert!(policy().contains(r#""High":"notify""#), "{}", policy());
    let warned =
        r#""msg":"changed settings need a restart to take effect","settings":["portal.link_ttl"]}"#;
    assert_eq!(count(warned), 1, "{}", log.lock().unwrap());
    assert_eq!(c.cmd("RCPT TO:<b@ext.org>"), 250);
    assert_eq!(c.cmd("DATA"), 354);
    assert_eq!(c.cmd(&format!("{rrn}\r\n.")), 250, "the new policy");
    assert_eq!(*delivered.lock().unwrap(), 1);

    let mut inbound = Smtp::connect(smtp);
    let file =
        "Subject: x\r\nMIME-Version: 1.0\r\nContent-Type: application/octet-stream; name=a.foo\r\n\
                Content-Disposition: attachment; filename=a.foo\r\n\r\nabc";
    assert_eq!(inbound.send("x@ext.org", "u@example.com", file), 250);
    let metrics = get(api, "/metrics");
    assert!(
        metrics.contains(r#"secmail_attachments_total{status="blocked"} 1"#),
        "{metrics}"
    );

    // Invalid files: a value, and the syntax.
    let bad = [config("nonsense", "exe", "24h"), "dlp: [".to_string()];
    for (i, text) in bad.iter().enumerate() {
        std::fs::write(&path, text).unwrap();
        hup(&gw);
        wait_for("failed reload", &log, || {
            count("config reload failed") == i + 1
        });
        assert!(policy().contains(r#""High":"notify""#));
        assert_eq!(c.send("a@example.com", "b@ext.org", rrn), 250);
    }

    // And valid again.
    std::fs::write(&path, config("block", "exe", "24h")).unwrap();
    hup(&gw);
    wait_for("last reload", &log, || count("config reloaded") == 2);
    assert_eq!(count(warned), 1, "nothing differs from the start");
    assert_eq!(c.send("a@example.com", "b@ext.org", rrn), 550);
    assert!(gw.child.try_wait().unwrap().is_none(), "still running");
}
