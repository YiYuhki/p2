//! What the tests of the programs share.
#![allow(dead_code)]

use std::io::{BufRead, BufReader, Read, Write};
use std::net::{TcpListener, TcpStream};
use std::process::{Child, Command, Stdio};
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

pub struct Dir(pub std::path::PathBuf);

impl Dir {
    pub fn new(name: &str) -> Dir {
        let d = std::env::temp_dir().join(format!("secmail-{name}-{}", std::process::id()));
        std::fs::create_dir_all(&d).unwrap();
        Dir(d)
    }
    pub fn path(&self, f: &str) -> String {
        self.0.join(f).to_str().unwrap().into()
    }
}

impl Drop for Dir {
    fn drop(&mut self) {
        let _ = std::fs::remove_dir_all(&self.0);
    }
}

pub struct Program {
    pub child: Child,
    pub log: Arc<Mutex<String>>,
}

impl Program {
    pub fn start(cmd: &mut Command) -> Program {
        let mut child = cmd.stdout(Stdio::piped()).spawn().unwrap();
        let log = Arc::new(Mutex::new(String::new()));
        let (out, sink) = (child.stdout.take().unwrap(), log.clone());
        std::thread::spawn(move || {
            for line in BufReader::new(out).lines().map_while(Result::ok) {
                *sink.lock().unwrap() += &(line + "\n");
            }
        });
        Program { child, log }
    }

    pub fn wait_for(&self, what: &str, mut ok: impl FnMut(&str) -> bool) {
        let t = Instant::now();
        while !ok(&self.log.lock().unwrap()) {
            assert!(
                t.elapsed() < Duration::from_secs(30),
                "{what}: {}",
                self.log.lock().unwrap()
            );
            std::thread::sleep(Duration::from_millis(50));
        }
    }

    /// Ends it with SIGTERM; true if that went well.
    pub fn stop(mut self) -> bool {
        let pid = self.child.id().to_string();
        let _ = Command::new("kill").arg(&pid).status();
        self.child.wait().unwrap().success()
    }
}

impl Drop for Program {
    fn drop(&mut self) {
        let _ = self.child.kill();
        let _ = self.child.wait();
    }
}

/// A port nobody listens on, below those the system gives to connections: one of
/// these could be taken again before it is used.
pub fn free_port() -> u16 {
    use std::sync::atomic::{AtomicU32, Ordering};
    static NEXT: AtomicU32 = AtomicU32::new(0);
    loop {
        let n = std::process::id() * 40 + NEXT.fetch_add(1, Ordering::Relaxed);
        let port = 20_000 + (n % 12_000) as u16;
        if TcpListener::bind(("127.0.0.1", port)).is_ok() {
            return port;
        }
    }
}

/// A mail server that accepts everything and keeps the messages.
pub fn mail_server() -> (String, Arc<Mutex<Vec<String>>>) {
    let l = TcpListener::bind("127.0.0.1:0").unwrap();
    let addr = l.local_addr().unwrap().to_string();
    let last: Arc<Mutex<Vec<String>>> = Arc::default();
    let kept = last.clone();
    std::thread::spawn(move || {
        for s in l.incoming() {
            let mut w = s.unwrap();
            let r = BufReader::new(w.try_clone().unwrap());
            let _ = w.write_all(b"220 next\r\n");
            let mut data: Option<String> = None;
            for line in r.lines().map_while(Result::ok) {
                if let Some(d) = data.as_mut().filter(|_| line != ".") {
                    d.push_str(&line);
                    d.push('\n');
                    continue;
                }
                if let Some(d) = data.take() {
                    kept.lock().unwrap().push(d);
                }
                if line == "DATA" {
                    data = Some(String::new());
                }
                let reply: &[u8] = match data {
                    Some(_) => b"354 go\r\n",
                    None => b"250 ok\r\n",
                };
                let _ = w.write_all(reply);
            }
        }
    });
    (addr, last)
}

/// `headers`: whole lines with CRLF.
pub fn http(port: u16, method: &str, path: &str, headers: &str, body: &str) -> String {
    let Ok(mut s) = TcpStream::connect(("127.0.0.1", port)) else {
        return String::new();
    };
    write!(
        s,
        "{method} {path} HTTP/1.1\r\nHost: portal.test\r\nConnection: close\r\n{headers}\
         Content-Length: {}\r\n\r\n{body}",
        body.len()
    )
    .unwrap();
    let mut out = Vec::new();
    let _ = s.read_to_end(&mut out);
    String::from_utf8_lossy(&out).into_owned()
}

/// Runs statements on the database of `SECMAIL_TEST_PG`.
pub fn sql(dsn: &str, q: &str) {
    let rt = tokio::runtime::Runtime::new().unwrap();
    rt.block_on(async {
        let (c, conn) = tokio_postgres::connect(dsn, tokio_postgres::NoTls)
            .await
            .unwrap();
        tokio::spawn(conn);
        c.batch_execute(q).await.unwrap();
    })
}
