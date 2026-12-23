//! The programs themselves: command line, and mail through the gateway to the
//! mock analyzer and back.
#![cfg(unix)]

use std::io::{BufRead, BufReader, Read, Write};
use std::net::{TcpListener, TcpStream};
use std::process::{Child, Command, Output, Stdio};
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

const SECMAIL: &str = env!("CARGO_BIN_EXE_secmail");
const MOCK: &str = env!("CARGO_BIN_EXE_mock-analyzer");
const TOKEN: &str = "analyzer-token-0123456789";

fn run(program: &str, args: &[&str]) -> (i32, String, String) {
    let Output {
        status,
        stdout,
        stderr,
    } = Command::new(program).args(args).output().unwrap();
    let text = |b| String::from_utf8(b).unwrap();
    (status.code().unwrap(), text(stdout), text(stderr))
}

struct Dir(std::path::PathBuf);

impl Dir {
    fn new(name: &str) -> Dir {
        let d = std::env::temp_dir().join(format!("secmail-{name}-{}", std::process::id()));
        std::fs::create_dir_all(&d).unwrap();
        Dir(d)
    }
    fn path(&self, f: &str) -> String {
        self.0.join(f).to_str().unwrap().into()
    }
}

impl Drop for Dir {
    fn drop(&mut self) {
        let _ = std::fs::remove_dir_all(&self.0);
    }
}

#[test]
fn flags_and_exit_codes() {
    let dir = Dir::new("cli");
    let good = dir.path("good.yaml");
    let text = "upstream:\n  addr: 127.0.0.1:25\nsmtp:\n  accepted_domains:\n    - example.com\n\
                internal_api:\n  token: 0123456789abcdef0123\n";
    std::fs::write(&good, text).unwrap();
    let bad = dir.path("bad.yaml");
    std::fs::write(&bad, "upstream:\n  addr: 127.0.0.1:25\n").unwrap();
    for arg in [
        vec!["validate-config", "-config", &good],
        vec!["validate-config", "--config", &good],
        vec!["validate-config", &format!("-config={good}")],
    ] {
        let (code, out, err) = run(SECMAIL, &arg);
        assert_eq!((code, out), (0, format!("{good}: OK\n")), "{err}");
    }
    for (args, code, text) in [
        (
            vec!["validate-config", "-config", &bad],
            1,
            "invalid config: ",
        ),
        (
            vec!["validate-config", "-config", "/none"],
            1,
            "invalid config: ",
        ),
        (
            vec!["-konfig", &good],
            2,
            "flag provided but not defined: -konfig\nUsage of",
        ),
        (vec!["-config"], 2, "flag needs an argument: -config\n"),
        (vec!["-h"], 0, "Usage of"),
        (
            vec!["dkim-keygen", "-bits", "x"],
            2,
            "invalid value \"x\" for flag -bits",
        ),
        (vec!["dkim-keygen", "-bits", "100"], 1, "-bits 100: must be"),
    ] {
        let (got, out, err) = run(SECMAIL, &args);
        assert_eq!(got, code, "{args:?}: {err}");
        assert!(err.starts_with(text), "{args:?}: {err}");
        assert_eq!(out, "", "{args:?}");
    }
    // At start an error is a log line.
    let (code, out, _) = run(SECMAIL, &["-config", &bad]);
    assert_eq!(code, 1);
    let line: serde_json::Value = serde_json::from_str(out.lines().last().unwrap()).unwrap();
    assert_eq!(
        (&line["level"], &line["msg"]),
        (&"ERROR".into(), &"fatal".into())
    );

    let (code, _, _) = run(MOCK, &["-api-base", "ftp://x"]);
    assert_eq!(code, 2);
}

#[test]
fn dkim_keygen() {
    use std::os::unix::fs::PermissionsExt;
    let dir = Dir::new("keygen");
    let key = dir.path("dkim.key");
    let args = [
        "dkim-keygen",
        "-out",
        &key,
        "-selector",
        "s1",
        "-domain",
        "corp.test",
    ];
    let (code, out, err) = run(SECMAIL, &args);
    assert_eq!(code, 0, "{err}");
    let start = format!(
        "private key written to {key}\n\nPublish this TXT record:\n\
         s1._domainkey.corp.test. IN TXT \"v=DKIM1; k=rsa; p="
    );
    let public = out.strip_prefix(&start).unwrap_or_else(|| panic!("{out}"));
    let public = public.strip_suffix("\"\n").unwrap();
    let mode = std::fs::metadata(&key).unwrap().permissions().mode();
    assert_eq!(mode & 0o777, 0o600);

    // The gateway signs with it, and the record verifies the signature.
    let pem = std::fs::read_to_string(&key).unwrap();
    let signer = secmail::dkim::Signer::load("corp.test", "s1", &pem).unwrap();
    let msg = b"From: a@corp.test\r\nSubject: x\r\n\r\nhello\r\n";
    let signed = signer.sign(msg).unwrap();
    let mut dns = secmail::dns::Static::default();
    let record = format!("v=DKIM1; k=rsa; p={public}");
    dns.txt.insert("s1._domainkey.corp.test".into(), vec![record]);
    let rt = tokio::runtime::Runtime::new().unwrap();
    let r = rt.block_on(secmail::dkim::verify(&signed, &dns));
    assert_eq!(r[0].value, "pass");
}

// ---- end to end ----

struct Program {
    child: Child,
    log: Arc<Mutex<String>>,
}

impl Program {
    fn start(cmd: &mut Command) -> Program {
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

    fn wait_for(&self, what: &str, mut ok: impl FnMut(&str) -> bool) {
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
    fn stop(mut self) -> bool {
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

fn free_port() -> u16 {
    let l = TcpListener::bind("127.0.0.1:0").unwrap();
    l.local_addr().unwrap().port()
}

/// A mail server that accepts everything; the last message is kept.
fn mail_server() -> (String, Arc<Mutex<String>>) {
    let l = TcpListener::bind("127.0.0.1:0").unwrap();
    let addr = l.local_addr().unwrap().to_string();
    let last = Arc::new(Mutex::new(String::new()));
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
                    *kept.lock().unwrap() = d;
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

fn send(port: u16, body: &str) {
    use base64::Engine;
    let mut s = TcpStream::connect(("127.0.0.1", port)).unwrap();
    s.set_read_timeout(Some(Duration::from_secs(20))).unwrap();
    let mut r = BufReader::new(s.try_clone().unwrap());
    let mut reply = |want: &str| loop {
        let mut line = String::new();
        r.read_line(&mut line).unwrap();
        assert!(line.starts_with(want), "{want}: {line}");
        if line.as_bytes()[3] != b'-' {
            return;
        }
    };
    reply("220");
    let file = base64::engine::general_purpose::STANDARD.encode(body);
    let data = format!(
        "From: a@ext.test\r\nTo: u@corp.test\r\nSubject: s\r\nMIME-Version: 1.0\r\n\
         Content-Type: multipart/mixed; boundary=B\r\n\r\n--B\r\nContent-Type: text/plain\r\n\r\nhi\r\n\
         --B\r\nContent-Type: application/octet-stream\r\nContent-Transfer-Encoding: base64\r\n\
         Content-Disposition: attachment; filename=a.bin\r\n\r\n{file}\r\n--B--\r\n."
    );
    for (cmd, want) in [
        ("EHLO x", "250"),
        ("MAIL FROM:<a@ext.test>", "250"),
        ("RCPT TO:<u@corp.test>", "250"),
        ("DATA", "354"),
        (&data, "250"),
    ] {
        write!(s, "{cmd}\r\n").unwrap();
        reply(want);
    }
}

fn http(port: u16, method: &str, path: &str, headers: &str) -> String {
    let Ok(mut s) = TcpStream::connect(("127.0.0.1", port)) else {
        return String::new();
    };
    write!(
        s,
        "{method} {path} HTTP/1.1\r\nHost: portal.test\r\nConnection: close\r\n{headers}\
         Content-Length: 0\r\n\r\n"
    )
    .unwrap();
    let mut out = Vec::new();
    let _ = s.read_to_end(&mut out);
    String::from_utf8_lossy(&out).into_owned()
}

/// Two gateways, one receiving mail and one with the portal, API and workers,
/// share Redis (`SECMAIL_TEST_REDIS`), Postgres (`SECMAIL_TEST_PG`) and a
/// directory; the mock analyzer decides, by the API and through Redis.
#[test]
fn mail_to_analyzer_to_download() {
    let (Ok(redis), Ok(pg)) = (
        std::env::var("SECMAIL_TEST_REDIS"),
        std::env::var("SECMAIL_TEST_PG"),
    ) else {
        return;
    };
    let dir = Dir::new("e2e");
    let id = std::process::id();
    let (schema, prefix) = (format!("e2e_{id}"), format!("secmail-test-e2e-{id}"));
    let rt = tokio::runtime::Runtime::new().unwrap();
    let sql = |q: String| {
        rt.block_on(async {
            let (c, conn) = tokio_postgres::connect(&pg, tokio_postgres::NoTls)
                .await
                .unwrap();
            tokio::spawn(conn);
            c.batch_execute(&q).await.unwrap();
        })
    };
    sql(format!("CREATE SCHEMA {schema}"));
    let (next, last) = mail_server();
    let [smtp, portal, api] = [(); 3].map(|_| free_port());
    let hostport = redis.trim_start_matches("redis://").trim_end_matches('/');
    let config = dir.path("config.yaml");
    let text = format!(
        "smtp: {{listen: '127.0.0.1:{smtp}', hostname: gw.test, accepted_domains: [corp.test]}}\n\
         upstream: {{addr: '{next}'}}\n\
         portal: {{listen: ':{portal}', public_base_url: 'http://portal.test'}}\n\
         internal_api: {{listen: '127.0.0.1:{api}', token: {TOKEN}, advertise_url: 'http://127.0.0.1:{api}'}}\n\
         storage: {{type: fs, fs: {{dir: '{}'}}, encryption_key: '{}'}}\n\
         database: {{type: postgres, dsn: \"{pg} search_path={schema}\"}}\n\
         redis: {{addr: '{hostport}'}}\n\
         queue: {{type: redis, key_prefix: {prefix}}}\n",
        dir.path("objects"),
        "0f".repeat(32),
    );
    std::fs::write(&config, text).unwrap();
    let gateway = |components: &str| {
        let mut c = Command::new(SECMAIL);
        Program::start(c.args(["-config", &config, "-components", components]))
    };
    let mail = gateway("smtp");
    mail.wait_for("smtp", |l| {
        l.contains(r#""msg":"inbound smtp proxy listening""#)
    });
    let rest = gateway("portal,api,worker");
    rest.wait_for("api", |l| l.contains(r#""msg":"internal-api listening""#));
    // Each runs only what it was told to.
    let log = |p: &Program| p.log.lock().unwrap().clone();
    assert!(!log(&mail).contains("portal listening") && !log(&mail).contains("janitor started"));
    assert!(!log(&rest).contains("smtp proxy listening"));
    assert!(log(&rest).contains(r#""msg":"janitor started""#));
    let ready = http(api, "GET", "/readyz", "");
    assert!(
        ready.ends_with(r#"{"database":"ok","storage":"ok"}"#),
        "{ready}"
    );

    for via_redis in [false, true] {
        let mut c = Command::new(MOCK);
        c.env("SECMAIL_INTERNAL_TOKEN", TOKEN);
        let base = format!("http://127.0.0.1:{api}");
        c.args(["-redis", hostport, "-prefix", &prefix, "-api-base", &base]);
        c.args(["-delay", "0s"]);
        if via_redis {
            c.arg("-reply-redis");
        }
        let mock = Program::start(&mut c);
        for (body, clean) in [
            (format!("clean {via_redis}"), true),
            // (In two parts, so that scanners leave this file alone.)
            (
                format!(
                    "{}{} {via_redis}",
                    r"X5O!P%@AP[4\PZX54(P^)7CC)7}$EICAR-STANDARD-", "ANTIVIRUS-TEST-FILE!$H+H*"
                ),
                false,
            ),
        ] {
            send(smtp, &body);
            let text = last.lock().unwrap().clone();
            let link = text.split("http://portal.test").nth(1).expect("a link");
            let link = link.split(char::is_whitespace).next().unwrap().to_string();
            let token = link.strip_prefix("/d/").expect("the link's path");
            assert_eq!(token.len(), 43, "{token}");
            let page = || http(portal, "GET", &link, "");
            rest.wait_for("verdict", |_| {
                let p = page();
                p.contains(if clean { "/download" } else { "악성" })
            });
            // The button takes one to a ticket that works once.
            let origin = "Sec-Fetch-Site: same-origin\r\n";
            let r = http(portal, "POST", &format!("{link}/download"), origin);
            if !clean {
                assert!(!r.contains("/file"), "{r}");
                continue;
            }
            let location = r.lines().find_map(|l| l.strip_prefix("location: "));
            let location = location.unwrap_or_else(|| panic!("{r}")).trim().to_string();
            let file = http(portal, "GET", &location, "");
            assert!(file.starts_with("HTTP/1.1 200"), "{file}");
            assert!(file.ends_with(&body), "{file}");
            let again = http(portal, "GET", &location, "");
            assert!(!again.contains(&body), "{again}");
        }
        mock.wait_for("analyzed", |l| {
            l.matches(r#""msg":"analyzed""#).count() == 2
        });
        assert!(mock.stop());
    }
    assert!(mail.stop() && rest.stop());
    sql(format!("DROP SCHEMA {schema} CASCADE"));
}
