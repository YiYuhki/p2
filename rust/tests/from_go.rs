//! The gateway on the data of the Go version. `testdata/from_go` is what Go
//! left behind: its database (`db.sql`, as pg_dump wrote it), its encrypted
//! objects and, in `facts.json`, its Redis keys, the links it mailed, a session
//! cookie, a download ticket and a login code. Needs `SECMAIL_TEST_PG` and
//! `SECMAIL_TEST_REDIS`; with `SECMAIL_TEST_S3` also from an S3 bucket.
#![cfg(unix)]

use std::process::Command;

use serde_json::Value;

mod common;
use common::*;

const TOKEN: &str = "analyzer-token-0123456789";
const ADMIN: &str = "admin-token-0123456789";
const DATA: &str = concat!(env!("CARGO_MANIFEST_DIR"), "/testdata/from_go");

struct State {
    facts: Value,
    pg: String,
    schema: String,
    redis: redis::Connection,
    prefix: String,
}

impl State {
    /// Puts Go's data into a schema and under a prefix of this test.
    fn restore(pg: &str, redis_url: &str, name: &str) -> State {
        let read = |f: &str| std::fs::read_to_string(format!("{DATA}/{f}")).unwrap();
        let facts: Value = serde_json::from_str(&read("facts.json")).unwrap();
        let schema = format!("from_go_{name}_{}", std::process::id());
        let dump: String = read("db.sql")
            .lines()
            .filter(|l| !l.starts_with('\\'))
            .map(|l| l.replace("from_go", &schema) + "\n")
            .collect();
        sql(pg, &dump);
        let prefix = format!("secmail-test-{schema}");
        let mut redis = redis::Client::open(redis_url)
            .unwrap()
            .get_connection()
            .unwrap();
        for (k, v) in facts["redis"].as_object().unwrap() {
            let own = facts["prefix"].as_str().unwrap();
            let key = format!("{prefix}{}", k.strip_prefix(own).unwrap());
            let mut cmd = redis::cmd(match v["type"].as_str().unwrap() {
                "string" => "SET",
                "hash" => "HSET",
                "list" => "RPUSH",
                t => panic!("{k}: {t}"),
            });
            cmd.arg(&key);
            match &v["value"] {
                Value::String(s) => cmd.arg(s),
                list => cmd.arg(serde_json::from_value::<Vec<String>>(list.clone()).unwrap()),
            };
            cmd.exec(&mut redis).unwrap();
            // (Nothing of this test stays.)
            let ttl = v["ttl_ms"].as_i64().filter(|t| *t > 0).unwrap_or(600_000);
            let ttl = ttl.min(600_000);
            redis::cmd("PEXPIRE")
                .arg(&key)
                .arg(ttl)
                .exec(&mut redis)
                .unwrap();
        }
        State {
            facts,
            pg: pg.into(),
            schema,
            redis,
            prefix,
        }
    }

    fn attachment(&self, name: &str) -> (String, String, String) {
        let a = &self.facts["attachments"][name];
        let f = |k: &str| a[k].as_str().unwrap().to_string();
        (f("id"), f("link"), f("body"))
    }

    fn hold(&self, name: &str) -> (String, String) {
        let h = &self.facts["holds"][name];
        let f = |k: &str| h[k].as_str().unwrap().to_string();
        (f("id"), f("link"))
    }

    fn row(&self, q: &str) -> String {
        let rt = tokio::runtime::Runtime::new().unwrap();
        rt.block_on(async {
            let (c, conn) = tokio_postgres::connect(&self.pg, tokio_postgres::NoTls)
                .await
                .unwrap();
            tokio::spawn(conn);
            let q = q.replace("FROM ", &format!("FROM {}.", self.schema));
            c.query_one(&q, &[]).await.unwrap().get(0)
        })
    }
}

impl Drop for State {
    fn drop(&mut self) {
        sql(&self.pg, &format!("DROP SCHEMA {} CASCADE", self.schema));
        let keys: Vec<String> = redis::cmd("KEYS")
            .arg(format!("{}*", self.prefix))
            .query(&mut self.redis)
            .unwrap_or_default();
        if !keys.is_empty() {
            let _ = redis::cmd("DEL").arg(keys).exec(&mut self.redis);
        }
    }
}

fn copy_objects(to: &str) {
    fn copy(from: &std::path::Path, to: &std::path::Path) {
        std::fs::create_dir_all(to).unwrap();
        for e in std::fs::read_dir(from).unwrap() {
            let e = e.unwrap();
            let target = to.join(e.file_name());
            if e.file_type().unwrap().is_dir() {
                copy(&e.path(), &target);
            } else {
                std::fs::copy(e.path(), target).unwrap();
            }
        }
    }
    copy(format!("{DATA}/objects").as_ref(), to.as_ref());
}

#[test]
fn on_a_directory() {
    let dir = Dir::new("from-go");
    let objects = dir.path("objects");
    copy_objects(&objects);
    let storage = format!("type: fs, fs: {{dir: '{objects}'}}");
    check("fs", &dir, &storage, &|key| {
        std::path::Path::new(&format!("{objects}/{key}")).exists()
    });
}

#[test]
fn on_s3() {
    let Ok(url) = std::env::var("SECMAIL_TEST_S3") else {
        return;
    };
    use secmail::storage::{Storage, S3};
    let dir = Dir::new("from-go-s3");
    let objects = dir.path("objects");
    copy_objects(&objects);
    let (cred, endpoint) = url
        .strip_prefix("http://")
        .and_then(|u| u.split_once('@'))
        .unwrap();
    let (ak, sk) = cred.split_once(':').unwrap();
    let bucket = format!("secmail-test-from-go-{}", std::process::id());
    let rt = tokio::runtime::Runtime::new().unwrap();
    let s3 = rt.block_on(async {
        let s3 = S3::open(secmail::storage::s3::Options {
            endpoint: endpoint.into(),
            bucket: bucket.clone(),
            access_key: ak.into(),
            secret_key: sk.into(),
            ..Default::default()
        });
        let s3 = s3.await.unwrap();
        for e in std::fs::read_dir(&objects).unwrap() {
            let sub = e.unwrap();
            let prefix = sub.file_name().into_string().unwrap();
            for f in walk(&sub.path()) {
                let key = f.strip_prefix(&objects).unwrap().to_str().unwrap();
                assert!(key.trim_start_matches('/').starts_with(&prefix));
                s3.put(key, &std::fs::read(&f).unwrap()).await.unwrap();
            }
        }
        s3
    });
    let storage = format!(
        "type: s3, s3: {{endpoint: '{endpoint}', bucket: {bucket}, access_key: {ak}, secret_key: {sk}}}"
    );
    check("s3", &dir, &storage, &|key| {
        rt.block_on(s3.get(key)).is_ok()
    });
    rt.block_on(async {
        for f in walk(objects.as_ref()) {
            let key = f.strip_prefix(&objects).unwrap().to_str().unwrap();
            let _ = s3.delete(key).await;
        }
    });
}

fn walk(dir: &std::path::Path) -> Vec<std::path::PathBuf> {
    let mut out = Vec::new();
    for e in std::fs::read_dir(dir).unwrap() {
        let p = e.unwrap().path();
        if p.is_dir() {
            out.extend(walk(&p));
        } else {
            out.push(p);
        }
    }
    out
}

fn check(name: &str, dir: &Dir, storage: &str, exists: &dyn Fn(&str) -> bool) {
    let (Ok(redis), Ok(pg)) = (
        std::env::var("SECMAIL_TEST_REDIS"),
        std::env::var("SECMAIL_TEST_PG"),
    ) else {
        return;
    };
    let st = State::restore(&pg, &redis, name);
    let (sink, mails) = mail_server();
    let [smtp, outbound, portal, api] = [(); 4].map(|_| free_port());
    let long = "876000h";
    let text = format!(
        "smtp: {{listen: '127.0.0.1:{smtp}', hostname: gw.test, accepted_domains: [corp.test]}}\n\
         upstream: {{addr: '{sink}'}}\n\
         portal: {{listen: '127.0.0.1:{portal}', public_base_url: 'http://portal.test', rate_limit_rps: 0, link_ttl: {long}, \
         auth: {{mode: otp, session_secret: '{}', session_ttl: {long}, otp_from: otp@corp.test}}}}\n\
         internal_api: {{listen: '127.0.0.1:{api}', token: {TOKEN}, admin_token: {ADMIN}, \
         advertise_url: 'http://127.0.0.1:{api}'}}\n\
         storage: {{{storage}, encryption_key: '{}'}}\n\
         database: {{type: postgres, dsn: \"{pg} search_path={}\"}}\n\
         redis: {{addr: '{}'}}\n\
         queue: {{type: redis, key_prefix: {}}}\n\
         analysis: {{timeout: {long}, janitor_interval: 1s}}\n\
         outbound: {{enabled: true, listen: '127.0.0.1:{outbound}', allowed_clients: [127.0.0.0/8], next_hop: {{addr: '{sink}'}}}}\n\
         dlp: {{actions: {{high: hold}}, hold_ttl: {long}, admins: [sec@corp.test], notify_from: gw@corp.test}}\n",
        st.facts["secret"].as_str().unwrap(),
        st.facts["key"].as_str().unwrap(),
        st.schema,
        redis.trim_start_matches("redis://").trim_end_matches('/'),
        st.prefix,
    );
    let config = dir.path("config.yaml");
    std::fs::write(&config, text).unwrap();
    // The objects of what Go left to expire are there until the first sweep.
    let key = |name: &str| {
        let id = st.attachment(name).0;
        st.row(&format!(
            "SELECT storage_key FROM attachments WHERE id = '{id}'"
        ))
    };
    let expired = key("expired");
    assert!(exists(&expired) && exists(&key("clean")));

    let gw = Program::start(Command::new(env!("CARGO_BIN_EXE_secmail")).args(["-config", &config]));
    gw.wait_for("start", |l| l.contains(r#""msg":"internal-api listening""#));

    let cookie = |c: &str| format!("Cookie: {c}\r\n");
    let user = cookie(st.facts["cookie"].as_str().unwrap());
    let form = "Sec-Fetch-Site: same-origin\r\nContent-Type: application/x-www-form-urlencoded\r\n";
    let page = |link: &str, who: &str| http(portal, "GET", link, who, "");
    let post = |path: &str, who: &str, body: &str| {
        http(portal, "POST", path, &format!("{form}{who}"), body)
    };
    let header = |r: &str, name: &str| {
        let line = r.lines().find_map(|l| l.strip_prefix(name));
        line.unwrap_or_else(|| panic!("no {name} in {r}"))
            .trim()
            .to_string()
    };
    let download = |link: &str, who: &str| {
        let r = post(&format!("{link}/download"), who, "");
        assert!(r.starts_with("HTTP/1.1 303"), "{r}");
        page(&header(&r, "location: "), who)
    };
    let api_call = |method: &str, path: &str, token: &str, body: &str| {
        let h = format!("Authorization: Bearer {token}\r\n");
        http(api, method, &format!("/internal/v1{path}"), &h, body)
    };
    let ok = |r: String| assert!(r.starts_with("HTTP/1.1 200"), "{r}");
    let status = |name: &str| {
        let id = st.attachment(name).0;
        st.row(&format!("SELECT status FROM attachments WHERE id = '{id}'"))
    };

    // A link asks who one is; Go's session still holds, for its user's mail.
    let (clean_id, link, body) = st.attachment("clean");
    let r = page(&link, "");
    assert!(
        !r.contains("/download") && r.contains("name=\"email\""),
        "{r}"
    );
    let r = download(&link, &user);
    assert!(r.starts_with("HTTP/1.1 200") && r.ends_with(&body), "{r}");
    assert!(r.contains("clean.pdf"), "{r}");
    let count = "SELECT download_count::text FROM attachments WHERE id = ";
    assert_eq!(st.row(&format!("{count}'{clean_id}'")), "1");
    let (id, link, body) = st.attachment("downloaded");
    assert!(download(&link, &user).ends_with(&body));
    assert_eq!(st.row(&format!("{count}'{id}'")), "2");
    let (_, others, others_body) = st.attachment("others");
    assert!(!page(&others, &user).contains("/download"));

    // Tickets: the one Go gave out works once, a used one does not.
    let ticket = st.facts["ticket"].as_str().unwrap();
    let body = st.attachment("ticket").2;
    assert!(!page(st.facts["used_ticket"].as_str().unwrap(), &user).contains("content of"));
    assert!(page(ticket, &user).ends_with(&body));
    assert!(!page(ticket, &user).contains(&body));

    // The code Go mailed (and a wrong guess was made at) logs its owner in.
    let code = st.facts["code"].as_str().unwrap();
    let r = post(
        &format!("{others}/auth"),
        "",
        &format!("email=v@corp.test&code={code}"),
    );
    assert!(r.starts_with("HTTP/1.1 303"), "{r}");
    let v = header(&r, "set-cookie: ");
    let v = cookie(v.split(';').next().unwrap());
    assert!(download(&others, &v).ends_with(&others_body));
    let r = post(
        &format!("{others}/auth"),
        "",
        &format!("email=v@corp.test&code={code}"),
    );
    assert!(!r.starts_with("HTTP/1.1 303"), "a code works once: {r}");

    // Verdicts: one reported while no gateway ran, one after Go had given up,
    // none after a verdict.
    let (_, link, body) = st.attachment("queued-verdict");
    gw.wait_for("queued verdict", |_| status("queued-verdict") == "CLEAN");
    assert!(download(&link, &user).ends_with(&body));
    let verdict = |name: &str, body: &str| {
        let path = format!("/attachments/{}/verdict", st.attachment(name).0);
        api_call("POST", &path, TOKEN, body)
    };
    let (_, link, body) = st.attachment("late");
    assert_eq!(status("late"), "ERROR");
    assert!(!page(&link, &user).contains("/download"));
    ok(verdict("late", r#"{"status":"CLEAN"}"#));
    assert!(download(&link, &user).ends_with(&body));
    for name in ["error", "malicious", "clean"] {
        let r = verdict(name, r#"{"status":"CLEAN"}"#);
        assert!(r.starts_with("HTTP/1.1 409"), "{name}: {r}");
    }
    assert!(page(&st.attachment("malicious").1, &user).contains("Test.Threat"));
    let (id, link, body) = st.attachment("pending");
    let r = api_call("GET", &format!("/attachments/{id}/content"), TOKEN, "");
    assert!(r.ends_with(&body), "{r}");
    ok(verdict(
        "pending",
        r#"{"status":"MALICIOUS","threat_name":"X.Y"}"#,
    ));
    assert!(page(&link, &user).contains("X.Y"));
    let id = st.attachment("error").0;
    ok(api_call(
        "POST",
        &format!("/attachments/{id}/reanalyze"),
        ADMIN,
        "",
    ));
    assert_eq!(status("error"), "PENDING");
    ok(verdict("error", r#"{"status":"CLEAN"}"#));

    // Expiry.
    gw.wait_for("expiry", |_| status("expired") == "EXPIRED");
    assert!(!exists(&expired) && exists(&key("clean")));
    for name in ["expired", "swept"] {
        let r = page(&st.attachment(name).1, &user);
        assert!(
            r.starts_with("HTTP/1.1 410") || r.contains("만료"),
            "{name}: {r}"
        );
    }

    // Held mail: the links to review it, the API, and what nobody decided.
    let admin = cookie(st.facts["admin_cookie"].as_str().unwrap());
    let hold_status = |name: &str| {
        let id = st.hold(name).0;
        st.row(&format!("SELECT status FROM dlp_holds WHERE id = '{id}'"))
    };
    gw.wait_for("hold expiry", |_| hold_status("hold-expired") == "EXPIRED");
    let relayed = |name: &str| {
        let text = format!("rrn 900101-1234567 {name}");
        mails.lock().unwrap().iter().any(|m| m.contains(&text))
    };
    let (_, link) = st.hold("hold-release");
    assert!(!page(&link, &user).contains("/release"), "not a reviewer");
    assert!(page(&link, &admin).contains("/release"));
    ok(post(&format!("{link}/release"), &admin, ""));
    assert!(relayed("hold-release"));
    let (_, link) = st.hold("hold-reject");
    ok(post(&format!("{link}/reject"), &admin, "reason=no"));
    assert_eq!(hold_status("hold-reject"), "REJECTED");
    let id = st.hold("hold-api").0;
    ok(api_call(
        "POST",
        &format!("/dlp/holds/{id}/release"),
        ADMIN,
        "",
    ));
    assert!(relayed("hold-api"));
    let r = api_call("POST", &format!("/dlp/holds/{id}/release"), ADMIN, "");
    assert!(r.starts_with("HTTP/1.1 409"), "{r}");
    assert_eq!(hold_status("hold-kept"), "HELD");
    assert!(!relayed("hold-reject") && !relayed("hold-kept"));
    let r = api_call("GET", "/dlp/holds?status=HELD", ADMIN, "");
    assert!(
        r.contains(&st.hold("hold-kept").0) && !r.contains(&id),
        "{r}"
    );
    let r = api_call("GET", "/dlp/events", ADMIN, "");
    assert_eq!(r.matches("\"action\":\"hold\"").count(), 6, "{r}");
    assert!(page("/dlp/admin", &admin).contains("id=\"hrows\""));

    let log = gw.log.lock().unwrap().clone();
    assert!(!log.contains(r#""level":"ERROR""#), "{log}");
    assert!(gw.stop());
}
