//! The loader against the Go one: `testdata/config/go.json` has what Go's
//! `config.Load` made of each file there. `defaults` are all settings of an
//! empty file; `parsed` those a file changes, before the validation; `loaded`
//! those the validation changes; `error` why Go refused the file.

use serde_json::{Map, Value};

use super::{expand_env, load_str, yaml, Config};

/// The variables Go ran with (the shipped files need them).
const ENV: &[(&str, &str)] = &[
    ("MAIL_CONTAINER_IP", "172.20.0.9"),
    ("MAIL_DOMAIN", "corp.test"),
    ("MAIL_TIMEZONE", "Asia/Seoul"),
    ("PORTAL_BASE_URL", "https://p.corp.test"),
    ("S3_ACCESS_KEY", "ak"),
    ("S3_SECRET_KEY", "sk"),
    ("SECMAIL_ADMIN_TOKEN", "admin-token-0123456789abcdef"),
    ("SECMAIL_DATABASE_DSN", "postgres://u:p@db/s"),
    ("SECMAIL_INTERNAL_TOKEN", "internal-token-0123456789abcdef"),
    ("SECMAIL_REDIS_PASSWORD", "redispw"),
    ("SECMAIL_S3_ACCESS_KEY", "ak2"),
    ("SECMAIL_S3_SECRET_KEY", "sk2"),
    ("SECMAIL_SESSION_SECRET", "0123456789abcdef0123456789abcdef"),
    (
        "SECMAIL_STORAGE_KEY",
        "000102030405060708090a0b0c0d0e0f101112131415161718191a1b1c1d1e1f",
    ),
    ("GWTEST_SET", "set"),
    ("GWTEST_EMPTY", ""),
];

/// Settings by their path; durations as nanoseconds.
fn flat(v: Value, path: &str, out: &mut Map<String, Value>) {
    match v {
        Value::Object(m) if m.contains_key("nanos") => {
            let ns = m["secs"].as_u64().unwrap() * 1_000_000_000 + m["nanos"].as_u64().unwrap();
            out.insert(path.into(), serde_json::json!({ "ns": ns }));
        }
        Value::Object(m) => {
            for (k, v) in m {
                let p = if path.is_empty() {
                    k
                } else {
                    format!("{path}.{k}")
                };
                flat(v, &p, out);
            }
        }
        v => {
            out.insert(path.into(), v);
        }
    }
}

/// 3 and 3.0 are the same setting.
fn same(a: &Value, b: &Value) -> bool {
    a == b || a.is_number() && a.as_f64() == b.as_f64()
}

/// Settings of the DLP module that this program does not read yet.
const DLP_PENDING: &[&str] = &["dlp.ocr", "dlp.parser_", "dlp.sevenzip_command"];

fn pending(key: &str) -> bool {
    DLP_PENDING.iter().any(|p| key.starts_with(p))
}

fn differences(name: &str, go: &Map<String, Value>, c: &Config) -> Vec<String> {
    let mut rust = Map::new();
    flat(serde_json::to_value(c).unwrap(), "", &mut rust);
    // (Its default is resolved when it is used, see `Storage::dir`.)
    if rust["storage.fs.dir"] == "" {
        rust.insert("storage.fs.dir".into(), c.storage.dir().into());
    }
    go.iter()
        .filter(|(k, _)| rust.contains_key(*k) || !pending(k))
        .filter(|(k, v)| !rust.get(*k).is_some_and(|r| same(r, v)))
        .map(|(k, v)| format!("{name}: {k}: Go {v}, Rust {:?}", rust.get(k)))
        .collect()
}

#[test]
fn settings_are_those_go_reads() {
    for (k, v) in ENV {
        std::env::set_var(k, v);
    }
    let dir = concat!(env!("CARGO_MANIFEST_DIR"), "/testdata/config");
    let go = std::fs::read_to_string(format!("{dir}/go.json")).unwrap();
    let mut go: Map<String, Value> = serde_json::from_str(&go).unwrap();
    let Some(Value::Object(defaults)) = go.remove("defaults") else {
        panic!("defaults");
    };
    let files = std::fs::read_dir(dir).unwrap().count();
    assert_eq!(go.len(), files - 1, "a file without Go's result");
    let mut diff = Vec::new();
    for (name, want) in &go {
        let raw = std::fs::read_to_string(format!("{dir}/{name}.yaml")).unwrap();
        let over = |base: &Map<String, Value>, part: &str| {
            let mut m = base.clone();
            m.extend(want[part].as_object().unwrap().clone());
            m
        };
        let parsed =
            expand_env(&raw).and_then(|s| yaml::from_str::<Config>(&s).map_err(|e| e.to_string()));
        let expected = want.get("parsed").map(|_| over(&defaults, "parsed"));
        match (&expected, parsed) {
            (Some(go), Ok((c, unknown))) => {
                diff.extend(differences(name, go, &c));
                let of_go = want.get("warnings").and_then(Value::as_array);
                let of_go: Vec<&str> = of_go
                    .into_iter()
                    .flatten()
                    .map(|w| w.as_str().unwrap())
                    .collect();
                let unknown: Vec<String> = unknown
                    .iter()
                    .filter(|k| !pending(k))
                    .map(|k| format!("unknown config key {k} is ignored"))
                    .collect();
                if of_go != unknown {
                    diff.push(format!(
                        "{name}: unknown keys: Go {of_go:?}, Rust {unknown:?}"
                    ));
                }
            }
            (None, Err(_)) => {}
            // (A negative duration is found earlier than in Go.)
            (Some(_), Err(_)) if want.get("loaded").is_none() => {}
            (Some(_), Err(e)) => diff.push(format!("{name}: Rust does not parse it: {e}")),
            (None, Ok(_)) => diff.push(format!("{name}: Go does not parse it: {}", want["error"])),
        }
        match (want.get("loaded"), load_str(&raw)) {
            (Some(_), Ok(c)) => {
                diff.extend(differences(name, &over(&expected.unwrap(), "loaded"), &c));
            }
            (None, Err(_)) => {}
            (Some(_), Err(e)) => diff.push(format!("{name}: Rust refuses it: {e}")),
            (None, Ok(_)) => diff.push(format!("{name}: Go refuses it: {}", want["error"])),
        }
    }
    assert!(diff.is_empty(), "{}", diff.join("\n"));
}
