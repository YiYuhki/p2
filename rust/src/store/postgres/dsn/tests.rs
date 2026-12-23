use super::*;
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio_postgres::config::Host;

/// `testdata/pgdsn/go.json` has what Go's pgx makes of each DSN.
#[test]
fn read_as_pgx_reads_them() {
    let root = env!("CARGO_MANIFEST_DIR");
    let go = std::fs::read_to_string(format!("{root}/testdata/pgdsn/go.json")).unwrap();
    // (The files the DSNs name are relative to the crate.)
    let go = go.replace("testdata/", &format!("{root}/testdata/"));
    let cases: Vec<serde_json::Value> = serde_json::from_str(&go).unwrap();
    assert!(cases.len() > 30);
    for c in &cases {
        let dsn = c["dsn"].as_str().unwrap();
        let r = parse_with(dsn, |k| c["env"][k].as_str().map(str::to_string));
        if let Some(e) = c.get("error") {
            assert!(r.is_err(), "{dsn}: Go: {e}");
            continue;
        }
        let d = r.unwrap_or_else(|e| panic!("{dsn}: {e}"));
        let cfg = &d.config;
        assert_eq!(cfg.get_user(), c["user"].as_str(), "{dsn}");
        assert_eq!(cfg.get_dbname(), c["database"].as_str(), "{dsn}");
        let password = cfg.get_password().unwrap_or_default();
        assert_eq!(
            password,
            c["password"].as_str().unwrap().as_bytes(),
            "{dsn}"
        );
        let ports = cfg.get_ports();
        let hosts: Vec<String> = cfg
            .get_hosts()
            .iter()
            .enumerate()
            .map(|(i, h)| {
                let port = ports.get(i).unwrap_or(&ports[0]);
                match h {
                    Host::Tcp(h) => format!("{h}:{port}"),
                    Host::Unix(p) => format!("{}:{port}", p.display()),
                }
            })
            .collect();
        assert_eq!(serde_json::json!(hosts), c["hosts"], "{dsn}");
        let secs = cfg.get_connect_timeout().map_or(0, |d| d.as_secs());
        assert_eq!(c["connect_timeout"], secs, "{dsn}");

        let tls = c["tls"].as_str().unwrap();
        assert_eq!(d.tls.is_none(), tls == "none", "{dsn}");
        let fallback = c["plain_fallback"] == true || tls == "plain-first";
        assert_eq!(d.plain_fallback, fallback, "{dsn}");

        for (name, v) in c["params"].as_object().unwrap() {
            let v = v.as_str().unwrap();
            let options = cfg.get_options().unwrap_or("");
            match name.as_str() {
                "application_name" => assert_eq!(cfg.get_application_name(), Some(v), "{dsn}"),
                "options" => assert!(options.contains(v), "{dsn}: {options}"),
                _ => {
                    let got = super::super::pg_option_of(options, name);
                    assert_eq!(got.as_deref(), Some(v), "{dsn}");
                }
            }
        }
        // (pgx's own defaults are not taken over.)
        if dsn.contains("pool_max_conns") {
            assert_eq!(serde_json::json!(d.pool_max_conns), c["max_conns"], "{dsn}");
            assert_eq!(serde_json::json!(d.pool_min_conns), c["min_conns"], "{dsn}");
        }
    }
}

#[test]
fn errors_do_not_show_the_password() {
    for dsn in [
        "host=db password=hunter2 port=x",
        "postgres://u:hunter2@db:port/d",
        "host=db password='hunter2",
        "host=db password=hunter2 stray",
        "host=db password=hunter2 sslmode=x",
    ] {
        let e = parse_with(dsn, |_| None).err().unwrap();
        assert!(!e.contains("hunter2"), "{dsn}: {e}");
    }
}

/// The real server (`SECMAIL_TEST_PG`) behind TLS with `testdata/tls-cert.pem`
/// (localhost, 127.0.0.1). `offer`: whether it says it does TLS; `broken`: it
/// says so, and hangs up.
async fn tls_front(upstream: String, offer: bool, broken: bool) -> u16 {
    let cfg = crate::tls::server_config_from_pem(
        include_bytes!("../../../../testdata/tls-cert.pem"),
        include_bytes!("../../../../testdata/tls-key.pem"),
    )
    .unwrap();
    let l = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let port = l.local_addr().unwrap().port();
    tokio::spawn(async move {
        while let Ok((mut s, _)) = l.accept().await {
            let (cfg, upstream) = (cfg.clone(), upstream.clone());
            tokio::spawn(async move {
                let mut up = tokio::net::TcpStream::connect(&upstream).await.unwrap();
                let mut first = [0u8; 8];
                s.read_exact(&mut first).await.unwrap();
                if first[4..] != 80877103u32.to_be_bytes() {
                    // Not an SSLRequest: a session without TLS.
                    up.write_all(&first).await.unwrap();
                    let _ = tokio::io::copy_bidirectional(&mut s, &mut up).await;
                    return;
                }
                s.write_all(if offer { b"S" } else { b"N" }).await.unwrap();
                if broken {
                    return;
                }
                if !offer {
                    let _ = tokio::io::copy_bidirectional(&mut s, &mut up).await;
                    return;
                }
                if let Ok(mut t) = tokio_rustls::TlsAcceptor::from(cfg).accept(s).await {
                    let _ = tokio::io::copy_bidirectional(&mut t, &mut up).await;
                }
            });
        }
    });
    port
}

#[tokio::test]
async fn tls_modes() {
    let Ok(dsn) = std::env::var("SECMAIL_TEST_PG") else {
        return;
    };
    let real = parse_with(&dsn, |_| None).unwrap().config;
    let Host::Tcp(h) = &real.get_hosts()[0] else {
        return;
    };
    let upstream = format!("{h}:{}", real.get_ports()[0]);
    let good = tls_front(upstream.clone(), true, false).await;
    let none = tls_front(upstream.clone(), false, false).await;
    let broken = tls_front(upstream, true, true).await;
    let ca = concat!(env!("CARGO_MANIFEST_DIR"), "/testdata/tls-cert.pem");
    let other = concat!(env!("CARGO_MANIFEST_DIR"), "/testdata/tls-cert2.pem");
    for (host, port, params, ok) in [
        ("127.0.0.1", good, "sslmode=disable".to_string(), true),
        ("127.0.0.1", good, String::new(), true),
        ("127.0.0.1", good, "sslmode=require".into(), true),
        (
            "127.0.0.1",
            good,
            format!("sslmode=require sslrootcert={ca}"),
            true,
        ),
        (
            "127.0.0.1",
            good,
            format!("sslmode=require sslrootcert={other}"),
            false,
        ),
        (
            "127.0.0.1",
            good,
            format!("sslmode=verify-ca sslrootcert={ca}"),
            true,
        ),
        (
            "127.0.0.1",
            good,
            format!("sslmode=verify-ca sslrootcert={other}"),
            false,
        ),
        ("127.0.0.1", good, "sslmode=verify-ca".into(), false),
        (
            "127.0.0.1",
            good,
            format!("sslmode=verify-full sslrootcert={ca}"),
            true,
        ),
        (
            "localhost",
            good,
            format!("sslmode=verify-full sslrootcert={ca}"),
            true,
        ),
        // Another name for the same address: the certificate is not for it.
        (
            "127.0.0.2",
            good,
            format!("sslmode=verify-ca sslrootcert={ca}"),
            true,
        ),
        (
            "127.0.0.2",
            good,
            format!("sslmode=verify-full sslrootcert={ca}"),
            false,
        ),
        ("127.0.0.1", good, "sslrootcert=system".into(), false),
        ("127.0.0.1", none, String::new(), true),
        ("127.0.0.1", none, "sslmode=require".into(), false),
        (
            "127.0.0.1",
            none,
            format!("sslmode=verify-full sslrootcert={ca}"),
            false,
        ),
        ("127.0.0.1", broken, "sslmode=prefer".into(), true),
        ("127.0.0.1", broken, "sslmode=require".into(), false),
    ] {
        // (127.0.0.2 reaches the listener on 127.0.0.1 only by hostaddr.)
        let d = format!("{dsn} host={host} hostaddr=127.0.0.1 port={port} {params}");
        let p = parse_with(&d, |_| None).unwrap_or_else(|e| panic!("{params}: {e}"));
        let opener = Opener {
            tls: p.tls,
            plain_fallback: p.plain_fallback,
        };
        let r = deadpool_postgres::Connect::connect(&opener, &p.config).await;
        assert_eq!(r.is_ok(), ok, "{host} {params}: {:?}", r.err());
        if let Ok((c, _)) = r {
            assert_eq!(
                c.query_one("SELECT 1", &[]).await.unwrap().get::<_, i32>(0),
                1
            );
        }
    }
}

#[test]
fn service_files() {
    let dir = std::env::temp_dir().join(format!("secmail-service-{}", std::process::id()));
    std::fs::create_dir_all(&dir).unwrap();
    let file = dir.join("pg_service.conf");
    std::fs::write(
        &file,
        "# ours\n[other]\nhost=no\n[mail]\nhost = db.corp\ndbname=mail\nuser=svc\nport=6000\nsearch_path=q\n",
    )
    .unwrap();
    let f = file.to_str().unwrap();
    let read = |dsn: &str, env: &[(&str, &str)]| {
        parse_with(dsn, |k| {
            env.iter()
                .find(|(n, _)| *n == k)
                .map(|(_, v)| v.to_string())
        })
    };
    // The DSN before the service, the service before the environment.
    for d in [
        read(
            &format!("service=mail servicefile={f} user=me"),
            &[("PGHOST", "env"), ("PGPASSWORD", "pw")],
        ),
        read(
            "postgres://me@/?service=mail",
            &[("PGSERVICEFILE", f), ("PGPASSWORD", "pw")],
        ),
        read(
            "user=me",
            &[
                ("PGSERVICE", "mail"),
                ("PGSERVICEFILE", f),
                ("PGPASSWORD", "pw"),
            ],
        ),
    ] {
        let c = d.unwrap().config;
        assert_eq!(c.get_hosts(), [Host::Tcp("db.corp".into())]);
        assert_eq!((c.get_user(), c.get_dbname()), (Some("me"), Some("mail")));
        assert_eq!(c.get_ports(), [6000]);
        assert_eq!(c.get_password(), Some(&b"pw"[..]));
        assert_eq!(c.get_options(), Some("-c search_path=q"));
    }
    std::fs::rename(&file, dir.join(".pg_service.conf")).unwrap();
    let home = dir.to_str().unwrap();
    assert!(read("service=mail", &[("HOME", home)]).is_ok());
    assert!(read("service=none", &[("HOME", home)]).is_err());
    assert!(read("service=mail", &[]).is_err());
    assert!(service("host=x", "x").is_err());
    assert!(service("[x]\nhost", "x").is_err());
    let _ = std::fs::remove_dir_all(&dir);
}

/// Written by `openssl rsa -traditional -aes256` and so on, password "p w".
#[test]
fn encrypted_keys() {
    use sha2::{Digest, Sha256};
    let dir = concat!(env!("CARGO_MANIFEST_DIR"), "/testdata/pgdsn/keys");
    for name in [
        "rsa-aes128",
        "rsa-aes192",
        "rsa-aes256",
        "rsa-des3",
        "ec-aes256",
    ] {
        let pem = std::fs::read(format!("{dir}/{name}.pem")).unwrap();
        let key = auth::private_key(&pem, Some("p w")).unwrap_or_else(|e| panic!("{name}: {e}"));
        let sum: String = Sha256::digest(key.secret_der())
            .iter()
            .map(|b| format!("{b:02x}"))
            .collect();
        // (Of `openssl rsa -outform DER`.)
        let want = if name.starts_with("ec") {
            "4ec5ffe2917e61efbb38440df0b07d0d4d2575114b104fc792f2f659523343ea"
        } else {
            "fcd7c044046a5cfe6bcfa24513973ff2eb96b754ca4629f7de8a4edd077789ca"
        };
        assert_eq!(sum, want, "{name}");
        assert!(auth::private_key(&pem, Some("wrong")).is_err(), "{name}");
        assert!(auth::private_key(&pem, None).is_err(), "{name}");
    }
}

#[test]
fn require_auth_lists() {
    for bad in ["x", "md5,!password", "!md5,password", "md5,md5", "md5,"] {
        assert!(auth::require_auth(bad).is_err(), "{bad}");
    }
    let ask = |list: &str, code: u32| {
        let mut w = auth::Watch::new(auth::require_auth(list).unwrap());
        // After another message, byte by byte.
        let mut b = b"v\0\0\0\x09Rabcd".to_vec();
        b.extend([b'R', 0, 0, 0, 8]);
        b.extend(code.to_be_bytes());
        b.iter().all(|b| w.see(&[*b]).is_ok())
    };
    for (list, code, ok) in [
        ("scram-sha-256", 10, true),
        ("scram-sha-256", 3, false),
        ("scram-sha-256", 5, false),
        ("scram-sha-256", 0, false),
        ("scram-sha-256, md5", 5, true),
        ("none", 0, true),
        ("!password,!md5", 3, false),
        ("!password,!md5", 10, true),
        ("!none", 0, false),
    ] {
        assert_eq!(ask(list, code), ok, "{list} {code}");
    }
    assert!(parse_with("host=h sslmode=disable require_auth=md5", |_| None).is_err());
    let d = parse_with("host=h require_auth=scram-sha-256", |_| None).unwrap();
    assert!(!d.plain_fallback);
}

/// The hash of `openssl x509 -outform DER | sha256sum`.
#[test]
fn certificate_hash_for_channel_binding() {
    use rustls::pki_types::pem::PemObject;
    let pem = include_bytes!("../../../../testdata/tls-cert.pem");
    let der = CertificateDer::from_pem_slice(pem).unwrap();
    assert_eq!(auth::end_point(&der).map(|h| h.len()), Some(32));
    for cut in 0..der.len() {
        auth::end_point(&der[..cut]);
    }
}

/// A server that does TLS itself: the login is bound to the TLS connection.
#[tokio::test]
async fn channel_binding_and_require_auth() {
    let Ok(dsn) = std::env::var("SECMAIL_TEST_PG") else {
        return;
    };
    let connect = async |params: &str| {
        let p = parse_with(&format!("{dsn} {params}"), |_| None)?;
        let opener = Opener {
            tls: p.tls,
            plain_fallback: p.plain_fallback,
        };
        deadpool_postgres::Connect::connect(&opener, &p.config)
            .await
            .map_err(|e| crate::httpclient::chain(&e))
    };
    let Ok((c, _)) = connect("sslmode=require").await else {
        return; // (a server without TLS)
    };
    let row = c.query_one("SHOW password_encryption", &[]).await.unwrap();
    if row.get::<_, String>(0) != "scram-sha-256" {
        return;
    }
    for (params, ok) in [
        ("sslmode=require channel_binding=require", true),
        ("sslmode=require channel_binding=disable", true),
        ("sslmode=require sslsni=0", true),
        ("sslmode=require require_auth=scram-sha-256", true),
        ("sslmode=prefer require_auth=!password,!md5", true),
        ("sslmode=require require_auth=md5", false),
        ("sslmode=require require_auth=none", false),
        ("sslmode=prefer require_auth=!scram-sha-256", false),
        ("sslmode=disable channel_binding=require", false),
    ] {
        let r = connect(params).await;
        if params.contains("require_auth=md5") {
            // The log says why.
            let e = r.as_ref().err().unwrap();
            assert!(e.contains("the server asked for"), "{e}");
        }
        assert_eq!(r.is_ok(), ok, "{params}: {:?}", r.err());
        if let Ok((c, _)) = r {
            c.query_one("SELECT 1", &[]).await.unwrap();
        }
    }
}
