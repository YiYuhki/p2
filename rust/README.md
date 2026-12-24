# secmail

The secure mail gateway (DLP, inbound authentication, attachment quarantine,
recipient portal), built on `tokio`, `axum`, `tokio-rustls`, `tokio-postgres`
and `redis`. What it does and how to run it is in the [README](../README.md)
and in [docs/](../docs) (Korean); every setting is explained in
[config.example.yaml](../config.example.yaml). This file is about the program
and its code.

`secmail -config config.yaml` runs the full gateway:

- **Inbound SMTP proxy** (STARTTLS, DNSBL, greylisting, per-IP rate limit):
  SPF/DKIM/DMARC verification, optional DMARC enforcement, attachment
  quarantine with a structural MIME rewrite and download banner,
  `Authentication-Results` + `Received`, ARC sealing and gateway DKIM signing
  (`dkim.sign`: re-sign only rewritten mail whose original DMARC passed).
- **Outbound DLP proxy**: scan, then relay, hold for review, or block.
- **Recipient portal** (HTTP or HTTPS): token-gated downloads, OTP/header
  authentication, DLP review pages and the admin dashboard. Releasing a held
  message relays it to the outbound next hop.
- **Ops/internal API**: `/metrics`, `/healthz`, `/readyz` (database and
  storage), analyzer verdict and DLP admin endpoints.
- **Background workers**: Redis verdict consumer and the janitor (re-queue
  stalled analyses, give up after `max_attempts`, expire attachments and holds,
  prune audit events).

`-components smtp,portal,api,worker` runs only the parts named (several
processes then share Postgres, Redis and the object store).
`secmail validate-config -config config.yaml` checks a config and exits;
`secmail dkim-keygen -out dkim.key -selector s -domain d` writes a signing key
and prints its DNS record. `mock-analyzer` is a stand-in for the analysis engine
for demonstrations (EICAR is malicious, everything else clean).

At startup the database, the object store and Redis may take up to 30 s to
become reachable. On SIGTERM nothing new is accepted, and mail transactions,
hold releases and downloads in progress get up to 30 s to finish.

Logs are JSON lines on standard output (`time`, `level`, `msg`, then fields),
level INFO and up. Durations are nanoseconds.

## Backends

| Setting | Values |
|---------|--------|
| `database.type` | `memory` (default) or `postgres` (`database.dsn`; migrations run at startup under an advisory lock, so several instances may start at once) |
| `database.dsn` | URL or `key=value`: `sslmode` (`disable` to `verify-full`), `sslrootcert` (default: the system's CA certificates), `sslcert`/`sslkey` (with `sslpassword` for an encrypted one), `channel_binding`, `require_auth` (needs TLS), server settings such as `search_path`, `PG*` variables, the password file, service files (`service=`) |
| `queue.type` | `memory` (default; verdicts via the internal API) or `redis` (`redis.addr`, `queue.key_prefix`; then also download tickets and login codes are shared through Redis) |
| `storage.type` | `fs` (`storage.fs.dir`) or `s3` (`storage.s3`: any S3-compatible server; without `access_key` the credentials of the platform) |
| `storage.encryption_key` | 64 hex chars enables AES-256-GCM at rest (writes format v2, with the object key in the AAD; reads v1 and v2) |
| `smtp.tls_cert_file` / `tls_key_file` | enables inbound STARTTLS |
| `upstream.starttls` / `require_tls` / `insecure_skip_verify` | upstream STARTTLS |
| `portal.tls_cert_file` / `tls_key_file` | serves the portal over HTTPS |
| `portal.max_connections_per_ip` / `internal_api.max_connections_per_ip` | concurrent HTTP connections per client IP (IPv6 /64; `trusted_proxies` exempt); portal default 64, internal API / ops listener default 0 = unlimited |
| `portal.trusted_proxies` | proxies allowed to set `X-Forwarded-For` / the header-mode identity header (required with `trust_proxy_headers` or `auth.mode: header`) |
| `outbound.allowed_clients` | required: internal mail servers allowed to submit to the outbound listener (open-relay protection) |
| `smtp.read_timeout`, `max_connections`, `max_connections_per_ip`, `max_recipients`, `max_line_length` | SMTP session limits (both listeners) |

## Modules

| Module | What it does |
|--------|--------------|
| `gateway`, `smtpclient`, `tls`, `mailbox` | SMTP sessions and limits, relaying to the upstream and the next hop, certificates that reload themselves |
| `processor` | inbound mail: authentication, quarantine, headers, ARC, DKIM |
| `spf`, `dkim`, `dmarc`, `arc`, `authres`, `dns` | verification and signing (hickory DNS) |
| `mimetree`, `mimeproc`, `paramread` | the MIME tree of raw bytes, extraction, banner, how other software reads parameters |
| `service`, `janitor` | quarantine, verdicts, retries, expiry, notices |
| `dlp` | detectors, text extraction, OCR; parsers and tools in child processes |
| `outbound`, `notify` | DLP policy, holds and their release, notices |
| `portal` | downloads, login codes, sessions, DLP review, dashboard |
| `internalapi`, `http`, `metrics` | analyzer and admin API, `/metrics`, `/healthz`, `/readyz` |
| `store`, `queue`, `redisq`, `storage` | PostgreSQL or memory, the job queue, files or S3 |
| `dnsbl`, `greylist`, `ratelimit`, `webhook` | the optional protections, security events |
| `config`, `flags`, `logging`, `startup`, `shutdown`, `httpclient`, `cacerts` | the rest of the program |

`src/bin/mock-analyzer.rs` is the stand-in for the analysis engine; the contract
is [docs/analyzer-contract.md](../docs/analyzer-contract.md).

This program replaces one written in Go, with the same configuration, database,
object store and Redis keys. What changes for operators, and how to switch over
and back, is in
[docs/deployment.md](../docs/deployment.md#10-go-버전에서-전환). `testdata/config`,
`testdata/pgdsn`, `testdata/from_go` and `testdata/go-zones.txt` hold inputs with
the results of that version: they keep existing configurations and data working.

## Behaviour to know

- `smtp.max_inflight_bytes` (default 512 MiB, more if one message may be
  larger) caps the message bytes received and being processed at once across
  both listeners; past it DATA is answered `452 4.3.1` and the client retries.
- Outbound holds carry an idempotency key (SHA-256 of message, sender and
  recipients): a client retry while the hold is live gets the same answer
  without a second hold or notice.
- A stalled analysis is queued again only when its job was taken, lost at the
  start, or for the last attempt. An attachment fetched more than
  `max_attempts` times without a verdict is given up.
- Login codes have a budget of wrong guesses per client address besides the
  limits per code, network and address (`portal.auth.otp_lockout_failures` and
  `otp_lockout_window` set the latter two).
- A verdict whose body names another attachment than its URL is refused (400).
- A download whose client takes nothing for 10 minutes is ended; there is no
  other limit on its duration.
- `timezone` takes IANA names and fixed offsets (`+09:00`).
- `upstream.require_tls` / `outbound.next_hop.require_tls` refuse to send
  without TLS.
- `dkim-keygen -bits` takes 2048, 3072, 4096 or 8192.
- Links in mail are `/d/<token>`. The `/dl/` ones of the first versions of this
  program still work.

## Build & test

The Rust version is the one named in the [Dockerfile](../Dockerfile); CI takes
it from there. A C compiler is needed for aws-lc.

```sh
cd rust
cargo build --release --locked
cargo fmt --check
cargo clippy --all-targets -- -D warnings
cargo test
cargo test --release      # also the limits on time and memory
cargo audit               # known vulnerabilities in the dependencies
```

The Postgres, Redis and S3 integration tests run when these are set (they skip
otherwise):

```sh
SECMAIL_TEST_PG='host=127.0.0.1 user=postgres password=postgres dbname=secmail_test' \
SECMAIL_TEST_REDIS=redis://127.0.0.1:6379/ \
SECMAIL_TEST_S3=http://ACCESS_KEY:SECRET_KEY@127.0.0.1:9000 cargo test
```

`SECMAIL_TEST_S3` names an S3-compatible server such as MinIO or RustFS; without
it the storage tests use a server of their own that checks every signature.

The DLP tests that need Tesseract, poppler, libheif or 7-Zip skip themselves
when the program is not installed
([packages](../docs/dlp.md#외부-도구-설치)).

### All checks

`scripts/gate.sh` runs everything a change must pass: format, clippy, all tests
(debug and release, with PostgreSQL and Redis), known vulnerabilities, and
`scripts/live-check.py`, which sends the release build ordinary and hostile
mail and looks at what arrives. It ends with `GATE: 0 failure(s)`.

### Fuzzing

`fuzz/` has [cargo-fuzz](https://github.com/rust-fuzz/cargo-fuzz) targets, a
crate and lockfile of its own. CI runs them every night.

| Target | Input |
|--------|-------|
| `mail` | a message: parsed, written back, attachments taken out, banner added |
| `attachment` | an attachment of outgoing mail; the first byte picks the format |
| `parsers` | a PDF, an OLE file (hwp, doc, xls) or a picture |
| `scan_text` | text for the detectors; findings must be masked |
| `content_disposition` | the name of a download |

```sh
cargo install cargo-fuzz --locked
mkdir -p fuzz/corpus/attachment
cargo fuzz run --sanitizer none attachment fuzz/corpus/attachment fuzz/seeds/attachment -- -max_total_time=60
```

`--sanitizer none` works with the stable compiler. After a change of
`Cargo.toml` here, bring the fuzz lockfile up to date with
`cargo update --workspace --manifest-path fuzz/Cargo.toml`.

## Scope

The **analysis engine** for attachments is a separate project; this program has
the gateway and its side of the contract (jobs on the queue, verdicts back via
Redis or the internal API). The production worker is [analyzer/](../analyzer).
