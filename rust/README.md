# secmail (Rust port)

A ground-up Rust reimplementation of the Go `secmail` secure mail gateway
(DLP, inbound authentication, attachment quarantine, recipient portal), built on
`tokio`, `axum`, `tokio-rustls`, `tokio-postgres` and `redis`.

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

Logs are JSON lines on standard output in the format of Go's `slog` (`time`,
`level`, `msg`, then fields), with Go's messages and field names; level INFO.

## Backends

| Setting | Values |
|---------|--------|
| `database.type` | `memory` (default) or `postgres` (`database.dsn`; migrations run at startup under the same advisory lock as the Go service) |
| `database.dsn` | URL or `key=value` as pgx reads it: `sslmode` (`disable` to `verify-full`), `sslrootcert` (default: the system's CA certificates), `sslcert`/`sslkey`, server settings such as `search_path`, `PG*` variables, the password file |
| `queue.type` | `memory` (default; verdicts via the internal API) or `redis` (`redis.addr`, `queue.key_prefix`; then also download tickets and login codes are shared through Redis) |
| `storage.type` | `fs` (`storage.fs.dir`) or `s3` (`storage.s3`: any S3-compatible server; without `access_key` the credentials of the platform) |
| `storage.encryption_key` | 64 hex chars enables AES-256-GCM at rest (byte-compatible with Go: writes v2 with the object key in the AAD, reads v1 and v2) |
| `smtp.tls_cert_file` / `tls_key_file` | enables inbound STARTTLS |
| `upstream.starttls` / `require_tls` / `insecure_skip_verify` | upstream STARTTLS |
| `portal.tls_cert_file` / `tls_key_file` | serves the portal over HTTPS |
| `portal.max_connections_per_ip` / `internal_api.max_connections_per_ip` | concurrent HTTP connections per client IP (IPv6 /64; `trusted_proxies` exempt); portal default 64, internal API / ops listener default 0 = unlimited |
| `portal.trusted_proxies` | proxies allowed to set `X-Forwarded-For` / the header-mode identity header (required with `trust_proxy_headers` or `auth.mode: header`) |
| `outbound.allowed_clients` | required: internal mail servers allowed to submit to the outbound listener (open-relay protection) |
| `smtp.read_timeout`, `max_connections`, `max_connections_per_ip`, `max_recipients`, `max_line_length` | SMTP session limits (both listeners) |

## Modules

| Module | Go source |
|--------|-----------|
| `gateway`, `smtpclient`, `tls` | `internal/gateway`, `internal/smtpclient` |
| `processor` | `internal/gateway` processor (auth → quarantine → headers → ARC → DKIM) |
| `spf`, `dkim`, `dmarc`, `dns` | `internal/{spfutil,dkimutil,dmarc}` (native verifiers, hickory DNS) |
| `arc`, `authres` | `internal/arc`, `internal/authres` |
| `mimetree`, `mimeproc` | `internal/mimeproc` (raw-byte MIME tree, extract, banner) |
| `service`, `janitor` | `internal/service` (quarantine, verdicts, janitor, notices) |
| `outbound`, `dlp` | `internal/outbound`, `internal/dlp` |
| `portal` | `internal/portal` (downloads, OTP/session/CSRF, DLP review, dashboard) |
| `internalapi`, `http`, `metrics` | `internal/internalapi`, ops HTTP |
| `store::{memory,postgres}`, `queue`, `redisq`, `storage` | `internal/{store,queue,storage}` |
| `httpclient`, `cacerts`, `logging`, `flags`, `startup` | what Go has in its standard library or `cmd/secmail` |
| `config`, `model`, `dnsbl`, `greylist`, `ratelimit`, `webhook` | same-named Go packages |

### Data of the Go version

The database, object store and Redis keys of the Go version are used as they are:
stop Go, start this program with the same configuration. Links, sessions, unused
tickets, pending codes, held mail and queued jobs and verdicts keep working
(`tests/from_go.rs`). New links have the same form (`/d/`); the `/dl/` ones of
earlier versions of this program still work.

### Differences from the Go version

- A resident number split by a space (`900101 1234568`) counts only with a
  resident number label nearby; Go counts it when its checksum is valid.
- `smtp.max_inflight_bytes` (default 512 MiB, more if one message may be
  larger) caps the message bytes received and being processed at once across
  both listeners; past it DATA is answered `452 4.3.1` and the client retries.
- Outbound holds carry an idempotency key (SHA-256 of message, sender and
  recipients): a client retry while the hold is live gets the same answer
  without a second hold or notice.
- A stalled analysis is queued again only when its job was taken, lost at the
  start, or for the last attempt; Go adds another job to the backlog at every
  timeout. An attachment fetched more than `max_attempts` times without a
  verdict is given up.
- Login codes have a budget of wrong guesses per client address besides Go's
  limits per code, network and address (`portal.auth.otp_lockout_failures` and
  `otp_lockout_window` set the latter two).
- A verdict whose body names another attachment than its URL is refused (400).
- A download whose client takes nothing for 10 minutes is ended; there is no
  other limit on its duration.
- `timezone` also accepts fixed offsets (`+09:00`).
- `upstream.require_tls` / `outbound.next_hop.require_tls` refuse to send
  without TLS.
- `dkim-keygen -bits` takes 2048, 3072, 4096 or 8192.
- The in-process analyzer of Go builds tagged `malengine` does not exist;
  `analyzer.enabled` is ignored with a warning, as in the default Go build.
- `database.dsn`: service files and encrypted `sslkey` files are not supported.

## Build & test

```sh
cd rust
cargo build
cargo test
cargo clippy --all-targets -- -D warnings
```

The Postgres and Redis integration tests run when these are set (they skip
otherwise):

```sh
SECMAIL_TEST_PG='host=127.0.0.1 user=postgres password=postgres dbname=secmail_test' \
SECMAIL_TEST_REDIS=redis://127.0.0.1:6379/ \
SECMAIL_TEST_S3=http://ACCESS_KEY:SECRET_KEY@127.0.0.1:9000 cargo test
```

`SECMAIL_TEST_S3` names an S3-compatible server such as MinIO; without it the
storage tests use a server of their own that checks every signature.

`testdata/config`, `testdata/pgdsn`, `testdata/from_go` and
`testdata/go-zones.txt` hold inputs with the results of the Go version.

## Scope

As with the Go implementation, the file static/dynamic **analysis engine** stays
a separate project; this port provides the gateway and the analyzer integration
contract (jobs on the queue, verdicts back via Redis or the internal API), not
the engine.
