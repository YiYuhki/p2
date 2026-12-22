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
- **Ops/internal API**: `/metrics`, `/healthz`, analyzer verdict and DLP admin
  endpoints.
- **Background workers**: Redis verdict consumer and the janitor (re-queue
  stalled analyses, give up after `max_attempts`, expire attachments and holds,
  prune audit events).

`secmail validate-config -config config.yaml` checks a config and exits.

## Backends

| Setting | Values |
|---------|--------|
| `database.type` | `memory` (default) or `postgres` (`database.dsn`; migrations run at startup under the same advisory lock as the Go service) |
| `queue.type` | `memory` (default; verdicts via the internal API) or `redis` (`redis.addr`, `queue.key_prefix`) |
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
| `config`, `model`, `dnsbl`, `greylist`, `ratelimit`, `webhook` | same-named Go packages |

### Differences from the Go version

- The portal streams CLEAN files directly from `GET /dl/{token}`; Go's
  one-time download-ticket step is not ported, so `portal.ticket_ttl` is
  rejected unless it is the Go default (`60s`, accepted with a warning).
- A resident number split by a space (`900101 1234568`) counts only with a
  resident number label nearby; Go counts it when its checksum is valid.
- The DLP admin endpoints are always mounted: without `outbound.enabled` they
  answer 401/404/503 where Go has no such route.
- An analysis job the queue refuses is retried once it is stale
  (`analysis.timeout`), by Go on the next janitor sweep.
- OTP codes are kept in memory (no Redis code store).
- Redis uses one multiplexed command connection: `redis.pool_size` must be 0.
- `smtp.max_inflight_bytes` (default 512 MiB, Rust only) caps the message
  bytes received and being processed at once across both listeners; past it
  DATA is answered `452 4.3.1` and the client retries.
- Outbound holds carry an idempotency key (SHA-256 of message, sender and
  recipients): a client retry while the hold is live gets the same answer
  without a second hold or notice.
- `timezone` accepts fixed offsets (`+09:00`) and a few common zone names.
- DKIM verification supports `rsa-sha256` (not `ed25519-sha256`).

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
SECMAIL_TEST_REDIS=redis://127.0.0.1:6379/ cargo test
```

## Scope

As with the Go implementation, the file static/dynamic **analysis engine** stays
a separate project; this port provides the gateway and the analyzer integration
contract (jobs on the queue, verdicts back via Redis or the internal API), not
the engine.
