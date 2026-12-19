# mxshield

[![CI](https://github.com/foisalislambd/mxshield/actions/workflows/ci.yml/badge.svg)](https://github.com/foisalislambd/mxshield/actions/workflows/ci.yml)
[![Release](https://github.com/foisalislambd/mxshield/actions/workflows/release.yml/badge.svg)](https://github.com/foisalislambd/mxshield/actions/workflows/release.yml)
[![Rust](https://img.shields.io/badge/rust-1.80%2B-orange.svg)](https://www.rust-lang.org/)
[![License](https://img.shields.io/badge/license-MIT%20OR%20Apache--2.0-blue.svg)](LICENSE)

**Memory-safe Rust anti-spam, email authentication, and attachment security engine** — built as the unified Rspamd + Olefy replacement for the **[Mailox](https://github.com/foisalislambd/mailox)** mail server suite, and fully usable standalone.

---

## Ecosystem Role

| Engine | Role | Replaces |
| --- | --- | --- |
| **[mailox](https://github.com/foisalislambd/mailox)** | Admin Console, API, Webmail, ACME/TLS, Watchdog | Mailcow UI + ACME |
| **[mxwire](https://github.com/foisalislambd/mxwire)** | SMTP/SMTPS/Submission/LMTP MTA, Queue, DKIM, MTA-STS/DANE | Postfix |
| **[mxshield](https://github.com/foisalislambd/mxshield)** *(this repo)* | Anti-spam, SPF/DKIM/DMARC/ARC, Bayes, Attachment Inspector | Rspamd + Olefy |
| **[dovecrate](https://github.com/foisalislambd/dovecrate)** | IMAP4rev2, POP3, LMTP, Sieve/ManageSieve, JMAP, Tantivy FTS | Dovecot |
| **[davbay](https://github.com/foisalislambd/davbay)** | CalDAV & CardDAV Groupware Server | SOGo DAV |

## Capabilities & Supported Standards

- **Email Authentication:** **SPF** (RFC 7208), **DKIM** (RFC 6376), **DMARC** with Public Suffix List, `pct` sampling & RUA reports (RFC 7489), **ARC** (RFC 8617), and **BIMI**.
- **64-Rule Heuristic Engine:** Configurable symbol weights, multimaps, `force_actions`, phishing URL analysis, DNSBL/SURBL lookups, and fuzzy hashing.
- **Statistical Bayes Classifier:** Autolearn + manual spam/ham training, token TTL/LRU expiry, in-memory or **Valkey/Redis** backend.
- **Attachment & Malware Security:** Magic-byte vs MIME mismatch detection, OLE2/VBA macro & OOXML macro inspection, PDF active-content checks, archive zip-bomb protection, and **ClamAV** (TCP & Unix socket) integration.
- **MTA Integration:** Rspamd-compatible `/checkv2`, native `/v1/scan` JSON API, and **Sendmail/Postfix Milter v6** TCP listener.
- **Observability:** `/healthz`, `/v1/health`, `/v1/stats`, and Prometheus `/metrics`.

## Workspace Crates

| Crate | Description |
| --- | --- |
| `src/core/` | MIME parser, 64-rule `RuleRegistry`, scoring, multimaps, `force_actions` |
| `src/auth/` | SPF, DKIM, DMARC, ARC, BIMI, DNSBL/SURBL evaluators |
| `src/bayes/` | Statistical Bayes classifier with in-memory & Valkey/Redis stores |
| `src/inspect/` | OLE2/OOXML/PDF/archive inspector, phishing URL scanner, ClamAV client |
| `src/guard/` | Greylisting, token-bucket rate limiter, reply-tracking, allow/block lists |
| `src/server/` | Axum HTTP API (`/checkv2`, `/v1/*`, `/metrics`) & Milter v6 server |
| `src/main.rs` | `mxshield` daemon and offline scanning CLI |

## Install

```bash
cargo install mxshield
```

## Quick Start

### Docker (GHCR)

```bash
docker pull ghcr.io/foisalislambd/mxshield:latest
docker run -d --name mxshield \
  -p 11333:11333 -p 11332:11332 \
  -v $(pwd)/mxshield.toml:/etc/mxshield/mxshield.toml:ro \
  ghcr.io/foisalislambd/mxshield:latest
```

### Build from Source

```bash
cargo build --release --locked --bin mxshield
cp mxshield.example.toml mxshield.toml

# Start HTTP API (11333) + Milter v6 (11332)
./target/release/mxshield --config mxshield.toml serve --bind 0.0.0.0:11333 --milter-bind 0.0.0.0:11332

# Scan an email via HTTP API
curl -sS -X POST http://127.0.0.1:11333/v1/scan --data-binary @sample.eml

# Scan a raw .eml file offline via CLI
./target/release/mxshield scan sample.eml
```

## Ports & HTTP Endpoints

| Port | Protocol | Endpoints |
| --- | --- | --- |
| `11333/tcp` | HTTP | `GET /healthz`, `GET /v1/health`, `GET /metrics`, `GET /v1/stats`, `GET /v1/symbols`, `POST /v1/scan`, `POST /checkv2`, `POST /v1/learn/spam`, `POST /v1/learn/ham`, `POST /v1/fuzzy`, `POST /v1/reply/register` |
| `11332/tcp` | Milter v6 | Sendmail/Postfix/mxwire Milter TCP protocol |
| `11334/tcp` | Controller | Optional controller port (exposed in Dockerfile) |

## Testing & Verification

```bash
cargo fmt --all -- --check
cargo clippy --workspace --all-targets -- -D warnings
cargo test --workspace
python3 tools/check.py --all
```

Live Valkey/Redis Bayes integration test:

```bash
VALKEY_URL=redis://127.0.0.1:6379/0 \
  cargo test -- --ignored --nocapture
```

## Releases

Releases are driven by root `VERSION.md` (strict `X.Y.Z` semver). Pushing to `main` with a version strictly greater than the latest `vX.Y.Z` tag triggers `.github/workflows/release.yml` to run the full quality gate, publish `ghcr.io/foisalislambd/mxshield`, and create a GitHub Release with release tarball and `SHA256SUMS.txt`.

## Documentation

- [Operations Guide](docs/OPERATIONS.md) — configuration, endpoints, Prometheus metrics, deployment & troubleshooting
- [Architecture](docs/architecture.md)
- [Configuration Reference](docs/configuration.md)
- [Rules & Scoring](docs/rules-and-scoring.md)
- [Mailcow / Rspamd Comparison](docs/mailcow-comparison.md)
- [Agent & Contributor Guide](AGENTS.md)
