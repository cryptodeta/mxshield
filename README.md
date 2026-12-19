# mxshield

[![Crates.io](https://img.shields.io/crates/v/mxshield.svg)](https://crates.io/crates/mxshield)
[![Docs.rs](https://docs.rs/mxshield/badge.svg)](https://docs.rs/mxshield)
[![CI](https://github.com/foisalislambd/mxshield/actions/workflows/ci.yml/badge.svg)](https://github.com/foisalislambd/mxshield/actions/workflows/ci.yml)
[![License: MIT OR Apache-2.0](https://img.shields.io/badge/license-MIT%20OR%20Apache--2.0-blue.svg)](LICENSE)

**mxshield** is a high-speed, memory-safe Rust anti-spam, email authentication, and MIME/macro security engine built with `#![forbid(unsafe_code)]`. It evaluates incoming and outgoing mail over HTTP (`/checkv2` and `/v1/*`) or Milter TCP, combining SPF/DKIM/DMARC/ARC verification, DNSBLs, greylisting, per-user Bayesian filtering, and deep OOXML/OLE2/PDF/phishing inspection.

## Highlights

- **Email authentication** — native SPF, DKIM, DMARC, and ARC verification with clean `Authentication-Results` headers.
- **Multi-layer spam scoring** — DNSBL/SURBL lookups, greylisting, fuzzy hashing, rate limiting, and per-user/global Bayesian learning.
- **Deep content inspection** — detects dangerous attachments, Office OOXML/OLE2 macros, suspicious PDF actions, and phishing URLs without needing heavy external runtimes.
- **Drop-in HTTP & Milter daemon** — exposes `/checkv2`, `/v1/scan`, `/v1/health`, and an optional Milter TCP listener.

## Quick Start

### 1. Install via Cargo

Available on [crates.io/crates/mxshield](https://crates.io/crates/mxshield):

```bash
cargo install mxshield
```

### 2. Run with Docker

```bash
docker pull ghcr.io/foisalislambd/mxshield:latest
docker run -d --name mxshield \
  -p 11333:11333 -p 11332:11332 \
  ghcr.io/foisalislambd/mxshield:latest
```

Verify the daemon is healthy:

```bash
curl http://localhost:11333/v1/health
```

### 3. Build from Source

```bash
git clone https://github.com/foisalislambd/mxshield.git
cd mxshield
cargo build --release
./target/release/mxshield --help
```

## Easy Usage & Configuration Guide

Copy the example config (or run with built-in defaults):

```bash
cp mxshield.example.toml mxshield.toml
```

### Common CLI Commands

```bash
# Start the HTTP (/checkv2, /v1/*) and Milter TCP daemon
mxshield --config mxshield.toml serve --bind 0.0.0.0:11333 --milter-bind 0.0.0.0:11332

# Scan a raw .eml message and print the spam verdict (add --json for machine output)
mxshield scan message.eml --ip 203.0.113.10 --from sender@example.org --rcpt alice@example.com --json

# Offline scan without live DNS queries
mxshield scan message.eml --offline

# Train the Bayesian classifier on spam or ham samples
mxshield learn spam spam-sample.eml --user alice@example.com
mxshield learn ham ham-sample.eml --user alice@example.com

# Run deep attachment, macro, PDF, and phishing URL inspection
mxshield inspect suspicious.eml --json
```

### Ports & Endpoints

| Port / Path | Purpose |
| :--- | :--- |
| `11333` | HTTP scanning & admin API (`POST /checkv2`, `GET /v1/health`) |
| `11332` | Milter TCP listener for MTA integration |

## The Mailox Suite

Mailox is built as five focused, standalone Rust engines that work seamlessly together or independently:

| Engine | Crate | Role |
| :--- | :--- | :--- |
| **[mailox](https://github.com/foisalislambd/mailox)** | [`mailox`](https://crates.io/crates/mailox) | Control plane, Admin API & Web UI, Webmail, ACME TLS, Autodiscover, Watchdog, and Backup CLI |
| **[mxwire](https://github.com/foisalislambd/mxwire)** | [`mxwire`](https://crates.io/crates/mxwire) | Async SMTP / MTA server, submission, outbound queue, DKIM signing, and MTA-STS / DANE |
| **[mxshield](https://github.com/foisalislambd/mxshield)** | [`mxshield`](https://crates.io/crates/mxshield) | Anti-spam, SPF/DKIM/DMARC/ARC authentication, Bayes classifier, and MIME/macro security |
| **[dovecrate](https://github.com/foisalislambd/dovecrate)** | [`dovecrate`](https://crates.io/crates/dovecrate) | Mail store, IMAP4rev2/IMAPS, POP3/POP3S, LMTP, ManageSieve, JMAP, and Tantivy full-text search |
| **[davbay](https://github.com/foisalislambd/davbay)** | [`davbay`](https://crates.io/crates/davbay) | CalDAV, CardDAV, and WebDAV server for calendars, contacts, tasks, and iMIP scheduling |

## License

Dual-licensed under either of:

- **MIT License** ([LICENSE-MIT](LICENSE-MIT) or <https://opensource.org/licenses/MIT>)
- **Apache License, Version 2.0** ([LICENSE-APACHE](LICENSE-APACHE) or <https://www.apache.org/licenses/LICENSE-2.0>)

at your option.
