# mxshield

> Modern, memory-safe Rust anti-spam, email authentication, and deep MIME/macro security engine — the standalone replacement for **Mailcow's Rspamd + Olefy** stack and a core pillar of the **Mailox** suite.

[![CI](https://github.com/foisalislambd/mxshield/actions/workflows/ci.yml/badge.svg)](https://github.com/foisalislambd/mxshield/actions/workflows/ci.yml)
[![License: MIT OR Apache-2.0](https://img.shields.io/badge/license-MIT%20OR%20Apache--2.0-blue.svg)](LICENSE)

---

## Vision

In traditional Mailcow deployments, spam filtering and attachment inspection require multiple heavy services across different languages (**Rspamd** in C/Lua, **Olefy** + **olevba** in Python, **ClamAV** in C, and **Redis** glue).

**mxshield** unifies email authentication, statistical Bayesian classification, greylisting, rate limiting, and native OOXML/OLE2 macro inspection into a single, modular **Rust Cargo workspace**:

- **Library-first + Standalone binary**: Embed any crate directly into your own Rust MTA (like `mxwire` / `mailox`) or run `mxshield serve` as a standalone HTTP/Milter daemon.
- **Zero Python/C macro dependencies**: Native Rust OLE2 Compound File Binary Format (CFBF) and ZIP/OOXML parser replaces `olefy` + `olevba`.
- **Low footprint**: Runs in tens of megabytes of RAM with `unsafe_code = "forbid"`.
- **Horizontally scalable**: Pluggable `BayesStore` and `GuardStore` traits ship with both in-memory and **Valkey / Redis** backends.
- **Optional ClamAV hook**: Native async `clamd` `INSTREAM` TCP client when antivirus scanning is desired.

---

## Mailcow (Rspamd + Olefy) Parity Matrix

| Capability | Mailcow Stack | mxshield Crate | Status |
| :--- | :--- | :--- | :--- |
| RFC 5322 / MIME parsing & URL extraction | Rspamd (C) | `mxshield-core` | Implemented |
| Symbol/weight scoring & threshold actions | Rspamd (C/Lua) | `mxshield-core` | Implemented |
| `X-MxShield-*` & `Authentication-Results` headers | Rspamd | `mxshield-core` | Implemented |
| SPF, DKIM, DMARC, ARC evaluation | Rspamd | `mxshield-auth` | Implemented |
| Async DNSBL / RBL / SURBL lookups | Rspamd + Unbound | `mxshield-auth` | Implemented |
| Statistical Bayesian spam/ham learning | Rspamd + Redis | `mxshield-bayes` | Implemented (In-Memory + Valkey/Redis) |
| Magic-byte vs extension mismatch detection | Rspamd + Olefy | `mxshield-inspect` | Implemented |
| OOXML (`.docx`/`.xlsm`) & ZIP archive inspection | Olefy + Rspamd | `mxshield-inspect` | Implemented |
| OLE2 (`.doc`/`.xls`) & `vbaProject.bin` macro inspection | Olefy (`olevba`) | `mxshield-inspect` | Implemented (Pure Rust CFBF) |
| Phishing & obfuscated URL heuristics | Rspamd | `mxshield-inspect` | Implemented |
| Optional ClamAV (`clamd`) antivirus scanning | `clamd-mailcow` | `mxshield-inspect` | Implemented (`INSTREAM` TCP) |
| Greylisting & per-IP token-bucket rate limiting | Rspamd + Redis | `mxshield-guard` | Implemented (In-Memory + Valkey/Redis) |
| Dynamic allow/block lists (IP & domain) | Rspamd multimap | `mxshield-guard` | Implemented |
| HTTP scan/learn REST API & Milter framing | Rspamd controller/proxy | `mxshield-server` | Implemented |
| Standalone daemon & CLI (`serve`, `scan`, `learn`, `inspect`) | `rspamc` / `rspamd` | `mxshield-cli` | Implemented |

---

## Architecture

```text
                          Raw RFC 5322 / MIME Message
                                      |
                        +-------------+-------------+
                        |  mxshield-server (axum)   |
                        |  POST /check | /learn/*   |
                        |  + Milter wire framing    |
                        +-------------+-------------+
                                      |
                                      v
                        +---------------------------+
                        |       mxshield-core       |
                        |  MIME Parser + Rule Pipe  |
                        |  Symbol Scoring Engine    |
                        +--+----+----+----+----+----+
                           |    |    |    |    |
          +----------------+    |    |    |    +-----------------+
          v                     v    |    v                      v
 +-----------------+  +-------------+v+---------------+  +-----------------+
 | mxshield-guard  |  |mxshield-auth| |mxshield-bayes |  |mxshield-inspect |
 | Allow/Blocklist |  | SPF/DKIM/   | | Tokenizer &   |  | Magic Mismatch  |
 | Rate Limiting   |  | DMARC/ARC   | | Log-Odds      |  | OOXML/ZIP/OLE2  |
 | Greylisting     |  | DNSBL/SURBL | | Classifier    |  | VBA Macro Scan  |
 +--------+--------+  +------+------+ +-------+-------+  | Phishing URLs   |
          |                  |                |          | ClamAV INSTREAM |
          v                  v                v          +--------+--------+
   In-Memory /        hickory-resolver  In-Memory /               |
   Valkey / Redis     (System / Custom) Valkey / Redis     Optional clamd
                                                           (TCP :3310)
```

---

## Workspace Crates

- **`crates/mxshield-core`** — RFC 5322/MIME parser, TOML configuration, `Rule` trait, `ScoringEngine`, action thresholds, and header formatting.
- **`crates/mxshield-auth`** — Async `DnsResolver` trait (`HickoryDnsResolver` + `MockDnsResolver`), SPF/DKIM/DMARC/ARC evaluation, and IP DNSBL / URL SURBL checks.
- **`crates/mxshield-bayes`** — Statistical Bayesian spam/ham classifier (`learn_spam`, `learn_ham`, `classify`) with `InMemoryBayesStore` and `RedisBayesStore` (Valkey/Redis).
- **`crates/mxshield-inspect`** — Deep attachment & security inspector (magic bytes, double extensions, ZIP/OOXML, pure-Rust OLE2 CFBF VBA macro detector, phishing URLs, and optional `ClamAvClient`).
- **`crates/mxshield-guard`** — Greylisting, token-bucket rate limiting, and dynamic allow/block lists with `InMemoryGuardStore` and `RedisGuardStore`.
- **`crates/mxshield-server`** — Standalone `axum` HTTP API (`/health`, `/check`, `/learn/spam`, `/learn/ham`) and Sendmail/Postfix Milter protocol framing.
- **`crates/mxshield-cli`** — Binary `mxshield` offering `serve`, `scan`, `learn`, and `inspect` subcommands.

---

## Quickstart

### Build & Test

```bash
cargo fmt --all -- --check
cargo clippy --workspace --all-targets -- -D warnings
cargo test --workspace
```

### Run the Standalone HTTP Daemon

```bash
cp mxshield.example.toml mxshield.toml
cargo run -p mxshield-cli -- serve --config mxshield.toml --bind 127.0.0.1:11333
```

### Scan an Email via HTTP API

```bash
curl -s http://127.0.0.1:11333/health

curl -s -X POST http://127.0.0.1:11333/check \
  -H "X-MxShield-IP: 203.0.113.42" \
  -H "X-MxShield-From: sender@example.com" \
  -H "X-MxShield-Rcpt: user@yourdomain.com" \
  --data-binary @sample.eml
```

### CLI Usage

```bash
# Scan a raw .eml file offline (without live DNS lookups)
cargo run -p mxshield-cli -- scan sample.eml --offline

# Inspect attachments, OOXML/OLE2 macros, and URLs
cargo run -p mxshield-cli -- inspect sample.eml --json

# Train the Bayesian classifier
cargo run -p mxshield-cli -- learn spam spam.eml
cargo run -p mxshield-cli -- learn ham legit.eml
```

---

## Documentation

- [Architecture](docs/architecture.md)
- [Rules & Scoring](docs/rules-and-scoring.md)
- [Configuration Reference](docs/configuration.md)
- [Mailcow (Rspamd + Olefy) Comparison](docs/mailcow-comparison.md)
- [Contributing Guide](CONTRIBUTING.md)

---

## License

Dual-licensed under **MIT** or **Apache-2.0**. See [LICENSE](LICENSE).
