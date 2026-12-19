# AGENTS.md — mxshield

Guide for AI coding agents and contributors working on **mxshield** (the Rust anti-spam, email authentication, and attachment security engine of the Mailox suite).

## 1. Role in the Mailox Suite

`mxshield` is one of five standalone repositories in the Mailox mail server ecosystem:

- **[mailox](https://github.com/foisalislambd/mailox)** — Main suite, Admin API/UI, Webmail, ACME/TLS, Watchdog, Docker Compose orchestration.
- **[mxwire](https://github.com/foisalislambd/mxwire)** — Rust SMTP/LMTP MTA (calls `mxshield` via `POST /v1/scan` or Milter v6).
- **[mxshield](https://github.com/foisalislambd/mxshield)** *(this repo)* — Memory-safe Rust anti-spam, SPF/DKIM/DMARC/ARC/BIMI, Bayes (in-memory & Valkey/Redis), 64-rule heuristic registry, OLE2/OOXML/PDF/archive inspection, ClamAV & Milter v6 (replaces Rspamd + Olefy).
- **[dovecrate](https://github.com/foisalislambd/dovecrate)** — IMAP4rev2, POP3, LMTP, Sieve/ManageSieve, JMAP, Tantivy FTS mail store.
- **[davbay](https://github.com/foisalislambd/davbay)** — CalDAV & CardDAV server.

## 2. Workspace Layout

| Crate | Purpose |
| --- | --- |
| `crates/mxshield-core` | MIME & RFC 5322 parser, 64-rule `RuleRegistry`, scoring engine, `force_actions`, multimaps, verdict thresholds, configuration types. |
| `crates/mxshield-auth` | SPF (RFC 7208), DKIM (RFC 6376), DMARC + PSL + RUA reporting (RFC 7489), ARC (RFC 8617), BIMI, DNSBL/SURBL lookups. |
| `crates/mxshield-bayes` | Statistical Bayes classifier with autolearn, token TTL/LRU expiry, in-memory store, and Valkey/Redis backend (`RedisBayesStore`). |
| `crates/mxshield-inspect` | Attachment & content inspection: magic-byte vs MIME mismatch, OLE2/VBA macros, OOXML macros, PDF JavaScript/launch actions, ZIP/archive bomb guards, phishing URL & fuzzy-hash checks, ClamAV TCP/Unix socket client. |
| `crates/mxshield-guard` | Greylisting, token-bucket rate limiting, reply-tracking allowlist, IP/domain allow/block lists. |
| `crates/mxshield-server` | Axum HTTP API (`/checkv2`, `/v1/scan`, `/v1/learn/*`, `/v1/fuzzy`, `/v1/reply/register`, `/v1/symbols`, `/v1/stats`, `/healthz`, `/v1/health`, `/metrics`) and Sendmail/Postfix Milter v6 TCP server. |
| `crates/mxshield-cli` | `mxshield` binary: `serve`, `scan`, `inspect`, `learn`. |

## 3. Non-Negotiable Engineering & Security Invariants

1. **Zero `unsafe` code:** `#![forbid(unsafe_code)]` is enforced workspace-wide.
2. **No panics on untrusted mail:** Zero `unwrap()`, `expect()`, `panic!` in non-test code. All MIME, OLE2, OOXML, PDF, ZIP, and Milter parsers must handle adversarial/truncated/malformed inputs safely without panicking or OOMing.
3. **Standalone buildability:** Never add sibling path dependencies (e.g., `../mailox`, `../mxwire`).
4. **Resource bounds:** Enforce `max_message_bytes`, `max_archive_entries`, `max_compression_ratio`, and ClamAV timeouts so malicious attachments cannot exhaust CPU or memory.
5. **Deterministic offline testing:** Unit and corpus tests must never depend on live external DNS or internet access.

## 4. Local Development & Quality Gate

Run all four checks before committing or opening a PR:

```bash
cargo fmt --all -- --check
cargo clippy --workspace --all-targets -- -D warnings
cargo test --workspace
python3 tools/check.py --all
```

Live Valkey/Redis Bayes integration test:

```bash
VALKEY_URL=redis://127.0.0.1:6379/0 \
  cargo test -p mxshield-bayes -- --ignored --nocapture
```

## 5. Release Process (`VERSION.md` Strict Semver Rule)

Releases are automated by `.github/workflows/release.yml` on push to `main`:

- **Source of truth:** Root `VERSION.md` contains a single strict `X.Y.Z` semver line (e.g. `0.1.0`) and **must match** `[workspace.package].version` in `Cargo.toml`.
- **Strict bump gate:** If `VERSION.md <= latest vX.Y.Z git tag`, CI skips cleanly without tagging or publishing.
- **Never create git tags manually.** Bump `VERSION.md` and `Cargo.toml` together when ready to release.
- **crates.io Trusted Publishing (OIDC):** `.github/workflows/release.yml` authenticates via `rust-lang/crates-io-auth-action@v1` (`id-token: write`) with no long-lived API token secret and publishes all workspace crates in topological order (`mxshield-core` -> `mxshield-auth` -> `mxshield-bayes` -> `mxshield-inspect` -> `mxshield-guard` -> `mxshield-server` -> `mxshield-cli`). Keep internal `[workspace.dependencies]` versions in sync with `VERSION.md`.

## 6. Porting & Progress Honesty Rules

1. **`FEATURES.tsv` is the single source of truth.** Never hand-edit `PROGRESS.md` — regenerate it with `python3 tools/progress.py`.
2. **Never mark a feature `done` without real Rust implementation AND passing test(s).**
3. **Never delete or shrink tests** to pass `tools/check.py --all`.
4. **Keep docs truthful:** Update `README.md`, `mxshield.example.toml`, and `docs/OPERATIONS.md` whenever routes, metrics, or config options change.
