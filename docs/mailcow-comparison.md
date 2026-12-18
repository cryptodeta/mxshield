# Mailcow Comparison: Rspamd + Olefy vs. mxshield

In Mailcow (`mailcow-dockerized`), inbound and outbound message security is split across multiple containers:

1. **`rspamd-mailcow`** (C + LuaJIT) — SMTP milter/proxy, SPF/DKIM/DMARC, Bayes, greylisting, rate limiting, RBLs.
2. **`olefy-mailcow`** (Python + `oletools`/`olevba`) — External TCP daemon called by Rspamd to inspect Office documents for VBA macros.
3. **`clamd-mailcow`** (C) — Optional antivirus daemon (often disabled on small VPS instances due to 1–2 GB RAM usage).
4. **`redis-mailcow`** — Shared state for Bayes, greylisting, and rate limits.

## How mxshield Improves on This

| Dimension | Mailcow (`rspamd` + `olefy`) | `mxshield` |
| :--- | :--- | :--- |
| **Language & Safety** | C + LuaJIT + Python | 100% safe Rust (`#![forbid(unsafe_code)]`) |
| **Deployment** | 2–3 separate containers + IPC sockets | Single static binary or embedded Rust crates |
| **Office Macro Scanning** | External Python `olefy` daemon spawning `olevba` | Native in-process Rust ZIP/OOXML + OLE2 CFBF parser |
| **Memory Footprint** | ~300–600 MB (without ClamAV) | ~20–50 MB |
| **Configuration** | Multi-file UCL/Lua overrides across `local.d/` & `override.d/` | Single typed, validated `mxshield.toml` |
| **State Backend** | Redis required | Pluggable: In-memory for dev/single-node, Valkey/Redis for clusters |
| **Antivirus** | Bundled `clamd` container | Optional `clamd` TCP `INSTREAM` hook (off by default) |
| **Library Reusability** | Standalone daemon only | Every subsystem is an independent Rust crate |

## Integration with the Mailox Ecosystem

`mxshield` is both a standalone tool (compatible with Postfix/Sendmail via HTTP API or Milter framing) and the native security engine imported directly as a Rust dependency by **`mxwire`** (SMTP MTA) and **`mailox`** (the complete Rust Mailcow alternative).
