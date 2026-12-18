# mxshield Architecture

`mxshield` is designed as a modular Rust Cargo workspace so every security subsystem can be used independently as a library crate or composed into a single low-memory daemon.

## 1. Scoring Pipeline (`mxshield-core`)

1. **Ingress**: A raw RFC 5322 message arrives via HTTP (`POST /check`), Milter, CLI (`mxshield scan`), or direct Rust crate invocation (e.g. from `mxwire`).
2. **MIME Parsing**: `ParsedMessage::parse` extracts folded RFC 5322 headers, recursively walks `multipart/*` MIME trees, decodes `base64` and `quoted-printable` parts, collects attachments, and extracts unique HTTP(S) URLs from text and HTML bodies.
3. **Rule Evaluation**: `ScoringEngine::scan` runs all registered async `Rule` implementations against the immutable `ScanContext`:
   - `HeaderSanityRule` (`mxshield-core`)
   - `GuardRule` (`mxshield-guard`)
   - `AuthAndReputationRule` (`mxshield-auth`)
   - `BayesRule` (`mxshield-bayes`)
   - `InspectRule` (`mxshield-inspect`)
   - `ClamAvRule` (`mxshield-inspect`, optional)
4. **Weight Overrides & Action Resolution**: Each `SymbolHit` can have its default weight overridden via `[weights]` in TOML. Hard policy symbols (`GUARD_ALLOWLIST`, `GUARD_BLOCKLIST`, `CLAMAV_VIRUS`, `GUARD_RATE_LIMITED`, `GUARD_GREYLIST_DEFER`) take precedence; otherwise the aggregate score is mapped through `thresholds` (`accept` -> `add_header` -> `greylist` -> `soft_reject` -> `reject`).
5. **Verdict Headers**: `format_verdict_headers` emits `X-MxShield-Score`, `X-MxShield-Status`, `X-MxShield-Symbols`, and an RFC 8601 `Authentication-Results` header.

## 2. Authentication & Reputation (`mxshield-auth`)

- **Async DNS**: All network lookups flow through the `DnsResolver` trait. Production uses `HickoryDnsResolver` (`hickory-resolver`), while tests and offline scans inject `MockDnsResolver`.
- **SPF (RFC 7208)**: Parses `v=spf1`, evaluates `ip4:` CIDRs, recursive `include:` chains (up to RFC's 10-lookup limit), and `all` qualifiers (`+`, `-`, `~`, `?`).
- **DKIM (RFC 6376)**: Parses `DKIM-Signature` tags (`d=`, `s=`, `bh=`), verifies the `<selector>._domainkey.<domain>` TXT public key presence, and validates SHA-256 canonicalized body hashes.
- **DMARC (RFC 7489)**: Queries `_dmarc.<domain>`, checks SPF and DKIM domain alignment, and scales `DMARC_FAIL` weight by policy (`reject`, `quarantine`, `none`).
- **ARC (RFC 8617)**: Validates `ARC-Seal`, `ARC-Message-Signature`, and `ARC-Authentication-Results` chain completeness and `cv=` status.
- **DNSBL / SURBL**: Queries reversed IPv4 octets against configured RBL zones and extracted URL hosts against SURBL zones.

## 3. Statistical Bayesian Classifier (`mxshield-bayes`)

- **Tokenization**: Extracts deduplicated, normalized tokens from the `From` domain (`from:<domain>`), `Subject` words (`subj:<word>`), and combined plain/HTML-stripped body text.
- **Scoring Model**: Uses Robinson-smoothed per-token spam probabilities, selects the top 24 most informative tokens by distance from 0.5, and combines them in log-odds space to avoid floating-point underflow.
- **Valkey / Redis Storage**: `RedisBayesStore` stores token frequencies in three Redis hashes (`<prefix>:meta`, `<prefix>:spam`, `<prefix>:ham`) using pipelined `HINCRBY` on learn and batched `HMGET` on classify, enabling shared learning across multiple `mxshield` replicas.

## 4. Attachment & Macro Security Inspector (`mxshield-inspect`)

Replaces Mailcow's Python `olefy` + `olevba` container with pure, memory-safe Rust:

- **Magic-Byte Mismatch**: Detects true binary signatures (PDF, ZIP/OOXML, OLE2, PE `MZ`, ELF, Mach-O, GZIP, RTF, PNG/JPEG/GIF, scripts) and flags contradictions against the claimed filename extension (e.g., `invoice.pdf` containing a Windows PE executable) as well as deceptive double extensions (`invoice.pdf.exe`).
- **ZIP & OOXML Inspection**: Walks archive entries with `zip::ZipArchive` to detect `vbaProject.bin` / `vbaData.xml`, embedded executables/scripts, external remote template injection (`TargetMode="External"` in `.rels`), password-protected archives, and zip bombs (entry count & compression ratio limits).
- **Native OLE2 CFBF Parser**: Parses the 512-byte OLE2 Compound File Binary Format header and 128-byte UTF-16LE directory entries to identify VBA macro storages (`VBA`, `Macros`, `_VBA_PROJECT`, `PROJECT`) and scans for auto-exec/shell indicators (`AutoOpen`, `Document_Open`, `WScript.Shell`, `PowerShell`, `URLDownloadToFile`).
- **Phishing URL Heuristics**: Flags raw IP-literal URLs, Punycode/IDN homographs (`xn--`), `@` credential obfuscation, URL shorteners, and high-abuse TLDs.
- **Optional ClamAV Hook**: `ClamAvClient` speaks the native `clamd` TCP `zPING\0` and `zINSTREAM\0` protocols with configurable timeouts, returning `CLAMAV_VIRUS` on signature hits.

## 5. Traffic Guard (`mxshield-guard`)

- **Allow/Block Lists**: Fast IP and sender-domain overrides (`GUARD_ALLOWLIST`, `GUARD_BLOCKLIST`).
- **Token-Bucket Rate Limiting**: Per-IP capacity and refill rate backed by `InMemoryGuardStore` or `RedisGuardStore`.
- **Greylisting**: Defers unknown `(ip_prefix, sender, recipient)` triplets until `greylist_delay_secs` elapses.

## 6. Server & Milter Foundation (`mxshield-server`)

- **HTTP API (`axum`)**: Stateless endpoints `GET /health`, `POST /check`, `POST /learn/spam`, `POST /learn/ham`.
- **Milter Framing**: `milter::MilterPacket` implements the Sendmail/Postfix wire protocol (`4-byte BE length + 1-byte command + payload`) for direct MTA integration.
