# Rules & Scoring Reference

Every rule in `mxshield` emits zero or more `SymbolHit` values. The `ScoringEngine` sums all symbol weights (applying any overrides from `[weights]` in `mxshield.toml`) and maps the total to an `Action`.

## Action Thresholds (Defaults)

| Action | Default Score Threshold | SMTP / MTA Meaning |
| :--- | :--- | :--- |
| `accept` | `< 4.0` | Deliver normally |
| `add_header` | `>= 4.0` | Deliver with `X-MxShield-Status: Yes` headers |
| `greylist` | `>= 6.0` | Temporarily defer (`451 4.7.1`) |
| `soft_reject` | `>= 10.0` | Temporary rejection (`451 4.7.1`) |
| `reject` | `>= 15.0` | Permanent rejection (`550 5.7.1`) |

### Policy Override Symbols
- `GUARD_ALLOWLIST` -> forces `accept`
- `GUARD_BLOCKLIST` or `CLAMAV_VIRUS` -> forces `reject`
- `GUARD_RATE_LIMITED` -> forces `soft_reject`
- `GUARD_GREYLIST_DEFER` -> forces `greylist` (unless score already exceeds `reject`)

---

## Built-in Symbols

### Structural Header Rules (`mxshield-core`)
| Symbol | Default Score | Description |
| :--- | ---: | :--- |
| `MISSING_FROM` | `+3.0` | Missing `From` header |
| `MISSING_DATE` | `+1.5` | Missing `Date` header |
| `MISSING_MID` | `+2.0` | Missing `Message-ID` header |
| `MISSING_TO` | `+1.0` | Missing `To` header |
| `MISSING_SUBJECT` | `+1.5` | Missing `Subject` header |
| `EMPTY_SUBJECT` | `+1.0` | Empty `Subject` header |
| `SUBJECT_ALL_CAPS` | `+2.0` | Subject line is all uppercase (>= 10 letters) |
| `FROM_ENV_MISMATCH` | `+1.5` | Envelope `MAIL FROM` domain differs from `From` header domain |

### Authentication & Reputation (`mxshield-auth`)
| Symbol | Default Score | Description |
| :--- | ---: | :--- |
| `SPF_PASS` | `-0.5` | SPF check passed |
| `SPF_SOFTFAIL` | `+2.0` | SPF soft fail (`~all`) |
| `SPF_FAIL` | `+5.0` | SPF hard fail (`-all`) |
| `DKIM_PASS` | `-0.5` | DKIM key found and body hash verified |
| `DKIM_FAIL` | `+3.5` | DKIM key missing or body hash mismatch |
| `DMARC_PASS` | `-0.5` | DMARC alignment passed |
| `DMARC_FAIL` | `+2.0 / +4.0 / +6.0` | DMARC failed (scaled by `p=none` / `quarantine` / `reject`) |
| `ARC_PASS` | `-0.2` | ARC chain structurally valid |
| `ARC_FAIL` | `+2.5` | ARC chain broken or `cv=fail` |
| `DNSBL_LISTED` | `+6.5` | Client IP listed on configured DNSBL |
| `SURBL_LISTED` | `+5.5` | Message URL host listed on configured SURBL |

### Bayesian Classifier (`mxshield-bayes`)
| Symbol | Default Score | Description |
| :--- | ---: | :--- |
| `BAYES_SPAM` | up to `+5.0` | Spam probability `>= 80%` (scaled by confidence) |
| `BAYES_HAM` | down to `-3.0` | Spam probability `<= 20%` (scaled by confidence) |

### Attachment, Macro & Phishing Inspection (`mxshield-inspect`)
| Symbol | Default Score | Description |
| :--- | ---: | :--- |
| `MAGIC_MIME_MISMATCH` | `+5.5` (`+9.0` if executable) | File magic bytes contradict extension |
| `ATTACHMENT_DOUBLE_EXT` | `+7.0` | Deceptive double extension (e.g. `.pdf.exe`) |
| `DANGEROUS_ATTACHMENT_EXT` | `+6.5` | Executable/script extension (`.exe`, `.ps1`, `.vbs`, etc.) |
| `OOXML_VBA_MACRO` | `+8.0` | OOXML archive contains `vbaProject.bin` or `vbaData.xml` |
| `ARCHIVE_DANGEROUS_PAYLOAD` | `+8.5` | Archive embeds executable or script files |
| `OOXML_EXTERNAL_TEMPLATE` | `+7.5` | OOXML `.rels` references external remote template |
| `ARCHIVE_ZIP_BOMB` | `+9.0` | Archive exceeds max entries or compression ratio |
| `ARCHIVE_ENCRYPTED` | `+2.5` | Password-protected archive |
| `OLE2_VBA_MACRO` | `+8.5` | OLE2 compound document contains VBA macro storage |
| `OLE2_SUSPICIOUS_MACRO_CODE` | `+6.0` | OLE2 payload contains auto-exec/shell tokens |
| `URL_CREDENTIAL_TRICK` | `+4.5` | URL authority contains `@` |
| `URL_IP_LITERAL` | `+3.5` | Raw IPv4 URL |
| `URL_PUNYCODE_IDN` | `+3.0` | Punycode/IDN homograph (`xn--`) |
| `URL_SUSPICIOUS_TLD` | `+2.0` | High-abuse TLD (`.xyz`, `.top`, `.zip`, etc.) |
| `URL_SHORTENER` | `+1.5` | Known URL shortener domain |
| `CLAMAV_VIRUS` | `+20.0` | ClamAV `INSTREAM` detected malware signature |

### Traffic Guard (`mxshield-guard`)
| Symbol | Default Score | Description |
| :--- | ---: | :--- |
| `GUARD_ALLOWLIST` | `-10.0` | IP or domain matched allowlist |
| `GUARD_BLOCKLIST` | `+20.0` | IP or domain matched blocklist |
| `GUARD_RATE_LIMITED` | `+8.0` | Client IP exceeded token-bucket rate limit |
| `GUARD_GREYLIST_DEFER` | `0.0` | Unknown sender triplet deferred |
