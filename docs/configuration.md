# Configuration Reference

`mxshield` reads a single TOML file (see [`mxshield.example.toml`](../mxshield.example.toml)). Every field has a safe default, so you only need to specify what you want to override.

## Sections

### `[server]`
- `bind` (string, default `"127.0.0.1:11333"`): HTTP API listen address.
- `hostname` (string, default `"mxshield.local"`): Hostname written into `Authentication-Results`.
- `max_message_bytes` (integer, default `26214400`): Maximum accepted message size in bytes (25 MiB).

### `[thresholds]`
Must satisfy `add_header <= greylist <= soft_reject <= reject`:
- `add_header` (float, default `4.0`)
- `greylist` (float, default `6.0`)
- `soft_reject` (float, default `10.0`)
- `reject` (float, default `15.0`)

### `[bayes]`
- `enabled` (bool, default `true`)
- `min_learns` (integer, default `10`): Minimum learned spam **and** ham messages before emitting `BAYES_SPAM`/`BAYES_HAM`.
- `spam_weight` (float, default `5.0`): Maximum positive score at 100% spam probability.
- `ham_weight` (float, default `-3.0`): Maximum negative score at 0% spam probability.
- `redis_url` (optional string): Valkey/Redis connection URL (e.g. `"redis://127.0.0.1:6379/0"`). When omitted, an in-memory store is used.
- `key_prefix` (string, default `"mxshield:bayes"`): Redis hash key prefix.

### `[auth]`
- `enabled` (bool, default `true`)
- `check_spf`, `check_dkim`, `check_dmarc`, `check_arc` (bools, default `true`)
- `dnsbl_zones` (list of strings): IPv4 RBL zones (default `["zen.spamhaus.org", "bl.spamcop.net"]`).
- `surbl_zones` (list of strings): URL domain SURBL zones (default `["multi.surbl.org"]`).

### `[inspect]`
- `enabled` (bool, default `true`)
- `check_magic_mismatch`, `check_ooxml_macros`, `check_ole2_macros`, `check_phishing_urls` (bools, default `true`)
- `max_archive_entries` (integer, default `1000`): Entry count limit before flagging `ARCHIVE_ZIP_BOMB`.
- `max_compression_ratio` (float, default `100.0`): Uncompressed/compressed ratio limit for files > 1 MB.

### `[clamav]`
- `enabled` (bool, default `false`): Enable optional `clamd` `INSTREAM` scanning.
- `address` (string, default `"127.0.0.1:3310"`): `clamd` TCP endpoint.
- `timeout_ms` (integer, default `5000`): Connect and read timeout in milliseconds.

### `[guard]`
- `enabled` (bool, default `true`)
- `greylist_delay_secs` (integer, default `300`): Set to `0` to disable greylisting.
- `greylist_expiry_secs` (integer, default `86400`)
- `rate_limit_capacity` (float, default `30.0`): Token-bucket burst capacity per IP.
- `rate_limit_refill_per_sec` (float, default `0.5`): Sustained tokens/sec refill rate.
- `allow_ips`, `allow_domains`, `block_ips`, `block_domains` (lists of strings).

### `[weights]`
A map of `SYMBOL_NAME = float` overrides applied after every rule runs.
