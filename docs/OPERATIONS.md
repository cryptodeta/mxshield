# mxshield Operations Guide

Production deployment, configuration, observability, and troubleshooting guide for `mxshield`.

## 1. Configuration & Environment Variables

`mxshield` loads its TOML config via `--config /etc/mxshield/mxshield.toml` (see [`mxshield.example.toml`](../mxshield.example.toml)).

### Key Configuration Sections

| Section | Purpose |
| --- | --- |
| `[server]` | `bind` (default `127.0.0.1:11333`), `hostname`, `max_message_bytes` (default 25 MiB) |
| `[thresholds]` | Score cutoffs: `add_header` (4.0), `greylist` (6.0), `soft_reject` (10.0), `reject` (15.0) |
| `[bayes]` | `enabled`, `min_learns`, `spam_weight`, `ham_weight`, optional `redis_url` (Valkey/Redis), `key_prefix` |
| `[auth]` | `check_spf`, `check_dkim`, `check_dmarc`, `check_arc`, `dnsbl_zones`, `surbl_zones` |
| `[inspect]` | `check_magic_mismatch`, `check_ooxml_macros`, `check_ole2_macros`, `check_phishing_urls`, `max_archive_entries`, `max_compression_ratio` |
| `[clamav]` | `enabled`, `address` (TCP `host:port` or Unix socket path), `timeout_ms` |
| `[guard]` | `greylist_delay_secs`, `greylist_expiry_secs`, `rate_limit_capacity`, `rate_limit_refill_per_sec`, `allow_ips`, `allow_domains`, `block_ips`, `block_domains` |
| `[weights]` | Per-symbol weight overrides (e.g. `OLE2_VBA_MACRO = 9.0`) |

### Environment Variables

| Variable | Description |
| --- | --- |
| `RUST_LOG` | Tracing log filter (e.g. `info,mxshield_server=debug`). |
| `VALKEY_URL` / `REDIS_URL` | Used by `cargo test -p mxshield-bayes -- --ignored` for live Valkey/Redis Bayes testing. |

## 2. Network Ports & HTTP Endpoints

| Port | Binding | Purpose |
| --- | --- | --- |
| `11333/tcp` | Internal network | HTTP API (`/v1/scan`, `/checkv2`, `/v1/learn/spam`, `/v1/learn/ham`, `/v1/stats`, `/healthz`, `/v1/health`, `/metrics`) |
| `11332/tcp` | Internal network | Milter v6 TCP server for Postfix / Sendmail / mxwire |
| `11334/tcp` | Internal network | Optional controller port |

> **Security:** Keep `11333`, `11332`, and `11334` bound to private/internal networks only.

## 3. Health Checks & Prometheus Metrics

### Health Check

```bash
curl -fsS http://127.0.0.1:11333/v1/health
```

### Prometheus Metrics (`GET /metrics`)

| Metric | Type | Description |
| --- | --- | --- |
| `mxshield_scans_total` | counter | Total messages scanned |
| `mxshield_actions_total` | counter | Messages by verdict action |
| `mxshield_scan_latency_avg_ms` | gauge | Average scan latency in milliseconds |
| `mxshield_scan_duration_seconds_sum` | counter | Cumulative scan duration in seconds |
| `mxshield_bayes_classifications_total` | counter | Messages classified by Bayes |
| `mxshield_bayes_learns_total` | counter | Messages trained in Bayes |
| `mxshield_clamav_scans_total` | counter | Total ClamAV scans attempted |
| `mxshield_clamav_errors_total` | counter | Total ClamAV scan errors |

## 4. Deployment

### Docker

```bash
docker run -d --name mxshield --restart unless-stopped \
  -p 127.0.0.1:11333:11333 -p 127.0.0.1:11332:11332 \
  -v /etc/mxshield/mxshield.toml:/etc/mxshield/mxshield.toml:ro \
  ghcr.io/foisalislambd/mxshield:latest
```

### systemd

```ini
[Unit]
Description=mxshield Anti-Spam & Attachment Security Engine
After=network-online.target valkey.service

[Service]
Type=simple
User=mxshield
Group=mxshield
ExecStart=/usr/local/bin/mxshield --config /etc/mxshield/mxshield.toml serve --bind 127.0.0.1:11333 --milter-bind 127.0.0.1:11332
Restart=on-failure
RestartSec=5
NoNewPrivileges=true
ProtectSystem=strict

[Install]
WantedBy=multi-user.target
```

## 5. Troubleshooting

- **Bayes not classifying yet:** Bayes activates only after `[bayes].min_learns` spam and ham samples are trained via `/v1/learn/spam` and `/v1/learn/ham`.
- **High scan latency:** Check DNS resolver latency for `dnsbl_zones` / `surbl_zones` and ClamAV `timeout_ms`; inspect `mxshield_scan_latency_avg_ms` and `mxshield_clamav_errors_total`.
- **Valkey persistence:** Set `[bayes].redis_url = "redis://valkey:6379/0"` in production so learned Bayes tokens survive restarts.
