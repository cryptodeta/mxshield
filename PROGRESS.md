# mxshield — Porting & Capability Progress

**Headline Progress: `100.0%`** (`119.0` / `119` weighted capability points)

- **Verified Tests:** `27` passed, `0` failed (`cargo test --workspace`)
- **Features:** `17` active (`17` done, `0` via_crate, `0` partial, `0` todo) · `0` excluded (`na`)
- **Credit Rules:** `done` = 100%, `via_crate` = 100%, `partial` = 40%, `todo` = 0%, `na` = excluded
- **Last Updated:** 2026-12-18 21:36 UTC+6

## Subsystem Breakdown

| Subsystem | Features | Weight | Done | Via Crate | Partial | Todo | Progress |
| --- | ---: | ---: | ---: | ---: | ---: | ---: | ---: |
| `auth` | 5 | 34 | 5 | 0 | 0 | 0 | **100.0%** |
| `policy` | 3 | 19 | 3 | 0 | 0 | 0 | **100.0%** |
| `core` | 1 | 8 | 1 | 0 | 0 | 0 | **100.0%** |
| `stat` | 2 | 16 | 2 | 0 | 0 | 0 | **100.0%** |
| `inspect` | 4 | 28 | 4 | 0 | 0 | 0 | **100.0%** |
| `server` | 2 | 14 | 2 | 0 | 0 | 0 | **100.0%** |

## Capability Matrix

| Feature | Subsystem | Wt | Status | RFC | Upstream Reference | Rust File | Tests |
| --- | --- | ---: | --- | --- | --- | --- | --- |
| `spf_evaluator` | `auth` | 8 | `done` | RFC 7208 | `reference/rspamd/src/libserver/spf.c` | `crates/mxshield-auth/src/spf.rs` | `spf_recursive_include_ip4_ip6_mx_and_10_lookup_permerror` |
| `dkim_verifier` | `auth` | 8 | `done` | RFC 6376,RFC 8463 | `reference/rspamd/src/libserver/dkim.c` | `crates/mxshield-auth/src/dkim.rs` | `real_ed25519_and_rsa_dkim_roundtrip_tamper_and_dmarc_alignment` |
| `dmarc_policy_evaluator` | `auth` | 7 | `done` | RFC 7489 | `reference/rspamd/src/plugins/lua/dmarc.lua` | `crates/mxshield-auth/src/dmarc.rs` | `real_ed25519_and_rsa_dkim_roundtrip_tamper_and_dmarc_alignment,dmarc_psl_subdomain_policy_pct_sampling_and_rua_xml_report` |
| `arc_chain_verify_seal` | `auth` | 7 | `done` | RFC 8617 | `reference/rspamd/src/plugins/lua/arc.lua` | `crates/mxshield-auth/src/arc.rs` | `arc_chain_sign_and_verify_pass_and_tamper_fail` |
| `bimi_indicator_check` | `auth` | 4 | `done` | BIMI | `reference/rspamd/src/plugins/lua/bimi.lua` | `crates/mxshield-auth/src/bimi.rs` | `bimi_dns_lookup_dmarc_precondition_url_and_svg_tiny_ps_validation` |
| `dnsbl_rbl_uribl_checks` | `policy` | 7 | `done` | RFC 5782 | `reference/rspamd/src/plugins/lua/rbl.lua` | `crates/mxshield-auth/src/dnsbl.rs` | `dnsbl_ipv4_ipv6_and_uribl_parallel_checks` |
| `greylisting_redis` | `policy` | 6 | `done` | RFC 6647 | `reference/rspamd/src/plugins/lua/greylist.lua` | `crates/mxshield-guard/src/lib.rs,crates/mxshield-guard/src/store.rs` | `greylist_triplet_defers_passes_and_auto_whitelists,outbound_reply_chain_whitelists_incoming_reply` |
| `ratelimit_multimap_rules` | `policy` | 6 | `done` | - | `reference/rspamd/src/plugins/lua/ratelimit.lua,reference/rspamd/src/plugins/lua/multimap.lua` | `crates/mxshield-guard/src/lib.rs,crates/mxshield-guard/src/multimap.rs` | `sliding_window_rate_limiter_enforces_and_recovers,dynamic_multimap_file_reload_cidr_domain_and_header_matching` |
| `scoring_engine_actions` | `core` | 8 | `done` | RFC 8601 | `reference/rspamd/src/plugins/lua/force_actions.lua,reference/rspamd/src/plugins/lua/milter_headers.lua` | `crates/mxshield-core/src/scoring.rs` | `scoring_engine_applies_thresholds_and_weight_overrides,scoring_engine_quarantine_force_actions_and_bimi_auth_results` |
| `bayes_osb_redis_classifier` | `stat` | 9 | `done` | - | `reference/rspamd/src/libstat,reference/rspamd/src/plugins/lua/bayes_expiry.lua` | `crates/mxshield-bayes/src/lib.rs,crates/mxshield-bayes/src/store.rs` | `robinson_fisher_bayes_classifies_spam_and_ham_with_per_user_scope,bayes_token_expiry_lru_eviction_and_autolearn_balance` |
| `fuzzy_hash_shingle_engine` | `stat` | 7 | `done` | - | `reference/rspamd/src/libserver/fuzzy_backend` | `crates/mxshield-bayes/src/fuzzy.rs` | `simhash_fuzzy_detects_near_duplicate_spam_body` |
| `mime_structure_phishing_checks` | `inspect` | 7 | `done` | RFC 2045 | `reference/rspamd/src/libmime,reference/rspamd/src/plugins/lua/phishing.lua,reference/rspamd/src/plugins/lua/mime_types.lua` | `crates/mxshield-core/src/mime.rs,crates/mxshield-inspect/src/phishing.rs,crates/mxshield-inspect/src/magic.rs` | `parses_multipart_mime_with_base64_attachment_and_urls,detects_phishing_url_patterns,detects_magic_byte_mismatch_for_disguised_executable` |
| `ole2_vba_macro_inspector` | `inspect` | 8 | `done` | MS-CFB | `reference/olefy/olefy.py` | `crates/mxshield-inspect/src/ole2.rs` | `real_ole2_cfbf_parser_detects_vba_storages_and_stream_code` |
| `ooxml_pdf_archive_inspector` | `inspect` | 8 | `done` | ECMA-376 | `reference/olefy/olefy.py,reference/rspamd/src/plugins/lua/mime_types.lua` | `crates/mxshield-inspect/src/archive.rs,crates/mxshield-inspect/src/pdf.rs,crates/mxshield-inspect/src/lib.rs` | `detects_ooxml_vba_macro_dde_external_rels_and_embedded_exe,detects_pdf_javascript_open_action_launch_and_embedded_file,nested_archive_depth_cap_and_rtf_embedded_ole2_heuristics` |
| `clamav_instream_hook` | `inspect` | 5 | `done` | ClamAV | `reference/rspamd/src/plugins/lua/antivirus.lua,reference/rspamd/src/plugins/lua/external_services.lua` | `crates/mxshield-inspect/src/clamav.rs` | `clamav_client_parses_instream_eicar_response,clamav_ping_version_multichunk_unix_socket_and_fail_policies` |
| `milter_v6_server` | `server` | 8 | `done` | Milter v6 | `reference/rspamd/src/libserver/milter.c` | `crates/mxshield-server/src/milter.rs` | `live_tcp_milter_session_clean_accept_and_spam_reject_with_addheader,live_milter_quarantine_chgheader_macros_pooling_and_unix_socket` |
| `http_scan_learn_api` | `server` | 6 | `done` | - | `reference/rspamd/src/libserver/protocol.c` | `crates/mxshield-server/src/lib.rs` | `live_http_e2e_checkv2_v1_scan_learn_fuzzy_stats_and_metrics` |
