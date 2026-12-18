//! Standalone axum HTTP scan/learn API and Milter protocol framing for mxshield.

pub mod milter;

use std::net::IpAddr;
use std::sync::Arc;

use axum::body::Bytes;
use axum::extract::State;
use axum::http::{HeaderMap, StatusCode};
use axum::response::IntoResponse;
use axum::routing::{get, post};
use axum::{Json, Router};
use mxshield_auth::{AuthAndReputationRule, DnsResolver, HickoryDnsResolver};
use mxshield_bayes::{BayesClassifier, BayesRule, BayesStore, InMemoryBayesStore, RedisBayesStore};
use mxshield_core::{
    HeaderSanityRule, MxShieldConfig, MxShieldError, ParsedMessage, ScanContext, ScoringEngine,
};
use mxshield_guard::{GuardRule, GuardStore, InMemoryGuardStore, RedisGuardStore};
use mxshield_inspect::{ClamAvRule, InspectRule};
use serde::Serialize;

/// Shared application state for the HTTP server.
#[derive(Debug, Clone)]
pub struct AppState {
    pub config: Arc<MxShieldConfig>,
    pub engine: Arc<ScoringEngine>,
    pub bayes: Arc<BayesClassifier>,
}

/// Build an `AppState` with all configured rules wired up.
pub fn build_app_state(
    config: MxShieldConfig,
    dns_override: Option<Arc<dyn DnsResolver>>,
) -> Result<AppState, MxShieldError> {
    let bayes_store: Arc<dyn BayesStore> = match config.bayes.redis_url.as_deref() {
        Some(url) => Arc::new(RedisBayesStore::new(url, config.bayes.key_prefix.clone())?),
        None => Arc::new(InMemoryBayesStore::default()),
    };
    let bayes = Arc::new(BayesClassifier::new(bayes_store, config.bayes.min_learns));

    let guard_store: Arc<dyn GuardStore> = match config.bayes.redis_url.as_deref() {
        Some(url) => Arc::new(RedisGuardStore::new(url, "mxshield:guard")?),
        None => Arc::new(InMemoryGuardStore::default()),
    };

    let mut engine = ScoringEngine::new(config.thresholds.clone(), config.weights.clone());
    engine.add_rule(Arc::new(HeaderSanityRule));
    engine.add_rule(Arc::new(GuardRule::new(config.guard.clone(), guard_store)));

    if config.auth.enabled {
        let resolver: Arc<dyn DnsResolver> = match dns_override {
            Some(r) => r,
            None => Arc::new(HickoryDnsResolver::from_system_conf()?),
        };
        engine.add_rule(Arc::new(AuthAndReputationRule::new(
            config.auth.clone(),
            resolver,
        )));
    }

    engine.add_rule(Arc::new(BayesRule::new(
        config.bayes.clone(),
        bayes.clone(),
    )));
    engine.add_rule(Arc::new(InspectRule::new(config.inspect.clone())));

    if config.clamav.enabled {
        engine.add_rule(Arc::new(ClamAvRule::new(config.clamav.clone())));
    }

    Ok(AppState {
        config: Arc::new(config),
        engine: Arc::new(engine),
        bayes,
    })
}

/// Construct the axum HTTP router with /health, /check, /learn/spam, and /learn/ham.
pub fn build_router(state: AppState) -> Router {
    Router::new()
        .route("/health", get(handle_health))
        .route("/check", post(handle_check))
        .route("/learn/spam", post(handle_learn_spam))
        .route("/learn/ham", post(handle_learn_ham))
        .with_state(state)
}

/// Start the standalone axum HTTP server on the configured bind address.
pub async fn serve(config: MxShieldConfig) -> Result<(), MxShieldError> {
    let bind = config.server.bind.clone();
    let state = build_app_state(config, None)?;
    let app = build_router(state);
    let listener = tokio::net::TcpListener::bind(&bind).await?;
    tracing::info!(%bind, "mxshield HTTP server listening");
    axum::serve(listener, app).await?;
    Ok(())
}

#[derive(Serialize)]
struct HealthResponse {
    status: &'static str,
    version: &'static str,
    rules_loaded: usize,
    clamav_enabled: bool,
}

async fn handle_health(State(state): State<AppState>) -> Json<HealthResponse> {
    Json(HealthResponse {
        status: "ok",
        version: env!("CARGO_PKG_VERSION"),
        rules_loaded: state.engine.rule_count(),
        clamav_enabled: state.config.clamav.enabled,
    })
}

#[derive(Serialize)]
struct ErrorResponse {
    error: String,
}

async fn handle_check(
    State(state): State<AppState>,
    headers: HeaderMap,
    body: Bytes,
) -> impl IntoResponse {
    if body.len() > state.config.server.max_message_bytes {
        return (
            StatusCode::PAYLOAD_TOO_LARGE,
            Json(serde_json::json!({ "error": "message exceeds max_message_bytes" })),
        );
    }

    let mut ctx = match ScanContext::from_raw(body.to_vec()) {
        Ok(c) => c,
        Err(err) => {
            return (
                StatusCode::BAD_REQUEST,
                Json(serde_json::json!(ErrorResponse {
                    error: err.to_string(),
                })),
            );
        }
    };

    ctx.hostname.clone_from(&state.config.server.hostname);

    if let Some(ip_str) = header_str(&headers, "x-mxshield-ip") {
        if let Ok(ip) = ip_str.parse::<IpAddr>() {
            ctx.client_ip = Some(ip);
        }
    }
    if let Some(from) = header_str(&headers, "x-mxshield-from") {
        ctx.envelope_from = Some(from);
    }
    if let Some(rcpt) = header_str(&headers, "x-mxshield-rcpt") {
        ctx.envelope_to = rcpt
            .split(',')
            .map(|s| s.trim().to_string())
            .filter(|s| !s.is_empty())
            .collect();
    }
    if let Some(helo) = header_str(&headers, "x-mxshield-helo") {
        ctx.helo = Some(helo);
    }

    match state.engine.scan(&ctx).await {
        Ok(verdict) => (StatusCode::OK, Json(serde_json::json!(verdict))),
        Err(err) => (
            StatusCode::INTERNAL_SERVER_ERROR,
            Json(serde_json::json!(ErrorResponse {
                error: err.to_string(),
            })),
        ),
    }
}

#[derive(Serialize)]
struct LearnResponse {
    status: &'static str,
    class: &'static str,
    tokens: usize,
}

async fn handle_learn_spam(State(state): State<AppState>, body: Bytes) -> impl IntoResponse {
    handle_learn_inner(state, body, true).await
}

async fn handle_learn_ham(State(state): State<AppState>, body: Bytes) -> impl IntoResponse {
    handle_learn_inner(state, body, false).await
}

async fn handle_learn_inner(
    state: AppState,
    body: Bytes,
    is_spam: bool,
) -> (StatusCode, Json<serde_json::Value>) {
    let msg = match ParsedMessage::parse(&body) {
        Ok(m) => m,
        Err(err) => {
            return (
                StatusCode::BAD_REQUEST,
                Json(serde_json::json!(ErrorResponse {
                    error: err.to_string(),
                })),
            );
        }
    };

    let res = if is_spam {
        state.bayes.learn_spam(&msg).await
    } else {
        state.bayes.learn_ham(&msg).await
    };

    match res {
        Ok(tokens) => (
            StatusCode::OK,
            Json(serde_json::json!(LearnResponse {
                status: "learned",
                class: if is_spam { "spam" } else { "ham" },
                tokens,
            })),
        ),
        Err(err) => (
            StatusCode::INTERNAL_SERVER_ERROR,
            Json(serde_json::json!(ErrorResponse {
                error: err.to_string(),
            })),
        ),
    }
}

fn header_str(headers: &HeaderMap, name: &str) -> Option<String> {
    headers
        .get(name)
        .and_then(|v| v.to_str().ok())
        .map(ToString::to_string)
}

#[cfg(test)]
mod tests {
    use std::io::Cursor;

    use axum::body::Body;
    use axum::http::Request;
    use http_body_util::BodyExt;
    use mxshield_auth::MockDnsResolver;
    use mxshield_core::ScanVerdict;
    use tower::ServiceExt;

    use super::*;
    use crate::milter::{MilterAction, MilterCommand, MilterPacket};

    fn test_router() -> Router {
        let mut cfg = MxShieldConfig::default();
        cfg.auth.dnsbl_zones.clear();
        cfg.auth.surbl_zones.clear();
        cfg.guard.greylist_delay_secs = 0;
        let dns = Arc::new(MockDnsResolver::default());
        let state = build_app_state(cfg, Some(dns)).expect("state");
        build_router(state)
    }

    #[tokio::test]
    async fn health_endpoint_returns_ok() {
        let app = test_router();
        let resp = app
            .oneshot(
                Request::builder()
                    .uri("/health")
                    .body(Body::empty())
                    .expect("req"),
            )
            .await
            .expect("resp");
        assert_eq!(resp.status(), StatusCode::OK);
        let bytes = resp.into_body().collect().await.expect("body").to_bytes();
        let json: serde_json::Value = serde_json::from_slice(&bytes).expect("json");
        assert_eq!(json["status"], "ok");
    }

    #[tokio::test]
    async fn check_and_learn_endpoints_work_end_to_end() {
        let app = test_router();

        // 1. Learn spam
        let learn_req = Request::builder()
            .method("POST")
            .uri("/learn/spam")
            .body(Body::from(
                "From: scam@evil.xyz\r\nSubject: Free Crypto Jackpot\r\n\r\nWin now at http://192.0.2.5/claim",
            ))
            .expect("req");
        let learn_resp = app.clone().oneshot(learn_req).await.expect("learn");
        assert_eq!(learn_resp.status(), StatusCode::OK);

        // 2. Scan suspicious message via POST /check
        let check_req = Request::builder()
            .method("POST")
            .uri("/check")
            .header("X-MxShield-IP", "198.51.100.77")
            .header("X-MxShield-From", "scam@evil.xyz")
            .header("X-MxShield-Rcpt", "victim@example.org")
            .body(Body::from(
                "From: scam@evil.xyz\r\nTo: victim@example.org\r\nSubject: URGENT VERIFY ACCOUNT NOW\r\n\r\nClick http://192.0.2.5/login or https://bank.com@evil.xyz/verify",
            ))
            .expect("req");
        let check_resp = app.oneshot(check_req).await.expect("check");
        assert_eq!(check_resp.status(), StatusCode::OK);

        let bytes = check_resp
            .into_body()
            .collect()
            .await
            .expect("body")
            .to_bytes();
        let verdict: ScanVerdict = serde_json::from_slice(&bytes).expect("verdict json");
        assert!(
            verdict.score > 8.0,
            "expected elevated score, got {}",
            verdict.score
        );
        assert!(verdict.symbols.iter().any(|s| s.name == "URL_IP_LITERAL"));
        assert!(verdict
            .symbols
            .iter()
            .any(|s| s.name == "URL_CREDENTIAL_TRICK"));
    }

    #[tokio::test]
    async fn milter_packet_roundtrips_cleanly() {
        let pkt = MilterPacket::add_header("X-MxShield-Score", "7.50");
        let wire = pkt.encode();
        let mut cursor = Cursor::new(wire);
        let decoded = MilterPacket::read_from(&mut cursor)
            .await
            .expect("read")
            .expect("some");
        assert_eq!(decoded.code, MilterAction::AddHeader as u8);
        assert_eq!(decoded.payload, b"X-MxShield-Score\x007.50\0");
        assert_eq!(
            MilterCommand::from_byte(b'E'),
            Some(MilterCommand::EndOfBody)
        );
    }
}
