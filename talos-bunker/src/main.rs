use axum::{
    http::StatusCode,
    routing::{get, post},
    Json, Router,
};
use serde_json::{json, Value};
use std::env;
use std::net::SocketAddr;
use tower_http::limit::RequestBodyLimitLayer;

mod gpg;
mod user_vault;
use crate::gpg::process_gpg;

#[derive(Clone)]
pub struct AppState {}

#[tokio::main]
async fn main() {
    // Legacy GPG_ID still required for single-tenant / default identity template.
    let gpg_id = env::var("GPG_ID").unwrap_or_else(|_| "admin@talos.local".to_string());
    if gpg_id.is_empty() {
        panic!("GPG_ID cannot be empty");
    }
    println!(" [BUNKER] GPG_ID configured: {}", gpg_id);
    println!(
        " [BUNKER] MULTIUSER={} CUSTODY={}",
        env::var("MULTIUSER").unwrap_or_else(|_| "true".into()),
        env::var("TALOS_CUSTODY_MODE").unwrap_or_else(|_| "strict".into())
    );

    match crate::user_vault::unlock_ttl() {
        Some(ttl) => println!(" [BUNKER] Unlock TTL: {}s (vaults re-seal on their own)", ttl.as_secs()),
        None => println!(" [BUNKER] Unlock TTL: none (vaults stay unlocked until seal/restart)"),
    }

    // Ensure SHARED_SECRET is set for authentication
    let shared_secret = env::var("SHARED_SECRET").unwrap_or_else(|_| {
        println!("⚠️  WARNING: SHARED_SECRET not set, using default (INSECURE!)");
        "changeme_in_production".to_string()
    });
    if shared_secret == "changeme_in_production" {
        println!("⚠️  WARNING: Using default SHARED_SECRET - CHANGE IN PRODUCTION!");
    } else {
        println!(" [BUNKER] Shared secret configured");
    }

    // Optional boot-time operator KEK for convenience mode (dev only recommended)
    if crate::user_vault::is_convenience() {
        if let Ok(kek) = env::var("TALOS_OPERATOR_KEK") {
            if !kek.is_empty() {
                match crate::user_vault::operator_unseal(&kek) {
                    Ok(()) => println!(" [BUNKER] Operator KEK loaded from TALOS_OPERATOR_KEK"),
                    Err(e) => println!("⚠️  [BUNKER] Failed to load operator KEK: {}", e),
                }
            }
        }
    }

    let app = build_router(AppState {});

    let addr = SocketAddr::from(([0, 0, 0, 0], 5000));
    println!(" TALOS-BUNKER ONLINE // PORT: 5000");
    
    let listener = tokio::net::TcpListener::bind(addr).await.unwrap();
    axum::serve(listener, app).await.unwrap();
}

/// Liveness probe for Docker healthchecks.
///
/// Anonymous and constant on purpose: it says the HTTP server is up and nothing else
/// (no seal state, no user ids, no key presence), so it can be called without
/// `SHARED_SECRET` and leaks nothing to whoever reaches `net_private`.
async fn health() -> (StatusCode, Json<Value>) {
    (StatusCode::OK, Json(json!({ "status": "ok" })))
}

pub fn build_router(state: AppState) -> Router {
    Router::new()
        .route("/health", get(health))
        .route("/process", post(process_gpg))
        .layer(RequestBodyLimitLayer::new(10 * 1024 * 1024)) // 10MB limit
        .with_state(state)
}

#[cfg(test)]
mod tests {
    use super::*;
    use axum::body::{Body, to_bytes};
    use axum::http::{Method, Request};
    use tower::ServiceExt;

    async fn send(method: Method, uri: &str, headers: &[(&str, &str)], body: Body) -> (StatusCode, Vec<u8>) {
        let mut req = Request::builder().method(method).uri(uri);
        for (k, v) in headers {
            req = req.header(*k, *v);
        }
        let res = build_router(AppState {})
            .oneshot(req.body(body).unwrap())
            .await
            .unwrap();
        let status = res.status();
        let bytes = to_bytes(res.into_body(), usize::MAX).await.unwrap();
        (status, bytes.to_vec())
    }

    #[tokio::test]
    async fn health_get_returns_ok_without_auth() {
        let (status, body) = send(Method::GET, "/health", &[], Body::empty()).await;
        assert_eq!(status, StatusCode::OK);
        let v: Value = serde_json::from_slice(&body).unwrap();
        assert_eq!(v, json!({ "status": "ok" }));
    }

    #[tokio::test]
    async fn health_head_returns_ok() {
        // busybox `wget --spider` and some probes use HEAD.
        let (status, _) = send(Method::HEAD, "/health", &[], Body::empty()).await;
        assert_eq!(status, StatusCode::OK);
    }

    #[tokio::test]
    async fn health_body_does_not_expose_seal_state() {
        let (_, body) = send(Method::GET, "/health", &[], Body::empty()).await;
        let text = String::from_utf8(body).unwrap().to_ascii_uppercase();
        for leak in ["SEALED", "UNSEALED", "UNINITIALIZED", "GPG", "SUB"] {
            assert!(!text.contains(leak), "health body leaks {leak}");
        }
    }

    #[tokio::test]
    async fn process_get_is_method_not_allowed() {
        let (status, _) = send(Method::GET, "/process", &[], Body::empty()).await;
        assert_eq!(status, StatusCode::METHOD_NOT_ALLOWED);
    }

    #[tokio::test]
    async fn process_head_is_method_not_allowed() {
        // What the old healthcheck did: it can never be healthy.
        let (status, _) = send(Method::HEAD, "/process", &[], Body::empty()).await;
        assert_eq!(status, StatusCode::METHOD_NOT_ALLOWED);
    }

    #[tokio::test]
    async fn process_post_without_auth_is_rejected() {
        let payload = r#"{"payload":"","mode":"check"}"#;
        let (status, body) = send(
            Method::POST,
            "/process",
            &[("content-type", "application/json")],
            Body::from(payload),
        )
        .await;
        assert_eq!(status, StatusCode::OK);
        let v: Value = serde_json::from_slice(&body).unwrap();
        assert_eq!(v["result"], "ERROR_UNAUTHORIZED");
        assert!(v["signature"].is_null());
    }

    #[tokio::test]
    async fn process_post_with_wrong_auth_is_rejected() {
        let payload = r#"{"payload":"","mode":"check"}"#;
        let (_, body) = send(
            Method::POST,
            "/process",
            &[("content-type", "application/json"), ("X-Talos-Auth", "definitely-not-the-secret")],
            Body::from(payload),
        )
        .await;
        let v: Value = serde_json::from_slice(&body).unwrap();
        assert_eq!(v["result"], "ERROR_UNAUTHORIZED");
        assert!(v["signature"].is_null());
    }

    #[tokio::test]
    async fn unknown_route_is_not_found() {
        let (status, _) = send(Method::GET, "/status", &[], Body::empty()).await;
        assert_eq!(status, StatusCode::NOT_FOUND);
    }
}
