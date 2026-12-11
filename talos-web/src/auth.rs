//! Authentication: legacy master-key login + OIDC (Keycloak) + vault unlock.

use axum::{
    extract::{ConnectInfo, Query, Request, State},
    http::{HeaderMap, StatusCode, header},
    Json,
    response::{IntoResponse, Redirect, Response},
    middleware::Next,
};
use serde::{Deserialize, Serialize};
use serde_json::{json, Value};
use std::env;
use std::net::{IpAddr, SocketAddr};
use std::time::{Duration, Instant};
use tower_sessions::Session;
use zeroize::Zeroize;
use crate::state::{AppState, RateLimiter, RateLimitEntry};
use crate::settings::load_settings;
use crate::handlers::log_audit;
use crate::oidc::{
    custody_mode, exchange_code, exchange_code_public, is_allowed_extension_redirect,
    pkce_challenge, random_string, validate_id_token,
};
use crate::user_proxy::{multiuser_enabled, user_headers};

const MAX_LOGIN_ATTEMPTS: u32 = 5;
const RATE_LIMIT_WINDOW_SECONDS: u64 = 60;
const MAX_MATCH_ATTEMPTS: u32 = 60;
const MATCH_RATE_WINDOW_SECONDS: u64 = 60;
const CSRF_TOKEN_KEY: &str = "csrf_token";

/// Constant-time string equality (length mismatch → false).
fn ct_eq(a: &str, b: &str) -> bool {
    if a.len() != b.len() {
        return false;
    }
    let mut diff = 0u8;
    for (x, y) in a.bytes().zip(b.bytes()) {
        diff |= x ^ y;
    }
    diff == 0
}

pub async fn generate_csrf_token(session: &Session) -> Result<String, StatusCode> {
    if let Some(token) = session.get::<String>(CSRF_TOKEN_KEY).await.unwrap_or(None) {
        return Ok(token);
    }
    let token = format!("csrf_{}", random_string(32));
    session
        .insert(CSRF_TOKEN_KEY, &token)
        .await
        .map_err(|_| StatusCode::INTERNAL_SERVER_ERROR)?;
    Ok(token)
}

/// Returns `Ok(())` only when the session CSRF matches `token`.
pub async fn validate_csrf_token(session: &Session, token: &str) -> Result<(), StatusCode> {
    let stored_token = session
        .get::<String>(CSRF_TOKEN_KEY)
        .await
        .map_err(|_| StatusCode::INTERNAL_SERVER_ERROR)?
        .ok_or(StatusCode::UNAUTHORIZED)?;
    if !ct_eq(&stored_token, token) {
        return Err(StatusCode::UNAUTHORIZED);
    }
    Ok(())
}

/// Client IP for rate limits. Prefer `X-Forwarded-For` (leftmost) when present
/// (Apache → talos-web); otherwise the TCP peer from ConnectInfo.
pub fn client_ip(addr: SocketAddr, headers: &HeaderMap) -> IpAddr {
    if let Some(xff) = headers.get("x-forwarded-for").and_then(|v| v.to_str().ok()) {
        if let Some(first) = xff.split(',').next() {
            if let Ok(ip) = first.trim().parse::<IpAddr>() {
                return ip;
            }
        }
    }
    addr.ip()
}

#[derive(Deserialize, Zeroize)]
#[zeroize(drop)]
pub struct LoginRequest {
    pub key: String,
    /// Trust this browser for N days (OIDC web unlock only). Absent / 0 = do not trust.
    #[serde(default)]
    pub trust_days: Option<u32>,
    #[serde(default)]
    pub device_label: Option<String>,
}

fn check_rate_limit(ip: IpAddr, rate_limiter: &RateLimiter) -> bool {
    check_rate_limit_n(ip, rate_limiter, MAX_LOGIN_ATTEMPTS, RATE_LIMIT_WINDOW_SECONDS)
}

pub fn check_rate_limit_n(
    ip: IpAddr,
    rate_limiter: &RateLimiter,
    max_attempts: u32,
    window_secs: u64,
) -> bool {
    let mut limiter = rate_limiter.lock().unwrap();
    let now = Instant::now();
    if let Some(entry) = limiter.get_mut(&ip) {
        if now.duration_since(entry.window_start) > Duration::from_secs(window_secs) {
            entry.attempts = 1;
            entry.window_start = now;
            true
        } else {
            entry.attempts += 1;
            entry.attempts <= max_attempts
        }
    } else {
        limiter.insert(ip, RateLimitEntry {
            attempts: 1,
            window_start: now,
        });
        true
    }
}

pub fn check_match_rate_limit(ip: IpAddr, rate_limiter: &RateLimiter) -> bool {
    check_rate_limit_n(ip, rate_limiter, MAX_MATCH_ATTEMPTS, MATCH_RATE_WINDOW_SECONDS)
}

#[derive(Serialize)]
pub struct AuthStatus {
    pub initialized: bool,
    pub authenticated: bool,
    pub auth_method: Option<String>,
    pub bunker: bool,
    pub lang: String,
    pub multiuser: bool,
    pub custody_mode: String,
    pub oidc_enabled: bool,
    pub oidc_authenticated: bool,
    pub vault_unlocked: bool,
    pub user_sub: Option<String>,
    pub is_admin: bool,
    /// Max days a device may be trusted (0 = feature disabled).
    pub trusted_device_max_days: u32,
}

pub async fn get_auth_status(
    State(state): State<AppState>,
    session: Session,
    headers: HeaderMap,
) -> Json<AuthStatus> {
    let mut authenticated = false;
    let mut auth_method: Option<String> = session.get("auth_method").await.unwrap_or(None);
    let oidc_authenticated: bool = session.get("oidc_authenticated").await.unwrap_or_default().unwrap_or(false);
    let mut vault_unlocked: bool = session.get("vault_unlocked").await.unwrap_or_default().unwrap_or(false);
    let mut user_sub: Option<String> = session.get("user_sub").await.unwrap_or(None);
    let is_admin: bool = session.get("is_admin").await.unwrap_or_default().unwrap_or(false);

    if let Some(token) = bearer_token(&headers) {
        if let Some(entry) = state.token_entry(token) {
            auth_method = Some("token".to_string());
            vault_unlocked = entry.vault_unlocked;
            user_sub = entry.user_sub.clone();
            authenticated = entry.vault_unlocked;
        }
    } else if state.oidc.enabled {
        // strict: passphrase is required every web session — do not infer unlock from bunker RAM.
        // convenience: may resume if bunker still holds the unwrapped key.
        if custody_mode() == "convenience"
            && oidc_authenticated
            && !vault_unlocked
            && bunker_already_unsealed(user_sub.as_deref()).await
        {
            session.insert("vault_unlocked", true).await.ok();
            session.insert("authenticated", true).await.ok();
            vault_unlocked = true;
            if auth_method.is_none() {
                auth_method = Some("oidc+vault".to_string());
                session.insert("auth_method", "oidc+vault").await.ok();
            }
        }
        authenticated = oidc_authenticated && vault_unlocked;
    } else {
        authenticated = session.get("authenticated").await.unwrap_or_default().unwrap_or(false);
    }

    let client = reqwest::Client::new();
    let storage_url = env::var("STORAGE_URL").unwrap_or_else(|_| "http://talos-storage:4000".to_string());

    // When OIDC identity is present, check *that user's* vault — not the legacy shared keyring.
    let mut health_req = client.get(format!("{}/api/health", storage_url));
    for (k, v) in user_headers(user_sub.as_deref()) {
        health_req = health_req.header(k, v);
    }

    let (initialized, bunker_ok) = match health_req.send().await {
        Ok(res) => {
            if let Ok(status) = res.json::<Value>().await {
                let bunker_status = status["bunker"].as_str().unwrap_or("OFFLINE");
                // Permission / home errors count as not ready; treat as uninitialized for setup UI.
                let is_initialized = bunker_status != "UNINITIALIZED"
                    && !bunker_status.starts_with("ERROR_GNUPG_HOME")
                    && bunker_status != "ERROR_GPG_NOT_FOUND";
                let is_bunker_ok = bunker_status != "OFFLINE" && !bunker_status.starts_with("ERROR_");
                // Bunker re-sealed (TTL, manual seal, restart): this session is locked again.
                if state.oidc.enabled && vault_unlocked && auth_method.as_deref() != Some("token") && bunker_status == "SEALED" {
                    session.insert("vault_unlocked", false).await.ok();
                    session.insert("authenticated", false).await.ok();
                    vault_unlocked = false;
                    authenticated = false;
                }
                (is_initialized, is_bunker_ok || bunker_status == "UNINITIALIZED")
            } else {
                (false, false)
            }
        }
        Err(_) => (false, false),
    };

    let settings = load_settings(&state.pool).await;

    Json(AuthStatus {
        initialized,
        authenticated,
        auth_method,
        bunker: bunker_ok,
        lang: settings.lang,
        multiuser: multiuser_enabled(),
        custody_mode: custody_mode(),
        oidc_enabled: state.oidc.enabled,
        oidc_authenticated,
        vault_unlocked,
        user_sub,
        is_admin,
        trusted_device_max_days: if state.oidc.enabled { crate::trusted_devices::max_days() } else { 0 },
    })
}

async fn unlock_with_key(key: &str, user_sub: Option<&str>) -> Result<(), StatusCode> {
    let client = reqwest::Client::new();
    let storage_url = env::var("STORAGE_URL").unwrap_or_else(|_| "http://talos-storage:4000".to_string());
    let mut req = client
        .post(format!("{}/api/unlock", storage_url))
        .json(&json!({ "key": key, "user_sub": user_sub }));
    for (k, v) in user_headers(user_sub) {
        req = req.header(k, v);
    }
    let res = req.send().await;
    match res {
        Ok(response) if response.status().is_success() => Ok(()),
        _ => Err(StatusCode::UNAUTHORIZED),
    }
}

async fn initialize_with_key(key: &str, user_sub: Option<&str>) -> Result<(), StatusCode> {
    let client = reqwest::Client::new();
    let storage_url = env::var("STORAGE_URL").unwrap_or_else(|_| "http://talos-storage:4000".to_string());
    let mut req = client
        .post(format!("{}/api/initialize", storage_url))
        .json(&json!({ "key": key, "user_sub": user_sub }));
    for (k, v) in user_headers(user_sub) {
        req = req.header(k, v);
    }
    match req.send().await {
        Ok(response) if response.status().is_success() => Ok(()),
        _ => Err(StatusCode::BAD_REQUEST),
    }
}

async fn vault_uninitialized(user_sub: Option<&str>) -> bool {
    let client = reqwest::Client::new();
    let storage_url = env::var("STORAGE_URL").unwrap_or_else(|_| "http://talos-storage:4000".to_string());
    let mut req = client.get(format!("{}/api/health", storage_url));
    for (k, v) in user_headers(user_sub) {
        req = req.header(k, v);
    }
    match req.send().await {
        Ok(res) => res
            .json::<Value>()
            .await
            .ok()
            .and_then(|v| v["bunker"].as_str().map(|s| s == "UNINITIALIZED" || s.starts_with("ERROR_GNUPG_HOME")))
            .unwrap_or(false),
        Err(_) => false,
    }
}

async fn unlock_wrapped(user_sub: &str) -> Result<(), StatusCode> {
    let client = reqwest::Client::new();
    let storage_url = env::var("STORAGE_URL").unwrap_or_else(|_| "http://talos-storage:4000".to_string());
    let mut req = client.post(format!("{}/api/unlock/wrapped", storage_url));
    for (k, v) in user_headers(Some(user_sub)) {
        req = req.header(k, v);
    }
    match req.send().await {
        Ok(response) if response.status().is_success() => Ok(()),
        _ => Err(StatusCode::UNAUTHORIZED),
    }
}

async fn bunker_already_unsealed(user_sub: Option<&str>) -> bool {
    let client = reqwest::Client::new();
    let storage_url = env::var("STORAGE_URL").unwrap_or_else(|_| "http://talos-storage:4000".to_string());
    let mut req = client.get(format!("{}/api/health", storage_url));
    for (k, v) in user_headers(user_sub) {
        req = req.header(k, v);
    }
    match req.send().await {
        Ok(res) => res
            .json::<Value>()
            .await
            .ok()
            .and_then(|v| v["bunker"].as_str().map(|s| s == "UNSEALED"))
            .unwrap_or(false),
        Err(_) => false,
    }
}

/// Legacy single-tenant login (MULTIUSER=false) or vault unlock when already OIDC'd.
pub async fn login(
    State(state): State<AppState>,
    session: Session,
    ConnectInfo(addr): ConnectInfo<SocketAddr>,
    headers: HeaderMap,
    Json(payload): Json<LoginRequest>,
) -> Response {
    let ip = client_ip(addr, &headers);
    if !check_rate_limit(ip, &state.rate_limiter) {
        log_audit(&state, &session, Some(ip), headers.get(header::USER_AGENT), "LOGIN_RATE_LIMITED", "system").await;
        return (StatusCode::TOO_MANY_REQUESTS, Json(json!({"error": "Too many login attempts. Please wait 60 seconds."}))).into_response();
    }

    let ua_header = headers.get(header::USER_AGENT);
    let user_sub: Option<String> = session.get("user_sub").await.unwrap_or(None);

    if state.oidc.enabled {
        let oidc_ok: bool = session.get("oidc_authenticated").await.unwrap_or_default().unwrap_or(false);
        if !oidc_ok {
            return (StatusCode::UNAUTHORIZED, Json(json!({"error": "Sign in with Keycloak first"}))).into_response();
        }
    }

    match unlock_with_key(&payload.key, user_sub.as_deref()).await {
        Ok(()) => {
            session.insert("authenticated", true).await.unwrap();
            session.insert("vault_unlocked", true).await.unwrap();
            if !state.oidc.enabled {
                session.insert("auth_method", "password").await.unwrap();
            } else {
                session.insert("auth_method", "oidc+vault").await.unwrap();
            }
            let csrf_token = generate_csrf_token(&session).await.unwrap_or_default();
            log_audit(&state, &session, Some(ip), ua_header, "LOGIN_SUCCESS", user_sub.as_deref().unwrap_or("system")).await;

            // Optional: trust this browser (OIDC per-user vaults only).
            let mut set_cookie = None;
            let mut trusted = false;
            if let (true, Some(days), Some(sub)) = (state.oidc.enabled, payload.trust_days.filter(|d| *d > 0), user_sub.as_deref()) {
                let label = crate::trusted_devices::clean_label(payload.device_label.as_deref());
                match crate::trusted_devices::create(&state.pool, sub, &label, days, &payload.key).await {
                    Ok((cookie, max_age)) => {
                        set_cookie = Some(crate::trusted_devices::set_cookie_header(&cookie, max_age, cookie_secure()));
                        trusted = true;
                        log_audit(&state, &session, Some(ip), ua_header, "DEVICE_TRUSTED", sub).await;
                    }
                    Err(e) => eprintln!("[AUTH] trusted device not created: {:?}", e),
                }
            }
            let body = Json(json!({
                "status": "Logged in",
                "csrf_token": csrf_token,
                "device_trusted": trusted
            }));
            match set_cookie {
                Some(c) => (StatusCode::OK, [(header::SET_COOKIE, c)], body).into_response(),
                None => (StatusCode::OK, body).into_response(),
            }
        }
        Err(_) => {
            log_audit(&state, &session, Some(ip), ua_header, "LOGIN_FAILURE", "system").await;
            (StatusCode::UNAUTHORIZED, Json(json!({"error": "Invalid Master Key"}))).into_response()
        }
    }
}

/// Session cookies are `Secure` unless DEBUG; trusted-device cookie follows the same rule.
fn cookie_secure() -> bool {
    env::var("DEBUG").unwrap_or_default() != "true"
}

async fn oidc_identity(session: &Session) -> Option<String> {
    let oidc_ok: bool = session.get("oidc_authenticated").await.unwrap_or_default().unwrap_or(false);
    if !oidc_ok {
        return None;
    }
    session.get::<String>("user_sub").await.unwrap_or(None).filter(|s| !s.is_empty())
}

fn device_cookie(headers: &HeaderMap) -> Option<String> {
    crate::trusted_devices::cookie_from_header(headers.get(header::COOKIE).and_then(|v| v.to_str().ok()))
}

/// After Keycloak: unlock with this browser's trusted-device cookie instead of the passphrase.
/// Called by the SPA (same-site fetch, so the `SameSite=Strict` cookie is sent).
pub async fn device_resume(
    State(state): State<AppState>,
    session: Session,
    ConnectInfo(addr): ConnectInfo<SocketAddr>,
    headers: HeaderMap,
) -> Response {
    use crate::trusted_devices::{clear_cookie_header, resume, DeviceError};
    let ip = client_ip(addr, &headers);
    if !state.oidc.enabled {
        return (StatusCode::NOT_FOUND, Json(json!({"error": "Not available"}))).into_response();
    }
    let Some(sub) = oidc_identity(&session).await else {
        return (StatusCode::UNAUTHORIZED, Json(json!({"error": "Sign in with Keycloak first"}))).into_response();
    };
    let Some(cookie) = device_cookie(&headers) else {
        return (StatusCode::UNAUTHORIZED, Json(json!({"error": "Device not trusted"}))).into_response();
    };
    if !check_rate_limit(ip, &state.rate_limiter) {
        return (StatusCode::TOO_MANY_REQUESTS, Json(json!({"error": "Too many attempts. Please wait 60 seconds."}))).into_response();
    }
    let ua_header = headers.get(header::USER_AGENT);
    let clear = [(header::SET_COOKIE, clear_cookie_header(cookie_secure()))];
    match resume(&state.pool, &sub, &cookie).await {
        Ok(passphrase) => match unlock_with_key(&passphrase, Some(&sub)).await {
            Ok(()) => {
                session.insert("authenticated", true).await.ok();
                session.insert("vault_unlocked", true).await.ok();
                session.insert("auth_method", "oidc+device").await.ok();
                let csrf_token = generate_csrf_token(&session).await.unwrap_or_default();
                log_audit(&state, &session, Some(ip), ua_header, "DEVICE_RESUME", &sub).await;
                (StatusCode::OK, Json(json!({"status": "unlocked", "csrf_token": csrf_token}))).into_response()
            }
            Err(_) => {
                // Passphrase changed since the device was trusted: forget this device.
                if let Some(id) = crate::trusted_devices::cookie_id(Some(&cookie)) {
                    let _ = crate::trusted_devices::revoke(&state.pool, &sub, &id).await;
                }
                log_audit(&state, &session, Some(ip), ua_header, "DEVICE_RESUME_FAILURE", &sub).await;
                (StatusCode::UNAUTHORIZED, clear, Json(json!({"error": "Device key no longer valid"}))).into_response()
            }
        },
        // Another user's cookie in this browser: keep it (it is theirs), just ask for the passphrase.
        Err(DeviceError::WrongUser) => {
            (StatusCode::UNAUTHORIZED, Json(json!({"error": "Device not trusted"}))).into_response()
        }
        Err(e) => {
            log_audit(&state, &session, Some(ip), ua_header, "DEVICE_RESUME_FAILURE", &sub).await;
            eprintln!("[AUTH] device resume refused: {:?}", e);
            (StatusCode::UNAUTHORIZED, clear, Json(json!({"error": "Device not trusted"}))).into_response()
        }
    }
}

pub async fn list_devices(State(state): State<AppState>, session: Session, headers: HeaderMap) -> Response {
    let Some(sub) = oidc_identity(&session).await else {
        return (StatusCode::UNAUTHORIZED, Json(json!({"error": "Unauthorized"}))).into_response();
    };
    let current = crate::trusted_devices::cookie_id(device_cookie(&headers).as_deref());
    match crate::trusted_devices::list(&state.pool, &sub, current.as_deref()).await {
        Ok(devices) => Json(json!({
            "devices": devices,
            "max_days": crate::trusted_devices::max_days(),
        }))
        .into_response(),
        Err(_) => (StatusCode::INTERNAL_SERVER_ERROR, Json(json!({"error": "Could not list devices"}))).into_response(),
    }
}

#[derive(Deserialize)]
pub struct RevokeDeviceBody {
    /// Device id, or absent to revoke all of this user's devices.
    pub id: Option<String>,
}

pub async fn revoke_devices(
    State(state): State<AppState>,
    session: Session,
    ConnectInfo(addr): ConnectInfo<SocketAddr>,
    headers: HeaderMap,
    Json(body): Json<RevokeDeviceBody>,
) -> Response {
    let Some(sub) = oidc_identity(&session).await else {
        return (StatusCode::UNAUTHORIZED, Json(json!({"error": "Unauthorized"}))).into_response();
    };
    let ip = client_ip(addr, &headers);
    let current = crate::trusted_devices::cookie_id(device_cookie(&headers).as_deref());
    let (revoked, clears_current) = match body.id.as_deref() {
        Some(id) => match crate::trusted_devices::revoke(&state.pool, &sub, id).await {
            Ok(true) => (1, current.as_deref() == Some(id)),
            Ok(false) => return (StatusCode::NOT_FOUND, Json(json!({"error": "Device not found"}))).into_response(),
            Err(_) => return (StatusCode::INTERNAL_SERVER_ERROR, Json(json!({"error": "Revoke failed"}))).into_response(),
        },
        None => match crate::trusted_devices::revoke_all(&state.pool, &sub).await {
            Ok(n) => (n, true),
            Err(_) => return (StatusCode::INTERNAL_SERVER_ERROR, Json(json!({"error": "Revoke failed"}))).into_response(),
        },
    };
    log_audit(&state, &session, Some(ip), headers.get(header::USER_AGENT), "DEVICE_REVOKED", &sub).await;
    let body = Json(json!({"status": "revoked", "revoked": revoked}));
    if clears_current {
        let clear = [(header::SET_COOKIE, crate::trusted_devices::clear_cookie_header(cookie_secure()))];
        (StatusCode::OK, clear, body).into_response()
    } else {
        (StatusCode::OK, body).into_response()
    }
}

/// "Seal now": drop this user's passphrase from bunker RAM and lock the session.
pub async fn seal_vault(
    State(state): State<AppState>,
    session: Session,
    ConnectInfo(addr): ConnectInfo<SocketAddr>,
    headers: HeaderMap,
) -> Response {
    let user_sub: Option<String> = session.get("user_sub").await.unwrap_or(None);
    let client = reqwest::Client::new();
    let storage_url = env::var("STORAGE_URL").unwrap_or_else(|_| "http://talos-storage:4000".to_string());
    let mut req = client.post(format!("{}/api/seal", storage_url));
    for (k, v) in user_headers(user_sub.as_deref()) {
        req = req.header(k, v);
    }
    let ok = matches!(req.send().await, Ok(r) if r.status().is_success());
    if !ok {
        return (StatusCode::BAD_GATEWAY, Json(json!({"error": "Seal failed"}))).into_response();
    }
    session.insert("vault_unlocked", false).await.ok();
    session.insert("authenticated", false).await.ok();
    let ip = client_ip(addr, &headers);
    log_audit(&state, &session, Some(ip), headers.get(header::USER_AGENT), "VAULT_SEALED", user_sub.as_deref().unwrap_or("system")).await;
    (StatusCode::OK, Json(json!({"status": "sealed"}))).into_response()
}

pub async fn issue_token(
    State(state): State<AppState>,
    session: Session,
    ConnectInfo(addr): ConnectInfo<SocketAddr>,
    headers: HeaderMap,
    Json(payload): Json<LoginRequest>,
) -> impl IntoResponse {
    let ip = client_ip(addr, &headers);
    if !check_rate_limit(ip, &state.rate_limiter) {
        log_audit(&state, &session, Some(ip), headers.get(header::USER_AGENT), "TOKEN_RATE_LIMITED", "system").await;
        return (StatusCode::TOO_MANY_REQUESTS, Json(json!({"error": "Too many login attempts. Please wait 60 seconds."})));
    }

    let ua_header = headers.get(header::USER_AGENT);
    let user_sub: Option<String> = session.get("user_sub").await.unwrap_or(None);

    if state.oidc.enabled {
        let oidc_ok: bool = session.get("oidc_authenticated").await.unwrap_or_default().unwrap_or(false);
        if !oidc_ok {
            return (StatusCode::UNAUTHORIZED, Json(json!({"error": "OIDC required"})));
        }
    }

    match unlock_with_key(&payload.key, user_sub.as_deref()).await {
        Ok(()) => {
            let access_token = state.issue_token(user_sub.clone(), true);
            log_audit(&state, &session, Some(ip), ua_header, "TOKEN_ISSUED", user_sub.as_deref().unwrap_or("extension")).await;
            (StatusCode::OK, Json(json!({
                "access_token": access_token,
                "token_type": "Bearer",
                "expires_in": crate::state::API_TOKEN_TTL.as_secs()
            })))
        }
        Err(_) => {
            log_audit(&state, &session, Some(ip), ua_header, "TOKEN_FAILURE", "extension").await;
            (StatusCode::UNAUTHORIZED, Json(json!({"error": "Invalid Master Key"})))
        }
    }
}

#[derive(Deserialize)]
pub struct ExtTokenRequest {
    pub key: Option<String>,
    /// Legacy: extension exchanges code with Keycloak itself and sends id_token.
    pub id_token: Option<String>,
    /// Preferred: authorization code; talos-web exchanges with Keycloak (no extension CORS).
    pub code: Option<String>,
    pub code_verifier: Option<String>,
    pub redirect_uri: Option<String>,
    pub client_id: Option<String>,
}

/// Extension: OIDC (+ optional vault key in strict mode) → Bearer.
/// Accepts either `id_token` or `{code, code_verifier, redirect_uri, client_id}`.
pub async fn issue_token_oidc(
    State(state): State<AppState>,
    session: Session,
    ConnectInfo(addr): ConnectInfo<SocketAddr>,
    headers: HeaderMap,
    Json(payload): Json<ExtTokenRequest>,
) -> impl IntoResponse {
    if !state.oidc.enabled {
        return (StatusCode::BAD_REQUEST, Json(json!({"error": "OIDC disabled"})));
    }
    let ip = client_ip(addr, &headers);
    if !check_rate_limit(ip, &state.rate_limiter) {
        return (
            StatusCode::TOO_MANY_REQUESTS,
            Json(json!({"error": "Too many login attempts. Please wait 60 seconds."})),
        );
    }

    let id_token = if let Some(t) = payload.id_token.as_deref().filter(|s| !s.is_empty()) {
        t.to_string()
    } else {
        let code = match payload.code.as_deref().filter(|s| !s.is_empty()) {
            Some(c) => c,
            None => {
                return (
                    StatusCode::BAD_REQUEST,
                    Json(json!({"error": "id_token or code required"})),
                );
            }
        };
        let verifier = match payload.code_verifier.as_deref().filter(|s| !s.is_empty()) {
            Some(v) => v,
            None => {
                return (
                    StatusCode::BAD_REQUEST,
                    Json(json!({"error": "code_verifier required"})),
                );
            }
        };
        let redirect_uri = match payload.redirect_uri.as_deref().filter(|s| !s.is_empty()) {
            Some(u) => u,
            None => {
                return (
                    StatusCode::BAD_REQUEST,
                    Json(json!({"error": "redirect_uri required"})),
                );
            }
        };
        if !is_allowed_extension_redirect(redirect_uri) {
            return (
                StatusCode::BAD_REQUEST,
                Json(json!({"error": "redirect_uri not allowed"})),
            );
        }
        let client_id = payload
            .client_id
            .as_deref()
            .unwrap_or("talos-extension")
            .trim();
        if client_id.is_empty() || !state.oidc.audiences.iter().any(|a| a == client_id) {
            return (
                StatusCode::BAD_REQUEST,
                Json(json!({"error": "client_id not allowed"})),
            );
        }
        match exchange_code_public(&state.oidc, client_id, redirect_uri, code, verifier).await {
            Ok(t) => t,
            Err(e) => return (StatusCode::UNAUTHORIZED, Json(json!({"error": e}))),
        }
    };

    let claims = match validate_id_token(&state.oidc, &state.jwks, &id_token).await {
        Ok(c) => c,
        Err(e) => return (StatusCode::UNAUTHORIZED, Json(json!({"error": e}))),
    };

    let sub = claims.sub.clone();
    let mut unlocked = false;

    if custody_mode() == "convenience" {
        if unlock_wrapped(&sub).await.is_ok() {
            unlocked = true;
        } else if let Some(ref key) = payload.key {
            if unlock_with_key(key, Some(&sub)).await.is_ok() {
                unlocked = true;
            } else if vault_uninitialized(Some(&sub)).await
                && initialize_with_key(key, Some(&sub)).await.is_ok()
            {
                unlocked = true;
            }
        }
    } else {
        let key = match payload.key.as_deref() {
            Some(k) if !k.is_empty() => k,
            _ => {
                return (
                    StatusCode::UNAUTHORIZED,
                    Json(json!({"error": "Vault passphrase required"})),
                );
            }
        };
        if unlock_with_key(key, Some(&sub)).await.is_ok() {
            unlocked = true;
        } else if vault_uninitialized(Some(&sub)).await
            && initialize_with_key(key, Some(&sub)).await.is_ok()
        {
            unlocked = true;
        }
    }

    if !unlocked {
        return (
            StatusCode::UNAUTHORIZED,
            Json(json!({"error": "Vault unlock failed"})),
        );
    }

    let access_token = state.issue_token(Some(sub.clone()), true);
    log_audit(
        &state,
        &session,
        Some(addr.ip()),
        headers.get(header::USER_AGENT),
        "TOKEN_ISSUED_OIDC",
        &sub,
    )
    .await;
    (
        StatusCode::OK,
        Json(json!({
            "access_token": access_token,
            "token_type": "Bearer",
            "expires_in": crate::state::API_TOKEN_TTL.as_secs(),
            "user_sub": sub
        })),
    )
}

fn bearer_token(headers: &HeaderMap) -> Option<&str> {
    headers
        .get(header::AUTHORIZATION)
        .and_then(|v| v.to_str().ok())
        .and_then(|v| v.strip_prefix("Bearer "))
}

pub async fn logout(
    State(state): State<AppState>,
    session: Session,
    headers: HeaderMap,
) -> impl IntoResponse {
    if let Some(token) = bearer_token(&headers) {
        state.revoke_token(token);
    }
    session.flush().await.unwrap();
    (StatusCode::OK, Json(json!({"status": "Logged out"})))
}

pub async fn oidc_login(State(state): State<AppState>, session: Session) -> impl IntoResponse {
    if !state.oidc.enabled {
        return (StatusCode::BAD_REQUEST, Json(json!({"error": "OIDC not configured"}))).into_response();
    }
    let verifier = random_string(32);
    let challenge = pkce_challenge(&verifier);
    let state_csrf = random_string(16);
    session.insert("oidc_verifier", verifier).await.ok();
    session.insert("oidc_state", state_csrf.clone()).await.ok();
    let url = state.oidc.authorize_url(&state_csrf, &challenge);
    Redirect::temporary(&url).into_response()
}

#[derive(Deserialize)]
pub struct OidcCallbackQuery {
    pub code: Option<String>,
    pub state: Option<String>,
    pub error: Option<String>,
}

pub async fn oidc_callback(
    State(state): State<AppState>,
    session: Session,
    Query(q): Query<OidcCallbackQuery>,
) -> impl IntoResponse {
    if let Some(err) = q.error {
        return Redirect::temporary(&format!("/?oidc_error={}", urlencoding::encode(&err))).into_response();
    }
    let code = match q.code {
        Some(c) => c,
        None => return Redirect::temporary("/?oidc_error=missing_code").into_response(),
    };
    let expected_state: Option<String> = session.get("oidc_state").await.unwrap_or(None);
    if expected_state.as_deref() != q.state.as_deref() {
        return Redirect::temporary("/?oidc_error=state_mismatch").into_response();
    }
    let verifier: String = match session.get("oidc_verifier").await.unwrap_or(None) {
        Some(v) => v,
        None => return Redirect::temporary("/?oidc_error=missing_verifier").into_response(),
    };

    let (id_token, _) = match exchange_code(&state.oidc, &code, &verifier).await {
        Ok(v) => v,
        Err(e) => return Redirect::temporary(&format!("/?oidc_error={}", urlencoding::encode(&e))).into_response(),
    };
    let claims = match validate_id_token(&state.oidc, &state.jwks, &id_token).await {
        Ok(c) => c,
        Err(e) => return Redirect::temporary(&format!("/?oidc_error={}", urlencoding::encode(&e))).into_response(),
    };

    session.insert("oidc_authenticated", true).await.ok();
    session.insert("user_sub", claims.sub.clone()).await.ok();
    session.insert("is_admin", claims.is_admin()).await.ok();
    session.insert("auth_method", "oidc").await.ok();
    if let Some(email) = claims.email.clone() {
        session.insert("email", email).await.ok();
    }
    let _ = generate_csrf_token(&session).await;

    let mut vault_unlocked = false;
    if custody_mode() == "convenience" {
        if unlock_wrapped(&claims.sub).await.is_ok() {
            vault_unlocked = true;
            session.insert("vault_unlocked", true).await.ok();
            session.insert("authenticated", true).await.ok();
        } else if bunker_already_unsealed(Some(&claims.sub)).await {
            // Convenience only: resume if bunker still holds unwrapped key.
            vault_unlocked = true;
            session.insert("vault_unlocked", true).await.ok();
            session.insert("authenticated", true).await.ok();
            session.insert("auth_method", "oidc").await.ok();
        }
    }
    // strict: never mark vault unlocked without an explicit passphrase this session.

    if vault_unlocked {
        return Redirect::temporary("/").into_response();
    }
    Redirect::temporary("/?need_vault_unlock=1").into_response()
}

#[derive(Deserialize, Zeroize)]
#[zeroize(drop)]
pub struct OperatorUnsealBody {
    pub key: String,
}

pub async fn operator_unseal(
    State(state): State<AppState>,
    session: Session,
    Json(body): Json<OperatorUnsealBody>,
) -> impl IntoResponse {
    let is_admin: bool = session.get("is_admin").await.unwrap_or_default().unwrap_or(false);
    if !is_admin {
        return (StatusCode::FORBIDDEN, Json(json!({"error": "talos-admin role required"})));
    }
    let client = reqwest::Client::new();
    let storage_url = env::var("STORAGE_URL").unwrap_or_else(|_| "http://talos-storage:4000".to_string());
    match client
        .post(format!("{}/api/operator/unseal", storage_url))
        .json(&json!({ "key": body.key }))
        .send()
        .await
    {
        Ok(res) if res.status().is_success() => {
            (StatusCode::OK, Json(json!({"status": "operator_unsealed"})))
        }
        _ => (StatusCode::BAD_REQUEST, Json(json!({"error": "Operator unseal failed"}))),
    }
}

pub async fn require_auth(
    State(state): State<AppState>,
    session: Session,
    request: Request,
    next: Next,
) -> Response {
    let unauthorized = || {
        (
            StatusCode::UNAUTHORIZED,
            Json(json!({"error": "Unauthorized — session expired or vault locked"})),
        )
            .into_response()
    };

    if let Some(token) = bearer_token(request.headers()) {
        if let Some(entry) = state.token_entry(token) {
            if entry.vault_unlocked {
                return next.run(request).await;
            }
            return unauthorized();
        }
        return unauthorized();
    }

    if state.oidc.enabled {
        let oidc_ok: bool = session.get("oidc_authenticated").await.unwrap_or_default().unwrap_or(false);
        let vault_ok: bool = session.get("vault_unlocked").await.unwrap_or_default().unwrap_or(false);
        if oidc_ok && vault_ok {
            return next.run(request).await;
        }
        return unauthorized();
    }

    let authenticated: bool = session.get("authenticated").await.unwrap_or_default().unwrap_or(false);
    if authenticated {
        next.run(request).await
    } else {
        unauthorized()
    }
}

/// Vault setup (initialize / import): OIDC identity required when enabled; vault may still be locked.
/// Legacy single-tenant (OIDC off): open bootstrap — first caller wins if uninitialized.
pub async fn require_setup_identity(
    State(state): State<AppState>,
    session: Session,
    request: Request,
    next: Next,
) -> Response {
    let unauthorized = || {
        (
            StatusCode::UNAUTHORIZED,
            Json(json!({"error": "Sign in with Keycloak before initializing your vault"})),
        )
            .into_response()
    };

    if let Some(token) = bearer_token(request.headers()) {
        // Bearer already implies prior OIDC+unlock (or legacy unlock).
        if state.token_entry(token).is_some() {
            return next.run(request).await;
        }
        return unauthorized();
    }

    if state.oidc.enabled {
        let oidc_ok: bool = session
            .get("oidc_authenticated")
            .await
            .unwrap_or_default()
            .unwrap_or(false);
        if oidc_ok {
            return next.run(request).await;
        }
        return unauthorized();
    }

    next.run(request).await
}

pub async fn proxy_import_key(
    State(state): State<AppState>,
    session: Session,
    ConnectInfo(addr): ConnectInfo<SocketAddr>,
    headers: HeaderMap,
    Json(body): Json<Value>,
) -> impl IntoResponse {
    let storage_url = env::var("STORAGE_URL").unwrap_or_else(|_| "http://talos-storage:4000".to_string());
    let client = reqwest::Client::new();
    let ip = client_ip(addr, &headers);
    let ua_header = headers.get(header::USER_AGENT);

    let user_sub: Option<String> = session.get("user_sub").await.unwrap_or(None);
    if state.oidc.enabled && user_sub.is_none() {
        return (
            StatusCode::UNAUTHORIZED,
            Json(json!({"error": "Sign in with Keycloak before importing a vault key"})),
        );
    }

    log_audit(
        &state,
        &session,
        Some(ip),
        ua_header,
        "IMPORT_SYSTEM",
        user_sub.as_deref().unwrap_or("system"),
    )
    .await;

    // Never trust client-supplied user_sub — identity comes only from the session.
    let mut body = body;
    if let Some(obj) = body.as_object_mut() {
        obj.remove("user_sub");
        if let Some(sub) = &user_sub {
            obj.insert("user_sub".into(), json!(sub));
        }
    }
    let mut req = client
        .post(format!("{}/api/initialize/import", storage_url))
        .json(&body);
    for (k, v) in user_headers(user_sub.as_deref()) {
        req = req.header(k, v);
    }
    let res = req.send().await;

    match res {
        Ok(response) => {
            let status = response.status();
            let status_code =
                StatusCode::from_u16(status.as_u16()).unwrap_or(StatusCode::INTERNAL_SERVER_ERROR);
            let resp_body = response.json::<Value>().await.unwrap_or_default();
            if status.is_success() {
                session.insert("vault_unlocked", true).await.ok();
                session.insert("authenticated", true).await.ok();
                if state.oidc.enabled {
                    session.insert("auth_method", "oidc+vault").await.ok();
                } else {
                    session.insert("auth_method", "password").await.ok();
                }
                let _ = generate_csrf_token(&session).await;
            }
            (status_code, Json(resp_body))
        }
        Err(_) => (
            StatusCode::BAD_GATEWAY,
            Json(json!({"error": "Storage unreachable"})),
        ),
    }
}

pub async fn proxy_backup_key(
    State(state): State<AppState>,
    session: Session,
    ConnectInfo(addr): ConnectInfo<SocketAddr>,
    headers: HeaderMap,
) -> impl IntoResponse {
    let storage_url = env::var("STORAGE_URL").unwrap_or_else(|_| "http://talos-storage:4000".to_string());
    let ip = client_ip(addr, &headers);
    let ua_header = headers.get(header::USER_AGENT);

    let user_sub = if let Some(token) = bearer_token(&headers) {
        state.token_entry(token).and_then(|e| e.user_sub)
    } else {
        session.get("user_sub").await.unwrap_or(None)
    };

    log_audit(
        &state,
        &session,
        Some(ip),
        ua_header,
        "BACKUP_KEY",
        user_sub.as_deref().unwrap_or("system"),
    )
    .await;

    let client = reqwest::Client::new();
    let mut req = client.get(format!("{}/api/backup/key", storage_url));
    for (k, v) in user_headers(user_sub.as_deref()) {
        req = req.header(k, v);
    }
    match req.send().await {
        Ok(res) => {
            let status = res.status();
            let bytes = res.bytes().await.unwrap_or_default();
            if !status.is_success() {
                let status_code =
                    StatusCode::from_u16(status.as_u16()).unwrap_or(StatusCode::BAD_GATEWAY);
                return (
                    status_code,
                    Json(json!({"error": "Failed to retrieve key"})),
                )
                    .into_response();
            }
            (
                StatusCode::OK,
                [
                    (header::CONTENT_TYPE, "application/pgp-keys"),
                    (
                        header::CONTENT_DISPOSITION,
                        "attachment; filename=\"talos_master_private.key\"",
                    ),
                ],
                axum::body::Bytes::from(bytes),
            )
                .into_response()
        }
        Err(_) => (
            StatusCode::BAD_GATEWAY,
            Json(json!({"error": "Failed to retrieve key"})),
        )
            .into_response(),
    }
}
