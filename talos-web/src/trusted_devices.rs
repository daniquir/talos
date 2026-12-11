//! Trusted devices: skip the vault passphrase on a browser the user marked as trusted.
//!
//! Security model (strict custody stays the default):
//! - On unlock the user may tick "trust this device for N days". We generate a random
//!   32-byte **device key** that only the browser keeps (HttpOnly cookie, `SameSite=Strict`,
//!   path `/api/auth`).
//! - The server stores the vault passphrase **encrypted with that device key**
//!   (AES-256-GCM, AAD = record id + Keycloak `sub`), plus `sha256(device key)` to recognise it.
//!   The server alone cannot decrypt it: a DB/host dump without the cookie is useless.
//! - Resuming needs a valid Keycloak session for the **same `sub`** *and* the cookie,
//!   before the expiry date. Revoking deletes the ciphertext, so the cookie becomes useless.

use aes_gcm::{
    Aes256Gcm, Nonce,
    aead::{Aead, KeyInit, Payload},
};
use base64::{Engine as _, engine::general_purpose::URL_SAFE_NO_PAD};
use rand::RngCore;
use serde::Serialize;
use sha2::{Digest, Sha256};
use sqlx::{Row, SqlitePool};
use std::env;
use zeroize::{Zeroize, Zeroizing};

pub const COOKIE_NAME: &str = "talos_device";
pub const COOKIE_PATH: &str = "/api/auth";
const DEFAULT_MAX_DAYS: u32 = 30;
const MAX_LABEL_LEN: usize = 64;
const MAX_DEVICES_PER_USER: i64 = 20;

/// `TALOS_TRUSTED_DEVICE_MAX_DAYS` (default 30). `0` disables the feature.
pub fn max_days() -> u32 {
    max_days_from(env::var("TALOS_TRUSTED_DEVICE_MAX_DAYS").ok().as_deref())
}

fn max_days_from(raw: Option<&str>) -> u32 {
    raw.and_then(|v| v.trim().parse::<u32>().ok())
        .unwrap_or(DEFAULT_MAX_DAYS)
        .min(365)
}

pub fn enabled() -> bool {
    max_days() > 0
}

#[derive(Debug, PartialEq, Eq)]
pub enum DeviceError {
    Disabled,
    BadCookie,
    NotFound,
    WrongUser,
    Expired,
    BadKey,
    TooMany,
    Db,
}

#[derive(Debug, Serialize, PartialEq, Eq)]
pub struct DeviceInfo {
    pub id: String,
    pub label: String,
    pub created_at: i64,
    pub expires_at: i64,
    pub last_used_at: Option<i64>,
    pub current: bool,
}

pub async fn ensure_schema(pool: &SqlitePool) {
    sqlx::query(
        "CREATE TABLE IF NOT EXISTS trusted_devices (
            id TEXT PRIMARY KEY,
            user_sub TEXT NOT NULL,
            key_hash TEXT NOT NULL,
            nonce BLOB NOT NULL,
            ciphertext BLOB NOT NULL,
            label TEXT NOT NULL,
            created_at INTEGER NOT NULL,
            expires_at INTEGER NOT NULL,
            last_used_at INTEGER
        )",
    )
    .execute(pool)
    .await
    .expect("Failed to initialize trusted_devices schema");
    sqlx::query("CREATE INDEX IF NOT EXISTS idx_trusted_devices_sub ON trusted_devices(user_sub)")
        .execute(pool)
        .await
        .expect("Failed to index trusted_devices");
}

fn now_secs() -> i64 {
    std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map(|d| d.as_secs() as i64)
        .unwrap_or(0)
}

fn key_hash(device_key: &[u8]) -> String {
    hex::encode(Sha256::digest(device_key))
}

fn aad(id: &str, sub: &str) -> Vec<u8> {
    format!("talos-trusted-device:{id}:{sub}").into_bytes()
}

fn ct_eq(a: &str, b: &str) -> bool {
    a.len() == b.len()
        && a.bytes()
            .zip(b.bytes())
            .fold(0u8, |acc, (x, y)| acc | (x ^ y))
            == 0
}

/// Clean a user-supplied label: printable, trimmed, bounded.
pub fn clean_label(raw: Option<&str>) -> String {
    let s: String = raw
        .unwrap_or("")
        .chars()
        .filter(|c| !c.is_control())
        .take(MAX_LABEL_LEN)
        .collect();
    let s = s.trim().to_string();
    if s.is_empty() {
        "Browser".to_string()
    } else {
        s
    }
}

/// Clamp the requested lifetime to `[1, max_days()]`.
pub fn clamp_days(requested: u32) -> u32 {
    requested.clamp(1, max_days().max(1))
}

/// Cookie value: `<id>.<base64url(device key)>`.
pub fn parse_cookie_value(v: &str) -> Result<(String, Zeroizing<Vec<u8>>), DeviceError> {
    let (id, key_b64) = v.split_once('.').ok_or(DeviceError::BadCookie)?;
    if id.len() != 32 || !id.bytes().all(|b| b.is_ascii_hexdigit()) {
        return Err(DeviceError::BadCookie);
    }
    let key = Zeroizing::new(
        URL_SAFE_NO_PAD
            .decode(key_b64)
            .map_err(|_| DeviceError::BadCookie)?,
    );
    if key.len() != 32 {
        return Err(DeviceError::BadCookie);
    }
    Ok((id.to_string(), key))
}

/// Read our cookie from a raw `Cookie:` header.
pub fn cookie_from_header(cookie_header: Option<&str>) -> Option<String> {
    cookie_header?
        .split(';')
        .filter_map(|p| p.trim().split_once('='))
        .find(|(k, _)| *k == COOKIE_NAME)
        .map(|(_, v)| v.to_string())
}

pub fn set_cookie_header(value: &str, max_age_secs: i64, secure: bool) -> String {
    format!(
        "{COOKIE_NAME}={value}; Path={COOKIE_PATH}; Max-Age={max_age_secs}; HttpOnly; SameSite=Strict{}",
        if secure { "; Secure" } else { "" }
    )
}

pub fn clear_cookie_header(secure: bool) -> String {
    set_cookie_header("", 0, secure)
}

/// Mark a device as trusted. Returns `(cookie value, max-age secs)`.
pub async fn create(
    pool: &SqlitePool,
    user_sub: &str,
    label: &str,
    days: u32,
    passphrase: &str,
) -> Result<(Zeroizing<String>, i64), DeviceError> {
    if !enabled() {
        return Err(DeviceError::Disabled);
    }
    let now = now_secs();
    sqlx::query("DELETE FROM trusted_devices WHERE expires_at <= ?")
        .bind(now)
        .execute(pool)
        .await
        .map_err(|_| DeviceError::Db)?;
    let count: i64 = sqlx::query("SELECT COUNT(*) AS n FROM trusted_devices WHERE user_sub = ?")
        .bind(user_sub)
        .fetch_one(pool)
        .await
        .map_err(|_| DeviceError::Db)?
        .get("n");
    if count >= MAX_DEVICES_PER_USER {
        return Err(DeviceError::TooMany);
    }

    // ThreadRng is !Send: draw everything in one scope, before any further await.
    let (id, device_key, nonce) = {
        let mut rng = rand::thread_rng();
        let mut id_bytes = [0u8; 16];
        rng.fill_bytes(&mut id_bytes);
        let mut device_key = Zeroizing::new([0u8; 32]);
        rng.fill_bytes(device_key.as_mut());
        let mut nonce = [0u8; 12];
        rng.fill_bytes(&mut nonce);
        (hex::encode(id_bytes), device_key, nonce)
    };

    let cipher = Aes256Gcm::new_from_slice(device_key.as_ref()).map_err(|_| DeviceError::BadKey)?;
    let ciphertext = cipher
        .encrypt(
            Nonce::from_slice(&nonce),
            Payload {
                msg: passphrase.as_bytes(),
                aad: &aad(&id, user_sub),
            },
        )
        .map_err(|_| DeviceError::BadKey)?;

    let days = clamp_days(days);
    let max_age = i64::from(days) * 86_400;
    sqlx::query(
        "INSERT INTO trusted_devices (id, user_sub, key_hash, nonce, ciphertext, label, created_at, expires_at)
         VALUES (?, ?, ?, ?, ?, ?, ?, ?)",
    )
    .bind(&id)
    .bind(user_sub)
    .bind(key_hash(device_key.as_ref()))
    .bind(nonce.to_vec())
    .bind(ciphertext)
    .bind(label)
    .bind(now)
    .bind(now + max_age)
    .execute(pool)
    .await
    .map_err(|_| DeviceError::Db)?;

    let value = Zeroizing::new(format!(
        "{id}.{}",
        URL_SAFE_NO_PAD.encode(device_key.as_ref())
    ));
    Ok((value, max_age))
}

/// Recover the passphrase for `user_sub` from a trusted-device cookie.
/// Expired or tampered records are deleted.
pub async fn resume(
    pool: &SqlitePool,
    user_sub: &str,
    cookie_value: &str,
) -> Result<Zeroizing<String>, DeviceError> {
    if !enabled() {
        return Err(DeviceError::Disabled);
    }
    let (id, device_key) = parse_cookie_value(cookie_value)?;
    let row = sqlx::query(
        "SELECT user_sub, key_hash, nonce, ciphertext, expires_at FROM trusted_devices WHERE id = ?",
    )
    .bind(&id)
    .fetch_optional(pool)
    .await
    .map_err(|_| DeviceError::Db)?
    .ok_or(DeviceError::NotFound)?;

    let owner: String = row.get("user_sub");
    if !ct_eq(&owner, user_sub) {
        // Someone else's device cookie in this browser: do not touch their record.
        return Err(DeviceError::WrongUser);
    }
    let expires_at: i64 = row.get("expires_at");
    if expires_at <= now_secs() {
        delete_id(pool, &id).await;
        return Err(DeviceError::Expired);
    }
    let stored_hash: String = row.get("key_hash");
    if !ct_eq(&stored_hash, &key_hash(&device_key)) {
        return Err(DeviceError::BadKey);
    }
    let nonce: Vec<u8> = row.get("nonce");
    let ciphertext: Vec<u8> = row.get("ciphertext");
    let cipher = Aes256Gcm::new_from_slice(&device_key).map_err(|_| DeviceError::BadKey)?;
    let mut plain = cipher
        .decrypt(
            Nonce::from_slice(&nonce),
            Payload {
                msg: &ciphertext,
                aad: &aad(&id, user_sub),
            },
        )
        .map_err(|_| DeviceError::BadKey)?;
    let passphrase = String::from_utf8(plain.clone()).map_err(|_| DeviceError::BadKey);
    plain.zeroize();

    let _ = sqlx::query("UPDATE trusted_devices SET last_used_at = ? WHERE id = ?")
        .bind(now_secs())
        .bind(&id)
        .execute(pool)
        .await;
    passphrase.map(Zeroizing::new)
}

/// Id of the trusted-device record named by a cookie (no secrets checked).
pub fn cookie_id(cookie_value: Option<&str>) -> Option<String> {
    parse_cookie_value(cookie_value?).ok().map(|(id, _)| id)
}

pub async fn list(
    pool: &SqlitePool,
    user_sub: &str,
    current_id: Option<&str>,
) -> Result<Vec<DeviceInfo>, DeviceError> {
    let rows = sqlx::query(
        "SELECT id, label, created_at, expires_at, last_used_at FROM trusted_devices
         WHERE user_sub = ? AND expires_at > ? ORDER BY created_at DESC",
    )
    .bind(user_sub)
    .bind(now_secs())
    .fetch_all(pool)
    .await
    .map_err(|_| DeviceError::Db)?;
    Ok(rows
        .into_iter()
        .map(|r| {
            let id: String = r.get("id");
            DeviceInfo {
                current: current_id == Some(id.as_str()),
                id,
                label: r.get("label"),
                created_at: r.get("created_at"),
                expires_at: r.get("expires_at"),
                last_used_at: r.get("last_used_at"),
            }
        })
        .collect())
}

/// Revoke one device of this user. `Ok(false)` if it does not exist / is not theirs.
pub async fn revoke(pool: &SqlitePool, user_sub: &str, id: &str) -> Result<bool, DeviceError> {
    let res = sqlx::query("DELETE FROM trusted_devices WHERE id = ? AND user_sub = ?")
        .bind(id)
        .bind(user_sub)
        .execute(pool)
        .await
        .map_err(|_| DeviceError::Db)?;
    Ok(res.rows_affected() > 0)
}

pub async fn revoke_all(pool: &SqlitePool, user_sub: &str) -> Result<u64, DeviceError> {
    let res = sqlx::query("DELETE FROM trusted_devices WHERE user_sub = ?")
        .bind(user_sub)
        .execute(pool)
        .await
        .map_err(|_| DeviceError::Db)?;
    Ok(res.rows_affected())
}

async fn delete_id(pool: &SqlitePool, id: &str) {
    let _ = sqlx::query("DELETE FROM trusted_devices WHERE id = ?")
        .bind(id)
        .execute(pool)
        .await;
}

#[cfg(test)]
mod tests {
    use super::*;

    const PASS: &str = "correct horse battery staple";

    async fn pool() -> SqlitePool {
        let p = SqlitePool::connect("sqlite::memory:").await.unwrap();
        ensure_schema(&p).await;
        p
    }

    #[tokio::test]
    async fn create_then_resume_returns_passphrase() {
        let p = pool().await;
        let (cookie, max_age) = create(&p, "alice", "Laptop", 7, PASS).await.unwrap();
        assert_eq!(max_age, 7 * 86_400);
        let got = resume(&p, "alice", &cookie).await.unwrap();
        assert_eq!(got.as_str(), PASS);
    }

    #[tokio::test]
    async fn db_never_holds_plaintext_or_device_key() {
        let p = pool().await;
        let (cookie, _) = create(&p, "alice", "Laptop", 7, PASS).await.unwrap();
        let (_, key) = parse_cookie_value(&cookie).unwrap();
        let row = sqlx::query("SELECT * FROM trusted_devices")
            .fetch_one(&p)
            .await
            .unwrap();
        let ct: Vec<u8> = row.get("ciphertext");
        assert!(!ct.windows(PASS.len()).any(|w| w == PASS.as_bytes()));
        let kh: String = row.get("key_hash");
        assert_ne!(kh, hex::encode(&*key));
    }

    #[tokio::test]
    async fn resume_with_other_user_fails() {
        let p = pool().await;
        let (cookie, _) = create(&p, "alice", "Laptop", 7, PASS).await.unwrap();
        assert_eq!(
            resume(&p, "mallory", &cookie).await.unwrap_err(),
            DeviceError::WrongUser
        );
        // Alice's record survives someone else's attempt.
        assert!(resume(&p, "alice", &cookie).await.is_ok());
    }

    #[tokio::test]
    async fn resume_with_wrong_key_fails() {
        let p = pool().await;
        let (cookie, _) = create(&p, "alice", "Laptop", 7, PASS).await.unwrap();
        let id = cookie.split_once('.').unwrap().0;
        let forged = format!("{id}.{}", URL_SAFE_NO_PAD.encode([7u8; 32]));
        assert_eq!(
            resume(&p, "alice", &forged).await.unwrap_err(),
            DeviceError::BadKey
        );
    }

    #[tokio::test]
    async fn resume_with_tampered_ciphertext_fails() {
        let p = pool().await;
        let (cookie, _) = create(&p, "alice", "Laptop", 7, PASS).await.unwrap();
        sqlx::query("UPDATE trusted_devices SET ciphertext = ?")
            .bind(vec![0u8; 40])
            .execute(&p)
            .await
            .unwrap();
        assert_eq!(
            resume(&p, "alice", &cookie).await.unwrap_err(),
            DeviceError::BadKey
        );
    }

    #[tokio::test]
    async fn expired_device_is_rejected_and_deleted() {
        let p = pool().await;
        let (cookie, _) = create(&p, "alice", "Laptop", 7, PASS).await.unwrap();
        sqlx::query("UPDATE trusted_devices SET expires_at = 1")
            .execute(&p)
            .await
            .unwrap();
        assert_eq!(
            resume(&p, "alice", &cookie).await.unwrap_err(),
            DeviceError::Expired
        );
        assert_eq!(
            resume(&p, "alice", &cookie).await.unwrap_err(),
            DeviceError::NotFound
        );
    }

    #[tokio::test]
    async fn revoked_device_cannot_resume() {
        let p = pool().await;
        let (cookie, _) = create(&p, "alice", "Laptop", 7, PASS).await.unwrap();
        let id = cookie_id(Some(&cookie)).unwrap();
        assert!(revoke(&p, "alice", &id).await.unwrap());
        assert_eq!(
            resume(&p, "alice", &cookie).await.unwrap_err(),
            DeviceError::NotFound
        );
    }

    #[tokio::test]
    async fn cannot_revoke_someone_elses_device() {
        let p = pool().await;
        let (cookie, _) = create(&p, "alice", "Laptop", 7, PASS).await.unwrap();
        let id = cookie_id(Some(&cookie)).unwrap();
        assert!(!revoke(&p, "mallory", &id).await.unwrap());
        assert!(resume(&p, "alice", &cookie).await.is_ok());
    }

    #[tokio::test]
    async fn list_and_revoke_all_are_per_user() {
        let p = pool().await;
        let (c1, _) = create(&p, "alice", "Laptop", 7, PASS).await.unwrap();
        create(&p, "alice", "Phone", 7, PASS).await.unwrap();
        create(&p, "bob", "Desk", 7, "bob-pass").await.unwrap();
        let current = cookie_id(Some(&c1));
        let devices = list(&p, "alice", current.as_deref()).await.unwrap();
        assert_eq!(devices.len(), 2);
        assert_eq!(devices.iter().filter(|d| d.current).count(), 1);
        assert_eq!(revoke_all(&p, "alice").await.unwrap(), 2);
        assert!(list(&p, "alice", None).await.unwrap().is_empty());
        assert_eq!(list(&p, "bob", None).await.unwrap().len(), 1);
    }

    #[tokio::test]
    async fn device_limit_per_user() {
        let p = pool().await;
        for _ in 0..MAX_DEVICES_PER_USER {
            create(&p, "alice", "x", 1, PASS).await.unwrap();
        }
        assert_eq!(
            create(&p, "alice", "x", 1, PASS).await.unwrap_err(),
            DeviceError::TooMany
        );
    }

    #[test]
    fn malformed_cookies_are_rejected() {
        for bad in [
            "",
            "nodot",
            "short.AAAA",
            &format!("{}.!!!", "a".repeat(32)),
            &format!("{}.{}", "a".repeat(32), URL_SAFE_NO_PAD.encode([1u8; 16])),
        ] {
            assert_eq!(
                parse_cookie_value(bad).unwrap_err(),
                DeviceError::BadCookie,
                "{bad}"
            );
        }
    }

    #[test]
    fn cookie_header_parsing() {
        assert_eq!(
            cookie_from_header(Some("a=1; talos_device=abc.def; b=2")).as_deref(),
            Some("abc.def")
        );
        assert_eq!(cookie_from_header(Some("a=1")), None);
        assert_eq!(cookie_from_header(None), None);
    }

    #[test]
    fn set_cookie_is_strict_httponly_and_scoped() {
        let h = set_cookie_header("v", 60, true);
        for part in [
            "HttpOnly",
            "SameSite=Strict",
            "Secure",
            "Path=/api/auth",
            "Max-Age=60",
        ] {
            assert!(h.contains(part), "{h}");
        }
        assert!(!set_cookie_header("v", 60, false).contains("Secure"));
        assert!(clear_cookie_header(true).contains("Max-Age=0"));
    }

    #[test]
    fn labels_are_cleaned() {
        assert_eq!(clean_label(None), "Browser");
        assert_eq!(clean_label(Some("  \n ")), "Browser");
        assert_eq!(clean_label(Some("Mi\u{7}PC")), "MiPC");
        assert_eq!(clean_label(Some(&"x".repeat(200))).len(), MAX_LABEL_LEN);
    }

    #[test]
    fn env_limits() {
        // Only this test touches the variable; other tests rely on the default (30).
        unsafe { env::set_var("TALOS_TRUSTED_DEVICE_MAX_DAYS", "10") };
        assert_eq!(clamp_days(0), 1);
        assert_eq!(clamp_days(5), 5);
        assert_eq!(clamp_days(90), 10);
        unsafe { env::remove_var("TALOS_TRUSTED_DEVICE_MAX_DAYS") };
        assert_eq!(max_days(), 30);
        assert!(enabled());
    }

    #[test]
    fn max_days_parsing() {
        assert_eq!(max_days_from(None), 30);
        assert_eq!(max_days_from(Some("0")), 0); // feature off
        assert_eq!(max_days_from(Some("7")), 7);
        assert_eq!(max_days_from(Some("9999")), 365);
        assert_eq!(max_days_from(Some("nope")), 30);
    }
}
