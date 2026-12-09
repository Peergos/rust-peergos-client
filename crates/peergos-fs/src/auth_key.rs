//! `RequestAuthoriser`: authorises an owner's time-limited reads with an auth key
//! registered once per session, rather than an identity signature, which for an
//! SLH-DSA identity is 17 KB.

use crate::signed_request::sign_request;
use peergos_cbor::CborObject;
use peergos_core::error::{Error, Result};
use peergos_core::keys::{SigningDomain, SigningPrivateKeyAndPublicHash};
use peergos_core::poster::HttpPoster;
use std::collections::HashMap;
use std::future::Future;
use std::sync::Arc;

pub use peergos_core::auth_key::{compute_signature, AuthKey, UNKNOWN};

const LOGIN_URL: &str = "peergos/v0/login/";
const MAX_LIFETIME_MILLIS: i64 = 7 * 24 * 3600_000;
const LIFETIME_MILLIS: i64 = MAX_LIFETIME_MILLIS - 3600_000;
const RENEW_WITHIN_MILLIS: i64 = 24 * 3600_000;
const RETRY_REGISTRATION_MILLIS: i64 = 10 * 60_000;
const RETRY_REFUSED_MILLIS: i64 = 3600_000;

fn now_millis() -> i64 {
    std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map(|d| d.as_millis() as i64)
        .unwrap_or(0)
}

enum KeyState {
    None,
    Registered(Arc<AuthKey>),
    Failed(i64),
}

#[derive(Default)]
struct PathState {
    // until when each path refused a key, e.g. quota checked again by a payment server
    refused_until: HashMap<String, i64>,
    // the key id each path didn't know, as a server other than our home doesn't
    unknown_to: HashMap<String, Vec<u8>>,
    // the key id that last worked for each path
    worked_for: HashMap<String, Vec<u8>>,
}

enum IdentityAuth {
    Request,
    Time,
}

/// `RequestAuthoriser`: authorises our time-limited reads with an auth key, which
/// costs one identity signature per session. Falls back to the identity's
/// signature while there is no key, or for a path that refuses it.
pub struct RequestAuthoriser {
    username: String,
    identity: SigningPrivateKeyAndPublicHash,
    key: tokio::sync::Mutex<KeyState>,
    paths: std::sync::Mutex<PathState>,
}

impl std::fmt::Debug for RequestAuthoriser {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("RequestAuthoriser").field("username", &self.username).finish_non_exhaustive()
    }
}

/// Nothing was refused: an identity's signature wouldn't get through either.
fn is_unreachable(e: &Error) -> bool {
    match e {
        Error::Http(msg) => !msg.starts_with("status "),
        Error::RateLimited | Error::TooManyRequests(_) => true,
        _ => false,
    }
}

fn is_unknown_key(e: &Error) -> bool {
    e.to_string().contains(UNKNOWN)
}

impl RequestAuthoriser {
    pub fn new(username: &str, identity: SigningPrivateKeyAndPublicHash) -> RequestAuthoriser {
        RequestAuthoriser {
            username: username.to_string(),
            identity,
            key: tokio::sync::Mutex::new(KeyState::None),
            paths: std::sync::Mutex::new(PathState::default()),
        }
    }

    /// A request whose verifier takes a `TimeLimitedClient.SignedRequest` for `path`.
    pub async fn with_signed_request<T, F, Fut>(&self, poster: &dyn HttpPoster, path: &str, request: F) -> Result<T>
    where
        F: Fn(Vec<u8>) -> Fut,
        Fut: Future<Output = Result<T>>,
    {
        self.call(poster, path, request, IdentityAuth::Request).await
    }

    /// A request whose verifier takes an identity's signed time, bound to no path.
    pub async fn with_signed_time<T, F, Fut>(&self, poster: &dyn HttpPoster, path: &str, request: F) -> Result<T>
    where
        F: Fn(Vec<u8>) -> Fut,
        Fut: Future<Output = Result<T>>,
    {
        self.call(poster, path, request, IdentityAuth::Time).await
    }

    fn identity_auth(&self, path: &str, mode: &IdentityAuth) -> Result<Vec<u8>> {
        match mode {
            IdentityAuth::Request => sign_request(&self.identity.secret, path, &[]),
            IdentityAuth::Time => self
                .identity
                .secret
                .sign_message(&CborObject::Long(now_millis()).to_bytes(), SigningDomain::TimeLimited),
        }
    }

    async fn call<T, F, Fut>(&self, poster: &dyn HttpPoster, path: &str, request: F, mode: IdentityAuth) -> Result<T>
    where
        F: Fn(Vec<u8>) -> Fut,
        Fut: Future<Output = Result<T>>,
    {
        let key = match self.get_key(poster).await {
            Some(k) if self.use_key(path, &k) => k,
            _ => return request(self.identity_auth(path, &mode)?).await,
        };
        match request(key.sign(&self.identity.public_key_hash, path, &[])?).await {
            Ok(res) => {
                let mut p = self.paths.lock().unwrap();
                p.worked_for.insert(path.to_string(), key.id.clone());
                p.refused_until.remove(path);
                Ok(res)
            }
            Err(e) if is_unreachable(&e) => Err(e),
            Err(e) if is_unknown_key(&e) => {
                self.unknown_key(path, &key).await;
                request(self.identity_auth(path, &mode)?).await
            }
            // a refusal, if the identity is taken where the key wasn't
            Err(_) => {
                let res = request(self.identity_auth(path, &mode)?).await?;
                self.paths.lock().unwrap().refused_until.insert(path.to_string(), now_millis() + RETRY_REFUSED_MILLIS);
                Ok(res)
            }
        }
    }

    fn use_key(&self, path: &str, k: &AuthKey) -> bool {
        let p = self.paths.lock().unwrap();
        p.refused_until.get(path).is_none_or(|until| now_millis() > *until) && p.unknown_to.get(path) != Some(&k.id)
    }

    /// A key that worked for a path, which now doesn't know it, was dropped by our
    /// home server, so we register another. One that never worked for it is unknown
    /// to a server other than our home, e.g. for admin calls, so the path doesn't
    /// try it again, but our home keeps it.
    async fn unknown_key(&self, path: &str, k: &AuthKey) {
        let worked = self.paths.lock().unwrap().worked_for.get(path) == Some(&k.id);
        if worked {
            let mut state = self.key.lock().await;
            if matches!(&*state, KeyState::Registered(current) if current.id == k.id) {
                *state = KeyState::None;
            }
        } else {
            self.paths.lock().unwrap().unknown_to.insert(path.to_string(), k.id.clone());
        }
    }

    /// All our keys were revoked, this session's included.
    pub async fn revoked(&self) {
        *self.key.lock().await = KeyState::None;
        let mut p = self.paths.lock().unwrap();
        p.unknown_to.clear();
        p.worked_for.clear();
    }

    /// Whether our home server holds an auth key of ours. The releases that take
    /// them are those that take signatures too big for a url in request bodies.
    pub async fn home_accepts_auth_keys(&self, poster: &dyn HttpPoster) -> bool {
        self.get_key(poster).await.is_some()
    }

    async fn get_key(&self, poster: &dyn HttpPoster) -> Option<Arc<AuthKey>> {
        let mut state = self.key.lock().await;
        match &*state {
            KeyState::Registered(k) if !k.expires_within(RENEW_WITHIN_MILLIS) => return Some(k.clone()),
            KeyState::Failed(at) if now_millis() - at <= RETRY_REGISTRATION_MILLIS => return None,
            _ => {}
        }
        let k = AuthKey::random(now_millis() + LIFETIME_MILLIS);
        match self.register(&k, poster).await {
            Ok(()) => {
                let k = Arc::new(k);
                *state = KeyState::Registered(k.clone());
                Some(k)
            }
            Err(e) => {
                log::info!("Couldn't register an auth key: {e}");
                *state = KeyState::Failed(now_millis());
                None
            }
        }
    }

    async fn register(&self, k: &AuthKey, poster: &dyn HttpPoster) -> Result<()> {
        let chain = crate::migrate::get_chain(poster, &self.username).await?;
        let last = chain.last().ok_or_else(|| Error::Protocol(format!("No home server for {}", self.username)))?;
        let home = crate::migrate::claim_storage_provider(last)?;
        let reg = k.registration(&self.identity.public_key_hash, &home.to_bytes(), now_millis());
        let signed = self.identity.secret.sign_message(&reg.to_bytes(), SigningDomain::AuthKey)?;
        let url = format!("{LOGIN_URL}registerAuthKey?username={}", self.username);
        let res = poster.post_unzip(&url, signed, 0).await?;
        match CborObject::from_bytes(&res)?.as_bool() {
            Some(true) => Ok(()),
            _ => Err(Error::Protocol("Auth key refused".into())),
        }
    }
}

/// `UserContext.revokeOtherSessions`: auth keys of every session stop working, as
/// after a password change. Best effort, as a server before auth keys has none.
pub async fn revoke_all(username: &str, identity: &peergos_core::keys::SecretSigningKey, poster: &dyn HttpPoster) {
    let res = async {
        let path = format!("{LOGIN_URL}revokeAuthKeys");
        let signed = sign_request(identity, &path, &[])?;
        poster.post_unzip(&format!("{path}?username={username}"), signed, 0).await
    }
    .await;
    if let Err(e) = res {
        log::info!("Couldn't revoke auth keys: {e}");
    }
}

