//! `AuthKey` registration: a symmetric key, registered once with the home server
//! by an identity signature, that a server takes in place of an identity signature
//! for time-limited reads. Only registration is ported, as the test that a home
//! server takes body-carried signatures, which ship together.

use crate::login::LoggedInUser;
use peergos_cbor::CborObject;
use peergos_cbor::Cborable;
use peergos_core::error::{Error, Result};
use peergos_core::keys::SigningDomain;
use peergos_core::poster::HttpPoster;

pub const ID_BYTES: usize = 16;
pub const SECRET_BYTES: usize = 32;
const LIFETIME_MILLIS: i64 = 7 * 24 * 3600 * 1000 - 3600 * 1000;
const LOGIN_URL: &str = "peergos/v0/login/";

fn now_millis() -> i64 {
    std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map(|d| d.as_millis() as i64)
        .unwrap_or(0)
}

/// `AuthKey.Registration`, as the identity signs it.
pub fn registration_cbor(user: &LoggedInUser, id: &[u8], secret: &[u8], server: &[u8], created: i64, expiry: i64) -> CborObject {
    CborObject::map()
        .put("o", user.identity.to_cbor())
        .put("i", CborObject::ByteString(id.to_vec()))
        .put("k", CborObject::ByteString(secret.to_vec()))
        .put("s", CborObject::ByteString(server.to_vec()))
        .put("c", CborObject::Long(created))
        .put("e", CborObject::Long(expiry))
        .build()
}

/// `RequestAuthoriser.homeAcceptsAuthKeys`: register a fresh key with our home
/// server. A server before auth keys has no such endpoint.
pub async fn home_accepts_auth_keys(user: &LoggedInUser, poster: &dyn HttpPoster) -> bool {
    match register(user, poster).await {
        Ok(accepted) => accepted,
        Err(e) => {
            log::info!("Couldn't register an auth key: {e}");
            false
        }
    }
}

async fn register(user: &LoggedInUser, poster: &dyn HttpPoster) -> Result<bool> {
    let chain = crate::migrate::get_chain(poster, &user.username).await?;
    let last = chain.last().ok_or_else(|| Error::Protocol(format!("No home server for {}", user.username)))?;
    let home = crate::migrate::claim_storage_provider(last)?;
    let now = now_millis();
    let reg = registration_cbor(
        user,
        &peergos_crypto::random_bytes(ID_BYTES),
        &peergos_crypto::random_bytes(SECRET_BYTES),
        &home.to_bytes(),
        now,
        now + LIFETIME_MILLIS,
    );
    let signed = user.signer.secret.sign_message(&reg.to_bytes(), SigningDomain::AuthKey)?;
    let res = poster.post_unzip(&format!("{LOGIN_URL}registerAuthKey?username={}", user.username), signed, 0).await?;
    Ok(CborObject::from_bytes(&res)?.as_bool() == Some(true))
}

/// `UserContext.revokeOtherSessions`: auth keys of every session stop working, as
/// after a password change. Best effort, as a server before auth keys has none.
pub async fn revoke_all(username: &str, identity: &peergos_core::keys::SecretSigningKey, poster: &dyn HttpPoster) {
    let res = async {
        let path = format!("{LOGIN_URL}revokeAuthKeys");
        let signed = crate::signed_request::sign_request(identity, &path, &[])?;
        poster.post_unzip(&format!("{path}?username={username}"), signed, 0).await
    }
    .await;
    if let Err(e) = res {
        log::info!("Couldn't revoke auth keys: {e}");
    }
}
