//! Account second-factor (MFA) management, ported from the `Account` interface
//! (`login/addTotp`, `enableTotp`, `listMfa`, `deleteMfa`). These endpoints are
//! authenticated by a `TimeLimitedClient.SignedRequest` signed with the account's
//! *identity* key.

use crate::login::LoggedInUser;
use crate::mfa::{BackupCodes, MultiFactorAuthMethod, MultiFactorAuthResponse, TotpKey};
use peergos_cbor::CborObject;
use peergos_core::error::{Error, Result};
use peergos_core::poster::HttpPoster;
use peergos_core::storage::url_encode;
use crate::signed_request::{send, send_with_body, sign_request, to_hex};

const LOGIN_URL: &str = "peergos/v0/login/";

fn signed_auth(user: &LoggedInUser, endpoint: &str, params: &[(&str, &str)]) -> Result<Vec<u8>> {
    sign_request(&user.signer.secret, &format!("{LOGIN_URL}{endpoint}"), params)
}

fn parse_bool(res: &[u8]) -> Result<bool> {
    CborObject::from_bytes(res)?
        .as_bool()
        .ok_or_else(|| Error::Protocol("expected a boolean response".into()))
}

/// `Account.getSecondAuthMethods` (`listMfa`): the registered second factors.
pub async fn list_second_factors(
    user: &LoggedInUser,
    poster: &dyn HttpPoster,
) -> Result<Vec<MultiFactorAuthMethod>> {
    let url = format!("{LOGIN_URL}listMfa?username={}", user.username);
    let res = user
        .authoriser
        .with_signed_request(poster, &format!("{LOGIN_URL}listMfa"), |auth| {
            let url = &url;
            async move { send(poster, url, "auth", &auth).await }
        })
        .await?;
    CborObject::from_bytes(&res)?
        .as_list()
        .ok_or_else(|| Error::Cbor("listMfa did not return a list".into()))?
        .iter()
        .map(MultiFactorAuthMethod::from_cbor)
        .collect()
}

/// `Account.generateBackupCodes` (`genBackupCodes`): a fresh set of single use
/// backup codes, replacing any earlier set. The plaintext codes are only returned
/// here, so show them to the user now.
pub async fn generate_backup_codes(user: &LoggedInUser, poster: &dyn HttpPoster) -> Result<BackupCodes> {
    let auth = signed_auth(user, "genBackupCodes", &[])?;
    let res = send(poster, &format!("{LOGIN_URL}genBackupCodes?username={}", user.username), "auth", &auth).await?;
    BackupCodes::from_cbor(&CborObject::from_bytes(&res)?)
}

/// `Account.addTotpFactor` (`addTotp`): enrol a new (not-yet-enabled) TOTP factor,
/// returning its shared secret. Confirm it with [`enable_totp_factor`] and the
/// current code before it becomes active.
pub async fn add_totp_factor(user: &LoggedInUser, poster: &dyn HttpPoster) -> Result<TotpKey> {
    let auth = signed_auth(user, "addTotp", &[])?;
    let res = send(poster, &format!("{LOGIN_URL}addTotp?username={}", user.username), "auth", &auth).await?;
    let encoded = std::str::from_utf8(&res)
        .map_err(|_| Error::Protocol("addTotp returned non-UTF8".into()))?;
    TotpKey::from_string(encoded)
}

/// `Account.enableTotpFactor` (`enableTotp`): activate a TOTP factor by proving the
/// current `code`. Returns whether the code was accepted.
pub async fn enable_totp_factor(
    user: &LoggedInUser,
    credential_id: &[u8],
    code: &str,
    poster: &dyn HttpPoster,
) -> Result<bool> {
    let credid = to_hex(credential_id);
    let auth = signed_auth(user, "enableTotp", &[("credid", &credid), ("code", code)])?;
    let url = format!("{LOGIN_URL}enableTotp?username={}&credid={credid}&code={code}", user.username);
    parse_bool(&send(poster, &url, "auth", &auth).await?)
}

/// `Account.deleteSecondFactor` (`deleteMfa`): remove a registered second factor.
pub async fn delete_second_factor(
    user: &LoggedInUser,
    credential_id: &[u8],
    poster: &dyn HttpPoster,
) -> Result<bool> {
    let credid = to_hex(credential_id);
    let auth = signed_auth(user, "deleteMfa", &[("credid", &credid)])?;
    let url = format!("{LOGIN_URL}deleteMfa?username={}&credid={credid}", user.username);
    parse_bool(&send(poster, &url, "auth", &auth).await?)
}

/// `Account.registerSecurityKeyStart` (`registerWebauthnStart`): request a
/// WebAuthn registration challenge from the server. Returns the raw 32-byte
/// challenge, which should be passed to `navigator.credentials.create()`.
pub async fn register_security_key_start(
    user: &LoggedInUser,
    poster: &dyn HttpPoster,
) -> Result<Vec<u8>> {
    let auth = signed_auth(user, "registerWebauthnStart", &[])?;
    send(poster, &format!("{LOGIN_URL}registerWebauthnStart?username={}", user.username), "auth", &auth).await
}

/// `Account.registerSecurityKeyComplete` (`registerWebauthnComplete`): submit
/// the WebAuthn credential (wrapped in a [`MultiFactorAuthResponse`]) to
/// complete registration. `key_name` is a human-readable label for the key.
pub async fn register_security_key_complete(
    user: &LoggedInUser,
    key_name: &str,
    response: &MultiFactorAuthResponse,
    poster: &dyn HttpPoster,
) -> Result<bool> {
    let auth = signed_auth(user, "registerWebauthnComplete", &[("keyname", key_name)])?;
    let url = format!("{LOGIN_URL}registerWebauthnComplete?username={}&keyname={}", user.username, url_encode(key_name));
    parse_bool(&send_with_body(poster, &url, "auth", &auth, response.serialize(), true).await?)
}
