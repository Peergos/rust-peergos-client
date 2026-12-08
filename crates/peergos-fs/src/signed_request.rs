//! `TimeLimitedClient.SignedRequest` and `AuthTransport`: identity signed auth for
//! account, admin, space and bat requests.

use peergos_cbor::CborObject;
use peergos_core::error::Result;
use peergos_core::keys::{SecretSigningKey, SigningDomain};
use peergos_core::poster::HttpPoster;

/// Auth bigger than this, e.g. an SLH-DSA signature, goes in the body: as hex it
/// would be over the usual 8 KB request header limit.
pub const MAX_URL_AUTH_BYTES: usize = 2048;

pub(crate) fn to_hex(bytes: &[u8]) -> String {
    bytes.iter().map(|b| format!("{b:02x}")).collect()
}

fn now_millis() -> i64 {
    std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map(|d| d.as_millis() as i64)
        .unwrap_or(0)
}

/// `{p: path, t: now, q: params}`, with `q` only when there are params, which bind
/// the signature to what the request does. Servers only accept a request without
/// them from an Ed25519 identity.
pub fn signed_request_cbor(path: &str, params: &[(&str, &str)], millis: i64) -> CborObject {
    let mut b = CborObject::map().put("p", CborObject::Str(path.to_string())).put("t", CborObject::Long(millis));
    if !params.is_empty() {
        let mut q = CborObject::map();
        for (k, v) in params {
            q = q.put(k, CborObject::Str(v.to_string()));
        }
        b = b.put("q", q.build());
    }
    b.build()
}

pub fn sign_request(signer: &SecretSigningKey, path: &str, params: &[(&str, &str)]) -> Result<Vec<u8>> {
    signer.sign_message(&signed_request_cbor(path, params, now_millis()).to_bytes(), SigningDomain::TimeLimited)
}

/// `AuthTransport.send`: `url` must already have a query parameter.
pub async fn send(poster: &dyn HttpPoster, url: &str, param: &str, auth: &[u8]) -> Result<Vec<u8>> {
    if auth.len() <= MAX_URL_AUTH_BYTES {
        poster.get(&format!("{url}&{param}={}", to_hex(auth))).await
    } else {
        poster.post_unzip(url, auth.to_vec(), 0).await
    }
}

/// `AuthTransport.sendWithBody`: a big auth goes with the body as cbor `{a: auth, b: body}`.
pub async fn send_with_body(
    poster: &dyn HttpPoster,
    url: &str,
    param: &str,
    auth: &[u8],
    body: Vec<u8>,
    unzip: bool,
) -> Result<Vec<u8>> {
    if auth.len() <= MAX_URL_AUTH_BYTES {
        poster.post(&format!("{url}&{param}={}", to_hex(auth)), body, unzip, 0).await
    } else {
        let wrapped = CborObject::map()
            .put("a", CborObject::ByteString(auth.to_vec()))
            .put("b", CborObject::ByteString(body))
            .build();
        poster.post(url, wrapped.to_bytes(), unzip, 0).await
    }
}
