//! `AuthKey`: a symmetric key that authorises an owner's time-limited reads on
//! their home server, registered there with a signature from their identity.
//! Requests carry an S3 v4 signature keyed by it.

use crate::error::{Error, Result};
use crate::keys::PublicKeyHash;
use peergos_cbor::{CborObject, Cborable};
use peergos_crypto::hash::{hmac_sha256, sha256};

pub const ID_BYTES: usize = 16;
pub const SECRET_BYTES: usize = 32;
/// The error for a key the server doesn't hold, or no longer accepts.
pub const UNKNOWN: &str = "Unknown auth key";
const REGION: &str = "peergos";

fn now_millis() -> i64 {
    std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map(|d| d.as_millis() as i64)
        .unwrap_or(0)
}

fn hex(bytes: &[u8]) -> String {
    bytes.iter().map(|b| format!("{b:02x}")).collect()
}

/// `URLEncoder.encode(s, "UTF-8")`, as the server canonicalises with it.
fn java_url_encode(s: &str) -> String {
    let mut out = String::new();
    for b in s.bytes() {
        match b {
            b'a'..=b'z' | b'A'..=b'Z' | b'0'..=b'9' | b'.' | b'-' | b'*' | b'_' => out.push(b as char),
            b' ' => out.push('+'),
            _ => out.push_str(&format!("%{b:02X}")),
        }
    }
    out
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct AuthKey {
    pub id: Vec<u8>,
    secret: Vec<u8>,
    pub expiry_millis: i64,
}

impl AuthKey {
    pub fn new(id: Vec<u8>, secret: Vec<u8>, expiry_millis: i64) -> Result<AuthKey> {
        if id.len() != ID_BYTES || secret.len() != SECRET_BYTES {
            return Err(Error::Protocol("Invalid auth key!".into()));
        }
        Ok(AuthKey { id, secret, expiry_millis })
    }

    pub fn random(expiry_millis: i64) -> AuthKey {
        AuthKey {
            id: peergos_crypto::random_bytes(ID_BYTES),
            secret: peergos_crypto::random_bytes(SECRET_BYTES),
            expiry_millis,
        }
    }

    pub fn expires_within(&self, millis: i64) -> bool {
        now_millis() + millis >= self.expiry_millis
    }

    /// `AuthKey.Registration`, as the identity signs it, bound to one server.
    pub fn registration(&self, owner: &PublicKeyHash, server: &[u8], created_millis: i64) -> CborObject {
        CborObject::map()
            .put("o", owner.to_cbor())
            .put("i", CborObject::ByteString(self.id.clone()))
            .put("k", CborObject::ByteString(self.secret.clone()))
            .put("s", CborObject::ByteString(server.to_vec()))
            .put("c", CborObject::Long(created_millis))
            .put("e", CborObject::Long(self.expiry_millis))
            .build()
    }

    /// Auth for a request to `path`, as a time-limited verifier accepts in place of
    /// an identity signature: `RequestAuth` cbor `{a: key id, t: millis, s: signature}`.
    pub fn sign(&self, owner: &PublicKeyHash, path: &str, params: &[(&str, &str)]) -> Result<Vec<u8>> {
        let now = now_millis();
        let sig = compute_signature(&self.id, &self.secret, owner, path, params, now)?;
        Ok(CborObject::map()
            .put("a", CborObject::ByteString(self.id.clone()))
            .put("t", CborObject::Long(now))
            .put("s", CborObject::ByteString(sig))
            .build()
            .to_bytes())
    }
}

/// `AuthKey.computeSignature`: an S3 v4 query signature of `GET /path?params&t=millis`
/// on host `owner`, with the key id as access key id.
pub fn compute_signature(
    id: &[u8],
    secret: &[u8],
    owner: &PublicKeyHash,
    path: &str,
    params: &[(&str, &str)],
    millis: i64,
) -> Result<Vec<u8>> {
    if params.iter().any(|(k, _)| *k == "t") {
        return Err(Error::Protocol("Reserved param name".into()));
    }
    let datetime = crate::auth::datetime_from_epoch_secs(millis.div_euclid(1000));
    let short_date = &datetime[..8];
    let access_key = hex(id);
    let scope = format!("{short_date}/{REGION}/s3/aws4_request");
    let millis_str = millis.to_string();
    let credential = format!("{access_key}/{scope}");
    let mut query: Vec<(&str, &str)> = params.to_vec();
    query.push(("t", &millis_str));
    query.push(("X-Amz-Algorithm", "AWS4-HMAC-SHA256"));
    query.push(("X-Amz-Credential", &credential));
    query.push(("X-Amz-Date", &datetime));
    query.push(("X-Amz-SignedHeaders", "host"));
    query.sort_by(|a, b| a.0.cmp(b.0));
    let query = query
        .iter()
        .map(|(k, v)| format!("{}={}", java_url_encode(k), java_url_encode(v)))
        .collect::<Vec<_>>()
        .join("&");
    let canonical = format!("GET\n/{path}\n{query}\nhost:{owner}\n\nhost\nUNSIGNED-PAYLOAD");
    let to_sign = format!("AWS4-HMAC-SHA256\n{datetime}\n{scope}\n{}", hex(&sha256(canonical.as_bytes())));
    let date_key = hmac_sha256(format!("AWS4{}", hex(secret)).as_bytes(), short_date.as_bytes());
    let region_key = hmac_sha256(&date_key, REGION.as_bytes());
    let service_key = hmac_sha256(&region_key, b"s3");
    let signing_key = hmac_sha256(&service_key, b"aws4_request");
    Ok(hmac_sha256(&signing_key, to_sign.as_bytes()))
}


/// `AuthKey.RequestAuth`: the auth a request carries in place of an identity signature.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct RequestAuth {
    pub key_id: Vec<u8>,
    pub millis: i64,
    pub signature: Vec<u8>,
}

impl RequestAuth {
    /// None unless `auth` is one of these, rather than an identity signature.
    pub fn parse(auth: &[u8]) -> Option<RequestAuth> {
        let cbor = CborObject::from_bytes(auth).ok()?;
        let CborObject::Map(m) = &cbor else { return None };
        if m.len() != 3 {
            return None;
        }
        let key_id = cbor.get("a")?.as_bytes()?.to_vec();
        if key_id.len() != ID_BYTES {
            return None;
        }
        Some(RequestAuth { key_id, millis: cbor.get("t")?.as_long()?, signature: cbor.get("s")?.as_bytes()?.to_vec() })
    }
}

/// `AuthKey.Registration`, as the identity signs it.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Registration {
    pub owner: PublicKeyHash,
    pub id: Vec<u8>,
    pub secret: Vec<u8>,
    pub server: Vec<u8>,
    pub created_millis: i64,
    pub expiry_millis: i64,
}

impl Registration {
    pub fn from_cbor(cbor: &CborObject) -> Result<Registration> {
        let bytes = |k: &str| {
            cbor.get(k).and_then(|c| c.as_bytes()).map(|b| b.to_vec()).ok_or_else(|| Error::Cbor(format!("registration missing '{k}'")))
        };
        let long = |k: &str| cbor.get(k).and_then(|c| c.as_long()).ok_or_else(|| Error::Cbor(format!("registration missing '{k}'")));
        Ok(Registration {
            owner: PublicKeyHash::from_cbor(cbor.get("o").ok_or_else(|| Error::Cbor("registration missing 'o'".into()))?)?,
            id: bytes("i")?,
            secret: bytes("k")?,
            server: bytes("s")?,
            created_millis: long("c")?,
            expiry_millis: long("e")?,
        })
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn signature_matches_java() {
        // AuthKey.computeSignature with id 0..16, secret 100..132, at 1765200000123
        let id: Vec<u8> = (0..16).collect();
        let secret: Vec<u8> = (100..132).collect();
        let owner = PublicKeyHash::new(
            peergos_multiformats::Cid::decode("z59vuwzfFDp3ZA8ZpnnmHEgPkyApYpbBnT8hW4xLejKbRxspD8iSu2w").unwrap(),
        )
        .unwrap();
        let s1 = compute_signature(&id, &secret, &owner, "peergos/v0/storage/quota", &[], 1765200000123).unwrap();
        assert_eq!(hex(&s1), "2e7c436007323d3a6c8ca999187233c7ac112f60f1b3474505aa697607dbe268");
        let params = [("credid", "ab01"), ("name", "my key+x/y")];
        let s2 = compute_signature(&id, &secret, &owner, "peergos/v0/login/deleteMfa", &params, 1765200000123).unwrap();
        assert_eq!(hex(&s2), "cd3557d296e9ca3dd3ad1fdb1c97a26f109eb2f66c2a48d08742b8bfae6a3344");
    }
}
