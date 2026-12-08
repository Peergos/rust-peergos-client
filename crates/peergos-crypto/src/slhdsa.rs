//! SLH-DSA-SHA2-128f (FIPS 205), pure mode, matching the Java `Slhdsa` providers.
//! The signing domain is the FIPS 205 context. Secret keys are the 48 byte seed
//! SK.seed || SK.prf || PK.seed; PK.root is recomputed from it.

use crate::CryptoError;
use slh_dsa::{Sha2_128f, Signature, SigningKey, VerifyingKey};

pub const N: usize = 16;
pub const SEED_BYTES: usize = 3 * N;
pub const PUBLIC_KEY_BYTES: usize = 2 * N;
pub const SIGNATURE_BYTES: usize = 17088;

fn signing_key(seed: &[u8]) -> Result<SigningKey<Sha2_128f>, CryptoError> {
    if seed.len() != SEED_BYTES {
        return Err(CryptoError(format!("Invalid SLH-DSA seed size: {}", seed.len())));
    }
    Ok(SigningKey::slh_keygen_internal(&seed[..N], &seed[N..2 * N], &seed[2 * N..]))
}

pub fn public_key(seed: &[u8]) -> Result<Vec<u8>, CryptoError> {
    Ok(signing_key(seed)?.as_ref().to_vec())
}

/// A hedged signature, with fresh randomness, as FIPS 205 defaults to.
pub fn sign(message: &[u8], context: &[u8], seed: &[u8]) -> Result<Vec<u8>, CryptoError> {
    let key = signing_key(seed)?;
    let rnd = crate::random_bytes(N);
    let sig = key
        .try_sign_with_context(message, context, Some(&rnd))
        .map_err(|_| CryptoError("SLH-DSA context too long".into()))?;
    Ok(sig.to_vec())
}

pub fn verify(signature: &[u8], message: &[u8], context: &[u8], public_key: &[u8]) -> bool {
    if signature.len() != SIGNATURE_BYTES || public_key.len() != PUBLIC_KEY_BYTES {
        return false;
    }
    let Ok(key) = VerifyingKey::<Sha2_128f>::try_from(public_key) else {
        return false;
    };
    let Ok(sig) = Signature::<Sha2_128f>::try_from(signature) else {
        return false;
    };
    key.try_verify_with_context(message, context, &sig).is_ok()
}
