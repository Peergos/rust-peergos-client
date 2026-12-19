//! Replacing an Ed25519 identity with an SLH-DSA one (`UserContext.rotateIdentity`).
//! Our entry points hold both until the chain names the new one, which needs both, so
//! each step can be redone by the next login. The chain update is the last write the old
//! identity signs.

use crate::login::{
    generate_user, get_login_data, set_login_data, GeneratedUser, LoggedInUser, MfaResponder, ScryptParams, StoredLogin,
};
use crate::migrate::get_chain;
use crate::signup::{build_claim, claim_expiry, parse_required_difficulty, proof_of_work, serialize_bytes, serialize_string};
use crate::writing_space::{add_owned_writer, owned_key, owned_writers, set_field};
use peergos_cbor::{CborObject, CborString, Cborable};
use peergos_core::error::{Error, Result};
use peergos_core::keys::{OwnerProof, PublicKeyHash, SigningKeyPair, SigningPrivateKeyAndPublicHash};
use peergos_core::mutable::{MutablePointers, PointerUpdate};
use peergos_core::poster::HttpPoster;
use peergos_core::storage::{put_block_signed, ContentAddressedStorage};
use peergos_core::symmetric::SymmetricKey;
use peergos_core::{identity_key_hasher, Champ, ChampWrapper, SigningDomain};
use std::collections::HashSet;
use std::sync::Arc;

/// `LocalDate.MAX`: the old identity's last claim, which never expires.
const NEVER: &str = "+999999999-12-31";

pub(crate) fn needs_rotation(user: &LoggedInUser) -> bool {
    !user.legacy && (user.replacing_identity || (peergos_core::keys::slhdsa_identities() && user.identity.is_ed25519()))
}

/// A writer's pointer and data, if it has any.
pub(crate) async fn writer_data(
    owner: &PublicKeyHash,
    writer: &PublicKeyHash,
    store: &Arc<dyn ContentAddressedStorage>,
    mutable: &dyn MutablePointers,
) -> Result<Option<(PointerUpdate, CborObject)>> {
    let pointer = mutable.get_pointer_target(owner, writer, store.as_ref()).await?;
    let Some(cid) = pointer.updated.clone() else { return Ok(None) };
    let wd = store.get(owner, &cid, None).await?.ok_or_else(|| Error::Protocol("writer data block missing".into()))?;
    Ok(Some((pointer, wd)))
}

/// Give our identity's data the login algorithm `algorithm`.
pub(crate) async fn take_algorithm(
    owner: &PublicKeyHash,
    signer: &SigningPrivateKeyAndPublicHash,
    algorithm: &CborObject,
    store: &Arc<dyn ContentAddressedStorage>,
    mutable: &dyn MutablePointers,
) -> Result<()> {
    let (pointer, wd) = identity_data(owner, store, mutable).await?;
    if wd.get("algorithm") == Some(algorithm) {
        return Ok(());
    }
    let tid = store.start_transaction(owner).await?;
    let updated = set_field(&wd, "algorithm", algorithm.clone())?;
    let cid = put_block_signed(store.as_ref(), owner, signer, updated.to_bytes(), &tid).await?;
    let update = PointerUpdate::new(pointer.updated, Some(cid), PointerUpdate::increment(pointer.sequence));
    if !mutable.set_pointer_update(owner, signer, &update).await? {
        return Err(Error::Protocol("Couldn't store our login algorithm".into()));
    }
    store.close_transaction(owner, &tid).await?;
    Ok(())
}

async fn identity_data(
    identity: &PublicKeyHash,
    store: &Arc<dyn ContentAddressedStorage>,
    mutable: &dyn MutablePointers,
) -> Result<(PointerUpdate, CborObject)> {
    writer_data(identity, identity, store, mutable)
        .await?
        .ok_or_else(|| Error::Protocol(format!("No data for the identity {identity}")))
}

fn link_owner(link: &CborObject) -> Result<PublicKeyHash> {
    PublicKeyHash::from_cbor(link.get("owner").ok_or_else(|| Error::Cbor("chain link missing 'owner'".into()))?)
}

struct Rotation<'a> {
    user: &'a LoggedInUser,
    credentials: GeneratedUser,
    mfa: Option<&'a MfaResponder<'a>>,
    poster: &'a dyn HttpPoster,
    store: &'a Arc<dyn ContentAddressedStorage>,
    mutable: &'a dyn MutablePointers,
}

/// Returns whether the chain now names the new identity, so we need to log in again.
pub(crate) async fn rotate(
    user: &LoggedInUser,
    password: &str,
    mfa: Option<&MfaResponder<'_>>,
    poster: &dyn HttpPoster,
    store: &Arc<dyn ContentAddressedStorage>,
    mutable: &Arc<dyn MutablePointers>,
) -> Result<bool> {
    let mutable = mutable.as_ref();
    // one started is finished, as its home took the first step
    if !user.replacing_identity {
        if !user.authoriser.home_accepts_auth_keys(poster).await {
            log::info!("Not replacing the identity of {}, as our home server can't take an SLH-DSA identity's signatures", user.username);
            return Ok(false);
        }
        if !can_move_owned_keys(user, poster, store, mutable).await? {
            log::info!("Not replacing the identity of {}, which owns keys other than its home's writer", user.username);
            return Ok(false);
        }
    }
    log::info!("{}", crate::context::UPGRADING_MESSAGE);
    let (_, wd) = identity_data(&user.identity, store, mutable).await?;
    let begun = wd.get("algorithm").cloned();
    let credentials = generate_user(&user.username, password, &ScryptParams::from_writer_data(&wd)?)?;
    Rotation { user, credentials, mfa, poster, store, mutable }.run(begun).await
}

/// Whether our identity owns only our home's writer, which is all a rotation can give the
/// new identity. One that owns more, as the peergos user owns the pki key, mustn't start
/// one it can't finish.
async fn can_move_owned_keys(
    user: &LoggedInUser,
    poster: &dyn HttpPoster,
    store: &Arc<dyn ContentAddressedStorage>,
    mutable: &dyn MutablePointers,
) -> Result<bool> {
    let identity = &user.identity;
    let home = user.home().ok_or_else(|| Error::Protocol("no home directory".into()))?;
    let (_, wd) = identity_data(identity, store, mutable).await?;
    if wd.get("named").is_some() {
        return Ok(false);
    }
    let others: Vec<PublicKeyHash> =
        owned_writers(identity, identity, store, mutable).await?.into_iter().filter(|k| *k != home.writer).collect();
    let abandoned = abandoned_identities(user, identity, &others, poster, store, mutable).await?;
    Ok(others.iter().all(|k| abandoned.contains(k)))
}

/// Those of `candidates` that are identities a replacement stored and then dropped, as it
/// found our entry points changed: their secret keys are lost.
async fn abandoned_identities(
    user: &LoggedInUser,
    owner: &PublicKeyHash,
    candidates: &[PublicKeyHash],
    poster: &dyn HttpPoster,
    store: &Arc<dyn ContentAddressedStorage>,
    mutable: &dyn MutablePointers,
) -> Result<HashSet<PublicKeyHash>> {
    let mut res = HashSet::new();
    if candidates.is_empty() {
        return Ok(res);
    }
    let in_chain = get_chain(poster, &user.username).await?.iter().map(link_owner).collect::<Result<HashSet<_>>>()?;
    for k in candidates.iter().filter(|k| !in_chain.contains(k)) {
        if writer_data(owner, k, store, mutable).await?.is_some_and(|(_, wd)| wd.get("algorithm").is_some()) {
            res.insert(k.clone());
        }
    }
    Ok(res)
}

fn entry_key(entries: &CborObject, key: &str) -> Result<Option<SigningKeyPair>> {
    entries.get(key).map(SigningKeyPair::from_cbor).transpose()
}

fn entries_changed() -> Error {
    Error::Protocol("Our entry points changed as we replaced our identity".into())
}

impl Rotation<'_> {
    async fn run(&self, begun: Option<CborObject>) -> Result<bool> {
        let Some(login) = self.start().await? else { return Ok(false) };
        let old = entry_key(&login.entries, "p")?.ok_or_else(entries_changed)?.to_private_and_hash()?;
        let new = entry_key(&login.entries, "i")?.ok_or_else(entries_changed)?.to_private_and_hash()?;
        let chain = get_chain(self.poster, &self.user.username).await?;
        let tail = chain.last().ok_or_else(|| Error::Protocol("empty claim chain".into()))?;
        let tail_owner = link_owner(tail)?;
        if tail_owner != new.public_key_hash {
            if tail_owner != old.public_key_hash {
                return Err(Error::Protocol("Our chain names neither our identity nor the one replacing it".into()));
            }
            self.register_identity(&old, &new).await?;
            self.require_still_rotating_to(&new).await?;
            self.update_chain(&old, &new, tail).await?;
            self.keep_password_change(&old, &new, begun).await?;
        }
        self.finish(&login, &new).await?;
        Ok(true)
    }

    async fn login_data(&self) -> Result<StoredLogin> {
        get_login_data(self.poster, &self.user.username, &self.credentials, self.mfa).await
    }

    async fn set_login(&self, entries: &CborObject, expected: &CborObject, signer: &SigningPrivateKeyAndPublicHash) -> Result<bool> {
        let (username, reader) = (&self.user.username, &self.credentials.login_pub);
        set_login_data(username, entries, reader, Some(expected), &signer.secret, false, self.poster).await
    }

    /// Store a new identity beside ours, or take the one another device stored first. Two
    /// devices starting at once would otherwise each store their own, and one could put a
    /// key in our chain that the other's write erased. `None` if our home server can't make
    /// the write conditional, so we mustn't start.
    async fn start(&self) -> Result<Option<StoredLogin>> {
        let login = self.login_data().await?;
        if login.entries.get("p").is_some() {
            return Ok(Some(login));
        }
        if !self.home_checks_login_writes(&login).await? {
            log::info!("Not replacing the identity of {}, as our home server can't make a login write conditional", self.user.username);
            return Ok(None);
        }
        let current = login.entries.get("i").cloned().ok_or_else(|| Error::Protocol("No identity key in login data".into()))?;
        let entries = set_field(&login.entries, "p", current)?;
        let entries = set_field(&entries, "i", SigningKeyPair::random_slhdsa()?.to_cbor())?;
        let started = StoredLogin::encrypt(entries, &self.credentials.root)?;
        if self.set_login(&started.stored, &login.stored, &self.user.signer).await? {
            return Ok(Some(started));
        }
        let again = self.login_data().await?;
        if again.entries.get("p").is_none() {
            return Err(entries_changed());
        }
        Ok(Some(again))
    }

    /// Whether our home server refuses a login write whose condition doesn't hold. An older
    /// one ignores the condition and rewrites the entry points it holds.
    async fn home_checks_login_writes(&self, login: &StoredLogin) -> Result<bool> {
        let empty = CborObject::map().put("v", CborObject::Long(2)).put("e", CborObject::List(Vec::new())).build();
        let never = StoredLogin::encrypt(empty, &SymmetricKey::new(peergos_crypto::random_bytes(32), false)?)?;
        Ok(!self.set_login(&login.stored, &never.stored, &self.user.signer).await?)
    }

    /// Give the new identity the old one's data, with our home's writer proved again as the
    /// new one's. The new identity is owned by the old until the chain names it, so the
    /// server takes its writes as ours.
    async fn register_identity(&self, old: &SigningPrivateKeyAndPublicHash, new: &SigningPrivateKeyAndPublicHash) -> Result<()> {
        let (owner, new_hash) = (&old.public_key_hash, &new.public_key_hash);
        let home = self.user.home().ok_or_else(|| Error::Protocol("no home directory".into()))?;
        let home_signer = crate::recover_signer(home, self.store.clone(), self.mutable).await?;
        // Another device may finish this rotation while we are part way and go on to use the new
        // identity, whose data is then no longer ours to replace with a copy of the old one's:
        // our write below applies to what we read here.
        let at_start = self.mutable.get_pointer_target(owner, new_hash, self.store.as_ref()).await?;

        let tid = self.store.start_transaction(owner).await?;
        if !owned_writers(owner, owner, self.store, self.mutable).await?.contains(new_hash) {
            add_owned_writer(owner, old, new, self.store, self.mutable, &tid).await?;
        }
        let (_, old_wd) = identity_data(owner, self.store, self.mutable).await?;
        if old_wd.get("named").is_some() {
            return Err(Error::Protocol("Can't give our new identity the named keys of the old one".into()));
        }
        let owned = owned_writers(owner, owner, self.store, self.mutable).await?;
        let others: Vec<PublicKeyHash> =
            owned.iter().filter(|k| *k != new_hash && **k != home_signer.public_key_hash).cloned().collect();
        let abandoned = abandoned_identities(self.user, owner, &others, self.poster, self.store, self.mutable).await?;
        if let Some(k) = others.iter().find(|k| !abandoned.contains(k)) {
            return Err(Error::Protocol(format!("Can't give our new identity the key {k}")));
        }
        if !owned.contains(&home_signer.public_key_hash) {
            return Err(Error::Protocol("Our identity doesn't own our home's writer".into()));
        }

        let empty = put_block_signed(self.store.as_ref(), owner, new, Champ::empty().serialize(), &tid).await?;
        let mut champ = ChampWrapper::create(owner.clone(), empty, None, self.store.clone(), identity_key_hasher()).await?;
        let proof = OwnerProof::build(&home_signer, new_hash)?.to_cbor().to_bytes();
        let proof = put_block_signed(self.store.as_ref(), owner, new, proof, &tid).await?;
        champ
            .put(new, &owned_key(&home_signer.public_key_hash), &None, Some(CborObject::MerkleLink(proof.to_bytes())), &tid)
            .await?;
        let mut wd = CborObject::map()
            .put("controller", new_hash.to_cbor())
            .put("owned", CborObject::MerkleLink(champ.root_hash().to_bytes()));
        for field in ["algorithm", "public", "inbound", "tree", "links"] {
            wd = wd.put_opt(field, old_wd.get(field).cloned());
        }
        let cid = put_block_signed(self.store.as_ref(), owner, new, wd.build().to_bytes(), &tid).await?;
        let update = PointerUpdate::new(at_start.updated.clone(), Some(cid), PointerUpdate::increment(at_start.sequence));
        if !self.mutable.set_pointer_update(owner, new, &update).await? {
            // taken, if another device wrote an identity's data there
            let current = writer_data(owner, new_hash, self.store, self.mutable).await?;
            if !current.is_some_and(|(p, wd)| p.updated != at_start.updated && wd.get("algorithm").is_some()) {
                return Err(Error::Protocol("Couldn't store our new identity's data".into()));
            }
        }
        self.store.close_transaction(owner, &tid).await?;
        Ok(())
    }

    /// Our entry points must still hold the identity we are about to put in our chain.
    /// Another device's login write that wasn't conditional, as an older client's isn't, may
    /// have replaced them since, and a chain naming a key that only our memory holds would
    /// lock us out.
    async fn require_still_rotating_to(&self, new: &SigningPrivateKeyAndPublicHash) -> Result<()> {
        let entries = self.login_data().await?.entries;
        let holds_new = match entry_key(&entries, "i")? {
            Some(i) => i.public.hash()? == new.public_key_hash,
            None => false,
        };
        if entries.get("p").is_none() || !holds_new {
            return Err(entries_changed());
        }
        Ok(())
    }

    async fn update_chain(
        &self,
        old: &SigningPrivateKeyAndPublicHash,
        new: &SigningPrivateKeyAndPublicHash,
        tail: &CborObject,
    ) -> Result<()> {
        let username = &self.user.username;
        let chain = CborObject::List(build_key_change(old, new, username, &storage_providers(tail)?)?).to_bytes();
        let mut difficulty = 0;
        for _ in 0..3 {
            let mut body = Vec::new();
            serialize_string(&mut body, username);
            serialize_bytes(&mut body, &chain);
            serialize_bytes(&mut body, &proof_of_work(difficulty, &chain).to_bytes());
            serialize_string(&mut body, "");
            let res = self.poster.post_unzip("peergos/v0/core/updateChain", body, 60_000).await?;
            match parse_required_difficulty(&res)? {
                None => return Ok(()),
                Some(required) => difficulty = required,
            }
        }
        Err(Error::Protocol("Couldn't register our new identity".into()))
    }

    /// A session signing as our old identity can change our password until our chain names
    /// the new one. That puts the new login algorithm in the old identity's data, after we
    /// copied it to the new one's: copy it again, or a login would derive its key with the
    /// algorithm we began with, which matches neither password.
    async fn keep_password_change(
        &self,
        old: &SigningPrivateKeyAndPublicHash,
        new: &SigningPrivateKeyAndPublicHash,
        begun: Option<CborObject>,
    ) -> Result<()> {
        let (_, wd) = identity_data(&old.public_key_hash, self.store, self.mutable).await?;
        match wd.get("algorithm") {
            Some(now) if begun.as_ref() != Some(now) => {
                log::info!("Our password changed as we replaced our identity, so our new identity takes its login algorithm");
                take_algorithm(&new.public_key_hash, new, now, self.store, self.mutable).await
            }
            _ => Ok(()),
        }
    }

    /// Drop the previous identity from our entry points, if they are still the ones we began
    /// from. A device that stalled here would otherwise put them back over a password change
    /// made since on another, with the old password's login key, and neither password would
    /// log in.
    async fn finish(&self, login: &StoredLogin, new: &SigningPrivateKeyAndPublicHash) -> Result<()> {
        let CborObject::Map(mut m) = login.entries.clone() else {
            return Err(Error::Cbor("EntryPoints is not a map".into()));
        };
        m.remove(&CborString::new("p"));
        let rotated = StoredLogin::encrypt(CborObject::Map(m), &self.credentials.root)?;
        if self.set_login(&rotated.stored, &login.stored, new).await? {
            return Ok(());
        }
        // another device finished it, or the password changed and our login key is no longer the reader
        let again = self.login_data().await?.entries;
        if again.get("p").is_some() || again.get("i") != login.entries.get("i") {
            return Err(entries_changed());
        }
        Ok(())
    }
}

/// A claim's storage providers.
fn storage_providers(link: &CborObject) -> Result<Vec<Vec<u8>>> {
    link.get("claim")
        .and_then(|c| c.as_list())
        .and_then(|c| c.get(2))
        .and_then(|c| c.as_list())
        .ok_or_else(|| Error::Cbor("claim missing storage providers".into()))?
        .iter()
        .map(|p| p.as_bytes().map(|b| b.to_vec()).ok_or_else(|| Error::Cbor("invalid storage provider".into())))
        .collect()
}

/// `UserPublicKeyLink.createChain`: the old identity's link, signing over to the new one,
/// and the new one's claim to the username.
fn build_key_change(
    old: &SigningPrivateKeyAndPublicHash,
    new: &SigningPrivateKeyAndPublicHash,
    username: &str,
    storage_providers: &[Vec<u8>],
) -> Result<Vec<CborObject>> {
    let change = old.secret.sign_message(&new.public_key_hash.to_cbor().to_bytes(), SigningDomain::KeyChange)?;
    Ok(vec![
        CborObject::map()
            .put("owner", old.public_key_hash.to_cbor())
            .put("claim", build_claim(&old.secret, username, NEVER, &[])?)
            .put("keychange", CborObject::ByteString(change))
            .build(),
        CborObject::map()
            .put("owner", new.public_key_hash.to_cbor())
            .put("claim", build_claim(&new.secret, username, &claim_expiry(), storage_providers)?)
            .build(),
    ])
}

#[cfg(test)]
mod tests;
