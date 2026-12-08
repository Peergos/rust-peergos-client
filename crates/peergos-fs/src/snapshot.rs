//! Reading everything an operation needs from one version, ported from `Snapshot`.

use async_trait::async_trait;
use peergos_core::buffered::PausedCommits;
use peergos_core::error::Result;
use peergos_core::mutable::{MutablePointers, PointerUpdate, SignedPointerUpdate};
use peergos_core::storage::ContentAddressedStorage;
use peergos_core::{PublicKeyHash, SigningPrivateKeyAndPublicHash};
use std::collections::HashMap;
use std::sync::{Arc, Mutex};

/// The pointers as a single operation sees them: each writer stays at the version it was
/// first read at, apart from the operation's own updates. So if another session updates a
/// writer in the meantime, the operation's update conflicts with it, rather than undoing it.
pub(crate) struct Snapshot<'a> {
    target: &'a dyn MutablePointers,
    versions: Mutex<HashMap<PublicKeyHash, PointerUpdate>>,
}

impl<'a> Snapshot<'a> {
    pub(crate) fn new(target: &'a dyn MutablePointers) -> Snapshot<'a> {
        Snapshot { target, versions: Mutex::default() }
    }
}

#[async_trait]
impl MutablePointers for Snapshot<'_> {
    async fn set_pointer(&self, owner: &PublicKeyHash, writer: &PublicKeyHash, signed: Vec<u8>) -> Result<bool> {
        self.target.set_pointer(owner, writer, signed).await
    }

    async fn set_pointers(&self, owner: &PublicKeyHash, updates: Vec<SignedPointerUpdate>) -> Result<bool> {
        self.target.set_pointers(owner, updates).await
    }

    async fn get_pointer(&self, owner: &PublicKeyHash, writer: &PublicKeyHash) -> Result<Option<Vec<u8>>> {
        self.target.get_pointer(owner, writer).await
    }

    fn invalidate(&self, owner: &PublicKeyHash, writer: &PublicKeyHash) {
        self.target.invalidate(owner, writer);
    }

    fn pause_commits(&self) -> Option<PausedCommits> {
        self.target.pause_commits()
    }

    fn unbuffered(&self) -> Option<Arc<dyn MutablePointers>> {
        self.target.unbuffered()
    }

    fn rebase(&self, owner: &PublicKeyHash, writer: &PublicKeyHash, committed: &PointerUpdate) -> bool {
        let has_updates = self.target.rebase(owner, writer, committed);
        let mut versions = self.versions.lock().unwrap();
        if has_updates {
            versions.remove(writer);
        } else if let Some(version) = versions.get_mut(writer).filter(|v| v.updated == committed.original) {
            *version = committed.clone();
        }
        has_updates
    }

    fn rely_on(&self, writer: &PublicKeyHash, map_key: &[u8]) {
        self.target.rely_on(writer, map_key);
    }

    async fn set_pointer_update(
        &self,
        owner: &PublicKeyHash,
        writer: &SigningPrivateKeyAndPublicHash,
        update: &PointerUpdate,
    ) -> Result<bool> {
        let updated = self.target.set_pointer_update(owner, writer, update).await?;
        if updated {
            let mut versions = self.versions.lock().unwrap();
            if self.target.unbuffered().is_some() {
                // the buffer has it
                versions.remove(&writer.public_key_hash);
            } else {
                versions.insert(writer.public_key_hash.clone(), update.clone());
            }
        }
        Ok(updated)
    }

    async fn get_pointer_target(
        &self,
        owner: &PublicKeyHash,
        writer: &PublicKeyHash,
        ipfs: &dyn ContentAddressedStorage,
    ) -> Result<PointerUpdate> {
        let version = self.versions.lock().unwrap().get(writer).cloned();
        if let Some(version) = version {
            return Ok(version);
        }
        let version = self.target.get_pointer_target(owner, writer, ipfs).await?;
        Ok(self.versions.lock().unwrap().entry(writer.clone()).or_insert(version).clone())
    }
}
