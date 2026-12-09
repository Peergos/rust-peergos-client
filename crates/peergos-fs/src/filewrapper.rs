//! `FileWrapper`: an ergonomic handle to a file or directory, in the spirit of
//! Java's `FileWrapper`. It bundles the item's capability, its cached properties
//! and the writer signer, plus handles to the block store and mutable pointers,
//! so callers navigate and mutate the filesystem with methods instead of
//! threading `(cap, store, mutable, entry_signer)` through free functions.
//!
//! Link nodes (from write-sharing) are followed transparently, so `children()` /
//! `child()` return the real targets. Mutations delegate to the crate's free
//! functions, which recover a descendant's own writer where present and otherwise
//! use the carried signer.

use crate::cache::CryptreeCache;
use crate::capability::AbsoluteCapability;
use crate::cryptree::FileProperties;
use crate::login::LoggedInUser;
use crate::DirEntry;
use peergos_core::error::{Error, Result};
use peergos_core::auth::BatId;
use peergos_core::keys::SigningPrivateKeyAndPublicHash;
use peergos_core::mutable::MutablePointers;
use peergos_core::storage::ContentAddressedStorage;
use std::sync::Arc;

/// Join a home-relative directory path and a child name.
fn join(dir: &str, name: &str) -> String {
    let dir = dir.trim_matches('/');
    if dir.is_empty() {
        name.to_string()
    } else {
        format!("{dir}/{name}")
    }
}

/// A handle to a file or directory.
#[derive(Clone)]
pub struct FileWrapper {
    name: String,
    cap: AbsoluteCapability,
    props: FileProperties,
    /// The writer signer for writes into this subtree (own writers are recovered
    /// automatically by the underlying functions; this is the inherited fallback).
    signer: Option<SigningPrivateKeyAndPublicHash>,
    /// Home-relative path (used for display, `get_by_path` and transaction names).
    path: String,
    /// The user's home directory, where `.transactions` lives — the anchor for
    /// routing a multi-chunk upload through a crash-safe transaction. `None` for a
    /// secret-link / public-link context (Java's `transactions == null`), where
    /// uploads are always atomic.
    home_cap: Option<AbsoluteCapability>,
    /// The logged-in user's mirror BAT id (hash form), threaded into every block
    /// write so raw fragments and cryptree nodes are gated for the storage mirror.
    /// `None` in a secret-link context. Inherited by navigation.
    mirror_bat: Option<BatId>,
    store: Arc<dyn ContentAddressedStorage>,
    mutable: Arc<dyn MutablePointers>,
    /// Session-shared decrypted-cryptree-node cache; inherited by navigation so a
    /// path walk / list / read reuses already-decrypted nodes.
    cache: CryptreeCache,
    /// Our login, below our own home, so renames and moves keep who things are
    /// shared with. Inherited by navigation.
    sharing: Option<Arc<Sharing>>,
}

/// What keeping our shared-with records up to date needs.
pub(crate) struct Sharing {
    pub user: LoggedInUser,
    pub poster: Arc<dyn peergos_core::HttpPoster>,
    /// What our home's own path starts with.
    pub prefix: String,
}

impl Sharing {
    fn home_relative(&self, path: &str) -> String {
        match path.strip_prefix(&self.prefix) {
            Some(rest) if self.prefix.is_empty() || rest.is_empty() || rest.starts_with('/') => rest.trim_matches('/').to_string(),
            _ => path.trim_matches('/').to_string(),
        }
    }
}

impl FileWrapper {
    /// The user's home directory as a `FileWrapper`.
    pub async fn home(
        user: &LoggedInUser,
        store: Arc<dyn ContentAddressedStorage>,
        mutable: Arc<dyn MutablePointers>,
    ) -> Result<FileWrapper> {
        let cap = user.home().ok_or_else(|| Error::Protocol("no home directory".into()))?.clone();
        let cache = CryptreeCache::new();
        let props = crate::retrieve_file_metadata_cached(&cap, store.clone(), mutable.as_ref(), &cache).await?.1;
        let signer = crate::recover_signer(&cap, store.clone(), mutable.as_ref()).await.ok();
        let mirror_bat = user.mirror_bat_id();
        Ok(FileWrapper {
            name: user.username.clone(),
            home_cap: Some(cap.clone()),
            cap,
            props,
            signer,
            path: String::new(),
            mirror_bat,
            store,
            mutable,
            cache,
            sharing: None,
        })
    }

    /// Replace this wrapper's cryptree-node cache (used by [`crate::UserContext`] to
    /// share one cache across every wrapper it hands out).
    pub fn with_cache(mut self, cache: CryptreeCache) -> FileWrapper {
        self.cache = cache;
        self
    }

    /// Set the user's mirror BAT (used by [`crate::UserContext`] to thread the
    /// logged-in user's mirror bat into every wrapper it hands out).
    pub fn with_mirror_bat(mut self, mirror_bat: Option<BatId>) -> FileWrapper {
        self.mirror_bat = mirror_bat;
        self
    }

    pub(crate) fn with_sharing(mut self, sharing: Option<Arc<Sharing>>) -> FileWrapper {
        self.sharing = sharing;
        self
    }

    /// Wrap a capability directly (fetching its properties). `signer` is the writer
    /// signer to use for writes into this subtree (e.g. from `recover_signer`);
    /// `home_cap` is the user's home directory (where `.transactions` lives), or
    /// `None` for a secret-link context (uploads then stay atomic).
    #[allow(clippy::too_many_arguments)]
    pub async fn from_cap(
        cap: AbsoluteCapability,
        name: impl Into<String>,
        path: impl Into<String>,
        signer: Option<SigningPrivateKeyAndPublicHash>,
        home_cap: Option<AbsoluteCapability>,
        store: Arc<dyn ContentAddressedStorage>,
        mutable: Arc<dyn MutablePointers>,
    ) -> Result<FileWrapper> {
        let cache = CryptreeCache::new();
        let props = crate::retrieve_file_metadata_cached(&cap, store.clone(), mutable.as_ref(), &cache).await?.1;
        Ok(FileWrapper { name: name.into(), cap, props, signer, path: path.into(), home_cap, mirror_bat: None, store, mutable, cache, sharing: None })
    }

    // ---- accessors ---------------------------------------------------------
    pub fn name(&self) -> &str {
        &self.name
    }
    pub fn path(&self) -> &str {
        &self.path
    }
    pub fn capability(&self) -> &AbsoluteCapability {
        &self.cap
    }
    /// This, as a folder to write to.
    pub fn as_folder(&self) -> crate::Folder<'_> {
        crate::Folder { cap: &self.cap, signer: self.signer.as_ref() }
    }
    pub fn properties(&self) -> &FileProperties {
        &self.props
    }
    pub fn is_directory(&self) -> bool {
        self.props.is_directory
    }
    pub fn size(&self) -> u64 {
        self.props.size
    }
    pub fn is_writable(&self) -> bool {
        self.cap.is_writable()
    }
    /// The writer signer carried for writes into this subtree.
    pub fn signer(&self) -> Option<&SigningPrivateKeyAndPublicHash> {
        self.signer.as_ref()
    }

    // ---- navigation --------------------------------------------------------

    /// Wrap a directory entry, transparently following a link node to its target.
    /// The signer for writes into `child`: ours, unless it is in another writing
    /// space, whose root carries its own.
    async fn signer_for(&self, child: &AbsoluteCapability) -> Option<SigningPrivateKeyAndPublicHash> {
        if child.writer == self.cap.writer {
            return self.signer.clone();
        }
        crate::recover_signer(child, self.store.clone(), self.mutable.as_ref()).await.ok().or_else(|| self.signer.clone())
    }

    async fn wrap_child(&self, e: DirEntry) -> Result<FileWrapper> {
        let props = crate::retrieve_file_metadata_cached(&e.cap, self.store.clone(), self.mutable.as_ref(), &self.cache).await?.1;
        let (cap, props) = if props.is_link {
            let target = crate::list_directory_cached(&e.cap, self.store.clone(), self.mutable.as_ref(), &self.cache)
                .await?
                .into_iter()
                .next()
                .ok_or_else(|| Error::Protocol("link node has no target".into()))?
                .cap;
            let tprops = crate::retrieve_file_metadata_cached(&target, self.store.clone(), self.mutable.as_ref(), &self.cache).await?.1;
            (target, tprops)
        } else {
            (e.cap, props)
        };
        let signer = self.signer_for(&cap).await;
        Ok(FileWrapper {
            path: join(&self.path, &e.name),
            name: e.name,
            cap,
            props,
            signer,
            home_cap: self.home_cap.clone(),
            mirror_bat: self.mirror_bat.clone(),
            store: self.store.clone(),
            mutable: self.mutable.clone(),
            cache: self.cache.clone(),
            sharing: self.sharing.clone(),
        })
    }

    /// Build a root `FileWrapper` for a secret-link capability (no transaction
    /// anchor, so uploads stay atomic — Java's `fromSecretLink` context).
    pub(crate) async fn from_link_cap(
        cap: AbsoluteCapability,
        store: Arc<dyn ContentAddressedStorage>,
        mutable: Arc<dyn MutablePointers>,
    ) -> Result<FileWrapper> {
        let cache = CryptreeCache::new();
        let mut props = crate::retrieve_file_metadata_cached(&cap, store.clone(), mutable.as_ref(), &cache).await?.1;
        let mut cap = cap;
        // A writable link member is the link node (Java `getLinkPointer`); the signer is on its target.
        if props.is_link {
            cap = crate::list_directory_cached(&cap, store.clone(), mutable.as_ref(), &cache)
                .await?
                .into_iter()
                .next()
                .ok_or_else(|| Error::Protocol("link node has no target".into()))?
                .cap;
            props = crate::retrieve_file_metadata_cached(&cap, store.clone(), mutable.as_ref(), &cache).await?.1;
        }
        let signer = crate::recover_signer(&cap, store.clone(), mutable.as_ref()).await.ok();
        let name = props.name.clone();
        Ok(FileWrapper { name, cap, props, signer, path: String::new(), home_cap: None, mirror_bat: None, store, mutable, cache, sharing: None })
    }

    /// The children of this directory (`getChildren`), link nodes followed, with
    /// hidden entries (system folders / files — [`FileProperties::is_hidden`])
    /// filtered out. Use [`FileWrapper::all_children`] to include them.
    pub async fn children(&self) -> Result<Vec<FileWrapper>> {
        let mut children = self.all_children().await?;
        children.retain(|c| !c.props.is_hidden);
        Ok(children)
    }

    /// Every child of this directory, including hidden ones. See
    /// [`FileWrapper::children`] for the filtered listing used by the external API.
    pub async fn all_children(&self) -> Result<Vec<FileWrapper>> {
        if !self.is_directory() {
            return Err(Error::Protocol("not a directory".into()));
        }
        let entries = crate::list_directory_cached(&self.cap, self.store.clone(), self.mutable.as_ref(), &self.cache).await?;
        let caps: Vec<_> = entries.iter().map(|e| e.cap.clone()).collect();
        let (retrieved, _absent) =
            crate::retrieve_all_metadata_cached(&caps, self.store.clone(), self.mutable.as_ref(), &self.cache).await?;
        let mut by_key: std::collections::HashMap<Vec<u8>, crate::RetrievedCapability> =
            retrieved.into_iter().map(|rc| (rc.cap.map_key.clone(), rc)).collect();

        let mut out = Vec::with_capacity(entries.len());
        for e in entries {
            match by_key.remove(&e.cap.map_key) {
                // Plain child: build directly from the batch-retrieved metadata.
                Some(rc) if !rc.properties.is_link => out.push(FileWrapper {
                    path: join(&self.path, &e.name),
                    name: e.name,
                    signer: self.signer_for(&rc.cap).await,
                    cap: rc.cap,
                    props: rc.properties,
                    home_cap: self.home_cap.clone(),
                    mirror_bat: self.mirror_bat.clone(),
                    store: self.store.clone(),
                    mutable: self.mutable.clone(),
                    cache: self.cache.clone(),
                    sharing: self.sharing.clone(),
                }),
                // Link node (or unexpectedly absent): follow it via the per-child path.
                _ => out.push(self.wrap_child(e).await?),
            }
        }
        Ok(out)
    }

    /// The child with the given name, if present (`getChild`).
    pub async fn child(&self, name: &str) -> Result<Option<FileWrapper>> {
        let entry = crate::list_directory_cached(&self.cap, self.store.clone(), self.mutable.as_ref(), &self.cache)
            .await?
            .into_iter()
            .find(|e| e.name == name);
        match entry {
            Some(e) => Ok(Some(self.wrap_child(e).await?)),
            None => Ok(None),
        }
    }

    /// Resolve a `/`-separated path relative to this directory (`getByPath`).
    pub async fn get_by_path(&self, path: &str) -> Result<Option<FileWrapper>> {
        let mut cur = self.clone();
        for comp in path.trim_matches('/').split('/').filter(|s| !s.is_empty()) {
            match cur.child(comp).await? {
                Some(next) => cur = next,
                None => return Ok(None),
            }
        }
        Ok(Some(cur))
    }

    // ---- reading -----------------------------------------------------------

    /// Read the whole file (`getInputStream` + read to end).
    pub async fn read(&self) -> Result<Vec<u8>> {
        if self.is_directory() {
            return Err(Error::Protocol("cannot read a directory".into()));
        }
        let mut data = Vec::new();
        crate::read_file_to_cached(&self.cap, self.store.clone(), self.mutable.as_ref(), &self.cache, |chunk| {
            data.extend_from_slice(chunk);
            Ok(())
        })
        .await?;
        Ok(data)
    }

    /// Read only `[offset, offset+length)` of this file, fetching just the chunk(s)
    /// that overlap the range (`getInputStream(...).seek(offset)`).
    pub async fn read_section(&self, offset: u64, length: u64) -> Result<Vec<u8>> {
        if self.is_directory() {
            return Err(Error::Protocol("cannot read a directory".into()));
        }
        crate::read_file_section_cached(&self.cap, offset, length, self.store.clone(), self.mutable.as_ref(), &self.cache).await
    }

    /// Overwrite `[offset, offset+data.len())` of this file in place, touching only
    /// the overlapping chunk(s) (`overwriteSection`). The range must stay within the
    /// current file size. Requires write access.
    pub async fn overwrite_section(&self, offset: u64, data: &[u8]) -> Result<()> {
        if self.is_directory() {
            return Err(Error::Protocol("cannot overwrite a directory".into()));
        }
        let signer = crate::recover_signer(&self.cap, self.store.clone(), self.mutable.as_ref())
            .await
            .ok()
            .or_else(|| self.signer.clone())
            .ok_or_else(|| Error::Protocol("no writer available to overwrite this file".into()))?;
        let prior = self.writer_root().await;
        let changed = crate::overwrite_file_section(&self.cap, offset, data, &signer, self.mirror_bat.as_ref(), self.store.clone(), self.mutable.as_ref()).await?;
        let changed_refs: Vec<&[u8]> = changed.iter().map(|k| k.as_slice()).collect();
        self.migrate_cache(prior, &changed_refs).await;
        Ok(())
    }

    /// The sha256 of this file's current contents (`getContentHash`). Reads the whole
    /// file, so prefer for modestly-sized files.
    pub async fn content_hash(&self) -> Result<Vec<u8>> {
        if self.is_directory() {
            return Err(Error::Protocol("cannot hash a directory".into()));
        }
        Ok(peergos_crypto::hash::sha256(&self.read().await?))
    }

    /// The number of direct children of this directory (`getDirectChildrenCount`),
    /// counting the child links without fetching the children themselves.
    pub async fn direct_children_count(&self) -> Result<usize> {
        if !self.is_directory() {
            return Ok(0);
        }
        Ok(crate::list_directory(&self.cap, self.store.clone(), self.mutable.as_ref()).await?.len())
    }

    /// Re-read this handle from its capability to pick up the latest committed
    /// version (`getLatest`).
    pub async fn get_latest(&self) -> Result<FileWrapper> {
        Ok(FileWrapper::from_cap(
            self.cap.clone(),
            self.name.clone(),
            self.path.clone(),
            self.signer.clone(),
            self.home_cap.clone(),
            self.store.clone(),
            self.mutable.clone(),
        )
        .await?
        .with_cache(self.cache.clone())
        .with_mirror_bat(self.mirror_bat.clone())
        .with_sharing(self.sharing.clone()))
    }

    // ---- mutation ----------------------------------------------------------

    /// This directory's writer's current champ tree root (for cache migration).
    async fn writer_root(&self) -> Option<peergos_multiformats::Cid> {
        crate::open_writer_root(&self.cap, &self.store, self.mutable.as_ref()).await.ok()
    }

    /// After a mutation of this directory changed its writer's tree root, migrate
    /// the shared cryptree cache forward (Java's `cache.update` at commit): unchanged
    /// siblings stay warm, the touched `changed_keys` are dropped so they refetch.
    async fn migrate_cache(&self, prior_root: Option<peergos_multiformats::Cid>, changed_keys: &[&[u8]]) {
        let Some(prior) = prior_root else { return };
        if let Ok(new) = crate::open_writer_root(&self.cap, &self.store, self.mutable.as_ref()).await {
            if new != prior {
                let keys: Vec<Vec<u8>> = changed_keys.iter().map(|k| k.to_vec()).collect();
                self.cache.migrate(&prior, &new, &keys);
            }
        }
    }

    /// Create a subdirectory and return its wrapper (`mkdir`).
    pub async fn mkdir(&self, name: &str) -> Result<FileWrapper> {
        let prior = self.writer_root().await;
        crate::create_directory(&self.cap, name, self.signer.clone(), self.mirror_bat.as_ref(), self.store.clone(), self.mutable.as_ref())
            .await?;
        self.migrate_cache(prior, &[&self.cap.map_key]).await;
        self.child(name).await?.ok_or_else(|| Error::Protocol("mkdir did not create the directory".into()))
    }

    /// Resolve a `/`-separated path under this directory, creating any missing
    /// directories along the way, and return the leaf (`getOrMkdirs`).
    pub async fn get_or_mkdirs(&self, path: &str) -> Result<FileWrapper> {
        let mut cur = self.clone();
        for comp in path.trim_matches('/').split('/').filter(|s| !s.is_empty()) {
            cur = match cur.child(comp).await? {
                Some(c) => c,
                None => cur.mkdir(comp).await?,
            };
        }
        Ok(cur)
    }

    /// Remove several children of this directory (`deleteChildren`).
    pub async fn delete_children(&self, names: &[&str]) -> Result<()> {
        for name in names {
            self.remove_child(name).await?;
        }
        Ok(())
    }

    /// Append `data` to the end of this file (`appendFile`), any resulting size.
    /// Requires write access.
    pub async fn append(&self, data: &[u8]) -> Result<()> {
        if self.is_directory() {
            return Err(Error::Protocol("cannot append to a directory".into()));
        }
        if data.is_empty() {
            return Ok(());
        }
        let signer = self.write_signer().await?;
        let prior = self.writer_root().await;
        let changed = crate::append_to_file(&self.cap, data, &signer, self.mirror_bat.as_ref(), self.store.clone(), self.mutable.as_ref()).await?;
        let refs: Vec<&[u8]> = changed.iter().map(|k| k.as_slice()).collect();
        self.migrate_cache(prior, &refs).await;
        Ok(())
    }

    /// Make this file `new_size` long (`resize`): cut, grown reading as zeros past
    /// its end, or left as it is. Requires write access.
    pub async fn resize(&self, new_size: u64) -> Result<()> {
        if self.is_directory() {
            return Err(Error::Protocol("cannot resize a directory".into()));
        }
        let signer = self.write_signer().await?;
        let prior = self.writer_root().await;
        let changed = crate::resize_file(&self.cap, new_size, &signer, self.mirror_bat.as_ref(), self.store.clone(), self.mutable.as_ref()).await?;
        let refs: Vec<&[u8]> = changed.iter().map(|k| k.as_slice()).collect();
        self.migrate_cache(prior, &refs).await;
        Ok(())
    }

    /// Shrink this file to `new_size` bytes (`truncate`), any file size. No-op if
    /// already that small or smaller. Requires write access.
    pub async fn truncate(&self, new_size: u64) -> Result<()> {
        if self.is_directory() {
            return Err(Error::Protocol("cannot truncate a directory".into()));
        }
        // no size check here: this handle's size may be stale, and truncating to at
        // least the current size is a no-op anyway
        let signer = self.write_signer().await?;
        let prior = self.writer_root().await;
        let changed = crate::truncate_file(&self.cap, new_size, &signer, self.mirror_bat.as_ref(), self.store.clone(), self.mutable.as_ref()).await?;
        let refs: Vec<&[u8]> = changed.iter().map(|k| k.as_slice()).collect();
        self.migrate_cache(prior, &refs).await;
        Ok(())
    }

    async fn write_signer(&self) -> Result<SigningPrivateKeyAndPublicHash> {
        crate::recover_signer(&self.cap, self.store.clone(), self.mutable.as_ref())
            .await
            .ok()
            .or_else(|| self.signer.clone())
            .ok_or_else(|| Error::Protocol("no writer available to modify this file".into()))
    }

    /// Write `data` at `offset` in this file, in place, growing it if the range runs
    /// past the end (`overwriteSection`). Only the chunks the range touches are
    /// rewritten. A write past the end fills the gap with zeros. Requires write access.
    pub async fn write_section(&self, offset: u64, data: &[u8]) -> Result<()> {
        if self.is_directory() {
            return Err(Error::Protocol("cannot write to a directory".into()));
        }
        let signer = self.write_signer().await?;
        let prior = self.writer_root().await;
        let changed = crate::write_file_section(&self.cap, offset, data, &signer, self.mirror_bat.as_ref(), self.store.clone(), self.mutable.as_ref()).await?;
        let refs: Vec<&[u8]> = changed.iter().map(|k| k.as_slice()).collect();
        self.migrate_cache(prior, &refs).await;
        Ok(())
    }

    /// Upload a file into this directory and return its wrapper (`uploadFile`).
    /// Multi-chunk files go through a crash-safe transaction;
    /// single-chunk files are written atomically — matching Java's `uploadFilePart`.
    pub async fn upload(&self, name: &str, data: &[u8]) -> Result<FileWrapper> {
        let path = join(&self.path, name);
        let prior = self.writer_root().await;
        match &self.home_cap {
            Some(home) => {
                crate::upload_file_auto(
                    home,
                    &self.cap,
                    &path,
                    name,
                    data,
                    None,
                    self.signer.clone(),
                    self.mirror_bat.as_ref(),
                    self.store.clone(),
                    self.mutable.clone(),
                )
                .await?;
            }
            None => {
                crate::upload_file(&self.cap, name, data, None, self.signer.clone(), self.mirror_bat.as_ref(), self.store.clone(), self.mutable.as_ref())
                    .await?;
            }
        }
        self.migrate_cache(prior, &[&self.cap.map_key]).await;
        self.child(name).await?.ok_or_else(|| Error::Protocol("upload did not create the file".into()))
    }

    /// Upload from a streaming reader (bounded RAM), routing large files through a
    /// crash-safe transaction. `open` must re-yield a reader over the same content.
    pub async fn upload_streaming<R, F>(&self, name: &str, size: u64, open: F) -> Result<FileWrapper>
    where
        R: std::io::Read,
        F: Fn() -> std::io::Result<R>,
    {
        let path = join(&self.path, name);
        let prior = self.writer_root().await;
        match &self.home_cap {
            Some(home) => {
                crate::upload_file_streaming_auto(
                    home,
                    &self.cap,
                    &path,
                    name,
                    size,
                    None,
                    self.signer.clone(),
                    self.mirror_bat.as_ref(),
                    open,
                    self.store.clone(),
                    self.mutable.clone(),
                )
                .await?;
            }
            None => {
                crate::upload_file_streaming(
                    &self.cap,
                    name,
                    size,
                    None,
                    self.signer.clone(),
                    self.mirror_bat.as_ref(),
                    open,
                    self.store.clone(),
                    self.mutable.as_ref(),
                )
                .await?;
            }
        }
        self.migrate_cache(prior, &[&self.cap.map_key]).await;
        self.child(name).await?.ok_or_else(|| Error::Protocol("upload did not create the file".into()))
    }

    /// Upload a whole directory tree under this directory in as few server commits
    /// as possible (`uploadSubtree`) — see [`crate::upload_subtree`]. Writes are
    /// buffered and flushed in bulk (GC'd to the reachable set first), so many small
    /// files cost far fewer round-trips than uploading each individually. Because
    /// the buffered cryptree cache would be bypassed, callers should re-fetch this
    /// directory (`get_latest`) afterwards to see the new children.
    pub async fn upload_subtree(&self, folders: Vec<crate::FolderUpload>) -> Result<()> {
        let signer = match &self.signer {
            Some(s) => s.clone(),
            None => crate::recover_signer(&self.cap, self.store.clone(), self.mutable.as_ref()).await?,
        };
        // Large files route through .transactions under the user's home; fall back
        // to this directory (uploads then stay atomic) for a secret-link context.
        let home = self.home_cap.clone().unwrap_or_else(|| self.cap.clone());
        crate::upload_subtree(
            &home,
            &self.cap,
            &self.path,
            signer,
            self.mirror_bat.as_ref(),
            folders,
            self.store.clone(),
            self.mutable.clone(),
        )
        .await
    }

    /// For writes that only make sense together, to finish with
    /// [`commit_atomically`](peergos_core::BufferedNetwork::commit_atomically).
    fn buffer(&self) -> peergos_core::BufferedNetwork {
        let net = peergos_core::BufferedNetwork::with_defaults(self.store.clone(), self.mutable.clone());
        net.disable_commits();
        net
    }

    /// Remove a child (file or directory) from this directory, and forget who it was
    /// shared with (`remove`), in one commit.
    pub async fn remove_child(&self, name: &str) -> Result<()> {
        // Resolve the child first so we can drop its own cache entry (it is removed,
        // not merely re-keyed) along with this directory's node. Best-effort.
        let child_key = self.child(name).await.ok().flatten().map(|c| c.cap.map_key.clone());
        let prior = self.writer_root().await;
        let net = self.buffer();
        let store: Arc<dyn ContentAddressedStorage> = net.storage();
        let mutable: Arc<dyn MutablePointers> = net.pointers();
        crate::delete_child(&self.cap, name, self.signer.clone(), self.mirror_bat.as_ref(), store.clone(), mutable.as_ref()).await?;
        if let Some(s) = &self.sharing {
            let path = s.home_relative(&join(&self.path, name));
            crate::UserContext::for_user(s.user.clone(), &s.poster, &store, &mutable).forget_shares(&path).await?;
        }
        net.commit_atomically(&self.cap.owner).await?;
        let mut changed: Vec<&[u8]> = vec![&self.cap.map_key];
        if let Some(k) = &child_key {
            changed.push(k);
        }
        self.migrate_cache(prior, &changed).await;
        Ok(())
    }

    /// Rename a child within this directory (`rename`), in one commit.
    pub async fn rename_child(&self, old_name: &str, new_name: &str) -> Result<()> {
        let child_key = self.child(old_name).await.ok().flatten().map(|c| c.cap.map_key.clone());
        let prior = self.writer_root().await;
        let net = self.buffer();
        let (store, mutable) = (net.storage(), net.pointers());
        crate::rename_child(&self.cap, old_name, new_name, self.signer.clone(), self.mirror_bat.as_ref(), store.clone(), mutable.as_ref())
            .await?;
        if let Some(s) = &self.sharing {
            let (from, to) = (s.home_relative(&join(&self.path, old_name)), s.home_relative(&join(&self.path, new_name)));
            crate::social::move_shared_with(&s.user, &from, &to, store, mutable.as_ref()).await?;
        }
        net.commit_atomically(&self.cap.owner).await?;
        let mut changed: Vec<&[u8]> = vec![&self.cap.map_key];
        if let Some(k) = &child_key {
            changed.push(k);
        }
        self.migrate_cache(prior, &changed).await;
        Ok(())
    }

    /// Move a child of this directory into `target` (`moveTo`), in one commit unless it
    /// has to be copied. See [`crate::move_to`] for the fast/slow path semantics.
    pub async fn move_child(&self, name: &str, target: &FileWrapper, keep_access: bool) -> Result<AbsoluteCapability> {
        let child_key = self.child(name).await.ok().flatten().map(|c| c.cap.map_key.clone());
        let src_prior = self.writer_root().await;
        let dst_prior = target.writer_root().await;
        let entry = crate::list_directory(&self.cap, self.store.clone(), self.mutable.as_ref())
            .await?
            .into_iter()
            .find(|e| e.name == name);
        // an interruption between commits could leave the child in both directories, or neither
        let net = peergos_core::BufferedNetwork::with_defaults(self.store.clone(), self.mutable.clone());
        let store: Arc<dyn ContentAddressedStorage> = net.storage();
        let mutable: Arc<dyn MutablePointers> = net.pointers();
        let moved = crate::move_to_as(self.as_folder(), name, target.as_folder(), name, keep_access, self.mirror_bat.as_ref(), store.clone(), mutable.as_ref())
            .await?;
        let _paused = mutable.pause_commits();
        if let (Some(s), Some(entry)) = (&self.sharing, entry) {
            let from = s.home_relative(&join(&self.path, name));
            // the moves that keep every key
            let kept = keep_access && (target.cap.writer == self.cap.writer || entry.cap.writer == self.cap.writer);
            match (&target.sharing, kept) {
                (Some(t), true) => {
                    let to = t.home_relative(&join(&target.path, name));
                    crate::social::move_shared_with(&s.user, &from, &to, store.clone(), mutable.as_ref()).await?;
                    if moved.writer != entry.cap.writer {
                        crate::UserContext::for_user(s.user.clone(), &s.poster, &store, &mutable)
                            .reshare_all_shares_and_links_recursive(&to)
                            .await?;
                    }
                }
                // it's no longer shared, or in any links, which still give what else is in them
                _ => crate::UserContext::for_user(s.user.clone(), &s.poster, &store, &mutable).forget_shares(&from).await?,
            }
        }
        net.commit_atomically(&self.cap.owner).await?;
        // Both the source directory (child removed) and destination (child added)
        // changed. They may share a writer/tree or not; migrate each independently.
        let mut src_changed: Vec<&[u8]> = vec![&self.cap.map_key];
        if let Some(k) = &child_key {
            src_changed.push(k);
        }
        self.migrate_cache(src_prior, &src_changed).await;
        target.migrate_cache(dst_prior, &[&target.cap.map_key]).await;
        Ok(moved)
    }

    /// Copy a child of this directory into `target` (`copyTo`, unique-named).
    pub async fn copy_child(&self, name: &str, target: &FileWrapper) -> Result<AbsoluteCapability> {
        crate::copy_to(&self.cap, name, target.as_folder(), self.mirror_bat.as_ref(), self.store.clone(), self.mutable.as_ref())
            .await
    }
}

impl std::fmt::Debug for FileWrapper {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("FileWrapper")
            .field("name", &self.name)
            .field("path", &self.path)
            .field("is_dir", &self.props.is_directory)
            .field("size", &self.props.size)
            .field("writable", &self.cap.is_writable())
            .finish()
    }
}
