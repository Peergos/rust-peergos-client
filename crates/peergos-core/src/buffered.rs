//! Buffered network access, ported in spirit from Java's `BufferedNetworkAccess` /
//! `BufferedStorage` / `BufferedPointers`.
//!
//! [`BufferedStorage`] and [`BufferedPointers`] are decorators over a
//! `ContentAddressedStorage` / `MutablePointers`: block writes and pointer updates
//! are buffered in memory (and served back from the buffer so in-progress work is
//! visible), then flushed in bulk by [`BufferedNetwork::commit`]. Before flushing,
//! the block buffer is garbage-collected down to the blocks reachable from the
//! committed roots (dropping superfluous intermediate champ nodes), blocks are
//! written in parallel per writer, and pointer updates are committed with a 3-way
//! champ-merge fallback on a CAS conflict (see [`crate::champ_merge`]).
//!
//! Large raw blocks are written ahead, while they are still buffered, so an upload keeps
//! sending as it encrypts, and a full buffer commits in the background while the next one
//! fills.
//!
//! Unlike Java this is not built on `NetworkAccess`/`Snapshot`/`Committer`; it is a
//! transparent decorator that slots into the existing `store` / `mutable` params,
//! so a caller buffers a batch of operations and calls `commit()` once.

use crate::auth::BatWithId;
use crate::bulk;
use crate::champ_merge;
use crate::error::{Error, Result};
use crate::keys::{PublicKeyHash, SigningPrivateKeyAndPublicHash};
use crate::mutable::{MutablePointers, PointerUpdate, SignedPointerUpdate};
use crate::storage::{build_cid, ContentAddressedStorage, TransactionId};
use async_trait::async_trait;
use peergos_cbor::{CborObject, Cborable};
use peergos_multiformats::{Cid, Multihash};
use std::collections::{HashMap, HashSet, VecDeque};
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex};

/// Blocks below this size flush in the "small raw" group (`DirectS3BlockStore.MAX_SMALL_BLOCK_SIZE`).
const MAX_SMALL_BLOCK_SIZE: usize = 100 * 1024;
/// Max signed raw blocks per batch (`ContentAddressedStorage.MAX_BLOCK_AUTHS`).
const MAX_BLOCK_AUTHS: usize = 50;
/// Max total bytes of a single cbor batch.
const MAX_CBOR_BATCH_SIZE: usize = 1024 * 1024;
/// Max blocks in a single cbor batch.
const MAX_CBOR_BLOCKS_PER_BATCH: usize = 1000;
/// Max batch uploads in flight at once (`BufferedNetworkAccess`).
const MAX_CONCURRENT_BATCH_UPLOADS: usize = 4;

/// A buffered, not-yet-written block.
#[derive(Clone)]
struct BufferedBlock {
    data: Arc<Vec<u8>>,
    signature: Vec<u8>,
    owner: PublicKeyHash,
    writer: PublicKeyHash,
    is_raw: bool,
    ahead: Option<WriteAhead>,
}

impl BufferedBlock {
    /// Too large to travel inside a bulk commit.
    fn is_large(&self) -> bool {
        self.is_raw && self.data.len() >= MAX_SMALL_BLOCK_SIZE
    }
}

/// The transaction an owner's blocks are written ahead under, once it has started.
type LazyTransaction = Arc<tokio::sync::OnceCell<Result<TransactionId>>>;

/// A large block's write, started while it is still buffered.
#[derive(Clone)]
struct WriteAhead {
    tid: LazyTransaction,
    written: tokio::sync::watch::Receiver<Option<Result<()>>>,
}

impl WriteAhead {
    async fn result(mut self) -> Result<()> {
        match self.written.wait_for(|r| r.is_some()).await {
            Ok(r) => r.clone().expect("a finished write"),
            Err(_) => Err(Error::Protocol("a block's write ahead was dropped".into())),
        }
    }
}

/// A small FIFO block read-cache (content-addressed, so eviction only affects hit
/// rate). Stands in for a block-level cryptree cache on the read path.
struct BlockCache {
    map: HashMap<Cid, Vec<u8>>,
    order: VecDeque<Cid>,
    cap: usize,
}

impl BlockCache {
    fn new(cap: usize) -> BlockCache {
        BlockCache { map: HashMap::new(), order: VecDeque::new(), cap }
    }
    fn get(&self, cid: &Cid) -> Option<Vec<u8>> {
        self.map.get(cid).cloned()
    }
    fn put(&mut self, cid: Cid, data: Vec<u8>) {
        if self.cap == 0 || self.map.contains_key(&cid) {
            return;
        }
        while self.map.len() >= self.cap {
            if let Some(old) = self.order.pop_front() {
                self.map.remove(&old);
            } else {
                break;
            }
        }
        self.order.push_back(cid.clone());
        self.map.insert(cid, data);
    }
}

#[derive(Default)]
struct Blocks {
    buffered: HashMap<Cid, BufferedBlock>,
    /// What the commit in progress took. Until the server has them, a reader that goes
    /// looking would find them in neither place.
    in_flight: HashMap<Cid, BufferedBlock>,
}

/// A `ContentAddressedStorage` that buffers writes until [`BufferedNetwork::commit`].
pub struct BufferedStorage {
    target: Arc<dyn ContentAddressedStorage>,
    blocks: Mutex<Blocks>,
    /// The transaction each owner's large blocks are being written ahead under. The next
    /// commit takes it over.
    write_ahead: Mutex<HashMap<PublicKeyHash, LazyTransaction>>,
    write_ahead_permits: Arc<tokio::sync::Semaphore>,
    cache: Mutex<BlockCache>,
    /// Owners whose server has answered that it has no `bulk/commit`.
    bulk_unsupported: Mutex<HashSet<PublicKeyHash>>,
}

impl BufferedStorage {
    pub fn new(target: Arc<dyn ContentAddressedStorage>, read_cache_size: usize) -> BufferedStorage {
        BufferedStorage {
            target,
            blocks: Mutex::new(Blocks::default()),
            write_ahead: Mutex::new(HashMap::new()),
            write_ahead_permits: Arc::new(tokio::sync::Semaphore::new(MAX_CONCURRENT_BATCH_UPLOADS)),
            cache: Mutex::new(BlockCache::new(read_cache_size)),
            bulk_unsupported: Mutex::new(HashSet::new()),
        }
    }

    pub fn target(&self) -> Arc<dyn ContentAddressedStorage> {
        self.target.clone()
    }

    pub fn is_empty(&self) -> bool {
        self.blocks.lock().unwrap().buffered.is_empty()
    }

    pub fn has_buffered_block(&self, cid: &Cid) -> bool {
        self.local(cid).is_some()
    }

    /// A block awaiting a commit, or in one that hasn't landed yet.
    fn local(&self, cid: &Cid) -> Option<Vec<u8>> {
        let b = self.blocks.lock().unwrap();
        b.buffered.get(cid).or_else(|| b.in_flight.get(cid)).map(|b| b.data.to_vec())
    }

    /// Total buffered bytes (`BufferedStorage.totalSize`).
    pub fn total_size(&self) -> usize {
        self.count_and_size().1
    }

    fn count_and_size(&self) -> (usize, usize) {
        let b = self.blocks.lock().unwrap();
        (b.buffered.len(), b.buffered.values().map(|b| b.data.len()).sum())
    }

    pub fn clear(&self) {
        self.blocks.lock().unwrap().buffered.clear();
    }

    /// Take everything buffered for a commit.
    fn take(&self) -> HashMap<Cid, BufferedBlock> {
        let mut b = self.blocks.lock().unwrap();
        b.in_flight = std::mem::take(&mut b.buffered);
        b.in_flight.clone()
    }

    /// A commit has finished. If it failed, what it took is buffered again.
    fn commit_finished(&self, landed: bool) {
        let mut b = self.blocks.lock().unwrap();
        for (cid, block) in std::mem::take(&mut b.in_flight) {
            if !landed {
                b.buffered.entry(cid).or_insert(block);
            }
        }
    }

    /// The transaction `owner`'s blocks have been written ahead under, if any. The commit
    /// taking it closes it, so blocks written ahead from here on go under a new one.
    fn take_write_ahead(&self, owner: &PublicKeyHash) -> Option<LazyTransaction> {
        self.write_ahead.lock().unwrap().remove(owner)
    }

    fn buffer_put(
        &self,
        owner: &PublicKeyHash,
        writer: &PublicKeyHash,
        signed: Vec<Vec<u8>>,
        blocks: Vec<Vec<u8>>,
        is_raw: bool,
        signer: Option<&SigningPrivateKeyAndPublicHash>,
    ) -> Result<Vec<Cid>> {
        if signed.len() != blocks.len() {
            return Err(Error::Protocol("blocks/signatures length mismatch".into()));
        }
        let cids = blocks.iter().map(|b| build_cid(peergos_crypto::hash::sha256(b), is_raw)).collect::<Result<Vec<_>>>()?;
        let entries: Vec<BufferedBlock> = blocks
            .into_iter()
            .zip(signed)
            .map(|(data, signature)| BufferedBlock { data: Arc::new(data), signature, owner: owner.clone(), writer: writer.clone(), is_raw, ahead: None })
            .collect();
        let large: Vec<(Cid, BufferedBlock)> =
            cids.iter().cloned().zip(entries.iter().cloned()).filter(|(_, b)| b.is_large()).collect();
        let ahead = (!large.is_empty()).then(|| self.start_write_ahead(owner, writer, signer, large));
        let mut b = self.blocks.lock().unwrap();
        for (cid, mut block) in cids.iter().cloned().zip(entries) {
            if block.is_large() {
                block.ahead = ahead.clone();
            }
            b.buffered.insert(cid, block);
        }
        Ok(cids)
    }

    /// Start writing the large blocks, so the commit only has to wait for what is left.
    fn start_write_ahead(
        &self,
        owner: &PublicKeyHash,
        writer: &PublicKeyHash,
        signer: Option<&SigningPrivateKeyAndPublicHash>,
        large: Vec<(Cid, BufferedBlock)>,
    ) -> WriteAhead {
        let lazy = self.write_ahead.lock().unwrap().entry(owner.clone()).or_default().clone();
        let (done, written) = tokio::sync::watch::channel(None);
        let (target, owner, writer, signer, tid, permits) =
            (self.target.clone(), owner.clone(), writer.clone(), signer.cloned(), lazy.clone(), self.write_ahead_permits.clone());
        tokio::spawn(async move {
            let res: Result<()> = async {
                let _permit = permits.acquire_owned().await.expect("the semaphore is never closed");
                let tid = tid.get_or_init(|| target.start_transaction(&owner)).await.clone()?;
                for batch in large.chunks(MAX_BLOCK_AUTHS) {
                    let blocks = batch.iter().map(|(_, b)| b.data.to_vec()).collect();
                    let written = match &signer {
                        Some(s) => target.put_raw_batch(&owner, s, blocks, &tid).await?,
                        None => {
                            let signatures = batch.iter().map(|(_, b)| b.signature.clone()).collect();
                            target.put_raw(&owner, &writer, signatures, blocks, &tid).await?
                        }
                    };
                    if !written.iter().eq(batch.iter().map(|(c, _)| c)) {
                        return Err(Error::Protocol("Blocks written ahead came back with other hashes".into()));
                    }
                }
                Ok(())
            }
            .await;
            let _ = done.send(Some(res));
        });
        WriteAhead { tid: lazy, written }
    }
}

/// The blocks reachable from `roots` in `blocks` (`BufferedStorage.gc`).
fn reachable<'a>(blocks: &HashMap<Cid, BufferedBlock>, roots: impl IntoIterator<Item = &'a Cid>) -> HashSet<Cid> {
    let mut keep = HashSet::new();
    let mut stack: Vec<Cid> = roots.into_iter().cloned().collect();
    while let Some(cid) = stack.pop() {
        if keep.contains(&cid) {
            continue;
        }
        let block = match blocks.get(&cid) {
            Some(b) => b,
            None => continue, // already on the server; a boundary of the sub-tree
        };
        if !block.is_raw {
            if let Ok(cbor) = CborObject::from_bytes(&block.data) {
                for link in cbor.links() {
                    if let Ok(c) = Cid::cast(&link) {
                        stack.push(c);
                    }
                }
            }
        }
        keep.insert(cid);
    }
    keep
}

/// Assign each of `owner`'s blocks to the first of these roots that reaches it
/// (`partitionByRoot`): a commit is only accepted if every block in it hangs off the root
/// it signs, so the graph decides, not which writer wrote it.
fn partition_by_root<'a>(
    blocks: &'a HashMap<Cid, BufferedBlock>,
    owner: &PublicKeyHash,
    roots: &[Option<Cid>],
) -> Vec<Vec<(Cid, &'a BufferedBlock)>> {
    let mut claimed: HashSet<Cid> = HashSet::new();
    roots
        .iter()
        .map(|root| {
            reachable(blocks, root)
                .into_iter()
                .filter_map(|cid| blocks.get(&cid).map(|b| (cid, b)))
                .filter(|(cid, b)| &b.owner == owner && claimed.insert(cid.clone()))
                .collect()
        })
        .collect()
}

#[async_trait]
impl ContentAddressedStorage for BufferedStorage {
    async fn id(&self) -> Result<Cid> {
        self.target.id().await
    }
    async fn ids(&self) -> Result<Vec<Cid>> {
        self.target.ids().await
    }
    async fn start_transaction(&self, owner: &PublicKeyHash) -> Result<TransactionId> {
        self.target.start_transaction(owner).await
    }
    async fn close_transaction(&self, owner: &PublicKeyHash, tid: &TransactionId) -> Result<bool> {
        self.target.close_transaction(owner, tid).await
    }
    async fn get_secret_link(&self, owner: &PublicKeyHash, label: &str) -> Result<CborObject> {
        self.target.get_secret_link(owner, label).await
    }
    async fn link_host(&self, owner: &PublicKeyHash) -> Result<String> {
        self.target.link_host(owner).await
    }

    async fn get_size(&self, owner: &PublicKeyHash, block: &Multihash) -> Result<Option<u64>> {
        if block.is_identity() {
            return Ok(Some(block.get_hash().len() as u64));
        }
        // A buffered block's size is known locally.
        {
            let b = self.blocks.lock().unwrap();
            if let Some((_, b)) = b.buffered.iter().chain(b.in_flight.iter()).find(|(cid, _)| &cid.multihash == block) {
                return Ok(Some(b.data.len() as u64));
            }
        }
        self.target.get_size(owner, block).await
    }

    async fn get(&self, owner: &PublicKeyHash, hash: &Cid, bat: Option<&BatWithId>) -> Result<Option<CborObject>> {
        match self.get_raw(owner, hash, bat).await? {
            Some(raw) => Ok(Some(CborObject::from_bytes(&raw)?)),
            None => Ok(None),
        }
    }

    async fn get_raw(&self, owner: &PublicKeyHash, hash: &Cid, bat: Option<&BatWithId>) -> Result<Option<Vec<u8>>> {
        if hash.multihash.is_identity() {
            return Ok(Some(hash.get_hash().to_vec()));
        }
        if let Some(data) = self.local(hash) {
            return Ok(Some(data));
        }
        if let Some(cached) = self.cache.lock().unwrap().get(hash) {
            return Ok(Some(cached));
        }
        let fetched = self.target.get_raw(owner, hash, bat).await?;
        if let Some(bytes) = &fetched {
            self.cache.lock().unwrap().put(hash.clone(), bytes.clone());
        }
        Ok(fetched)
    }

    async fn put(
        &self,
        owner: &PublicKeyHash,
        writer: &PublicKeyHash,
        signed_hashes: Vec<Vec<u8>>,
        blocks: Vec<Vec<u8>>,
        _tid: &TransactionId,
    ) -> Result<Vec<Cid>> {
        self.buffer_put(owner, writer, signed_hashes, blocks, false, None)
    }

    async fn put_raw(
        &self,
        owner: &PublicKeyHash,
        writer: &PublicKeyHash,
        signed_hashes: Vec<Vec<u8>>,
        blocks: Vec<Vec<u8>>,
        _tid: &TransactionId,
    ) -> Result<Vec<Cid>> {
        self.buffer_put(owner, writer, signed_hashes, blocks, true, None)
    }

    async fn put_raw_batch(
        &self,
        owner: &PublicKeyHash,
        signer: &SigningPrivateKeyAndPublicHash,
        blocks: Vec<Vec<u8>>,
        _tid: &TransactionId,
    ) -> Result<Vec<Cid>> {
        let signatures = blocks.iter().map(|b| crate::storage::sign_block(signer, b)).collect::<Result<Vec<_>>>()?;
        self.buffer_put(owner, &signer.public_key_hash, signatures, blocks, true, Some(signer))
    }
}

// ---------------------------------------------------------------------------
// BufferedPointers
// ---------------------------------------------------------------------------

/// A buffered pointer update for one writer (`BufferedPointers.WriterUpdate`).
#[derive(Clone)]
struct WriterUpdate {
    owner: PublicKeyHash,
    writer: PublicKeyHash,
    update: PointerUpdate,
    signer: SigningPrivateKeyAndPublicHash,
    id: u64,
    /// Taken by the commit in progress, so later writes chain from it rather than merge into it.
    sealed: bool,
}

/// A `MutablePointers` that buffers updates until [`BufferedNetwork::commit`].
/// Updates are kept in an **ordered list** (write order matters for commit
/// sequencing); only *consecutive* writes to the same writer are condensed.
///
/// If given an auto-commit context (block buffer + threshold + safety flag), each
/// buffered pointer write flushes the whole buffer once it crosses the threshold —
/// mirroring Java's `BufferedNetworkAccess.buildCommitter` wrapping every commit
/// with `maybeCommit`. This is what bounds memory during a large multi-chunk file
/// upload (which commits per chunk), not just between files.
pub struct BufferedPointers {
    target: Arc<dyn MutablePointers>,
    updates: Arc<Mutex<Vec<WriterUpdate>>>,
    next_id: std::sync::atomic::AtomicU64,
    auto: Option<AutoCommit>,
}

/// The buffered pointer updates at a moment, to discard any made after it.
#[derive(Clone)]
pub struct Checkpoint {
    updates: HashMap<u64, Option<Cid>>,
}

struct AutoCommit {
    committer: Committer,
    buffer_size: usize,
    safe: Arc<AtomicBool>,
}

impl BufferedPointers {
    pub fn new(target: Arc<dyn MutablePointers>) -> BufferedPointers {
        BufferedPointers { target, updates: Default::default(), next_id: Default::default(), auto: None }
    }

    /// Buffered pointers that flush the buffer `committer` commits once it reaches
    /// `buffer_size` and `safe` is set (used by [`BufferedNetwork`]).
    fn with_auto_commit(committer: Committer, buffer_size: usize, safe: Arc<AtomicBool>) -> BufferedPointers {
        BufferedPointers {
            target: committer.pointers.clone(),
            updates: committer.updates.clone(),
            next_id: Default::default(),
            auto: Some(AutoCommit { committer, buffer_size, safe }),
        }
    }

    /// Commit the buffer if an auto-commit context is present, it is safe to commit, and
    /// the buffer is full. Called after each buffered pointer write.
    async fn maybe_auto_commit(&self) -> Result<()> {
        let auto = match &self.auto {
            Some(a) => a,
            None => return Ok(()),
        };
        if !auto.safe.load(Ordering::SeqCst) {
            return Ok(());
        }
        if self.creates_writer_and_nears_one_call(&auto.committer.blocks) {
            return auto.committer.commit().await;
        }
        if auto.committer.blocks.total_size() >= auto.buffer_size {
            return auto.committer.commit_in_background().await;
        }
        Ok(())
    }

    /// The server only takes a new writer's blocks in the call carrying the update that
    /// owns it, so an update creating a writer flushes while that still fits in one call.
    fn creates_writer_and_nears_one_call(&self, blocks: &BufferedStorage) -> bool {
        let near = |count: usize, size: usize| {
            count >= bulk::MAX_BULK_COMMIT_BLOCKS / 2 || size >= bulk::MAX_BULK_COMMIT_SIZE / 2
        };
        let (count, size) = blocks.count_and_size();
        if !near(count, size) {
            return false;
        }
        let roots: Vec<Cid> = {
            let updates = self.updates.lock().unwrap();
            if !updates.iter().any(|w| !w.sealed && w.update.original.is_none()) {
                return false;
            }
            updates.iter().filter_map(|w| w.update.updated.clone()).collect()
        };
        // most of the buffer is usually blocks later writes replaced, which a commit drops
        let b = blocks.blocks.lock().unwrap();
        let reachable = reachable(&b.buffered, &roots);
        let size = reachable.iter().filter_map(|c| b.buffered.get(c)).map(|b| b.data.len()).sum();
        near(reachable.len(), size)
    }

    pub fn is_empty(&self) -> bool {
        self.updates.lock().unwrap().is_empty()
    }

    pub fn clear(&self) {
        self.updates.lock().unwrap().clear();
    }

    pub fn checkpoint(&self) -> Checkpoint {
        Checkpoint { updates: self.updates.lock().unwrap().iter().map(|w| (w.id, w.update.updated.clone())).collect() }
    }

    /// Discard the updates buffered since `cp`. If some were committed part way, by an
    /// automatic flush, only what is still buffered can be discarded.
    fn rollback(&self, cp: &Checkpoint) {
        self.updates.lock().unwrap().retain_mut(|w| match cp.updates.get(&w.id) {
            Some(updated) => {
                // a later write to the same writer may have advanced it in place
                w.update.updated = updated.clone();
                true
            }
            None => false,
        });
    }
}

#[async_trait]
impl MutablePointers for BufferedPointers {
    async fn set_pointer(&self, owner: &PublicKeyHash, writer: &PublicKeyHash, signed: Vec<u8>) -> Result<bool> {
        // Unbuffered callers fall through to the target.
        self.target.set_pointer(owner, writer, signed).await
    }

    async fn set_pointers(&self, owner: &PublicKeyHash, updates: Vec<SignedPointerUpdate>) -> Result<bool> {
        self.target.set_pointers(owner, updates).await
    }

    async fn get_pointer(&self, owner: &PublicKeyHash, writer: &PublicKeyHash) -> Result<Option<Vec<u8>>> {
        self.target.get_pointer(owner, writer).await
    }

    /// Buffer the update instead of writing it (`BufferedPointers.addWrite`).
    /// Only **consecutive** writes to the same writer are condensed: if the LAST
    /// buffered entry is this writer, keep its `original` + `sequence` (the committed
    /// base and single sequence bump) and just advance the target hash; otherwise
    /// append a new entry — even if this writer already appears earlier — so
    /// interleaved writes to other writers keep their order.
    async fn set_pointer_update(
        &self,
        owner: &PublicKeyHash,
        writer: &SigningPrivateKeyAndPublicHash,
        update: &PointerUpdate,
    ) -> Result<bool> {
        {
            let mut list = self.updates.lock().unwrap();
            match list.last_mut() {
                Some(last) if last.writer == writer.public_key_hash && &last.owner == owner && !last.sealed => {
                    last.update.updated = update.updated.clone()
                }
                _ => list.push(WriterUpdate {
                    owner: owner.clone(),
                    writer: writer.public_key_hash.clone(),
                    update: update.clone(),
                    signer: writer.clone(),
                    id: self.next_id.fetch_add(1, Ordering::SeqCst),
                    sealed: false,
                }),
            }
        }
        // Auto-flush at the buffer threshold (Java's committer → maybeCommit).
        self.maybe_auto_commit().await?;
        Ok(true)
    }

    /// Reflect the latest buffered update for a writer if present, else the
    /// committed value.
    async fn get_pointer_target(
        &self,
        owner: &PublicKeyHash,
        writer: &PublicKeyHash,
        ipfs: &dyn ContentAddressedStorage,
    ) -> Result<PointerUpdate> {
        if let Some(w) = self.updates.lock().unwrap().iter().rev().find(|w| &w.writer == writer) {
            return Ok(w.update.clone());
        }
        self.target.get_pointer_target(owner, writer, ipfs).await
    }
}

/// Commits the buffer, one commit at a time, in order.
#[derive(Clone)]
struct Committer {
    blocks: Arc<BufferedStorage>,
    pointers: Arc<dyn MutablePointers>,
    updates: Arc<Mutex<Vec<WriterUpdate>>>,
    turn: Arc<tokio::sync::Mutex<()>>,
    /// Why a background commit failed. The next commit fails with it, as the writes after
    /// it built on it.
    background_failure: Arc<Mutex<Option<Error>>>,
}

/// What a commit took from the buffer.
struct Taken {
    blocks: HashMap<Cid, BufferedBlock>,
    /// Each owner's updates, the owners in the order first written. One operation can write
    /// to several owners' spaces, e.g. uploading a large file into a folder shared with us
    /// also writes the upload transaction to our own space.
    owners: Vec<(PublicKeyHash, Vec<WriterUpdate>, Option<LazyTransaction>)>,
}

impl Committer {
    /// Wait for the commit in progress, if any, to finish.
    async fn turn(&self) -> tokio::sync::OwnedMutexGuard<()> {
        self.turn.clone().lock_owned().await
    }

    /// Start a commit in a task of its own, so it finishes even if the caller goes away.
    async fn start(&self, in_background: bool) -> Result<tokio::task::JoinHandle<Result<()>>> {
        let turn = self.turn().await;
        if let Some(e) = self.background_failure.lock().unwrap().take() {
            return Err(e);
        }
        let taken = self.take();
        let committer = self.clone();
        Ok(tokio::spawn(async move {
            let res = committer.commit_taken(taken).await;
            if let (true, Err(e)) = (in_background, &res) {
                *committer.background_failure.lock().unwrap() = Some(e.clone());
            }
            drop(turn);
            res
        }))
    }

    async fn commit(&self) -> Result<()> {
        self.start(false).await?.await.map_err(|e| Error::Protocol(format!("commit task panicked: {e}")))?
    }

    /// Returns once this commit has started, after any earlier one has finished.
    async fn commit_in_background(&self) -> Result<()> {
        self.start(true).await.map(|_| ())
    }

    fn take(&self) -> Taken {
        let mut updates = self.updates.lock().unwrap();
        let blocks = self.blocks.take();
        let mut owners: Vec<(PublicKeyHash, Vec<WriterUpdate>, Option<LazyTransaction>)> = Vec::new();
        for w in updates.iter_mut() {
            w.sealed = true;
            match owners.iter_mut().find(|(o, _, _)| *o == w.owner) {
                Some((_, writes, _)) => writes.push(w.clone()),
                None => owners.push((w.owner.clone(), vec![w.clone()], self.blocks.take_write_ahead(&w.owner))),
            }
        }
        Taken { blocks, owners }
    }

    /// Commit each owner's writes, one owner and transaction at a time. If one fails, what
    /// hasn't landed is buffered again.
    async fn commit_taken(&self, taken: Taken) -> Result<()> {
        let mut res = Ok(());
        for (owner, writes, ahead) in &taken.owners {
            res = commit_owner(&self.blocks, self.pointers.as_ref(), owner, writes, &taken.blocks, ahead.as_ref()).await;
            if res.is_err() {
                break;
            }
            let landed: HashSet<u64> = writes.iter().map(|w| w.id).collect();
            self.updates.lock().unwrap().retain(|w| !landed.contains(&w.id));
        }
        for w in self.updates.lock().unwrap().iter_mut() {
            w.sealed = false;
        }
        self.blocks.commit_finished(res.is_ok());
        res
    }
}

/// Commit one owner's writes in one `bulk/commit` where its server has that, or with the
/// older calls, which also resolve a compare-and-swap conflict by merging.
async fn commit_owner(
    storage: &BufferedStorage,
    pointers: &dyn MutablePointers,
    owner: &PublicKeyHash,
    writes: &[WriterUpdate],
    blocks: &HashMap<Cid, BufferedBlock>,
    ahead: Option<&LazyTransaction>,
) -> Result<()> {
    let target = storage.target();
    let roots: Vec<Option<Cid>> = writes.iter().map(|w| w.update.updated.clone()).collect();
    let parts = partition_by_root(blocks, owner, &roots);
    let ahead = match ahead {
        Some(t) => t.get_or_init(|| target.start_transaction(owner)).await.clone().ok(),
        None => None,
    };
    let needs_tid = parts.iter().flatten().any(|(_, b)| b.is_large());
    let tid = match ahead {
        Some(t) => Some(t),
        None if needs_tid => Some(target.start_transaction(owner).await?),
        None => None,
    };
    let signers = Signers { writes };

    let result = async {
        let mut pre_written = Vec::with_capacity(writes.len());
        for (w, part) in writes.iter().zip(&parts) {
            pre_written.push(match &tid {
                Some(t) => pre_write(&target, owner, &signers, &w.signer, part, t).await?,
                None => Vec::new(),
            });
        }
        if !storage.bulk_unsupported.lock().unwrap().contains(owner) {
            match bulk_commit_owner(&target, owner, &signers, &parts, &pre_written, tid.clone(), &roots).await {
                Ok(()) => return Ok(true),
                // a server that predates the call: use the old endpoints for this owner from now on
                Err(e) if bulk::is_unimplemented(&e) => {
                    storage.bulk_unsupported.lock().unwrap().insert(owner.clone());
                }
                // nothing was applied; the old path resolves the conflict with a merge
                Err(e) if bulk::is_pointer_cas_failure(&e) => {}
                Err(e) => return Err(e),
            }
        }
        let started = match &tid {
            Some(t) => t.clone(),
            None => target.start_transaction(owner).await?,
        };
        let res = async {
            write_blocks(&target, owner, &parts, &started).await?;
            for w in writes {
                commit_pointer_with_merge(pointers, &target, owner, w, &started).await?;
            }
            Ok(())
        }
        .await;
        if tid.is_none() {
            let _ = target.close_transaction(owner, &started).await;
        }
        res.map(|_| false)
    }
    .await;
    // a bulk commit closes the transaction it names
    if let (Some(t), false) = (&tid, matches!(result, Ok(true))) {
        let _ = target.close_transaction(owner, t).await;
    }
    result.map(|_| ())
}

/// Write the blocks that fit in a bulk commit one batch at a time, for a server without
/// that call: cbor, then raw.
async fn write_blocks(
    target: &Arc<dyn ContentAddressedStorage>,
    owner: &PublicKeyHash,
    parts: &[Vec<(Cid, &BufferedBlock)>],
    tid: &TransactionId,
) -> Result<()> {
    let mut groups: HashMap<(PublicKeyHash, bool), Vec<&BufferedBlock>> = HashMap::new();
    for (_, b) in parts.iter().flatten().filter(|(_, b)| !b.is_large()) {
        groups.entry((b.writer.clone(), b.is_raw)).or_default().push(b);
    }
    // Cbor batches are size-limited (<=1MiB and <=1000 blocks); raw ones are capped at MAX_BLOCK_AUTHS.
    let mut batches: Vec<(PublicKeyHash, bool, Vec<Vec<u8>>, Vec<Vec<u8>>)> = Vec::new();
    for ((writer, is_raw), items) in groups {
        let (mut sigs, mut blocks, mut size) = (Vec::new(), Vec::new(), 0usize);
        for b in items {
            let full = if is_raw {
                blocks.len() >= MAX_BLOCK_AUTHS
            } else {
                size + b.data.len() > MAX_CBOR_BATCH_SIZE || blocks.len() >= MAX_CBOR_BLOCKS_PER_BATCH
            };
            if full && !blocks.is_empty() {
                batches.push((writer.clone(), is_raw, std::mem::take(&mut sigs), std::mem::take(&mut blocks)));
                size = 0;
            }
            size += b.data.len();
            sigs.push(b.signature.clone());
            blocks.push(b.data.to_vec());
        }
        batches.push((writer, is_raw, sigs, blocks));
    }

    let sem = Arc::new(tokio::sync::Semaphore::new(MAX_CONCURRENT_BATCH_UPLOADS));
    let mut handles = Vec::new();
    for (writer, is_raw, sigs, blocks) in batches {
        let (target, owner, tid, sem) = (target.clone(), owner.clone(), tid.clone(), sem.clone());
        handles.push(tokio::spawn(async move {
            let _permit = sem.acquire_owned().await.unwrap();
            if is_raw {
                target.put_raw(&owner, &writer, sigs, blocks, &tid).await
            } else {
                target.put(&owner, &writer, sigs, blocks, &tid).await
            }
        }));
    }
    for h in handles {
        h.await.map_err(|e| Error::Protocol(format!("block flush task panicked: {e}")))??;
    }
    Ok(())
}

/// Commit one writer's pointer, resolving a CAS conflict with a 3-way champ merge
/// (`commitPointerWithMerge`).
async fn commit_pointer_with_merge(
    pointers: &dyn MutablePointers,
    target: &Arc<dyn ContentAddressedStorage>,
    owner: &PublicKeyHash,
    w: &WriterUpdate,
    tid: &TransactionId,
) -> Result<()> {
    if pointers.set_pointer_update(owner, &w.signer, &w.update).await.unwrap_or(false) {
        return Ok(());
    }
    // Find where the server actually is now.
    let remote = pointers.get_pointer_target(owner, &w.writer, target.as_ref()).await?;
    if remote.updated == w.update.updated {
        return Ok(()); // already there
    }
    let (base, ours, theirs) = match (&w.update.original, &w.update.updated, &remote.updated) {
        (Some(b), Some(o), Some(t)) => (b.clone(), o.clone(), t.clone()),
        _ => return Err(Error::Protocol("pointer CAS conflict with no mergeable roots".into())),
    };
    // 3-way merge the writer's champ tree and re-point at the merge. By now the
    // buffered blocks (including `ours`) have been flushed to the target.
    let merged_wd = champ_merge::merge_writer_data(owner, &w.signer, &base, &ours, &theirs, target.clone(), tid).await?;
    let merged_root = crate::storage::put_block_signed(target.as_ref(), owner, &w.signer, merged_wd, tid).await?;
    let seq = remote.sequence.map(|s| s + 1);
    let resolved = PointerUpdate::new(remote.updated.clone(), Some(merged_root), seq);
    if !pointers.set_pointer_update(owner, &w.signer, &resolved).await? {
        return Err(Error::Protocol("pointer commit rejected after merge".into()));
    }
    Ok(())
}

/// Everything a commit carries beyond one server call: blocks-only calls are
/// signed as block lists bound to the sequence each writer's pointer is heading for.
struct Signers<'a> {
    writes: &'a [WriterUpdate],
}

impl Signers<'_> {
    fn signer(&self, writer: &PublicKeyHash) -> &SigningPrivateKeyAndPublicHash {
        &self.writes.iter().find(|w| &w.writer == writer).expect("a signer for every writer in the commit").signer
    }

    /// The sequence of this writer's first update in the commit, which is what the
    /// server checks a block list against before any of the commit's pointers land.
    fn next_sequence(&self, writer: &PublicKeyHash) -> Option<i64> {
        self.writes.iter().find(|w| &w.writer == writer).and_then(|w| w.update.sequence)
    }

    fn is_new(&self, writer: &PublicKeyHash) -> bool {
        self.writes.iter().find(|w| &w.writer == writer).is_some_and(|w| w.update.original.is_none())
    }
}

/// Send `owner`'s buffered writes as one `bulk/commit` (`ServerBulkCommitter`). Blocks too
/// large to travel inline are written already, and a commit too big for one call is split.
async fn bulk_commit_owner(
    target: &Arc<dyn ContentAddressedStorage>,
    owner: &PublicKeyHash,
    signers: &Signers<'_>,
    parts: &[Vec<(Cid, &BufferedBlock)>],
    pre_written: &[Vec<Cid>],
    tid: Option<TransactionId>,
    roots: &[Option<Cid>],
) -> Result<()> {
    let mut writers = Vec::with_capacity(parts.len());
    for ((w, part), pre_written) in signers.writes.iter().zip(parts).zip(pre_written) {
        let inline = |raw: bool| -> Vec<Vec<u8>> {
            part.iter().filter(|(_, b)| b.is_raw == raw && !b.is_large()).map(|(_, b)| b.data.to_vec()).collect()
        };
        let signed = w.signer.secret.sign_message(&w.update.serialize(), crate::keys::SigningDomain::Pointer)?;
        writers.push(bulk::WriterCommit {
            writer: w.writer.clone(),
            cbor_blocks: inline(false),
            raw_blocks: inline(true),
            pre_written: pre_written.clone(),
            pointer: Some(SignedPointerUpdate::new(w.writer.clone(), signed)),
            block_list_signature: None,
        });
    }
    send_bulk_commit(target.as_ref(), owner, bulk::BulkCommit { tid, writers }, signers, roots).await
}

/// Make sure the blocks too large to travel inline are written under `tid`, writing those
/// that weren't written ahead in batches with bounded concurrency.
async fn pre_write(
    target: &Arc<dyn ContentAddressedStorage>,
    owner: &PublicKeyHash,
    signers: &Signers<'_>,
    signer: &SigningPrivateKeyAndPublicHash,
    part: &[(Cid, &BufferedBlock)],
    tid: &TransactionId,
) -> Result<Vec<Cid>> {
    let (mut cids, mut to_write) = (Vec::new(), Vec::new());
    for (cid, b) in part.iter().filter(|(_, b)| b.is_large()) {
        cids.push(cid.clone());
        if let Some(ahead) = b.ahead.clone() {
            let written = ahead.clone().result().await;
            // anything written under another transaction could be gone by the time this lands
            if matches!(ahead.tid.get(), Some(Ok(t)) if t == tid) {
                match written {
                    Ok(()) => continue,
                    // refused if its writer didn't exist yet
                    Err(_) if signers.is_new(&b.writer) => {}
                    // writing it again would get past a quota: a refusal gives the next write some slack
                    Err(e) => return Err(e),
                }
            }
        }
        to_write.push(b.data.clone());
    }
    let sem = Arc::new(tokio::sync::Semaphore::new(MAX_CONCURRENT_BATCH_UPLOADS));
    let mut handles = Vec::new();
    for batch in to_write.chunks(MAX_BLOCK_AUTHS) {
        let (target, owner, signer, tid, sem, batch) =
            (target.clone(), owner.clone(), signer.clone(), tid.clone(), sem.clone(), batch.iter().map(|b| b.to_vec()).collect());
        handles.push(tokio::spawn(async move {
            let _permit = sem.acquire_owned().await.unwrap();
            target.put_raw_batch(&owner, &signer, batch, &tid).await
        }));
    }
    for h in handles {
        h.await.map_err(|e| Error::Protocol(format!("block write task panicked: {e}")))??;
    }
    Ok(cids)
}

/// The inline bytes a commit may carry, leaving room for its framing.
const MAX_BULK_INLINE: usize = bulk::MAX_BULK_COMMIT_SIZE - 64 * 1024;

async fn send_bulk_commit(
    target: &dyn ContentAddressedStorage,
    owner: &PublicKeyHash,
    commit: bulk::BulkCommit,
    signers: &Signers<'_>,
    roots: &[Option<Cid>],
) -> Result<()> {
    if commit.inline_size() <= MAX_BULK_INLINE
        && commit.block_count() + commit.pre_written_count() <= bulk::MAX_BULK_COMMIT_BLOCKS
    {
        target.bulk_commit(owner, &commit).await?;
        return Ok(());
    }
    // A commit too big for one call goes as several, of which only the last carries
    // the pointer updates; the earlier ones are held by a transaction until it lands.
    let started = commit.tid.is_none();
    let tid = match &commit.tid {
        Some(t) => t.clone(),
        None => target.start_transaction(owner).await?,
    };
    let (blocks_only, last) = split(commit, signers, roots, &tid)?;
    for call in &blocks_only {
        target.bulk_commit(owner, call).await?;
    }
    target.bulk_commit(owner, &last).await?;
    if started {
        target.close_transaction(owner, &tid).await?;
    }
    Ok(())
}

/// One inline block of a writer's commit, with its hash.
struct InlineBlock {
    cid: Cid,
    data: Vec<u8>,
    is_raw: bool,
}

/// Breadth first from the root, so a block never comes before the block linking to
/// it: any prefix of this order is then reachable from the root on its own.
fn from_root_first(blocks: Vec<InlineBlock>, root: &Option<Cid>) -> Vec<InlineBlock> {
    let mut by_hash: HashMap<Cid, InlineBlock> = blocks.into_iter().map(|b| (b.cid.clone(), b)).collect();
    let mut ordered = Vec::with_capacity(by_hash.len());
    let mut queue: VecDeque<Cid> = root.iter().cloned().collect();
    while let Some(next) = queue.pop_front() {
        let block = match by_hash.remove(&next) {
            Some(b) => b,
            None => continue,
        };
        if !block.is_raw {
            if let Ok(cbor) = CborObject::from_bytes(&block.data) {
                for link in cbor.links() {
                    if let Ok(c) = Cid::cast(&link) {
                        queue.push_back(c);
                    }
                }
            }
        }
        ordered.push(block);
    }
    // anything the root doesn't reach can only be deferred; the server rejects it either way
    ordered.extend(by_hash.into_values());
    ordered
}

/// Split an oversized commit: the final call takes the top of each writer's tree
/// plus the pointer updates, and the rest go ahead in blocks-only calls.
fn split(
    commit: bulk::BulkCommit,
    signers: &Signers<'_>,
    roots: &[Option<Cid>],
    tid: &TransactionId,
) -> Result<(Vec<bulk::BulkCommit>, bulk::BulkCommit)> {
    let mut budget = MAX_BULK_INLINE;
    // the pre-written hashes ride along on the final call, and count against it too
    let mut count_budget = bulk::MAX_BULK_COMMIT_BLOCKS.saturating_sub(commit.pre_written_count());
    let n = commit.writers.len();
    let mut last_writers: Vec<Option<bulk::WriterCommit>> = (0..n).map(|_| None).collect();
    let mut deferred: Vec<(PublicKeyHash, Vec<InlineBlock>)> = Vec::new();
    // a new writer's blocks are only taken in the call carrying the update that owns it,
    // so new writers fill the final call first
    let mut indexed: Vec<(usize, bulk::WriterCommit)> = commit.writers.into_iter().enumerate().collect();
    indexed.sort_by_key(|(_, w)| !signers.is_new(&w.writer));
    for (i, w) in indexed {
        let mut inline = Vec::with_capacity(w.block_count());
        for (data, is_raw) in w.cbor_blocks.into_iter().map(|b| (b, false)).chain(w.raw_blocks.into_iter().map(|b| (b, true))) {
            inline.push(InlineBlock { cid: build_cid(peergos_crypto::hash::sha256(&data), is_raw)?, data, is_raw });
        }
        let mut ordered = from_root_first(inline, &roots[i]).into_iter();
        let (mut cbor, mut raw) = (Vec::new(), Vec::new());
        let mut rest = Vec::new();
        for b in ordered.by_ref() {
            if b.data.len() <= budget && count_budget > 0 {
                budget -= b.data.len();
                count_budget -= 1;
                if b.is_raw { raw.push(b.data) } else { cbor.push(b.data) }
            } else {
                rest.push(b);
                break;
            }
        }
        rest.extend(ordered);
        last_writers[i] = Some(bulk::WriterCommit {
            writer: w.writer.clone(),
            cbor_blocks: cbor,
            raw_blocks: raw,
            pre_written: w.pre_written,
            pointer: w.pointer,
            block_list_signature: None,
        });
        if !rest.is_empty() {
            deferred.push((w.writer, rest));
        }
    }

    let mut calls: Vec<Vec<bulk::WriterCommit>> = Vec::new();
    let (mut used, mut count) = (0usize, 0usize);
    for (writer, blocks) in deferred {
        let signer = signers.signer(&writer);
        let seq = signers.next_sequence(&writer);
        let mut groups: Vec<Vec<InlineBlock>> = Vec::new();
        let mut group_size = 0;
        for b in blocks {
            if groups.is_empty() || group_size + b.data.len() > MAX_BULK_INLINE || groups.last().unwrap().len() >= bulk::MAX_BULK_COMMIT_BLOCKS {
                groups.push(Vec::new());
                group_size = 0;
            }
            group_size += b.data.len();
            groups.last_mut().unwrap().push(b);
        }
        for group in groups {
            let size: usize = group.iter().map(|b| b.data.len()).sum();
            if calls.is_empty() || (used > 0 && (used + size > MAX_BULK_INLINE || count + group.len() > bulk::MAX_BULK_COMMIT_BLOCKS)) {
                calls.push(Vec::new());
                used = 0;
                count = 0;
            }
            used += size;
            count += group.len();
            let (cbor, raw): (Vec<InlineBlock>, Vec<InlineBlock>) = group.into_iter().partition(|b| !b.is_raw);
            let in_order: Vec<Cid> = cbor.iter().chain(raw.iter()).map(|b| b.cid.clone()).collect();
            let sig = signer.secret.sign_message(&bulk::WriterCommit::block_list_payload(&in_order, seq), crate::keys::SigningDomain::BlockList)?;
            calls.last_mut().unwrap().push(bulk::WriterCommit {
                writer: writer.clone(),
                cbor_blocks: cbor.into_iter().map(|b| b.data).collect(),
                raw_blocks: raw.into_iter().map(|b| b.data).collect(),
                pre_written: Vec::new(),
                pointer: None,
                block_list_signature: Some(sig),
            });
        }
    }
    let blocks_only = calls
        .into_iter()
        .filter(|c| !c.is_empty())
        .map(|writers| bulk::BulkCommit { tid: Some(tid.clone()), writers })
        .collect();
    Ok((blocks_only, bulk::BulkCommit { tid: commit.tid, writers: last_writers.into_iter().flatten().collect() }))
}

// ---------------------------------------------------------------------------
// Coordinator
// ---------------------------------------------------------------------------

/// Ties a [`BufferedStorage`] and [`BufferedPointers`] together with commit gating,
/// mirroring `BufferedNetworkAccess`. Buffer a batch of filesystem operations
/// against `storage()` / `pointers()`, then `commit()` to flush in bulk.
pub struct BufferedNetwork {
    blocks: Arc<BufferedStorage>,
    pointers: Arc<BufferedPointers>,
    committer: Committer,
    buffer_size: usize,
    safe_to_commit: Arc<AtomicBool>,
}

/// The buffered-block threshold before an auto-flush, matching Java's main
/// buffered client (`NetworkAccess.buildBuffered`: 20 MiB).
pub const DEFAULT_BUFFER_SIZE: usize = 20 * 1024 * 1024;

/// Default number of blocks kept in the read cache.
pub const DEFAULT_READ_CACHE_SIZE: usize = 1000;

impl BufferedNetwork {
    /// A buffered network with Java's default 20 MiB flush threshold.
    pub fn with_defaults(
        target_storage: Arc<dyn ContentAddressedStorage>,
        target_pointers: Arc<dyn MutablePointers>,
    ) -> BufferedNetwork {
        BufferedNetwork::new(target_storage, target_pointers, DEFAULT_BUFFER_SIZE, DEFAULT_READ_CACHE_SIZE)
    }

    pub fn new(
        target_storage: Arc<dyn ContentAddressedStorage>,
        target_pointers: Arc<dyn MutablePointers>,
        buffer_size: usize,
        read_cache_size: usize,
    ) -> BufferedNetwork {
        let blocks = Arc::new(BufferedStorage::new(target_storage, read_cache_size));
        let safe_to_commit = Arc::new(AtomicBool::new(true));
        let committer = Committer {
            blocks: blocks.clone(),
            pointers: target_pointers,
            updates: Default::default(),
            turn: Default::default(),
            background_failure: Default::default(),
        };
        let pointers = Arc::new(BufferedPointers::with_auto_commit(committer.clone(), buffer_size, safe_to_commit.clone()));
        BufferedNetwork { blocks, pointers, committer, buffer_size, safe_to_commit }
    }

    /// The buffered block store to pass as `store` to filesystem operations.
    pub fn storage(&self) -> Arc<BufferedStorage> {
        self.blocks.clone()
    }
    /// The buffered pointers to pass as `mutable` to filesystem operations.
    pub fn pointers(&self) -> Arc<BufferedPointers> {
        self.pointers.clone()
    }

    pub fn buffered_size(&self) -> usize {
        self.blocks.total_size()
    }
    pub fn is_full(&self) -> bool {
        self.buffered_size() >= self.buffer_size
    }
    pub fn disable_commits(&self) {
        self.safe_to_commit.store(false, Ordering::SeqCst);
    }
    pub fn enable_commits(&self) {
        self.safe_to_commit.store(true, Ordering::SeqCst);
    }

    /// Commit only when it is both safe and the buffer is full (`maybeCommit`).
    pub async fn maybe_commit(&self, owner: &PublicKeyHash) -> Result<bool> {
        if self.safe_to_commit.load(Ordering::SeqCst) && self.is_full() {
            self.commit(owner).await?;
            return Ok(true);
        }
        Ok(false)
    }

    /// Flush all buffered blocks and pointer updates (`commit`): GC blocks to the
    /// committed roots, bulk-write them, then commit the pointers. Each owner's
    /// writes go to that owner's server. Waits for a commit in the background, and fails
    /// if that did. What a failed commit didn't apply stays buffered.
    pub async fn commit(&self, _owner: &PublicKeyHash) -> Result<()> {
        self.committer.commit().await
    }

    pub fn force_clear(&self) {
        self.blocks.clear();
        self.pointers.clear();
    }

    /// Mark the start of an update, to discard its buffered writes if it fails.
    pub fn checkpoint(&self) -> Checkpoint {
        self.pointers.checkpoint()
    }

    /// Discard the pointer updates buffered since `cp`, e.g. after the update that
    /// made them failed part way, so a later commit doesn't send half of it. Blocks
    /// they alone reference are dropped when the buffer is next committed. Waits for a
    /// commit in the background, so what is read next includes what it wrote.
    pub async fn rollback(&self, cp: &Checkpoint) {
        let _turn = self.committer.turn().await;
        // whatever that commit failed to write is buffered again, so is in the next one
        self.committer.background_failure.lock().unwrap().take();
        self.pointers.rollback(cp);
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::keys::{PublicSigningKey, SecretSigningKey};
    use crate::ram::RamStorage;

    /// Records the owner every write and pointer update is sent under.
    #[derive(Default)]
    struct Recording {
        ram: RamStorage,
        puts: Mutex<Vec<PublicKeyHash>>,
        pointers: Mutex<Vec<(PublicKeyHash, PublicKeyHash)>>,
        targets: Mutex<HashMap<PublicKeyHash, Vec<u8>>>,
        /// The raw blocks written, and the transaction each was written under.
        raw: Mutex<Vec<(Vec<u8>, String)>>,
        transactions: std::sync::atomic::AtomicUsize,
        closed: Mutex<Vec<String>>,
        /// Cbor writes wait here while it is held.
        gate: tokio::sync::Mutex<()>,
        failing_cbor_puts: std::sync::atomic::AtomicUsize,
        failing_raw_puts: std::sync::atomic::AtomicUsize,
        failing_transactions: std::sync::atomic::AtomicUsize,
    }

    fn take_one(n: &std::sync::atomic::AtomicUsize) -> bool {
        n.fetch_update(Ordering::SeqCst, Ordering::SeqCst, |n| n.checked_sub(1)).is_ok()
    }

    #[async_trait]
    impl ContentAddressedStorage for Recording {
        async fn id(&self) -> Result<Cid> {
            self.ram.id().await
        }
        async fn ids(&self) -> Result<Vec<Cid>> {
            self.ram.ids().await
        }
        async fn start_transaction(&self, owner: &PublicKeyHash) -> Result<TransactionId> {
            let _ = owner;
            if take_one(&self.failing_transactions) {
                return Err(Error::Http("no transaction".into()));
            }
            Ok(TransactionId(self.transactions.fetch_add(1, Ordering::SeqCst).to_string()))
        }
        async fn close_transaction(&self, owner: &PublicKeyHash, tid: &TransactionId) -> Result<bool> {
            let _ = owner;
            self.closed.lock().unwrap().push(tid.0.clone());
            Ok(true)
        }
        async fn get(&self, owner: &PublicKeyHash, hash: &Cid, bat: Option<&BatWithId>) -> Result<Option<CborObject>> {
            self.ram.get(owner, hash, bat).await
        }
        async fn get_raw(&self, owner: &PublicKeyHash, hash: &Cid, bat: Option<&BatWithId>) -> Result<Option<Vec<u8>>> {
            self.ram.get_raw(owner, hash, bat).await
        }
        async fn put(&self, owner: &PublicKeyHash, writer: &PublicKeyHash, s: Vec<Vec<u8>>, b: Vec<Vec<u8>>, tid: &TransactionId) -> Result<Vec<Cid>> {
            self.puts.lock().unwrap().push(owner.clone());
            let _open = self.gate.lock().await;
            if take_one(&self.failing_cbor_puts) {
                return Err(Error::Http("status 500: cbor refused".into()));
            }
            self.ram.put(owner, writer, s, b, tid).await
        }
        async fn put_raw(&self, owner: &PublicKeyHash, writer: &PublicKeyHash, s: Vec<Vec<u8>>, b: Vec<Vec<u8>>, tid: &TransactionId) -> Result<Vec<Cid>> {
            self.puts.lock().unwrap().push(owner.clone());
            if take_one(&self.failing_raw_puts) {
                return Err(Error::QuotaExceeded("full".into()));
            }
            self.raw.lock().unwrap().extend(b.iter().map(|b| (b.clone(), tid.0.clone())));
            self.ram.put_raw(owner, writer, s, b, tid).await
        }
        async fn get_size(&self, owner: &PublicKeyHash, block: &Multihash) -> Result<Option<u64>> {
            self.ram.get_size(owner, block).await
        }
        async fn get_secret_link(&self, owner: &PublicKeyHash, label: &str) -> Result<CborObject> {
            self.ram.get_secret_link(owner, label).await
        }
    }

    #[async_trait]
    impl MutablePointers for Recording {
        async fn set_pointer(&self, owner: &PublicKeyHash, writer: &PublicKeyHash, p: Vec<u8>) -> Result<bool> {
            let parse = |p: &[u8]| PointerUpdate::from_cbor(&CborObject::from_bytes(&p[64..]).unwrap()).unwrap();
            let mut targets = self.targets.lock().unwrap();
            let current = targets.get(writer).and_then(|p| parse(p).updated);
            if parse(&p).original != current {
                return Ok(false);
            }
            targets.insert(writer.clone(), p);
            self.pointers.lock().unwrap().push((owner.clone(), writer.clone()));
            Ok(true)
        }
        async fn set_pointers(&self, _o: &PublicKeyHash, _u: Vec<SignedPointerUpdate>) -> Result<bool> {
            Ok(true)
        }
        async fn get_pointer(&self, _o: &PublicKeyHash, w: &PublicKeyHash) -> Result<Option<Vec<u8>>> {
            Ok(self.targets.lock().unwrap().get(w).cloned())
        }
    }

    fn signer(seed: u8) -> SigningPrivateKeyAndPublicHash {
        let (pk, sk) = peergos_crypto::sign::keypair_from_seed(&[seed; 32]).unwrap();
        SigningPrivateKeyAndPublicHash::new(PublicSigningKey::new(pk.to_vec()).hash().unwrap(), SecretSigningKey::new(sk.to_vec()))
    }

    /// One batch writing into two owners' spaces sends each owner's blocks and
    /// pointer to that owner.
    #[tokio::test]
    async fn each_owners_writes_go_to_that_owner() {
        let target = Arc::new(Recording::default());
        let net = BufferedNetwork::new(target.clone(), target.clone(), usize::MAX, 0);
        let (alice, bob) = (signer(1), signer(2));
        let tid = TransactionId("t".into());
        for (s, byte) in [(&alice, 1u8), (&bob, 2u8)] {
            let owner = &s.public_key_hash;
            let cid = net.storage().put(owner, owner, vec![vec![0]], vec![CborObject::Long(byte as i64).to_bytes()], &tid).await.unwrap()[0].clone();
            net.pointers().set_pointer_update(owner, s, &PointerUpdate::new(None, Some(cid), Some(1))).await.unwrap();
        }
        net.commit(&alice.public_key_hash).await.unwrap();

        assert_eq!(*target.puts.lock().unwrap(), vec![alice.public_key_hash.clone(), bob.public_key_hash.clone()]);
        assert_eq!(
            *target.pointers.lock().unwrap(),
            vec![
                (alice.public_key_hash.clone(), alice.public_key_hash.clone()),
                (bob.public_key_hash.clone(), bob.public_key_hash.clone())
            ]
        );
        assert!(net.storage().is_empty() && net.pointers().is_empty());
    }

    const BUFFER: usize = 1000;
    const LARGE: usize = MAX_SMALL_BLOCK_SIZE;

    /// Point `s` at a new root of `size` bytes linking to `links`, through the buffer.
    async fn write(net: &BufferedNetwork, s: &SigningPrivateKeyAndPublicHash, fill: u8, size: usize, links: &[Cid]) -> Result<Cid> {
        let owner = &s.public_key_hash;
        let block = CborObject::List(
            std::iter::once(CborObject::ByteString(vec![fill; size]))
                .chain(links.iter().map(|l| CborObject::MerkleLink(l.to_bytes())))
                .collect(),
        );
        let cid = net.storage().put(owner, owner, vec![vec![0]], vec![block.to_bytes()], &TransactionId("t".into())).await?.remove(0);
        let current = net.pointers().get_pointer_target(owner, owner, net.storage().as_ref()).await?;
        let update = PointerUpdate::new(current.updated, Some(cid.clone()), PointerUpdate::increment(current.sequence));
        net.pointers().set_pointer_update(owner, s, &update).await?;
        Ok(cid)
    }

    async fn put_large(net: &BufferedNetwork, s: &SigningPrivateKeyAndPublicHash, fill: u8) -> Cid {
        let owner = &s.public_key_hash;
        net.storage().put_raw_batch(owner, s, vec![vec![fill; LARGE]], &TransactionId("t".into())).await.unwrap().remove(0)
    }

    async fn settle() {
        for _ in 0..200 {
            tokio::task::yield_now().await;
        }
    }

    async fn target_of(target: &Arc<Recording>, s: &SigningPrivateKeyAndPublicHash) -> PointerUpdate {
        target.get_pointer_target(&s.public_key_hash, &s.public_key_hash, target.as_ref()).await.unwrap()
    }

    /// A full buffer commits while the next one fills, and neither loses anything.
    #[tokio::test]
    async fn a_full_buffer_commits_in_the_background() {
        let target = Arc::new(Recording::default());
        let net = BufferedNetwork::new(target.clone(), target.clone(), BUFFER, 0);
        let s = signer(1);
        let owner = &s.public_key_hash;
        let gate = target.gate.lock().await;
        let first = write(&net, &s, 1, BUFFER, &[]).await.unwrap();
        settle().await;
        assert!(net.storage().is_empty(), "the commit took the buffer");
        assert_eq!(target_of(&target, &s).await.updated, None, "the commit hasn't landed");
        assert!(net.storage().get_raw(owner, &first, None).await.unwrap().is_some(), "what it took can still be read");

        let second = write(&net, &s, 2, 10, &[]).await.unwrap();
        drop(gate);
        settle().await;
        assert_eq!(target_of(&target, &s).await.updated, Some(first.clone()));
        assert!(net.storage().has_buffered_block(&second));
        net.commit(owner).await.unwrap();
        let landed = target_of(&target, &s).await;
        assert_eq!((landed.original, landed.updated, landed.sequence), (Some(first), Some(second.clone()), Some(2)));
        assert!(target.ram.get_raw(owner, &second, None).await.unwrap().is_some());
        assert!(net.storage().is_empty() && net.pointers().is_empty());
    }

    /// The next commit fails with a background commit's error, and the one after it sends
    /// everything.
    #[tokio::test]
    async fn a_background_failure_fails_the_next_commit() {
        let target = Arc::new(Recording::default());
        let net = BufferedNetwork::new(target.clone(), target.clone(), BUFFER, 0);
        let s = signer(1);
        let owner = &s.public_key_hash;
        target.failing_cbor_puts.store(1, Ordering::SeqCst);
        let first = write(&net, &s, 1, BUFFER, &[]).await.unwrap();
        let second = write(&net, &s, 2, 10, &[first.clone()]).await.unwrap();
        let e = net.commit(owner).await.unwrap_err();
        assert!(e.to_string().contains("cbor refused"), "{e}");
        assert_eq!(target_of(&target, &s).await.updated, None);

        net.commit(owner).await.unwrap();
        assert_eq!(target_of(&target, &s).await.updated, Some(second));
        assert!(target.ram.get_raw(owner, &first, None).await.unwrap().is_some());
    }

    /// Rolling back an update keeps what earlier ones buffered, also when a commit landed
    /// after the checkpoint was taken.
    #[tokio::test]
    async fn a_rollback_after_a_background_commit_keeps_earlier_updates() {
        let target = Arc::new(Recording::default());
        let net = BufferedNetwork::new(target.clone(), target.clone(), BUFFER, 0);
        let s = signer(1);
        let gate = target.gate.lock().await;
        write(&net, &s, 1, BUFFER, &[]).await.unwrap();
        let kept = write(&net, &s, 2, 10, &[]).await.unwrap();
        let cp = net.checkpoint();
        write(&net, &s, 3, 10, &[]).await.unwrap();
        drop(gate);
        settle().await;
        net.rollback(&cp).await;
        net.commit(&s.public_key_hash).await.unwrap();
        assert_eq!(target_of(&target, &s).await.updated, Some(kept));
    }

    /// As above, where the commit failed, so what it took is buffered again.
    #[tokio::test]
    async fn a_rollback_after_a_failed_background_commit_keeps_earlier_updates() {
        let target = Arc::new(Recording::default());
        let net = BufferedNetwork::new(target.clone(), target.clone(), BUFFER, 0);
        let s = signer(1);
        target.failing_cbor_puts.store(1, Ordering::SeqCst);
        let kept = write(&net, &s, 1, 10, &[]).await.unwrap();
        let cp = net.checkpoint();
        write(&net, &s, 2, BUFFER, &[]).await.unwrap();
        net.rollback(&cp).await;
        net.commit(&s.public_key_hash).await.unwrap();
        assert_eq!(target_of(&target, &s).await.updated, Some(kept));
    }

    /// Large blocks are sent as they are buffered, under the transaction the commit closes.
    #[tokio::test]
    async fn large_blocks_are_written_ahead() {
        let target = Arc::new(Recording::default());
        let net = BufferedNetwork::new(target.clone(), target.clone(), usize::MAX, 0);
        let s = signer(1);
        for round in 0..2u8 {
            let cid = put_large(&net, &s, round).await;
            settle().await;
            assert_eq!(target.raw.lock().unwrap().len(), round as usize + 1, "written before any commit");
            assert_eq!(target.closed.lock().unwrap().len(), round as usize);
            write(&net, &s, round, 10, &[cid]).await.unwrap();
            net.commit(&s.public_key_hash).await.unwrap();
            let raw = target.raw.lock().unwrap().clone();
            assert_eq!(raw.len(), round as usize + 1, "not written again");
            assert_eq!(target.closed.lock().unwrap().last(), Some(&raw[round as usize].1));
        }
    }

    #[tokio::test]
    async fn a_refused_write_ahead_fails_the_commit() {
        let target = Arc::new(Recording::default());
        let net = BufferedNetwork::new(target.clone(), target.clone(), usize::MAX, 0);
        let s = signer(1);
        write(&net, &s, 1, 10, &[]).await.unwrap();
        net.commit(&s.public_key_hash).await.unwrap();
        target.failing_raw_puts.store(1, Ordering::SeqCst);
        let cid = put_large(&net, &s, 2).await;
        write(&net, &s, 2, 10, &[cid]).await.unwrap();
        assert!(matches!(net.commit(&s.public_key_hash).await, Err(Error::QuotaExceeded(_))));
        assert!(target.raw.lock().unwrap().is_empty());
    }

    /// The server refuses a writer's blocks until the commit creating it, so those are
    /// written again.
    #[tokio::test]
    async fn a_new_writers_refused_write_ahead_is_written_again() {
        let target = Arc::new(Recording::default());
        let net = BufferedNetwork::new(target.clone(), target.clone(), usize::MAX, 0);
        let s = signer(1);
        target.failing_raw_puts.store(1, Ordering::SeqCst);
        let cid = put_large(&net, &s, 1).await;
        settle().await;
        let root = write(&net, &s, 1, 10, &[cid]).await.unwrap();
        net.commit(&s.public_key_hash).await.unwrap();
        assert_eq!(target.raw.lock().unwrap().len(), 1);
        assert_eq!(target_of(&target, &s).await.updated, Some(root));
    }

    #[tokio::test]
    async fn a_write_ahead_without_a_transaction_is_written_again() {
        let target = Arc::new(Recording::default());
        let net = BufferedNetwork::new(target.clone(), target.clone(), usize::MAX, 0);
        let s = signer(1);
        write(&net, &s, 1, 10, &[]).await.unwrap();
        net.commit(&s.public_key_hash).await.unwrap();
        target.failing_transactions.store(1, Ordering::SeqCst);
        let cid = put_large(&net, &s, 2).await;
        settle().await;
        assert!(target.raw.lock().unwrap().is_empty());
        let root = write(&net, &s, 2, 10, &[cid]).await.unwrap();
        net.commit(&s.public_key_hash).await.unwrap();
        assert_eq!(target.raw.lock().unwrap().len(), 1);
        assert_eq!(target_of(&target, &s).await.updated, Some(root));
    }
}
