//! In-process mock Peergos server: a [`MockPoster`] implementing [`HttpPoster`],
//! backed by in-memory state, enough to run the client's tests without a live Java
//! server. Every server call the client makes goes through `HttpPoster::{get,post}`,
//! so we parse the URL + body and service it from memory. See `server.md`.
//!
//! Covers storage (blocks, champ lookup, transactions, id, secret-link reads),
//! mutable pointers (CAS), signup + login, space usage, social follow-requests,
//! BATs, and link-host — enough to run the client's end-to-end tests in-process.

use async_trait::async_trait;
use peergos_cbor::{Cborable, CborObject};
use peergos_core::error::{Error, Result};
use peergos_core::keys::{PublicKeyHash, PublicSigningKey, SigningDomain, HYBRID_SIGNATURE_BYTES};
use peergos_core::mutable::{PointerUpdate, SignedPointerUpdate, MUTABLE_POINTERS_URL};
use peergos_core::poster::HttpPoster;
use peergos_core::storage::{
    champ_lookup_local, BlockWriteGroup, ChunkMirrorCap, ContentAddressedStorage, TransactionId,
    API_PREFIX,
};
use peergos_core::{build_cid, get_signing_key, hash_to_cid, identity_key_hasher, Champ, ChampWrapper, Payload, RamStorage};
use peergos_multiformats::Cid;
use peergos_core::bulk::{
    block_write_payload, BlockWriteBatch, BulkCommit, WriterCommit, MAX_BULK_COMMIT_BLOCKS, MAX_BULK_COMMIT_SIZE,
};
use std::collections::{HashMap, HashSet};
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex};

/// The in-memory state behind a mock server. Cheap to clone (`Arc`-shared), so a
/// single server can back a client's store, mutable pointers, and poster at once.
#[derive(Clone)]
pub struct MockServer {
    /// Content-addressed blocks (its own interior `Mutex`, so no lock is held
    /// across an await).
    blocks: Arc<RamStorage>,
    /// Mutable pointers: (owner, writer) → the last signed CAS payload.
    pointers: Arc<Mutex<HashMap<(Vec<u8>, Vec<u8>), Vec<u8>>>>,
    /// Registered accounts, keyed by username.
    accounts: Arc<Mutex<HashMap<String, Account>>>,
    /// Pending follow-request blobs, keyed by recipient identity.
    follow_requests: Arc<Mutex<HashMap<Vec<u8>, Vec<Vec<u8>>>>>,
    /// A stable fake node identity.
    server_id: Cid,
    /// Whether `bulk/commit` and `block/put/bulk/v2` exist, so a client's fallback
    /// for an older server can be tested.
    bulk_endpoints: Arc<AtomicBool>,
    auth_keys: Arc<AtomicBool>,
    /// Whether `setLogin` takes a condition, which an older server ignores.
    conditional_logins: Arc<AtomicBool>,
    /// Whether signup takes an SLH-DSA identity, which an older server finds too big.
    slhdsa_signups: Arc<AtomicBool>,
    /// Whether a pointer can be looked up under an identity its owner has replaced.
    serve_replaced: Arc<AtomicBool>,
    /// Requests to fail: path → (how many to let through first, how many to fail).
    failures: Arc<Mutex<HashMap<String, (usize, usize)>>>,
    /// Registered auth keys: (owner, key id) → (secret, expiry millis).
    registered_keys: Arc<Mutex<HashMap<(String, Vec<u8>), (Vec<u8>, i64)>>>,
    auth_key_registrations: Arc<std::sync::atomic::AtomicUsize>,
    key_authed: Arc<std::sync::atomic::AtomicUsize>,
    /// The path of every request, in order.
    requests: Arc<Mutex<Vec<String>>>,
    /// How many `bulk/commit` calls carried no pointer update: the early parts of a
    /// commit split because it was too big for one call.
    blocks_only_commits: Arc<std::sync::atomic::AtomicUsize>,
}

/// A registered user: their identity key hash, login data (encrypted entry
/// points, served by `getLogin`), and mirror BATs.
#[derive(Clone)]
struct Account {
    identity: PublicKeyHash,
    login: CborObject,
    bats: Vec<CborObject>,
    chain: Vec<CborObject>,
}

fn link_owner(link: &CborObject) -> Result<PublicKeyHash> {
    PublicKeyHash::from_cbor(link.get("owner").ok_or_else(|| Error::Protocol("claim chain missing owner".into()))?)
}

fn chain_owners(a: &Account) -> Vec<PublicKeyHash> {
    let owners: Vec<_> = a.chain.iter().filter_map(|l| link_owner(l).ok()).collect();
    if owners.is_empty() { vec![a.identity.clone()] } else { owners }
}

/// An identity's key, which its hash holds.
fn inline_key(identity: &PublicKeyHash) -> Result<PublicSigningKey> {
    PublicSigningKey::from_cbor(&CborObject::from_bytes(identity.target.get_hash())?)
}

/// Check a link's claim is to `username`, as `Claim.build` signs it.
fn verify_claim(username: &str, owner: &PublicKeyHash, link: &CborObject) -> Result<()> {
    let invalid = || Error::Http("status 400: Invalid username claim".into());
    let claim = link.get("claim").and_then(|c| c.as_list()).filter(|c| c.len() == 4).ok_or_else(invalid)?;
    let expiry = claim[1].as_string().ok_or_else(invalid)?;
    let providers = claim[2].as_list().ok_or_else(invalid)?;
    if claim[0].as_string() != Some(username) {
        return Err(invalid());
    }
    let mut expected = Vec::new();
    for s in [username, expiry] {
        expected.extend_from_slice(&(s.chars().count() as u32).to_be_bytes());
        expected.extend_from_slice(s.as_bytes());
    }
    expected.extend_from_slice(&(providers.len() as u32).to_be_bytes());
    for p in providers {
        let p = p.as_bytes().ok_or_else(invalid)?;
        expected.extend_from_slice(&(p.len() as u32).to_be_bytes());
        expected.extend_from_slice(p);
    }
    let signed = inline_key(owner)?.unsign_message(claim[3].as_bytes().ok_or_else(invalid)?, SigningDomain::UsernameClaim)?;
    if signed != expected {
        return Err(invalid());
    }
    Ok(())
}

impl Default for MockServer {
    fn default() -> Self {
        MockServer::new()
    }
}

impl MockServer {
    pub fn new() -> MockServer {
        MockServer {
            blocks: Arc::new(RamStorage::new()),
            pointers: Arc::new(Mutex::new(HashMap::new())),
            accounts: Arc::new(Mutex::new(HashMap::new())),
            follow_requests: Arc::new(Mutex::new(HashMap::new())),
            // A deterministic non-identity CID; its Display round-trips through the
            // client's `Cid::decode_peer_id`.
            server_id: build_cid(vec![7u8; 32], false).expect("server id"),
            bulk_endpoints: Arc::new(AtomicBool::new(true)),
            auth_keys: Arc::new(AtomicBool::new(true)),
            conditional_logins: Arc::new(AtomicBool::new(true)),
            slhdsa_signups: Arc::new(AtomicBool::new(true)),
            serve_replaced: Arc::new(AtomicBool::new(true)),
            failures: Arc::new(Mutex::new(HashMap::new())),
            registered_keys: Arc::new(Mutex::new(HashMap::new())),
            auth_key_registrations: Arc::new(std::sync::atomic::AtomicUsize::new(0)),
            key_authed: Arc::new(std::sync::atomic::AtomicUsize::new(0)),
            requests: Arc::new(Mutex::new(Vec::new())),
            blocks_only_commits: Arc::new(std::sync::atomic::AtomicUsize::new(0)),
        }
    }

    /// Answer `bulk/commit` and `block/put/bulk/v2` with a 404, as a server that
    /// predates them does.
    pub fn disable_bulk_endpoints(&self) {
        self.bulk_endpoints.store(false, Ordering::SeqCst);
    }

    /// Answer `registerAuthKey` with a 404, as a server that can't take an SLH-DSA
    /// identity's signatures does.
    pub fn set_auth_keys(&self, enabled: bool) {
        self.auth_keys.store(enabled, Ordering::SeqCst);
    }

    /// Ignore the condition on a login write, as an older server does.
    pub fn set_conditional_logins(&self, enabled: bool) {
        self.conditional_logins.store(enabled, Ordering::SeqCst);
    }

    /// Refuse an SLH-DSA identity's signup as too big, as an older server does.
    pub fn set_slhdsa_signups(&self, enabled: bool) {
        self.slhdsa_signups.store(enabled, Ordering::SeqCst);
    }

    /// Find nothing under an identity its owner has replaced.
    pub fn set_serve_replaced(&self, enabled: bool) {
        self.serve_replaced.store(enabled, Ordering::SeqCst);
    }

    /// Fail `count` requests to `path` after letting `skip` through, without acting on them.
    pub fn fail_requests(&self, path: &str, skip: usize, count: usize) {
        self.failures.lock().unwrap().insert(path.to_string(), (skip, count));
    }

    fn fails(&self, path: &str) -> bool {
        match self.failures.lock().unwrap().get_mut(path) {
            Some((skip, _)) if *skip > 0 => {
                *skip -= 1;
                false
            }
            Some((_, count)) if *count > 0 => {
                *count -= 1;
                true
            }
            _ => false,
        }
    }

    /// The identities `username`'s chain has named, the current one last.
    pub fn identities(&self, username: &str) -> Vec<PublicKeyHash> {
        self.accounts.lock().unwrap().get(username).map(chain_owners).unwrap_or_default()
    }

    /// The encrypted entry points stored for `username`.
    pub fn stored_login(&self, username: &str) -> Option<CborObject> {
        self.accounts.lock().unwrap().get(username).map(|a| a.login.clone())
    }

    /// Replace `username`'s entry points unconditionally, as an older client's write does.
    pub fn store_login(&self, username: &str, login: CborObject) {
        if let Some(a) = self.accounts.lock().unwrap().get_mut(username) {
            a.login = login;
        }
    }

    /// An account's storage outlives its identity: the first and current of `owner`'s.
    fn owner_identities(&self, owner: &PublicKeyHash) -> (PublicKeyHash, PublicKeyHash) {
        for a in self.accounts.lock().unwrap().values() {
            let owners = chain_owners(a);
            if owners.contains(owner) {
                return (owners[0].clone(), a.identity.clone());
            }
        }
        (owner.clone(), owner.clone())
    }

    fn pointer_key(&self, owner: &PublicKeyHash, writer: &PublicKeyHash) -> (Vec<u8>, Vec<u8>) {
        (pkh_key(&self.owner_identities(owner).0), pkh_key(writer))
    }

    /// Forget every registered auth key, as a server that dropped them does.
    pub fn drop_auth_keys(&self) {
        self.registered_keys.lock().unwrap().clear();
    }

    /// How many auth keys have been registered.
    pub fn auth_key_registrations(&self) -> usize {
        self.auth_key_registrations.load(Ordering::SeqCst)
    }

    /// How many requests were authorised by an auth key rather than an identity.
    pub fn key_authed(&self) -> usize {
        self.key_authed.load(Ordering::SeqCst)
    }

    /// `TimeLimitedAuth`: an auth key's auth is checked against the key; an
    /// identity's signature is accepted unchecked, as elsewhere in the mock.
    fn check_auth(&self, owner: &PublicKeyHash, path: &str, q: &Query, body: &[u8]) -> Result<()> {
        let auth = match q.get("auth") {
            Some(h) => peergos_multiformats::bases::base16_decode(h).map_err(|e| Error::Http(format!("status 400: {e}")))?,
            None => body.to_vec(),
        };
        let Some(req) = peergos_core::auth_key::RequestAuth::parse(&auth) else {
            return Ok(());
        };
        let key = self.registered_keys.lock().unwrap().get(&(owner.to_string(), req.key_id.clone())).cloned();
        let (secret, expiry) = key.ok_or_else(|| Error::Http(format!("status 400: {}", peergos_core::auth_key::UNKNOWN)))?;
        if expiry <= now_millis() {
            return Err(Error::Http(format!("status 400: {}", peergos_core::auth_key::UNKNOWN)));
        }
        let expected = peergos_core::auth_key::compute_signature(&req.key_id, &secret, owner, path, &[], req.millis)?;
        if expected != req.signature {
            return Err(Error::Http("status 400: Invalid auth key signature".into()));
        }
        self.key_authed.fetch_add(1, Ordering::SeqCst);
        Ok(())
    }

    fn register_auth_key(&self, q: &Query, body: &[u8]) -> Result<Vec<u8>> {
        let username = q.get("username").unwrap_or_default();
        let identity = self
            .accounts
            .lock()
            .unwrap()
            .get(username)
            .map(|a| a.identity.clone())
            .ok_or_else(|| Error::Http("status 404: no such user".into()))?;
        let key = PublicSigningKey::from_cbor(&CborObject::from_bytes(identity.target.get_hash())?)?;
        let reg = key
            .unsign_message(body, peergos_core::SigningDomain::AuthKey)
            .map_err(|_| Error::Http("status 400: Invalid auth key registration".into()))?;
        let reg = peergos_core::auth_key::Registration::from_cbor(&CborObject::from_bytes(&reg)?)?;
        if reg.owner != identity || reg.server != self.server_id.to_bytes() {
            return Err(Error::Http("status 400: Invalid auth key registration".into()));
        }
        self.registered_keys.lock().unwrap().insert((identity.to_string(), reg.id), (reg.secret, reg.expiry_millis));
        self.auth_key_registrations.fetch_add(1, Ordering::SeqCst);
        Ok(CborObject::Boolean(true).to_bytes())
    }

    /// How many requests have been made to `path` (e.g. `api/v0/bulk/commit`).
    pub fn request_count(&self, path: &str) -> usize {
        self.requests.lock().unwrap().iter().filter(|p| p.as_str() == path).count()
    }

    /// How many blocks-only `bulk/commit` calls have been accepted.
    pub fn blocks_only_commits(&self) -> usize {
        self.blocks_only_commits.load(Ordering::SeqCst)
    }

    fn bulk_enabled(&self) -> bool {
        self.bulk_endpoints.load(Ordering::SeqCst)
    }

    /// A [`HttpPoster`] backed by this server, to hand to the client in place of a
    /// real HTTP poster.
    pub fn poster(&self) -> Arc<dyn HttpPoster> {
        Arc::new(MockPoster { server: self.clone() })
    }

    /// The `(poster, store, mutable)` a client needs, all backed by this server —
    /// drop-in for the `ReqwestPoster` + `HttpStorage` + `HttpMutablePointers` trio
    /// the examples build against a live server.
    pub fn connect(
        &self,
    ) -> (Arc<dyn HttpPoster>, Arc<dyn ContentAddressedStorage>, Arc<dyn peergos_core::mutable::MutablePointers>) {
        let poster = self.poster();
        let store: Arc<dyn ContentAddressedStorage> =
            Arc::new(peergos_core::HttpStorage::new(poster.clone(), true));
        let mutable: Arc<dyn peergos_core::mutable::MutablePointers> =
            Arc::new(peergos_core::mutable::HttpMutablePointers::new(poster.clone()));
        (poster, store, mutable)
    }

    // ---- request dispatch -------------------------------------------------

    async fn handle(&self, url: &str, body: Vec<u8>) -> Result<Vec<u8>> {
        let (path, query) = split_url(url);
        let path = path.strip_prefix('/').unwrap_or(path);
        self.requests.lock().unwrap().push(path.to_string());
        if self.fails(path) {
            return Err(Error::Http(format!("status 500: {path} failed")));
        }

        // Storage endpoints (api/v0/…).
        if let Some(rest) = path.strip_prefix(API_PREFIX) {
            return self.handle_storage(rest, &query, body).await;
        }
        // Mutable pointers (peergos/v0/mutable/…).
        if let Some(rest) = path.strip_prefix(MUTABLE_POINTERS_URL) {
            return self.handle_mutable(rest, &query, body).await;
        }
        // Core / PKI (peergos/v0/core/…).
        if let Some(rest) = path.strip_prefix("peergos/v0/core/") {
            return self.handle_core(rest, body).await;
        }
        // Login (peergos/v0/login/…).
        if let Some(rest) = path.strip_prefix("peergos/v0/login/") {
            return self.handle_login(rest, &query, body);
        }
        // Space usage (peergos/v0/storage/…).
        if let Some(rest) = path.strip_prefix("peergos/v0/storage/") {
            return self.handle_usage(rest, &query, body).await;
        }
        // Social follow requests (peergos/v0/social/…).
        if let Some(rest) = path.strip_prefix("peergos/v0/social/") {
            return self.handle_social(rest, &query, body);
        }
        // BATs (peergos/v0/bats/…).
        if let Some(rest) = path.strip_prefix("peergos/v0/bats/") {
            return self.handle_bats(rest, &query, body);
        }
        Err(Error::Http(format!("status 404: mock has no route for {path}")))
    }

    fn handle_social(&self, rest: &str, q: &Query, body: Vec<u8>) -> Result<Vec<u8>> {
        match rest {
            "followRequest" => {
                // Append the (blinded) blob to the recipient's inbox.
                let owner = pkh_key(&self.owner_identities(&q.pkh("owner")?).0);
                self.follow_requests.lock().unwrap().entry(owner).or_default().push(body);
                Ok(vec![1])
            }
            "getFollowRequests" => {
                // Response: [4-byte BE length][cbor list of blobs].
                self.check_auth(&q.pkh("owner")?, "peergos/v0/social/getFollowRequests", q, &body)?;
                let owner = pkh_key(&self.owner_identities(&q.pkh("owner")?).0);
                let map = self.follow_requests.lock().unwrap();
                // Each stored blob is a serialized blind-request cbor object.
                let items: Vec<CborObject> = map
                    .get(&owner)
                    .map(|v| v.iter().filter_map(|b| CborObject::from_bytes(b).ok()).collect())
                    .unwrap_or_default();
                let cbor = CborObject::List(items).to_bytes();
                let mut out = (cbor.len() as u32).to_be_bytes().to_vec();
                out.extend_from_slice(&cbor);
                Ok(out)
            }
            "removeFollowRequest" => {
                // body = identity.sign(blob); remove the matching blob.
                let (first, current) = self.owner_identities(&q.pkh("owner")?);
                let blob = inline_key(&current)?.unsign_message(&body, SigningDomain::FollowRequestRemoval)?;
                if let Some(queue) = self.follow_requests.lock().unwrap().get_mut(&pkh_key(&first)) {
                    queue.retain(|b| *b != blob);
                }
                Ok(vec![1])
            }
            other => Err(Error::Http(format!("status 404: mock social has no route for {other}"))),
        }
    }

    fn handle_bats(&self, rest: &str, q: &Query, body: Vec<u8>) -> Result<Vec<u8>> {
        match rest {
            "getUserBats" => {
                let username = q.get("username").unwrap_or_default();
                let identity = self.accounts.lock().unwrap().get(username).map(|a| a.identity.clone());
                if let Some(identity) = identity {
                    self.check_auth(&identity, "peergos/v0/bats/getUserBats", q, &body)?;
                }
                let bats = self
                    .accounts
                    .lock()
                    .unwrap()
                    .get(username)
                    .map(|a| a.bats.clone())
                    .unwrap_or_default();
                Ok(CborObject::List(bats).to_bytes())
            }
            "addBat" => Ok(vec![1]), // accepted; the mirror BAT already came in via signup
            other => Err(Error::Http(format!("status 404: mock bats has no route for {other}"))),
        }
    }

    async fn handle_usage(&self, rest: &str, q: &Query, body: Vec<u8>) -> Result<Vec<u8>> {
        match rest {
            // A generous fixed quota.
            "quota" => {
                self.check_auth(&q.pkh("owner")?, "peergos/v0/storage/quota", q, &body)?;
                Ok(CborObject::Long(10 * 1024 * 1024 * 1024).to_bytes())
            }
            "usage" => {
                let owner = q.pkh("owner")?;
                self.check_auth(&owner, "peergos/v0/storage/usage", q, &body)?;
                let bytes = self.reachable_usage(&owner).await? as i64;
                Ok(CborObject::Long(bytes).to_bytes())
            }
            other => Err(Error::Http(format!("status 404: mock storage has no route for {other}"))),
        }
    }

    /// Total bytes of the blocks reachable from all of `owner`'s pointers (walking
    /// each WriterData → champ → nodes → fragments, unique blocks only). Because the
    /// client's delete path repoints away from removed blocks, this reproduces the
    /// "delete returns usage to exactly the prior value" property without a real GC.
    async fn reachable_usage(&self, owner: &PublicKeyHash) -> Result<u64> {
        let owner_key = pkh_key(&self.owner_identities(owner).0);
        let mut stack: Vec<Cid> = Vec::new();
        {
            let map = self.pointers.lock().unwrap();
            for ((o, w), payload) in map.iter() {
                if *o == owner_key {
                    if let Ok(upd) = writer_of(w).and_then(|w| parse_pointer_update(&w, payload)) {
                        if let Some(cid) = upd.updated {
                            stack.push(cid);
                        }
                    }
                }
            }
        }
        let mut seen: std::collections::HashSet<Vec<u8>> = std::collections::HashSet::new();
        let mut total = 0u64;
        while let Some(cid) = stack.pop() {
            if !seen.insert(cid.to_bytes()) {
                continue;
            }
            let block = match self.blocks.get_raw(owner, &cid, None).await? {
                Some(b) => b,
                None => continue,
            };
            total += block.len() as u64;
            if !cid.is_raw() {
                if let Ok(cbor) = CborObject::from_bytes(&block) {
                    for link in cbor.links() {
                        if let Ok(c) = Cid::cast(&link) {
                            stack.push(c);
                        }
                    }
                }
            }
        }
        Ok(total)
    }

    async fn handle_core(&self, rest: &str, body: Vec<u8>) -> Result<Vec<u8>> {
        match rest {
            "signup" => {
                // body = serialize(username) bytes(chain) bytes(oplog) bytes(proof) serialize(token)
                let mut r = Reader::new(&body);
                let username = r.string()?;
                let chain = r.bytes()?;
                let oplog = r.bytes()?;
                let _proof = r.bytes()?; // PoW accepted at difficulty 0 for the mock
                let _token = r.string()?;

                if self.accounts.lock().unwrap().contains_key(&username) {
                    // Taken: a 4xx with an empty reason means "already exists" to the client.
                    return Err(Error::Http("status 409: ".into()));
                }
                let identity = PublicKeyHash::from_cbor(
                    CborObject::from_bytes(&chain)?
                        .get("owner")
                        .ok_or_else(|| Error::Protocol("claim chain missing owner".into()))?,
                )?;
                if !self.slhdsa_signups.load(Ordering::SeqCst) && identity.is_identity() && !identity.is_ed25519() {
                    return Err(Error::Http("status 400: Serialized byte[] too big".into()));
                }
                self.apply_oplog(&identity, &username, &oplog).await?;
                if let Some(a) = self.accounts.lock().unwrap().get_mut(&username) {
                    a.chain = vec![CborObject::from_bytes(&chain)?];
                }
                Ok(vec![1]) // readBoolean = success
            }
            "updateChain" => {
                // body = serialize(username) bytes(chain) bytes(proof) serialize(token)
                let mut r = Reader::new(&body);
                let username = r.string()?;
                let CborObject::List(chain) = CborObject::from_bytes(&r.bytes()?)? else {
                    return Err(Error::Http("status 400: Invalid chain".into()));
                };
                self.change_identity(&username, chain)?;
                Ok(vec![1])
            }
            "getChain" => {
                let username = Reader::new(&body).string()?;
                let chain = self.accounts.lock().unwrap().get(&username).map(|a| a.chain.clone()).unwrap_or_default();
                Ok(CborObject::List(chain).to_bytes())
            }
            "getPublicKey" => {
                // body = serialize_string(username); response [bool][len BE][cbor].
                let username = Reader::new(&body).string()?;
                match self.accounts.lock().unwrap().get(&username) {
                    Some(a) => {
                        let cbor = a.identity.to_cbor().to_bytes();
                        let mut out = vec![1u8];
                        out.extend_from_slice(&(cbor.len() as u32).to_be_bytes());
                        out.extend_from_slice(&cbor);
                        Ok(out)
                    }
                    None => Ok(vec![0]),
                }
            }
            other => Err(Error::Http(format!("status 404: mock core has no route for {other}"))),
        }
    }

    /// Replace an account's identity, if `update` is signed over by the one its chain names.
    fn change_identity(&self, username: &str, update: Vec<CborObject>) -> Result<()> {
        let invalid = |msg: &str| Error::Http(format!("status 400: Invalid chain: {msg}"));
        let [old, new] = update.as_slice() else { return Err(invalid("expected two links")) };
        let (old_id, new_id) = (link_owner(old)?, link_owner(new)?);
        verify_claim(username, &old_id, old)?;
        verify_claim(username, &new_id, new)?;
        let change = old.get("keychange").and_then(|c| c.as_bytes()).ok_or_else(|| invalid("no key change"))?;
        let signed = inline_key(&old_id)?.unsign_message(change, SigningDomain::KeyChange)?;
        if signed != new_id.to_cbor().to_bytes() {
            return Err(invalid("the key change is for another key"));
        }
        let mut accounts = self.accounts.lock().unwrap();
        let account = accounts.get_mut(username).ok_or_else(|| invalid("no such user"))?;
        if account.identity != old_id {
            return Err(invalid("not from the current identity"));
        }
        account.chain.pop();
        account.chain.extend(update);
        account.identity = new_id;
        Ok(())
    }

    /// Apply a signup OpLog: store its block writes, apply its pointer writes (owned
    /// by `identity`), record the login data + mirror BATs, and register the account.
    async fn apply_oplog(&self, identity: &PublicKeyHash, username: &str, oplog: &[u8]) -> Result<()> {
        let log = CborObject::from_bytes(oplog)?;
        let tid = TransactionId("1".into());
        if let Some(CborObject::List(ops)) = log.get("ops").cloned() {
            for op in ops {
                if let Some(block) = op.get("b").and_then(|c| c.as_bytes()) {
                    // Block write: {w, s, b, r}.
                    let is_raw = op.get("r").and_then(|c| c.as_bool()).unwrap_or(false);
                    let (block, writer) = (block.to_vec(), identity.clone());
                    if is_raw {
                        self.blocks.put_raw(identity, &writer, vec![vec![0]], vec![block], &tid).await?;
                    } else {
                        self.blocks.put(identity, &writer, vec![vec![0]], vec![block], &tid).await?;
                    }
                } else if let (Some(w), Some(s)) = (op.get("w"), op.get("s").and_then(|c| c.as_bytes())) {
                    // Pointer write: {w, s}, owned by the identity.
                    let writer = PublicKeyHash::from_cbor(w)?;
                    self.apply_cas(identity, &writer, s.to_vec())?;
                }
            }
        }
        // The oplog `login` is LoginData `{u, e, r}`; getLogin serves its `e`
        // (the UserStaticData / encrypted entry points).
        let login = log.get("login").and_then(|ld| ld.get("e").cloned()).unwrap_or(CborObject::Null);
        let bats = log.get("b").cloned().into_iter().collect();
        self.accounts
            .lock()
            .unwrap()
            .insert(username.to_string(), Account { identity: identity.clone(), login, bats, chain: Vec::new() });
        Ok(())
    }

    fn handle_login(&self, rest: &str, q: &Query, body: Vec<u8>) -> Result<Vec<u8>> {
        match rest {
            "getLogin" => {
                let username = q.get("username").unwrap_or_default();
                let accounts = self.accounts.lock().unwrap();
                let login = accounts
                    .get(username)
                    .map(|a| a.login.clone())
                    .ok_or_else(|| Error::Http("status 404: no such user".into()))?;
                // LoginResponse: {a: authorized (no MFA needed), r: UserStaticData}.
                Ok(CborObject::map().put("a", CborObject::Boolean(true)).put("r", login).build().to_bytes())
            }
            "setLogin" => {
                // body = LoginData `{u: username, e: UserStaticData, r: login_pub}`, wrapped
                // as `{a: auth, b: body}` when the auth was too big for the url.
                let no_auth = || Error::Http("status 400: setLogin without auth".into());
                let (auth, body) = match q.get("auth") {
                    Some(h) => (peergos_multiformats::bases::base16_decode(h).map_err(|_| no_auth())?, body),
                    None => {
                        let wrapped = CborObject::from_bytes(&body)?;
                        let field = |k: &str| wrapped.get(k).and_then(|b| b.as_bytes()).map(|b| b.to_vec()).ok_or_else(no_auth);
                        (field("a")?, field("b")?)
                    }
                };
                let data = CborObject::from_bytes(&body)?;
                let username = data.get("u").and_then(|c| c.as_string()).unwrap_or_default().to_string();
                let new_static = data.get("e").cloned().unwrap_or(CborObject::Null);
                let mut accounts = self.accounts.lock().unwrap();
                match accounts.get_mut(&username) {
                    Some(a) => {
                        let signed = [auth, body].concat();
                        if inline_key(&a.identity)?.unsign_message(&signed, SigningDomain::Login).is_err() {
                            return Err(Error::Http("status 400: Invalid login data signature".into()));
                        }
                        let expected = data.get("x").filter(|_| self.conditional_logins.load(Ordering::SeqCst));
                        if expected.is_some_and(|x| *x != a.login) {
                            return Ok(vec![0]);
                        }
                        a.login = new_static;
                        Ok(vec![1])
                    }
                    None => Err(Error::Http("status 404: no such user".into())),
                }
            }
            // as a home server new enough to take body-carried signatures
            "registerAuthKey" if self.auth_keys.load(Ordering::SeqCst) => self.register_auth_key(q, &body),
            other => Err(Error::Http(format!("status 404: mock login has no route for {other}"))),
        }
    }

    async fn handle_mutable(&self, rest: &str, q: &Query, body: Vec<u8>) -> Result<Vec<u8>> {
        match rest {
            "getPointer" => {
                let owner = q.pkh("owner")?;
                if !self.serve_replaced.load(Ordering::SeqCst) && self.owner_identities(&owner).1 != owner {
                    return Ok(Vec::new());
                }
                let key = self.pointer_key(&owner, &q.pkh("writer")?);
                Ok(self.pointers.lock().unwrap().get(&key).cloned().unwrap_or_default())
            }
            "setPointer" => {
                let owner = q.pkh("owner")?;
                let writer = q.pkh("writer")?;
                // Reject writes by a writer not (transitively) owned by the owner —
                // this is what makes a deauthorized writer's writes fail after a
                // write-access revocation.
                if !self.is_authorized(&owner, &writer).await? {
                    return Ok(vec![0]);
                }
                if !self.verifies_pointer(&owner, &writer, &body, &HashMap::new()).await? {
                    return Err(Error::Http("status 500: Invalid pointer signature".into()));
                }
                Ok(vec![self.apply_cas(&owner, &writer, body)? as u8])
            }
            "setPointers" => {
                // body = MultiWriterCommit `{p:[SignedPointerUpdate]}`; all-or-nothing.
                let owner = q.pkh("owner")?;
                let updates = match CborObject::from_bytes(&body)?.get("p").and_then(|c| c.as_list().map(|l| l.to_vec())) {
                    Some(list) => list.iter().map(SignedPointerUpdate::from_cbor).collect::<Result<Vec<_>>>()?,
                    None => Vec::new(),
                };
                let mut ok = true;
                for u in updates {
                    if !self.verifies_pointer(&owner, &u.writer, &u.signed, &HashMap::new()).await? {
                        return Err(Error::Http("status 500: Invalid pointer signature".into()));
                    }
                    ok &= self.is_authorized(&owner, &u.writer).await? && self.apply_cas(&owner, &u.writer, u.signed)?;
                }
                Ok(vec![ok as u8])
            }
            other => Err(Error::Http(format!("status 404: mock mutable has no route for {other}"))),
        }
    }

    /// Whether `writer` may write under `owner`: it is the owner itself, or it is
    /// reachable in the owner's owned-writer tree (each WriterData's `owned` champ
    /// lists the writers it owns). A writer removed from that tree by
    /// `deAuthoriseSigner` is rejected.
    async fn is_authorized(&self, owner: &PublicKeyHash, writer: &PublicKeyHash) -> Result<bool> {
        // a replaced identity can write nothing: whoever breaks its key could sign as it
        let (_, owner) = self.owner_identities(owner);
        let owner = &owner;
        let target = pkh_key(writer);
        if pkh_key(owner) == target {
            return Ok(true);
        }
        // Only enforce for real accounts (the identity has its own WriterData set up
        // at signup); raw pointer tests without an owned tree are left unrestricted.
        let registered = self.pointer_key(owner, owner);
        let owner_registered = self.pointers.lock().unwrap().contains_key(&registered);
        if !owner_registered {
            return Ok(true);
        }
        let mut visited: std::collections::HashSet<Vec<u8>> = std::collections::HashSet::new();
        let mut frontier = vec![owner.clone()];
        while let Some(w) = frontier.pop() {
            if !visited.insert(pkh_key(&w)) {
                continue;
            }
            for owned in self.owned_writers(owner, &w).await? {
                if pkh_key(&owned) == target {
                    return Ok(true);
                }
                frontier.push(owned);
            }
        }
        Ok(false)
    }

    /// The writers directly owned by `writer` (the keys of its WriterData's `owned`
    /// champ, each `reverse(writer.to_cbor())`).
    async fn owned_writers(&self, owner: &PublicKeyHash, writer: &PublicKeyHash) -> Result<Vec<PublicKeyHash>> {
        let wd_cid = {
            let key = self.pointer_key(owner, writer);
            let map = self.pointers.lock().unwrap();
            map.get(&key)
                .and_then(|p| parse_pointer_update(writer, p).ok())
                .and_then(|u| u.updated)
        };
        let wd = match wd_cid {
            Some(c) => match self.blocks.get(owner, &c, None).await? {
                Some(wd) => wd,
                None => return Ok(Vec::new()),
            },
            None => return Ok(Vec::new()),
        };
        let owned_root = match wd.get("owned").and_then(|c| c.as_link()) {
            Some(l) => Cid::cast(l)?,
            None => return Ok(Vec::new()),
        };
        let mut out = Vec::new();
        for mut key in self.champ_all_keys(owner, &owned_root).await? {
            key.reverse();
            if let Ok(cbor) = CborObject::from_bytes(&key) {
                if let Ok(pkh) = PublicKeyHash::from_cbor(&cbor) {
                    out.push(pkh);
                }
            }
        }
        Ok(out)
    }

    /// Every key stored in the champ rooted at `root` (walks inline mappings and
    /// shard links).
    async fn champ_all_keys(&self, owner: &PublicKeyHash, root: &Cid) -> Result<Vec<Vec<u8>>> {
        let mut out = Vec::new();
        let mut stack = vec![root.clone()];
        while let Some(cid) = stack.pop() {
            let node = match self.blocks.get(owner, &cid, None).await? {
                Some(n) => n,
                None => continue,
            };
            let champ = Champ::from_cbor(&node)?;
            for payload in &champ.contents {
                match payload {
                    Payload::Mappings(ms) => out.extend(ms.iter().map(|m| m.key.clone())),
                    Payload::Link(c) => stack.push(c.clone()),
                }
            }
        }
        Ok(out)
    }

    /// Whether `signed` is `writer`'s signature in `domain` over `expected`. A new
    /// writer's key block may be in the same call.
    async fn verifies(
        &self,
        owner: &PublicKeyHash,
        writer: &PublicKeyHash,
        signed: &[u8],
        expected: &[u8],
        domain: SigningDomain,
        in_call: &HashMap<Cid, Vec<u8>>,
    ) -> Result<bool> {
        let key = match in_call.get(&writer.target) {
            Some(raw) => Some(PublicSigningKey::from_cbor(&CborObject::from_bytes(raw)?)?),
            None => get_signing_key(self.blocks.as_ref(), owner, writer).await?,
        };
        Ok(match key {
            Some(k) => k.unsign_message(signed, domain).map(|m| m == expected).unwrap_or(false),
            None => false,
        })
    }

    async fn verifies_pointer(
        &self,
        owner: &PublicKeyHash,
        writer: &PublicKeyHash,
        signed: &[u8],
        in_call: &HashMap<Cid, Vec<u8>>,
    ) -> Result<bool> {
        let message = signed_payload(writer, signed)?.to_vec();
        self.verifies(owner, writer, signed, &message, SigningDomain::Pointer, in_call).await
    }

    /// Apply a signed CAS pointer update: accept iff its `original` matches the
    /// writer's current target, then store the new signed payload. Returns whether
    /// it was accepted (a rejected CAS drives the client's 3-way merge path).
    fn apply_cas(&self, owner: &PublicKeyHash, writer: &PublicKeyHash, signed: Vec<u8>) -> Result<bool> {
        let new = parse_pointer_update(writer, &signed)?;
        let key = self.pointer_key(owner, writer);
        let mut map = self.pointers.lock().unwrap();
        let current_target = match map.get(&key) {
            Some(p) => parse_pointer_update(writer, p)?.updated,
            None => None,
        };
        if new.original != current_target {
            return Ok(false);
        }
        map.insert(key, signed);
        Ok(true)
    }

    async fn handle_storage(&self, rest: &str, q: &Query, body: Vec<u8>) -> Result<Vec<u8>> {
        match rest {
            "id" => Ok(format!("{{\"ID\":\"{}\"}}", self.server_id).into_bytes()),
            "ids" => Ok(format!("[\"{}\"]", self.server_id).into_bytes()),
            "transaction/start" => Ok(b"1".to_vec()),
            "transaction/close" => Ok(b"true".to_vec()),
            "link-host" => Ok(b"localhost:mock".to_vec()),

            "link/get" => {
                // Walk the identity writer's "links" champ for sha256(label) and
                // return the target block (the encrypted capability).
                let owner = q.pkh("owner")?;
                let label: i64 = q
                    .get("label")
                    .and_then(|s| s.parse().ok())
                    .ok_or_else(|| Error::Protocol("bad link label".into()))?;
                // a link is served from the current identity
                let owner = self.owner_identities(&owner).1;
                let wd_cid = {
                    let key = self.pointer_key(&owner, &owner);
                    let map = self.pointers.lock().unwrap();
                    map.get(&key)
                        .and_then(|p| parse_pointer_update(&owner, p).ok())
                        .and_then(|u| u.updated)
                }
                .ok_or_else(|| Error::Http("status 404: no writer data".into()))?;
                let wd = self.blocks.get(&owner, &wd_cid, None).await?.ok_or_else(|| Error::Http("status 404: wd missing".into()))?;
                let links_root = wd
                    .get("links")
                    .and_then(|c| c.as_link())
                    .map(Cid::cast)
                    .transpose()?
                    .ok_or_else(|| Error::Http("status 404: no links".into()))?;
                let store: Arc<dyn ContentAddressedStorage> = self.blocks.clone();
                let champ = ChampWrapper::create(owner.clone(), links_root, None, store, identity_key_hasher()).await?;
                let value = champ
                    .get(&peergos_crypto::hash::sha256(&label.to_le_bytes()))
                    .await?
                    .ok_or_else(|| Error::Http("status 404: no such link".into()))?;
                let value_cid = Cid::cast(value.as_link().ok_or_else(|| Error::Protocol("link value not a link".into()))?)?;
                // The stored value is a SecretLinkTarget `{cap, expiry, max}`; the
                // server returns just its `cap` (the encrypted capability).
                let target = self.blocks.get(&owner, &value_cid, None).await?.ok_or_else(|| Error::Http("status 404: link target missing".into()))?;
                let cap = target.get("cap").ok_or_else(|| Error::Protocol("link target missing 'cap'".into()))?;
                Ok(cap.to_bytes())
            }

            "block/put/bulk" => {
                let owner = q.pkh("owner")?;
                let writer = q.pkh("writer")?;
                let is_raw = q.get("format") == Some("raw");
                let group = BlockWriteGroup::from_cbor(&CborObject::from_bytes(&body)?)?;
                if group.signatures.len() != group.blocks.len() {
                    return Err(Error::Http("status 500: a signature is needed for each block".into()));
                }
                for (b, sig) in group.blocks.iter().zip(&group.signatures) {
                    let hash = peergos_crypto::hash::sha256(b);
                    if !self.verifies(&owner, &writer, sig, &hash, SigningDomain::Block, &HashMap::new()).await? {
                        return Err(Error::Http("status 500: Invalid signature for block write".into()));
                    }
                }
                let tid = TransactionId("1".into());
                let cids = if is_raw {
                    self.blocks.put_raw(&owner, &writer, group.signatures, group.blocks, &tid).await?
                } else {
                    self.blocks.put(&owner, &writer, group.signatures, group.blocks, &tid).await?
                };
                // Response is a whitespace-separated stream of `{"Hash":"<cid>"}`.
                let mut out = String::new();
                for cid in cids {
                    out.push_str(&format!("{{\"Hash\":\"{cid}\"}}\n"));
                }
                Ok(out.into_bytes())
            }

            "block/get" => {
                let owner = q.pkh("owner")?;
                let cid = q.cid("arg")?;
                // Empty response = "not found" (the client's convention).
                Ok(self.blocks.get_raw(&owner, &cid, None).await?.unwrap_or_default())
            }

            "block/stat" => {
                let owner = q.pkh("owner")?;
                let cid = q.cid("arg")?;
                let size = self.blocks.get_raw(&owner, &cid, None).await?.map(|b| b.len()).unwrap_or(0);
                Ok(format!("{{\"Size\":{size}}}").into_bytes())
            }

            "champ/get/bulk" => {
                let owner = q.pkh("owner")?;
                let root = q.cid("arg")?;
                let caps = match q.get("caps") {
                    Some(enc) => {
                        let raw = peergos_multiformats::bases::multibase_decode(enc)
                            .map_err(|e| Error::Protocol(format!("bad caps: {e}")))?;
                        match CborObject::from_bytes(&raw)? {
                            CborObject::List(items) => {
                                items.iter().map(ChunkMirrorCap::from_cbor).collect::<Result<Vec<_>>>()?
                            }
                            _ => Vec::new(),
                        }
                    }
                    None => Vec::new(),
                };
                let committed = q.get("committed").and_then(|s| Cid::decode(s).ok());
                let blocks =
                    champ_lookup_local(self.blocks.as_ref(), &owner, &root, &caps, committed.as_ref()).await?;
                Ok(CborObject::List(blocks.into_iter().map(CborObject::ByteString).collect()).to_bytes())
            }

            "bulk/commit" if self.bulk_enabled() => self.bulk_commit(&q.pkh("owner")?, &body).await,

            "block/put/bulk/v2" if self.bulk_enabled() => {
                let owner = q.pkh("owner")?;
                let writer = q.pkh("writer")?;
                let is_raw = q.get("format") == Some("raw");
                let batch = BlockWriteBatch::from_cbor(&CborObject::from_bytes(&body)?)?;
                let hashes = batch.blocks.iter().map(|b| hash_to_cid(b, is_raw)).collect::<Result<Vec<_>>>()?;
                if !self.verifies(&owner, &writer, &batch.signature, &block_write_payload(&owner, &hashes), SigningDomain::BlockWriteAuth, &HashMap::new()).await? {
                    return Err(Error::Http("status 500: Invalid signature for block write batch!".into()));
                }
                let tid = TransactionId("1".into());
                let cids = if is_raw {
                    self.blocks.put_raw(&owner, &writer, vec![], batch.blocks, &tid).await?
                } else {
                    self.blocks.put(&owner, &writer, vec![], batch.blocks, &tid).await?
                };
                Ok(link_list(&cids))
            }

            other => Err(Error::Http(format!("status 404: mock storage has no route for {other}"))),
        }
    }

    /// `bulk/commit`, with the checks the server makes (`BulkCommitStorage`): every
    /// inline block hangs off a root the call signs, nothing it links to is
    /// missing, a blocks-only part is signed as a list and held by a transaction,
    /// and the pointer updates apply all or nothing.
    async fn bulk_commit(&self, owner: &PublicKeyHash, body: &[u8]) -> Result<Vec<u8>> {
        let reject = |msg: String| Err(Error::Http(format!("status 500: {msg}")));
        if body.len() > MAX_BULK_COMMIT_SIZE {
            return reject(format!("Bulk commit too big: {}", body.len()));
        }
        let commit = BulkCommit::from_cbor(&CborObject::from_bytes(body)?)?;
        if commit.block_count() + commit.pre_written_count() > MAX_BULK_COMMIT_BLOCKS {
            return reject("Too many blocks in one commit".into());
        }
        let call_blocks = commit
            .writers
            .iter()
            .flat_map(|w| w.cbor_blocks.iter())
            .map(|b| Ok((hash_to_cid(b, false)?, b.clone())))
            .collect::<Result<HashMap<Cid, Vec<u8>>>>()?;
        let mut hashes = Vec::with_capacity(commit.writers.len());
        let mut updates = Vec::with_capacity(commit.writers.len());
        for w in &commit.writers {
            let cids = w
                .cbor_blocks
                .iter()
                .map(|b| hash_to_cid(b, false))
                .chain(w.raw_blocks.iter().map(|b| hash_to_cid(b, true)))
                .collect::<Result<Vec<_>>>()?;
            match &w.pointer {
                Some(p) => updates.push(Some(parse_pointer_update(&w.writer, &p.signed)?)),
                None => {
                    let sig = match &w.block_list_signature {
                        Some(s) => s,
                        None => return reject("A bulk commit with no pointer update is unauthenticated!".into()),
                    };
                    if commit.tid.is_none() {
                        return reject("Blocks committed before the pointer that names them need a transaction!".into());
                    }
                    let current = self.current_pointer(owner, &w.writer)?;
                    let expected = WriterCommit::block_list_payload(&cids, PointerUpdate::increment(current.sequence));
                    if !self.verifies(owner, &w.writer, sig, &expected, SigningDomain::BlockList, &call_blocks).await? {
                        return reject(format!("Invalid block list signature for {}", w.writer));
                    }
                    updates.push(None);
                }
            }
            hashes.push(cids);
        }

        // Every block in the call must be reachable from a root the call signs, and
        // every link out of what it makes reachable must resolve.
        let mut cbor_in_call: HashMap<Cid, Vec<u8>> = HashMap::new();
        let mut must_reach: HashSet<Cid> = HashSet::new();
        let mut declared: HashSet<Cid> = HashSet::new();
        let mut external: Vec<Cid> = Vec::new();
        for (i, w) in commit.writers.iter().enumerate() {
            for (j, b) in w.cbor_blocks.iter().enumerate() {
                cbor_in_call.insert(hashes[i][j].clone(), b.clone());
            }
            if w.pointer.is_some() {
                must_reach.extend(hashes[i].iter().cloned());
            }
            declared.extend(hashes[i].iter().cloned());
            declared.extend(w.pre_written.iter().cloned());
            external.extend(w.pre_written.iter().cloned());
        }
        let mut reachable: HashSet<Cid> = HashSet::new();
        for root in updates.iter().flatten().filter_map(|u| u.updated.clone()) {
            if cbor_in_call.contains_key(&root) {
                let mut stack = vec![root];
                while let Some(c) = stack.pop() {
                    if !reachable.insert(c.clone()) {
                        continue;
                    }
                    if let Some(block) = cbor_in_call.get(&c) {
                        for link in CborObject::from_bytes(block)?.links() {
                            let l = Cid::cast(&link)?;
                            if !l.multihash.is_identity() {
                                stack.push(l);
                            }
                        }
                    }
                }
            } else {
                external.push(root);
            }
        }
        if let Some(orphan) = must_reach.iter().find(|c| !reachable.contains(*c)) {
            return reject(format!("Block in a bulk commit is not reachable from the new root: {orphan}"));
        }
        for (c, block) in &cbor_in_call {
            if !must_reach.contains(c) {
                continue;
            }
            for link in CborObject::from_bytes(block)?.links() {
                let l = Cid::cast(&link)?;
                if !l.multihash.is_identity() && !declared.contains(&l) {
                    external.push(l);
                }
            }
        }
        for c in &external {
            if self.blocks.get_raw(owner, c, None).await?.is_none() {
                return reject(format!("Bulk commit references a block we don't have: {c}"));
            }
        }

        let tid = TransactionId("1".into());
        let mut written = Vec::new();
        for w in &commit.writers {
            written.extend(self.blocks.put(owner, &w.writer, vec![], w.cbor_blocks.clone(), &tid).await?);
            written.extend(self.blocks.put_raw(owner, &w.writer, vec![], w.raw_blocks.clone(), &tid).await?);
        }

        if !commit.has_pointer_update() {
            self.blocks_only_commits.fetch_add(1, Ordering::SeqCst);
        }
        let before = self.pointers.lock().unwrap().clone();
        for w in &commit.writers {
            let p = match &w.pointer {
                Some(p) => p,
                None => continue,
            };
            // a writer this call creates is authorised by an earlier writer's update naming it
            if !self.is_authorized(owner, &w.writer).await? {
                *self.pointers.lock().unwrap() = before;
                return reject(format!("Key not allowed to write to this server: {}", w.writer));
            }
            if !self.verifies_pointer(owner, &w.writer, &p.signed, &call_blocks).await? {
                *self.pointers.lock().unwrap() = before;
                return reject(format!("Invalid pointer signature for {}", w.writer));
            }
            let current = self.current_pointer(owner, &w.writer)?;
            if !self.apply_cas(owner, &w.writer, p.signed.clone())? {
                *self.pointers.lock().unwrap() = before;
                let claimed = parse_pointer_update(&w.writer, &p.signed)?.original;
                let show = |c: &Option<Cid>| c.as_ref().map(|c| c.to_string()).unwrap_or_default();
                return reject(format!(
                    "PointerCAS:{},{},{}",
                    show(&current.updated),
                    current.sequence.map(|s| s.to_string()).unwrap_or_default(),
                    show(&claimed)
                ));
            }
        }
        Ok(link_list(&written))
    }

    fn current_pointer(&self, owner: &PublicKeyHash, writer: &PublicKeyHash) -> Result<PointerUpdate> {
        let key = self.pointer_key(owner, writer);
        match self.pointers.lock().unwrap().get(&key) {
            Some(p) => parse_pointer_update(writer, p),
            None => Ok(PointerUpdate::empty()),
        }
    }

    /// Direct block insertion (for test setup / assertions).
    pub async fn put_block(&self, block: Vec<u8>, is_raw: bool) -> Result<Cid> {
        let dummy = PublicKeyHash::identity(vec![0u8; 4])?;
        let cids = if is_raw {
            self.blocks.put_raw(&dummy, &dummy, vec![], vec![block], &TransactionId("1".into())).await?
        } else {
            self.blocks.put(&dummy, &dummy, vec![], vec![block], &TransactionId("1".into())).await?
        };
        Ok(cids.into_iter().next().unwrap())
    }

    /// The CID a block's bytes hash to (matching what the mock stores it under).
    pub fn cid_of(block: &[u8], is_raw: bool) -> Result<Cid> {
        hash_to_cid(block, is_raw)
    }
}

struct MockPoster {
    server: MockServer,
}

#[async_trait]
impl HttpPoster for MockPoster {
    async fn get(&self, url: &str) -> Result<Vec<u8>> {
        self.server.handle(url, Vec::new()).await
    }
    async fn post(&self, url: &str, payload: Vec<u8>, _unzip: bool, _timeout_ms: i32) -> Result<Vec<u8>> {
        self.server.handle(url, payload).await
    }
    async fn put(&self, url: &str, body: Vec<u8>, _headers: Vec<(String, String)>) -> Result<Vec<u8>> {
        self.server.handle(url, body).await
    }
}

// ---------------------------------------------------------------------------
// URL / query parsing
// ---------------------------------------------------------------------------

struct Query(HashMap<String, String>);

impl Query {
    fn get(&self, key: &str) -> Option<&str> {
        self.0.get(key).map(|s| s.as_str())
    }
    fn cid(&self, key: &str) -> Result<Cid> {
        let s = self.get(key).ok_or_else(|| Error::Protocol(format!("missing '{key}'")))?;
        Cid::decode(s).map_err(|e| Error::Protocol(format!("bad {key} cid: {e}")))
    }
    fn pkh(&self, key: &str) -> Result<PublicKeyHash> {
        let s = self.get(key).ok_or_else(|| Error::Protocol(format!("missing '{key}'")))?;
        let cid = Cid::decode(s).map_err(|e| Error::Protocol(format!("bad {key} pkh: {e}")))?;
        PublicKeyHash::new(cid)
    }
}

/// Split `path?query` and parse the (form-encoded) query. CID/pkh/multibase values
/// the client sends are already URL-safe, so we only decode `+` and `%XX`.
fn split_url(url: &str) -> (&str, Query) {
    let (path, query) = match url.split_once('?') {
        Some((p, q)) => (p, q),
        None => (url, ""),
    };
    let mut map = HashMap::new();
    for pair in query.split('&').filter(|s| !s.is_empty()) {
        let (k, v) = pair.split_once('=').unwrap_or((pair, ""));
        map.insert(k.to_string(), url_decode(v));
    }
    (path, Query(map))
}

/// Reads Java `DataInputStream`-style length-prefixed fields (4-byte big-endian
/// length, then bytes; strings are UTF-8) — the signup request body encoding.
struct Reader<'a> {
    buf: &'a [u8],
    pos: usize,
}
impl<'a> Reader<'a> {
    fn new(buf: &'a [u8]) -> Reader<'a> {
        Reader { buf, pos: 0 }
    }
    fn bytes(&mut self) -> Result<Vec<u8>> {
        if self.pos + 4 > self.buf.len() {
            return Err(Error::Protocol("truncated request".into()));
        }
        let len = u32::from_be_bytes([self.buf[self.pos], self.buf[self.pos + 1], self.buf[self.pos + 2], self.buf[self.pos + 3]]) as usize;
        self.pos += 4;
        if self.pos + len > self.buf.len() {
            return Err(Error::Protocol("truncated request field".into()));
        }
        let out = self.buf[self.pos..self.pos + len].to_vec();
        self.pos += len;
        Ok(out)
    }
    fn string(&mut self) -> Result<String> {
        // char count == byte count for the ASCII usernames/tokens tests use.
        Ok(String::from_utf8_lossy(&self.bytes()?).into_owned())
    }
}

/// A stable map key for a public-key hash (its multibase string).
fn pkh_key(pkh: &PublicKeyHash) -> Vec<u8> {
    pkh.to_string().into_bytes()
}

/// How long `writer`'s signatures are: Ed25519 and SLH-DSA keys are inlined in their hash,
/// composite ones are named by the sha256 of their block.
fn sig_len(writer: &PublicKeyHash) -> usize {
    if writer.is_ed25519() {
        64
    } else if writer.is_identity() {
        peergos_core::keys::MAX_SIGNATURE_BYTES
    } else {
        HYBRID_SIGNATURE_BYTES
    }
}

/// Extract the `PointerUpdate` from a writer's stored signed CAS payload, which
/// was verified when it was set.
fn parse_pointer_update(writer: &PublicKeyHash, signed: &[u8]) -> Result<PointerUpdate> {
    PointerUpdate::from_cbor(&CborObject::from_bytes(signed_payload(writer, signed)?)?)
}

/// The message inside a `sign_message` output (signature || message).
fn signed_payload<'a>(writer: &PublicKeyHash, signed: &'a [u8]) -> Result<&'a [u8]> {
    let n = sig_len(writer);
    if signed.len() < n {
        return Err(Error::Protocol("signature too short".into()));
    }
    Ok(&signed[n..])
}

fn writer_of(key: &[u8]) -> Result<PublicKeyHash> {
    PublicKeyHash::new(Cid::decode(&String::from_utf8_lossy(key))?)
}

fn link_list(cids: &[Cid]) -> Vec<u8> {
    CborObject::List(cids.iter().map(|c| CborObject::MerkleLink(c.to_bytes())).collect()).to_bytes()
}

fn url_decode(s: &str) -> String {
    let bytes = s.as_bytes();
    let mut out = Vec::with_capacity(bytes.len());
    let mut i = 0;
    while i < bytes.len() {
        match bytes[i] {
            b'+' => out.push(b' '),
            b'%' if i + 2 < bytes.len() => {
                if let Ok(byte) = u8::from_str_radix(&s[i + 1..i + 3], 16) {
                    out.push(byte);
                    i += 3;
                    continue;
                }
                out.push(b'%');
            }
            b => out.push(b),
        }
        i += 1;
    }
    String::from_utf8_lossy(&out).into_owned()
}

#[cfg(test)]
mod tests {
    use super::*;
    use peergos_core::HttpStorage;

    #[tokio::test]
    async fn put_get_roundtrip_through_httpstorage() {
        let server = MockServer::new();
        let store = HttpStorage::new(server.poster(), true);
        let signer = peergos_core::SigningKeyPair::random().unwrap().to_private_and_hash().unwrap();
        let owner = signer.public_key_hash.clone();

        // id round-trips.
        assert!(store.id().await.is_ok());

        // Put a raw block via the client, get it back.
        let tid = store.start_transaction(&owner).await.unwrap();
        let block = b"hello mock world".to_vec();
        let cids = store
            .put_raw(&owner, &owner, vec![peergos_core::sign_block(&signer, &block).unwrap()], vec![block.clone()], &tid)
            .await
            .unwrap();
        assert_eq!(cids.len(), 1);
        let got = store.get_raw(&owner, &cids[0], None).await.unwrap();
        assert_eq!(got.as_deref(), Some(block.as_slice()));

        // A missing block reads back as None.
        let absent = MockServer::cid_of(b"nope", true).unwrap();
        assert!(store.get_raw(&owner, &absent, None).await.unwrap().is_none());
    }

    #[tokio::test]
    async fn pointer_cas_accept_and_reject() {
        use peergos_core::keys::SigningKeyPair;
        use peergos_core::mutable::{HttpMutablePointers, MutablePointers, PointerUpdate};

        let server = MockServer::new();
        let mp = HttpMutablePointers::new(server.poster());
        let owner = PublicKeyHash::identity(vec![2u8; 4]).unwrap();
        let (_p, sk) = peergos_crypto::sign::random_keypair();
        let writer = SigningKeyPair::from_secret(sk.to_vec()).unwrap().to_private_and_hash().unwrap();

        let t1 = MockServer::cid_of(b"wd1", false).unwrap();
        let u1 = PointerUpdate::new(None, Some(t1.clone()), Some(1));
        assert!(mp.set_pointer_update(&owner, &writer, &u1).await.unwrap(), "first write accepted");

        let raw = mp.get_pointer(&owner, &writer.public_key_hash).await.unwrap().expect("pointer present");
        assert_eq!(parse_pointer_update(&writer.public_key_hash, &raw).unwrap().updated, Some(t1.clone()));

        // A stale CAS (original still None, not the current target) is rejected.
        let t2 = MockServer::cid_of(b"wd2", false).unwrap();
        let stale = PointerUpdate::new(None, Some(t2.clone()), Some(2));
        assert!(!mp.set_pointer_update(&owner, &writer, &stale).await.unwrap(), "stale CAS rejected");

        // A valid CAS (original == current target) is accepted.
        let valid = PointerUpdate::new(Some(t1), Some(t2.clone()), Some(2));
        assert!(mp.set_pointer_update(&owner, &writer, &valid).await.unwrap(), "valid CAS accepted");
        let raw2 = mp.get_pointer(&owner, &writer.public_key_hash).await.unwrap().unwrap();
        assert_eq!(parse_pointer_update(&writer.public_key_hash, &raw2).unwrap().updated, Some(t2));
    }
}

fn now_millis() -> i64 {
    std::time::SystemTime::now().duration_since(std::time::UNIX_EPOCH).map(|d| d.as_millis() as i64).unwrap_or(0)
}
