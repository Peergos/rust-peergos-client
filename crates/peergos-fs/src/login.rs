//! User login (`UserContext.signIn`), ported from `peergos.shared.user`.
//!
//! The flow, mirroring the Java client:
//!  1. `CoreNode.getPublicKeyHash(username)` → the user's identity key hash (owner).
//!  2. Fetch the owner's `WriterData` (via the mutable pointer) to read the
//!     `SecretGenerationAlgorithm` (scrypt params) used to derive their keys.
//!  3. `UserUtil.generateUser` — scrypt(username+extraSalt, password) → a login
//!     signing keypair (+ boxing pair) and the root symmetric key.
//!  4. `Account.getLoginData` — GET `login/getLogin` authenticated by a signed
//!     timestamp; returns the `UserStaticData` (encrypted entry points).
//!  5. Decrypt the entry points with the root key to recover the identity signing
//!     key and the capabilities to the user's filesystem roots.
//!
//! MFA-protected accounts and legacy accounts (with `static` inside `WriterData`)
//! are handled; the hybrid post-quantum boxing upgrade is not (read-only login
//! doesn't need it).

use crate::capability::AbsoluteCapability;
use peergos_cbor::{CborObject, Cborable};
use peergos_core::error::{Error, Result};
use peergos_core::keys::{
    PublicKeyHash, PublicSigningKey, SecretSigningKey, SigningKeyPair,
    SigningPrivateKeyAndPublicHash,
};
use peergos_core::mutable::MutablePointers;
use peergos_core::poster::HttpPoster;
use peergos_core::storage::ContentAddressedStorage;
use peergos_core::symmetric::SymmetricKey;
use peergos_crypto::hash::hash_to_key_bytes;
use peergos_crypto::sign::keypair_from_seed;
use std::sync::Arc;
use std::time::{SystemTime, UNIX_EPOCH};

const CORE_URL: &str = "peergos/v0/core/";
const LOGIN_URL: &str = "peergos/v0/login/";

/// One decrypted entry point: a capability into a filesystem root plus the name
/// of the account that owns it (`EntryPoint`).
#[derive(Debug, Clone)]
pub struct EntryPoint {
    pub pointer: AbsoluteCapability,
    pub owner_name: String,
}

impl EntryPoint {
    pub(crate) fn from_cbor(cbor: &CborObject) -> Result<EntryPoint> {
        let pointer = cbor
            .get("c")
            .ok_or_else(|| Error::Cbor("EntryPoint missing 'c'".into()))
            .and_then(AbsoluteCapability::from_cbor)?;
        let owner_name = cbor
            .get("n")
            .and_then(|c| c.as_string())
            .ok_or_else(|| Error::Cbor("EntryPoint missing 'n'".into()))?
            .to_string();
        Ok(EntryPoint { pointer, owner_name })
    }

    pub(crate) fn to_cbor(&self) -> CborObject {
        CborObject::map()
            .put("c", self.pointer.to_cbor())
            .put("n", CborObject::Str(self.owner_name.clone()))
            .build()
    }
}

/// A logged-in user: the identity signer, the login root key and the decrypted
/// filesystem entry points.
#[derive(Debug, Clone)]
pub struct LoggedInUser {
    pub username: String,
    /// The owner/identity public key hash (`WriterData.controller`).
    pub identity: PublicKeyHash,
    /// The identity signing key (used to authorize writes to the user's subspace).
    pub signer: SigningPrivateKeyAndPublicHash,
    /// The login root symmetric key.
    pub root_key: SymmetricKey,
    /// Our boxing keypair (for follow requests / sharing); absent on legacy accounts.
    pub boxer: Option<peergos_core::boxing::BoxingKeyPair>,
    pub entries: Vec<EntryPoint>,
    /// The account mirror BAT — every block we write is tagged with its id so the
    /// server can mirror the data. `None` if the account has none.
    pub mirror_bat: Option<peergos_core::auth::BatWithId>,
    /// Our home entry point as stored, when it is a link to where our home has
    /// moved: `entries` names the home itself.
    pub stored_home: Option<AbsoluteCapability>,
    /// Authorises our time-limited reads with a session auth key.
    pub authoriser: Arc<crate::auth_key::RequestAuthoriser>,
    /// Whether the entry points are in our identity's data, as before login data.
    pub(crate) legacy: bool,
    /// Whether our entry points hold a previous identity, which is being replaced.
    pub(crate) replacing_identity: bool,
}

impl LoggedInUser {
    /// The mirror BAT's id (hash form), used to tag written blocks.
    pub fn mirror_bat_id(&self) -> Option<peergos_core::auth::BatId> {
        self.mirror_bat.as_ref().map(|b| b.id())
    }
}

impl LoggedInUser {
    /// Serialize the whole logged-in state (identity signer, root key, boxer,
    /// entry points, mirror BAT) so a session can be persisted and resumed without
    /// re-running the password KDF or the login round-trips. Contains secret key
    /// material — store it protected.
    pub fn to_cbor(&self) -> CborObject {
        CborObject::map()
            .put("u", CborObject::Str(self.username.clone()))
            .put("i", self.identity.to_cbor())
            .put("s", self.signer.to_cbor())
            .put("r", self.root_key.to_cbor())
            .put_opt("b", self.boxer.as_ref().map(|b| b.to_cbor()))
            .put("e", CborObject::List(self.entries.iter().map(|e| e.to_cbor()).collect()))
            .put_opt("m", self.mirror_bat.as_ref().map(|b| b.to_cbor()))
            .put_opt("h", self.stored_home.as_ref().map(|c| c.to_cbor()))
            .build()
    }

    pub fn from_cbor(cbor: &CborObject) -> Result<LoggedInUser> {
        let get = |k: &str| cbor.get(k).ok_or_else(|| Error::Cbor(format!("LoggedInUser missing '{k}'")));
        let username = get("u")?.as_string().ok_or_else(|| Error::Cbor("LoggedInUser 'u' not a string".into()))?.to_string();
        let signer = SigningPrivateKeyAndPublicHash::from_cbor(get("s")?)?;
        Ok(LoggedInUser {
            authoriser: Arc::new(crate::auth_key::RequestAuthoriser::new(&username, signer.clone())),
            username,
            identity: PublicKeyHash::from_cbor(get("i")?)?,
            signer,
            root_key: SymmetricKey::from_cbor(get("r")?)?,
            boxer: cbor.get("b").map(peergos_core::boxing::BoxingKeyPair::from_cbor).transpose()?,
            entries: get("e")?
                .as_list()
                .ok_or_else(|| Error::Cbor("LoggedInUser 'e' not a list".into()))?
                .iter()
                .map(EntryPoint::from_cbor)
                .collect::<Result<Vec<_>>>()?,
            mirror_bat: cbor.get("m").map(peergos_core::auth::BatWithId::from_cbor).transpose()?,
            stored_home: cbor.get("h").map(AbsoluteCapability::from_cbor).transpose()?,
            legacy: false,
            replacing_identity: false,
        })
    }

    /// The capability to the user's own home directory (`/username`).
    pub fn home(&self) -> Option<&AbsoluteCapability> {
        self.entries
            .iter()
            .find(|e| e.owner_name == self.username)
            .map(|e| &e.pointer)
    }
}

/// The scrypt parameters + extra salt for key derivation (`ScryptGenerator`).
pub(crate) struct ScryptParams {
    memory_cost: u8,
    cpu_cost: u32,
    parallelism: u32,
    output_bytes: usize,
    extra_salt: String,
}

impl ScryptParams {
    pub(crate) fn from_writer_data(wd: &CborObject) -> Result<ScryptParams> {
        let algo = wd
            .get("algorithm")
            .ok_or_else(|| Error::Protocol("No login algorithm specified in user data!".into()))?;
        let get_long = |k: &str| algo.get(k).and_then(|c| c.as_long());
        Ok(ScryptParams {
            memory_cost: get_long("m")
                .ok_or_else(|| Error::Cbor("scrypt missing 'm'".into()))? as u8,
            cpu_cost: get_long("c").ok_or_else(|| Error::Cbor("scrypt missing 'c'".into()))? as u32,
            parallelism: get_long("p")
                .ok_or_else(|| Error::Cbor("scrypt missing 'p'".into()))? as u32,
            output_bytes: get_long("o")
                .ok_or_else(|| Error::Cbor("scrypt missing 'o'".into()))? as usize,
            extra_salt: algo
                .get("s")
                .and_then(|c| c.as_string())
                .unwrap_or("")
                .to_string(),
        })
    }

    /// The parameters come from the user's WriterData, which whoever answers the username lookup can substitute
    fn is_strong_enough_for_login(&self) -> bool {
        self.memory_cost >= LOGIN_MEMORY_COST && self.cpu_cost >= LOGIN_CPU_COST && self.parallelism >= 1
    }
}

const LOGIN_MEMORY_COST: u8 = 17;
const LOGIN_CPU_COST: u32 = 8;

/// The derived login credentials (`UserWithRoot`).
pub(crate) struct GeneratedUser {
    pub login_pub: PublicSigningKey,
    login_secret: SecretSigningKey,
    pub root: SymmetricKey,
}

/// `UserUtil.generateUser`: scrypt(username+extraSalt, password) → login signing
/// keypair + root key. The boxing key derivation is skipped (unused for login).
pub(crate) fn generate_user(username: &str, password: &str, algo: &ScryptParams) -> Result<GeneratedUser> {
    if password == username {
        return Err(Error::Protocol(
            "Your password cannot be the same as your username!".into(),
        ));
    }
    if !algo.is_strong_enough_for_login() {
        return Err(Error::Protocol(format!(
            "Refusing to log in with weaker key derivation than scrypt N=2^{LOGIN_MEMORY_COST}, r={LOGIN_CPU_COST}: m={}, c={}, p={}",
            algo.memory_cost, algo.cpu_cost, algo.parallelism
        )));
    }
    let salt = format!("{username}{}", algo.extra_salt);
    let key_bytes = hash_to_key_bytes(
        &salt,
        password,
        algo.memory_cost,
        algo.cpu_cost,
        algo.parallelism,
        algo.output_bytes,
    )?;

    let has_boxer = algo.output_bytes == 96;
    let sign_seed = &key_bytes[0..32];
    let root_off = if has_boxer { 64 } else { 32 };
    let root_bytes = key_bytes[root_off..root_off + 32].to_vec();

    let (public, secret64) = keypair_from_seed(sign_seed)?;
    Ok(GeneratedUser {
        login_pub: PublicSigningKey::new(public.to_vec()),
        login_secret: SecretSigningKey::new(secret64.to_vec()),
        root: SymmetricKey::new(root_bytes, false)?,
    })
}

fn to_hex(bytes: &[u8]) -> String {
    let mut s = String::with_capacity(bytes.len() * 2);
    for b in bytes {
        s.push_str(&format!("{b:02x}"));
    }
    s
}

/// `Serialize.serialize(String)`: 4-byte big-endian char count, then UTF-8 bytes.
fn serialize_string(s: &str) -> Vec<u8> {
    let mut out = Vec::with_capacity(4 + s.len());
    out.extend_from_slice(&(s.chars().count() as u32).to_be_bytes());
    out.extend_from_slice(s.as_bytes());
    out
}

/// `CoreNode.getPublicKeyHash` — POST `core/getPublicKey`, response is a boolean
/// (present) followed by a length-prefixed `PublicKeyHash` cbor.
pub async fn get_public_key_hash(
    poster: &dyn HttpPoster,
    username: &str,
) -> Result<Option<PublicKeyHash>> {
    let url = format!("{CORE_URL}getPublicKey");
    let res = poster.post_unzip(&url, serialize_string(username), 15_000).await?;
    if res.is_empty() || res[0] == 0 {
        return Ok(None);
    }
    // [1 byte bool][4 byte BE length][cbor bytes]
    if res.len() < 5 {
        return Err(Error::Protocol("truncated getPublicKey response".into()));
    }
    let len = u32::from_be_bytes([res[1], res[2], res[3], res[4]]) as usize;
    let raw = res
        .get(5..5 + len)
        .ok_or_else(|| Error::Protocol("truncated getPublicKey key bytes".into()))?;
    let cbor = CborObject::from_bytes(raw)?;
    Ok(Some(PublicKeyHash::from_cbor(&cbor)?))
}

/// `TimeLimitedClient.signNow`: sign `CborLong(now_millis)` with the login key.
fn sign_now(login_secret: &SecretSigningKey) -> Result<Vec<u8>> {
    let now_millis = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_millis() as i64)
        .unwrap_or(0);
    let time = CborObject::Long(now_millis).to_bytes();
    login_secret.sign_message(&time, peergos_core::SigningDomain::TimeLimited)
}

/// A callback that answers a second-factor challenge during login (e.g. reads a
/// TOTP code from the user or an authenticator secret). Invoked only when the
/// server requests MFA. See [`login_with_mfa`] and [`mfa`](crate::mfa).
pub type MfaResponder<'a> =
    dyn Fn(&crate::mfa::MultiFactorAuthRequest) -> Result<crate::mfa::MultiFactorAuthResponse> + 'a;

/// Where a client keeps the token its home server gave it for logging in from
/// this device (`DeviceTokenStore`). A device presenting its token gets a budget
/// of failed login guesses of its own, so someone guessing a password can only
/// block logins from new devices.
pub trait DeviceTokenStore: Send + Sync {
    fn get(&self, username: &str) -> Option<String>;
    fn set(&self, username: &str, token: &str);
}

/// Keeps tokens for the life of the process (`DeviceTokenStore.inMemory`).
#[derive(Default)]
pub struct InMemoryDeviceTokens(std::sync::Mutex<std::collections::HashMap<String, String>>);

impl DeviceTokenStore for InMemoryDeviceTokens {
    fn get(&self, username: &str) -> Option<String> {
        self.0.lock().unwrap().get(username).cloned()
    }
    fn set(&self, username: &str, token: &str) {
        self.0.lock().unwrap().insert(username.to_string(), token.to_string());
    }
}

static DEVICE_TOKENS: std::sync::RwLock<Option<Arc<dyn DeviceTokenStore>>> = std::sync::RwLock::new(None);

/// Use `store` for the device tokens of every later login, e.g. to keep them
/// across restarts. Tokens are otherwise kept in memory only.
pub fn set_device_token_store(store: Arc<dyn DeviceTokenStore>) {
    *DEVICE_TOKENS.write().unwrap() = Some(store);
}

fn device_tokens() -> Arc<dyn DeviceTokenStore> {
    if let Some(store) = DEVICE_TOKENS.read().unwrap().as_ref() {
        return store.clone();
    }
    DEVICE_TOKENS.write().unwrap().get_or_insert_with(|| Arc::new(InMemoryDeviceTokens::default())).clone()
}

/// POST `login/getLogin`, optionally carrying an MFA response and this device's
/// token, decoding the `LoginResponse` cbor `{"a": bool, "r": UserStaticData |
/// MultiFactorAuthRequest, "d"?: device token}`. A device token in the response is
/// kept for the next login.
async fn fetch_login(
    poster: &dyn HttpPoster,
    username: &str,
    author: &str,
    auth: &str,
    mfa: Option<&crate::mfa::MultiFactorAuthResponse>,
) -> Result<CborObject> {
    let mut url = format!(
        "{LOGIN_URL}getLogin?username={username}&author={author}&auth={auth}&proxy=false&mfaTypes={}",
        crate::mfa::supported_mfa_types_param()
    );
    if let Some(m) = mfa {
        url.push_str(&format!("&mfa={}", to_hex(&m.serialize())));
    }
    let tokens = device_tokens();
    if let Some(token) = tokens.get(username) {
        url.push_str(&format!("&device={token}"));
    }
    // always a POST: a server that isn't public refuses a GET
    let resp = CborObject::from_bytes(&poster.post_unzip(&url, Vec::new(), peergos_core::poster::DEFAULT_TIMEOUT_MS).await?)?;
    if let Some(token) = resp.get("d").and_then(|c| c.as_string()) {
        tokens.set(username, token);
    }
    Ok(resp)
}

/// `Account.getLoginData` — fetch and decrypt the encrypted entry points. If the
/// server requires a second factor, `mfa` is invoked with the challenge and the
/// login is retried with the response (`getLogin` again).
pub(crate) async fn get_login_data(
    poster: &dyn HttpPoster,
    username: &str,
    creds: &GeneratedUser,
    mfa: Option<&MfaResponder<'_>>,
) -> Result<StoredLogin> {
    // The signed timestamp authorises both the initial request and the MFA retry.
    let auth = to_hex(&sign_now(&creds.login_secret)?);
    let author = to_hex(&creds.login_pub.serialize());

    let resp = fetch_login(poster, username, &author, &auth, None).await?;
    // LoginResponse: {"a": bool, "r": UserStaticData | MultiFactorAuthRequest}
    if resp.get("a").and_then(|c| c.as_bool()).unwrap_or(false) {
        let static_data = resp.get("r").ok_or_else(|| Error::Cbor("LoginResponse missing 'r'".into()))?;
        // UserStaticData is a PaddedCipherText; decrypt with the root key → EntryPoints.
        return StoredLogin::decrypt(static_data, &creds.root);
    }

    // Second factor required.
    let req = crate::mfa::MultiFactorAuthRequest::from_cbor(
        resp.get("r").ok_or_else(|| Error::Cbor("LoginResponse missing 'r'".into()))?,
    )?;
    let responder = mfa.ok_or_else(|| {
        Error::Protocol("Account requires multi-factor authentication".into())
    })?;
    let answer = responder(&req)?;

    let resp2 = fetch_login(poster, username, &author, &auth, Some(&answer)).await?;
    if !resp2.get("a").and_then(|c| c.as_bool()).unwrap_or(false) {
        return Err(Error::Protocol("Multi-factor authentication failed".into()));
    }
    let static_data = resp2.get("r").ok_or_else(|| Error::Cbor("LoginResponse missing 'r'".into()))?;
    StoredLogin::decrypt(static_data, &creds.root)
}

/// Entry points as the account server holds them, and decrypted.
#[derive(Clone)]
pub(crate) struct StoredLogin {
    /// The `UserStaticData`, to make a later write conditional on.
    pub stored: CborObject,
    /// The `EntryPoints` cbor.
    pub entries: CborObject,
}

impl StoredLogin {
    fn decrypt(static_data: &CborObject, root: &SymmetricKey) -> Result<StoredLogin> {
        Ok(StoredLogin { stored: static_data.clone(), entries: decrypt_entry_points(static_data, root)? })
    }

    pub(crate) fn encrypt(entries: CborObject, root: &SymmetricKey) -> Result<StoredLogin> {
        let stored = crate::cryptree::PaddedCipherText::build(root, &entries, USER_STATIC_DATA_PADDING)?.to_cbor();
        Ok(StoredLogin { stored, entries })
    }
}

/// `Account.setLoginData`, signed by `signer`. With `expected`, it is only written if
/// those are the entry points stored. Returns whether it was written.
pub(crate) async fn set_login_data(
    username: &str,
    entry_points: &CborObject,
    login_pub: &PublicSigningKey,
    expected: Option<&CborObject>,
    signer: &SecretSigningKey,
    local: bool,
    poster: &dyn HttpPoster,
) -> Result<bool> {
    let login_data = CborObject::map()
        .put("u", CborObject::Str(username.to_string()))
        .put("e", entry_points.clone())
        .put("r", login_pub.to_cbor())
        .put_opt("x", expected.cloned())
        .build();
    let auth = signer.signature_only(&login_data.to_bytes(), peergos_core::SigningDomain::Login)?;
    let url = format!("{LOGIN_URL}setLogin?username={username}&local={local}");
    // the identity's signature can be too big for the url
    let res = crate::signed_request::send_with_body(poster, &url, "auth", &auth, login_data.to_bytes(), true).await?;
    Ok(res.first().copied() == Some(1))
}

/// UserStaticData padding block size (`UserStaticData`), same as signup.
const USER_STATIC_DATA_PADDING: usize = 4096;

/// Fetch the user's mirror BAT (`getUserBats`) — the last registered BAT — from the
/// bats endpoint, authorised by a time-limited identity signature. Every block a user
/// writes is tagged with this BAT's id so the server can mirror it.
pub async fn fetch_mirror_bat(
    username: &str,
    authoriser: &crate::auth_key::RequestAuthoriser,
    poster: &dyn HttpPoster,
) -> Result<Option<peergos_core::auth::BatWithId>> {
    let path = "peergos/v0/bats/getUserBats";
    let url = format!("{path}?username={}", peergos_core::storage::url_encode(username));
    let res = authoriser
        .with_signed_request(poster, path, |auth| {
            let url = &url;
            async move { crate::signed_request::send(poster, url, "auth", &auth).await }
        })
        .await?;
    match CborObject::from_bytes(&res)? {
        CborObject::List(items) => items.last().map(peergos_core::auth::BatWithId::from_cbor).transpose(),
        _ => Ok(None),
    }
}

/// Change the account password (`UserContext.changePassword`), non-legacy accounts.
/// Re-derives the login key from `new_password` (keeping the existing salt — the
/// identity key and WriterData are unchanged), re-encrypts the entry points under
/// the new root key, and pushes the new login data to the account endpoint. After
/// this succeeds, sign in again with `new_password`.
pub async fn change_password(
    username: &str,
    old_password: &str,
    new_password: &str,
    mfa: Option<&MfaResponder<'_>>,
    poster: &dyn HttpPoster,
    store: Arc<dyn ContentAddressedStorage>,
    mutable: &dyn MutablePointers,
) -> Result<()> {
    if old_password == new_password {
        return Err(Error::Protocol("You must change to a different password.".into()));
    }
    let owner = get_public_key_hash(poster, username)
        .await?
        .ok_or_else(|| Error::Protocol(format!("Unknown username: {username}")))?;
    let pointer = mutable.get_pointer_target(&owner, &owner, store.as_ref()).await?;
    let wd_cid = pointer.updated.ok_or_else(|| Error::Protocol("User has been deleted".into()))?;
    let wd = store.get(&owner, &wd_cid, None).await?.ok_or_else(|| Error::Protocol("writer data block missing".into()))?;
    if wd.get("static").is_some() {
        return Err(Error::Protocol("changing the password of a legacy account is not supported".into()));
    }
    let controller = wd
        .get("controller")
        .ok_or_else(|| Error::Cbor("WriterData missing 'controller'".into()))
        .and_then(PublicKeyHash::from_cbor)?;
    let algo = ScryptParams::from_writer_data(&wd)?;

    // Verify the old password and fetch the current (decrypted) entry points.
    let old_creds = generate_user(username, old_password, &algo)?;
    let entry_points_cbor = get_login_data(poster, username, &old_creds, mfa).await?.entries;
    let (_, identity, _) = parse_entry_points(&entry_points_cbor, &controller)?;
    let identity = identity.ok_or_else(|| Error::Protocol("No identity key in login data".into()))?;
    let signer = SigningPrivateKeyAndPublicHash::new(controller, identity.secret);

    // Re-key: new login keypair + root from the new password (same salt), then
    // re-encrypt the same entry points under the new root and re-sign the login data.
    let new_creds = generate_user(username, new_password, &algo)?;
    let updated = StoredLogin::encrypt(entry_points_cbor, &new_creds.root)?;
    if !set_login_data(username, &updated.stored, &new_creds.login_pub, None, &signer.secret, false, poster).await? {
        return Err(Error::Protocol("server rejected the password change".into()));
    }
    crate::auth_key::revoke_all(username, &signer.secret, poster).await;
    Ok(())
}

/// Copy the user's login data onto *this* server (`UserContext.mirrorLoginData`),
/// so it can serve logins if the user later migrates here. Re-derives the login
/// keypair + root from the password (same salt), fetches the current entry points,
/// re-encrypts them under the root, signs the login data with the identity
/// `signer`, and POSTs it to `setLogin` with `local=true` (mirror). Non-legacy
/// accounts only.
pub async fn mirror_login_data(
    username: &str,
    password: &str,
    signer: &SigningPrivateKeyAndPublicHash,
    mfa: Option<&MfaResponder<'_>>,
    poster: &dyn HttpPoster,
    store: Arc<dyn ContentAddressedStorage>,
    mutable: &dyn MutablePointers,
) -> Result<bool> {
    let owner = get_public_key_hash(poster, username)
        .await?
        .ok_or_else(|| Error::Protocol(format!("Unknown username: {username}")))?;
    let pointer = mutable.get_pointer_target(&owner, &owner, store.as_ref()).await?;
    let wd_cid = pointer.updated.ok_or_else(|| Error::Protocol("User has been deleted".into()))?;
    let wd = store.get(&owner, &wd_cid, None).await?.ok_or_else(|| Error::Protocol("writer data block missing".into()))?;
    if wd.get("static").is_some() {
        return Err(Error::Protocol("Legacy accounts do not have login data, change your password to upgrade your account.".into()));
    }
    let algo = ScryptParams::from_writer_data(&wd)?;

    let creds = generate_user(username, password, &algo)?;
    let updated = StoredLogin::encrypt(get_login_data(poster, username, &creds, mfa).await?.entries, &creds.root)?;
    set_login_data(username, &updated.stored, &creds.login_pub, None, &signer.secret, true, poster).await
}

/// Decrypt a `UserStaticData` (PaddedCipherText) to its `EntryPoints` cbor.
fn decrypt_entry_points(static_data: &CborObject, root: &SymmetricKey) -> Result<CborObject> {
    crate::cryptree::PaddedCipherText::from_cbor(static_data)?
        .decrypt(root, |c| Ok(c.clone()))
        .map_err(|_| Error::Protocol("Incorrect username or password".into()))
}

/// Parse the decrypted `EntryPoints` cbor into (entries, identity keypair, boxer).
/// The identity is the one `controller` names: during a rotation the entry points
/// hold the new one in `i` and the one being replaced in `p` until the chain names
/// the new one (`identitySecret`).
fn parse_entry_points(
    cbor: &CborObject,
    controller: &PublicKeyHash,
) -> Result<(Vec<EntryPoint>, Option<SigningKeyPair>, Option<peergos_core::boxing::BoxingKeyPair>)> {
    let entries = cbor
        .get("e")
        .and_then(|c| c.as_list())
        .ok_or_else(|| Error::Cbor("EntryPoints missing 'e'".into()))?
        .iter()
        .map(EntryPoint::from_cbor)
        .collect::<Result<Vec<_>>>()?;
    let previous = cbor.get("p").map(SigningKeyPair::from_cbor).transpose()?;
    let identity = match previous {
        Some(p) if p.public.hash()? == *controller => Some(p),
        _ => cbor.get("i").map(SigningKeyPair::from_cbor).transpose()?,
    };
    let boxer = cbor.get("b").map(peergos_core::boxing::BoxingKeyPair::from_cbor).transpose()?;
    Ok((entries, identity, boxer))
}

/// Log in as `username` with `password` against the Peergos server behind
/// `poster` (and its block store / mutable pointers).
///
/// `store`/`mutable` fetch the user's `WriterData`; `poster` is used directly for
/// the core-node and account (login) endpoints.
///
/// Because whether an account has a second factor isn't known ahead of time, every
/// login goes through the MFA-capable path: `mfa` is a callback invoked *only* if
/// the server requests a second factor, receiving the
/// [`MultiFactorAuthRequest`](crate::mfa::MultiFactorAuthRequest) and returning a
/// [`MultiFactorAuthResponse`](crate::mfa::MultiFactorAuthResponse) (for TOTP, the
/// current code — see [`crate::mfa`]). Pass `None` only when you have no way to
/// answer a challenge; login then fails if the server requires one.
pub async fn login(
    username: &str,
    password: &str,
    poster: &dyn HttpPoster,
    store: Arc<dyn ContentAddressedStorage>,
    mutable: &dyn MutablePointers,
    mfa: Option<&MfaResponder<'_>>,
) -> Result<LoggedInUser> {
    // 1. username → owner identity key hash.
    let owner = get_public_key_hash(poster, username)
        .await?
        .ok_or_else(|| Error::Protocol(format!("Unknown username: {username}")))?;

    // 2. Fetch the owner's WriterData (self-signed pointer → cbor block).
    let pointer = mutable.get_pointer_target(&owner, &owner, store.as_ref()).await?;
    let wd_cid = pointer
        .updated
        .ok_or_else(|| Error::Protocol("User has been deleted".into()))?;
    let wd = store
        .get(&owner, &wd_cid, None)
        .await?
        .ok_or_else(|| Error::Protocol("writer data block missing".into()))?;
    let controller = wd
        .get("controller")
        .ok_or_else(|| Error::Cbor("WriterData missing 'controller'".into()))
        .and_then(PublicKeyHash::from_cbor)?;

    // 3. Derive login credentials from the password.
    let algo = ScryptParams::from_writer_data(&wd)?;
    let mut creds = generate_user(username, password, &algo)?;

    // 4./5. Get the entry points — either legacy (inside WriterData.static) or via
    // the login endpoint — and decrypt them with the root key.
    let (entry_points_cbor, legacy) = match wd.get("static") {
        Some(sd) => (decrypt_entry_points(sd, &creds.root)?, true),
        None => match get_login_data(poster, username, &creds, mfa).await {
            Ok(login) => (login.entries, false),
            Err(e) => {
                let Some((found, login, algorithm)) =
                    login_with_previous_algorithm(username, password, &wd, &e, poster, &store, mutable, mfa).await
                else {
                    return Err(e);
                };
                let signer = identity_signer(&login.entries, &controller)?;
                log::info!("Taking the login algorithm of the previous identity of {username}");
                crate::identity::take_algorithm(&controller, &signer, &algorithm, &store, mutable).await?;
                creds = found;
                (login.entries, false)
            }
        },
    };
    let (mut entries, identity, boxer) = parse_entry_points(&entry_points_cbor, &controller)?;
    // a replaced identity is still the owner in the caps it made
    for e in entries.iter_mut().filter(|e| e.owner_name == username) {
        e.pointer.owner = controller.clone();
    }
    let stored_home = follow_moved_home(username, &mut entries, &store, mutable).await;

    // The identity signer: derived login key for legacy accounts, otherwise the
    // identity key stored (encrypted) in the entry points.
    let signer = if legacy {
        SigningPrivateKeyAndPublicHash::new(controller.clone(), creds.login_secret.clone())
    } else {
        let identity = identity
            .ok_or_else(|| Error::Protocol("No identity key in login data".into()))?;
        SigningPrivateKeyAndPublicHash::new(controller.clone(), identity.secret)
    };

    // The mirror BAT (used to tag every block this user writes). Best-effort:
    // legacy/BAT-less accounts simply get None.
    // registered first, so the mirror bat costs no identity signature, which for an SLH-DSA identity is slow
    let authoriser = Arc::new(crate::auth_key::RequestAuthoriser::new(username, signer.clone()));
    let mirror_bat = fetch_mirror_bat(username, &authoriser, poster).await.ok().flatten();

    Ok(LoggedInUser {
        username: username.to_string(),
        identity: controller,
        signer,
        root_key: creds.root,
        boxer,
        entries,
        mirror_bat,
        stored_home,
        authoriser,
        legacy,
        replacing_identity: entry_points_cbor.get("p").is_some(),
    })
}

fn identity_signer(entry_points: &CborObject, controller: &PublicKeyHash) -> Result<SigningPrivateKeyAndPublicHash> {
    let (_, identity, _) = parse_entry_points(entry_points, controller)?;
    let identity = identity.ok_or_else(|| Error::Protocol("No identity key in login data".into()))?;
    Ok(SigningPrivateKeyAndPublicHash::new(controller.clone(), identity.secret))
}

/// A password changed from a session signing as our previous identity, while another
/// device replaced it, put its new login algorithm in the previous identity's data, which
/// the replacement had already copied (`loginWithPreviousAlgorithm`). Returns the
/// credentials and login that algorithm gives, with the algorithm, for our identity to take.
#[allow(clippy::too_many_arguments)]
async fn login_with_previous_algorithm(
    username: &str,
    password: &str,
    wd: &CborObject,
    failure: &Error,
    poster: &dyn HttpPoster,
    store: &Arc<dyn ContentAddressedStorage>,
    mutable: &dyn MutablePointers,
    mfa: Option<&MfaResponder<'_>>,
) -> Option<(GeneratedUser, StoredLogin, CborObject)> {
    if !failure.to_string().contains("Incorrect") {
        return None;
    }
    let chain = crate::migrate::get_chain(poster, username).await.ok()?;
    let previous = PublicKeyHash::from_cbor(chain.len().checked_sub(2).and_then(|i| chain[i].get("owner"))?).ok()?;
    let (_, prev) = crate::identity::writer_data(&previous, &previous, store, mutable).await.ok()??;
    let algorithm = prev.get("algorithm")?;
    if wd.get("algorithm") == Some(algorithm) {
        return None;
    }
    let creds = generate_user(username, password, &ScryptParams::from_writer_data(&prev).ok()?).ok()?;
    let login = get_login_data(poster, username, &creds, mfa).await.ok()?;
    Some((creds, login, algorithm.clone()))
}

/// Point our home entry at where our home is, if its root has been replaced by a
/// link to a new writer, returning the entry as stored.
async fn follow_moved_home(
    username: &str,
    entries: &mut [EntryPoint],
    store: &Arc<dyn ContentAddressedStorage>,
    mutable: &dyn MutablePointers,
) -> Option<AbsoluteCapability> {
    let home = entries.iter_mut().find(|e| e.owner_name == username)?;
    let (_, props) = crate::retrieve_file_metadata(&home.pointer, store.clone(), mutable).await.ok()?;
    if !props.is_link {
        return None;
    }
    let target = crate::list_directory(&home.pointer, store.clone(), mutable).await.ok()?.into_iter().next()?.cap;
    Some(std::mem::replace(&mut home.pointer, target))
}

/// The entry points cbor with our home entry at `old` replaced by one to `new`.
fn replace_home_entry(entry_points: &CborObject, username: &str, old: &AbsoluteCapability, new: &AbsoluteCapability) -> Result<CborObject> {
    let CborObject::Map(m) = entry_points else {
        return Err(Error::Cbor("EntryPoints is not a map".into()));
    };
    let mut found = false;
    let entries = entry_points
        .get("e")
        .and_then(|c| c.as_list())
        .ok_or_else(|| Error::Cbor("EntryPoints missing 'e'".into()))?
        .iter()
        .map(|c| {
            let e = EntryPoint::from_cbor(c)?;
            if e.owner_name == username && e.pointer.writer == old.writer && e.pointer.map_key == old.map_key {
                found = true;
                return Ok(EntryPoint { pointer: new.clone(), owner_name: e.owner_name }.to_cbor());
            }
            Ok(c.clone())
        })
        .collect::<Result<Vec<_>>>()?;
    if !found {
        return Err(Error::Protocol("No such entry point to replace".into()));
    }
    let mut m = m.clone();
    m.insert(peergos_cbor::CborString::new("e"), CborObject::List(entries));
    Ok(CborObject::Map(m))
}

/// Point our home entry point, stored at `old`, at `new`
/// (`UserContext.replaceHomeEntryPoint`).
#[allow(clippy::too_many_arguments)]
pub(crate) async fn replace_home_entry_point(
    username: &str,
    password: &str,
    mfa: Option<&MfaResponder<'_>>,
    signer: &SigningPrivateKeyAndPublicHash,
    old: &AbsoluteCapability,
    new: &AbsoluteCapability,
    poster: &dyn HttpPoster,
    store: Arc<dyn ContentAddressedStorage>,
    mutable: &dyn MutablePointers,
) -> Result<()> {
    let owner = &signer.public_key_hash;
    let pointer = mutable.get_pointer_target(owner, owner, store.as_ref()).await?;
    let wd_cid = pointer.updated.clone().ok_or_else(|| Error::Protocol("User has been deleted".into()))?;
    let wd = store.get(owner, &wd_cid, None).await?.ok_or_else(|| Error::Protocol("writer data block missing".into()))?;
    let algo = ScryptParams::from_writer_data(&wd)?;
    let creds = generate_user(username, password, &algo)?;
    if let Some(sd) = wd.get("static") {
        // legacy account
        let updated = replace_home_entry(&decrypt_entry_points(sd, &creds.root)?, username, old, new)?;
        let new_static = crate::cryptree::PaddedCipherText::build(&creds.root, &updated, USER_STATIC_DATA_PADDING)?.to_cbor();
        let CborObject::Map(mut m) = wd else {
            return Err(Error::Cbor("WriterData is not a map".into()));
        };
        m.insert(peergos_cbor::CborString::new("static"), new_static);
        let tid = store.start_transaction(owner).await?;
        let cid = peergos_core::put_block_signed(store.as_ref(), owner, signer, CborObject::Map(m).to_bytes(), &tid).await?;
        let update = peergos_core::PointerUpdate::new(Some(wd_cid), Some(cid), peergos_core::PointerUpdate::increment(pointer.sequence));
        if !mutable.set_pointer_update(owner, signer, &update).await? {
            return Err(Error::Protocol(format!("Couldn't store the new home entry point for {username}")));
        }
        store.close_transaction(owner, &tid).await?;
        return Ok(());
    }
    let updated = replace_home_entry(&get_login_data(poster, username, &creds, mfa).await?.entries, username, old, new)?;
    let updated = StoredLogin::encrypt(updated, &creds.root)?;
    if !set_login_data(username, &updated.stored, &creds.login_pub, None, &signer.secret, false, poster).await? {
        return Err(Error::Protocol(format!("Couldn't store the new home entry point for {username}")));
    }
    Ok(())
}
