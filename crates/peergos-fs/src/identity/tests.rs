use super::*;
use crate::UserContext;
use async_trait::async_trait;
use peergos_mock_server::MockServer;
use std::sync::Mutex;

const CHAIN: &str = "peergos/v0/core/updateChain";
const SET_LOGIN: &str = "peergos/v0/login/setLogin";
const SET_POINTER: &str = "peergos/v0/mutable/setPointer";

/// An account made when its home server was too old for SLH-DSA identities.
async fn old_account(server: &MockServer, username: &str) {
    server.set_slhdsa_signups(false);
    server.set_auth_keys(false);
    let (poster, store, mutable) = server.connect();
    let ctx = UserContext::sign_up(username, "pw", None, poster, store, mutable).await.unwrap();
    assert!(ctx.user().unwrap().identity.is_ed25519());
    ctx.get_home().await.unwrap().mkdir("docs").await.unwrap().upload("old.txt", b"old").await.unwrap();
    server.set_slhdsa_signups(true);
    server.set_auth_keys(true);
}

async fn try_sign_in(server: &MockServer, username: &str, password: &str) -> Result<UserContext> {
    let (poster, store, mutable) = server.connect();
    UserContext::sign_in(username, password, None, poster, store, mutable).await
}

async fn sign_in(server: &MockServer, username: &str, password: &str) -> UserContext {
    try_sign_in(server, username, password).await.unwrap()
}

async fn read(ctx: &UserContext, path: &str) -> Vec<u8> {
    ctx.get_by_path(path).await.unwrap().unwrap_or_else(|| panic!("{path} is missing")).read().await.unwrap()
}

/// The account is usable and wholly moved to a new identity.
async fn assert_rotated(server: &MockServer, ctx: &UserContext) {
    let user = ctx.user().unwrap();
    let identities = server.identities(&user.username);
    assert_eq!(identities.len(), 2, "one key change");
    assert_eq!(user.identity, identities[1]);
    assert!(!user.identity.is_ed25519());
    assert!(!user.replacing_identity);
    assert_eq!(user.home().unwrap().owner, user.identity);
    assert_eq!(read(ctx, "docs/old.txt").await, b"old");
    let (_, store, mutable) = server.connect();
    let owned = owned_writers(&user.identity, &user.identity, &store, mutable.as_ref()).await.unwrap();
    assert_eq!(owned, vec![user.home().unwrap().writer.clone()]);
    ctx.get_by_path("docs").await.unwrap().unwrap().upload("new.txt", b"new").await.unwrap();
    let again = sign_in(server, &user.username, "pw").await;
    assert_eq!(again.user().unwrap().identity, user.identity);
    assert_eq!(read(&again, "docs/new.txt").await, b"new");
    assert_eq!(server.identities(&user.username).len(), 2);
}

async fn rotate_login(server: &MockServer) {
    let ctx = sign_in(server, "alice", "pw").await;
    assert_rotated(server, &ctx).await;
}

#[tokio::test]
async fn an_ed25519_identity_is_replaced_at_login() {
    let server = MockServer::new();
    old_account(&server, "alice").await;
    let (_, store, mutable) = server.connect();
    let before = login(&server, "pw").await;
    server.set_auth_keys(false);
    let ctx = sign_in(&server, "alice", "pw").await;
    let link = ctx.create_secret_link("docs/old.txt", false, "", None, None).await.unwrap();
    server.set_auth_keys(true);

    rotate_login(&server).await;
    let linked = crate::retrieve_secret_link_capability(&link, store.as_ref(), None).await.unwrap();
    assert_eq!(crate::read_file(&linked, store.clone(), mutable.as_ref()).await.unwrap().1, b"old");

    // whoever breaks the old key can write nothing with it
    let algorithm = CborObject::map().put("type", CborObject::Long(1)).build();
    assert!(take_algorithm(&before.identity, &before.signer, &algorithm, &store, mutable.as_ref()).await.is_err());
}

async fn login(server: &MockServer, password: &str) -> LoggedInUser {
    let (poster, store, mutable) = server.connect();
    crate::login("alice", password, poster.as_ref(), store, mutable.as_ref(), None).await.unwrap()
}

/// Each write of a rotation fails in turn. That login carries on as whichever identity the
/// chain names, and the next one finishes.
#[tokio::test]
async fn a_rotation_stopped_anywhere_is_finished_by_the_next_login() {
    // setLogin is called to see whether it checks conditions, to start and to finish
    for (path, skip) in [(SET_LOGIN, 1), (SET_POINTER, 0), (SET_POINTER, 1), (CHAIN, 0), (SET_LOGIN, 2)] {
        let server = MockServer::new();
        old_account(&server, "alice").await;
        server.fail_requests(path, skip, 1);
        let ctx = sign_in(&server, "alice", "pw").await;
        assert_eq!(read(&ctx, "docs/old.txt").await, b"old", "{path} {skip}");
        let stopped = login(&server, "pw").await;
        assert_eq!(stopped.replacing_identity, (path, skip) != (SET_LOGIN, 1), "{path} {skip}");
        assert_eq!(Some(&stopped.identity), server.identities("alice").last());
        assert_eq!(stopped.identity.is_ed25519(), (path, skip) != (SET_LOGIN, 2), "{path} {skip}");
        rotate_login(&server).await;
    }
}

#[tokio::test]
async fn an_identity_is_only_replaced_once_its_home_server_can_take_it() {
    let server = MockServer::new();
    old_account(&server, "alice").await;
    let stored = server.stored_login("alice");
    server.set_auth_keys(false);
    assert!(sign_in(&server, "alice", "pw").await.user().unwrap().identity.is_ed25519());
    assert_eq!(server.stored_login("alice"), stored);

    server.set_auth_keys(true);
    server.set_conditional_logins(false);
    assert!(sign_in(&server, "alice", "pw").await.user().unwrap().identity.is_ed25519());
    assert_eq!(server.stored_login("alice"), stored);
    assert_eq!(server.identities("alice").len(), 1);

    server.set_conditional_logins(true);
    rotate_login(&server).await;
}

#[tokio::test]
async fn two_devices_replace_an_identity_at_once() {
    let server = MockServer::new();
    old_account(&server, "alice").await;
    let (a, b) = tokio::join!(try_sign_in(&server, "alice", "pw"), try_sign_in(&server, "alice", "pw"));
    assert!(a.is_ok() || b.is_ok());
    rotate_login(&server).await;
}

type Hook = Box<dyn FnOnce() + Send>;

fn run<F: std::future::Future<Output = ()>>(f: F) {
    tokio::runtime::Builder::new_current_thread().enable_all().build().unwrap().block_on(f)
}

/// Does something just before the first request to a path.
struct Interrupted {
    inner: Arc<dyn HttpPoster>,
    path: &'static str,
    hook: Mutex<Option<Hook>>,
}

impl Interrupted {
    fn before(&self, url: &str) {
        let hook = if url.contains(self.path) { self.hook.lock().unwrap().take() } else { None };
        if let Some(h) = hook {
            // logging in isn't a Send future
            std::thread::spawn(h).join().expect("the hook finishes");
        }
    }
}

#[async_trait]
impl HttpPoster for Interrupted {
    async fn get(&self, url: &str) -> Result<Vec<u8>> {
        self.before(url);
        self.inner.get(url).await
    }
    async fn post(&self, url: &str, payload: Vec<u8>, unzip: bool, timeout: i32) -> Result<Vec<u8>> {
        self.before(url);
        self.inner.post(url, payload, unzip, timeout).await
    }
    async fn put(&self, url: &str, body: Vec<u8>, headers: Vec<(String, String)>) -> Result<Vec<u8>> {
        self.inner.put(url, body, headers).await
    }
}

async fn sign_in_interrupted(server: &MockServer, path: &'static str, hook: Hook) -> Result<UserContext> {
    let (inner, _, _) = server.connect();
    let poster: Arc<dyn HttpPoster> = Arc::new(Interrupted { inner, path, hook: Mutex::new(Some(hook)) });
    let store = Arc::new(peergos_core::HttpStorage::new(poster.clone(), true));
    let mutable = Arc::new(peergos_core::mutable::HttpMutablePointers::new(poster.clone()));
    UserContext::sign_in("alice", "pw", None, poster, store, mutable).await
}

/// An older client's login write, which isn't conditional, lands just after we stored our
/// new identity: the chain mustn't name a key that is stored nowhere.
#[tokio::test]
async fn an_unconditional_login_write_stops_a_rotation_before_its_chain_update() {
    let server = MockServer::new();
    old_account(&server, "alice").await;
    let original = server.stored_login("alice").unwrap();
    let s = server.clone();
    let hook: Hook = Box::new(move || s.store_login("alice", original));
    let ctx = sign_in_interrupted(&server, SET_POINTER, hook).await.unwrap();
    assert_eq!(server.identities("alice").len(), 1);
    assert_eq!(read(&ctx, "docs/old.txt").await, b"old");
    // the dropped identity, whose key is lost, doesn't stop the next rotation
    rotate_login(&server).await;
}

/// Another device finishes the rotation, and uses the new identity, while we are part way.
#[tokio::test]
async fn a_stalled_rotation_leaves_a_finished_one_alone() {
    let server = MockServer::new();
    old_account(&server, "alice").await;
    let s = server.clone();
    let hook: Hook = Box::new(move || run(rotate_login(&s)));
    let stalled = sign_in_interrupted(&server, CHAIN, hook).await;
    assert!(stalled.is_ok());
    let ctx = sign_in(&server, "alice", "pw").await;
    assert_eq!(read(&ctx, "docs/new.txt").await, b"new");
    assert_eq!(server.identities("alice").len(), 2);
}

/// Change the password as a session open since before the rotation does in the Java client,
/// which takes a new salt, so a new login algorithm in the data of the identity it knows.
async fn change_password_with_new_salt(server: &MockServer, user: &LoggedInUser, new_password: &str) {
    let (poster, store, mutable) = server.connect();
    let (_, wd) = identity_data(&user.identity, &store, mutable.as_ref()).await.unwrap();
    let credentials = generate_user("alice", "pw", &ScryptParams::from_writer_data(&wd).unwrap()).unwrap();
    let current = get_login_data(poster.as_ref(), "alice", &credentials, None).await.unwrap();
    let algorithm = set_field(wd.get("algorithm").unwrap(), "s", CborObject::Str("new salt".into())).unwrap();
    take_algorithm(&user.identity, &user.signer, &algorithm, &store, mutable.as_ref()).await.unwrap();
    let wd = set_field(&wd, "algorithm", algorithm).unwrap();
    let credentials = generate_user("alice", new_password, &ScryptParams::from_writer_data(&wd).unwrap()).unwrap();
    let updated = StoredLogin::encrypt(current.entries, &credentials.root).unwrap();
    assert!(set_login_data("alice", &updated.stored, &credentials.login_pub, None, &user.signer.secret, false, poster.as_ref())
        .await
        .unwrap());
}

#[tokio::test]
async fn a_password_change_during_a_rotation_is_kept() {
    let server = MockServer::new();
    old_account(&server, "alice").await;
    let open = login(&server, "pw").await;
    let s = server.clone();
    let hook: Hook = Box::new(move || run(change_password_with_new_salt(&s, &open, "pw2")));
    // our login key is no longer the reader, so this login may fail
    let _ = sign_in_interrupted(&server, CHAIN, hook).await;
    assert_eq!(server.identities("alice").len(), 2);
    let ctx = sign_in(&server, "alice", "pw2").await;
    assert_eq!(read(&ctx, "docs/old.txt").await, b"old");
    assert!(!ctx.user().unwrap().identity.is_ed25519() && !login(&server, "pw2").await.replacing_identity);
    assert!(try_sign_in(&server, "alice", "pw").await.is_err());
}

/// The same, with the rotating device stopped just after its chain update, which leaves the
/// new identity with the old login algorithm.
#[tokio::test]
async fn an_account_left_with_the_old_login_algorithm_logs_in() {
    let server = MockServer::new();
    old_account(&server, "alice").await;
    let open = login(&server, "pw").await;
    let s = server.clone();
    let hook: Hook = Box::new(move || {
        run(change_password_with_new_salt(&s, &open, "pw2"));
        // the old identity's algorithm is read again after the chain update
        s.fail_requests("peergos/v0/mutable/getPointer", 0, 1);
    });
    let _ = sign_in_interrupted(&server, CHAIN, hook).await;
    assert_eq!(server.identities("alice").len(), 2);
    let algorithm_of = |identity: PublicKeyHash| {
        let server = server.clone();
        async move {
            let (_, store, mutable) = server.connect();
            identity_data(&identity, &store, mutable.as_ref()).await.unwrap().1.get("algorithm").cloned()
        }
    };
    let ids = server.identities("alice");
    assert_ne!(algorithm_of(ids[0].clone()).await, algorithm_of(ids[1].clone()).await);

    let ctx = sign_in(&server, "alice", "pw2").await;
    assert_eq!(read(&ctx, "docs/old.txt").await, b"old");
    assert_eq!(algorithm_of(ids[0].clone()).await, algorithm_of(ids[1].clone()).await);
    assert!(!login(&server, "pw2").await.replacing_identity);
}

/// An identity that owns a key besides its home's writer can't give it to a new one.
#[tokio::test]
async fn an_identity_with_another_key_is_left_alone() {
    let server = MockServer::new();
    old_account(&server, "alice").await;
    let user = login(&server, "pw").await;
    let (_, store, mutable) = server.connect();
    let other = SigningKeyPair::random().unwrap().to_private_and_hash().unwrap();
    let tid = store.start_transaction(&user.identity).await.unwrap();
    crate::writing_space::init_writer(&user.identity, &user.signer, &other, &store, mutable.as_ref(), &tid).await.unwrap();
    let ctx = sign_in(&server, "alice", "pw").await;
    assert_eq!(server.identities("alice").len(), 1);
    assert_eq!(read(&ctx, "docs/old.txt").await, b"old");
}

#[tokio::test]
async fn a_friends_caps_outlive_our_identity() {
    let server = MockServer::new();
    for u in ["alice", "bob"] {
        old_account(&server, u).await;
    }
    server.set_auth_keys(false);
    let (poster, store, mutable) = server.connect();
    let alice = sign_in(&server, "alice", "pw").await;
    let bob = sign_in(&server, "bob", "pw").await;
    crate::send_follow_request(alice.user().unwrap(), "bob", true, poster.as_ref(), store.clone(), mutable.as_ref()).await.unwrap();
    for r in crate::get_follow_requests(bob.user().unwrap(), poster.as_ref()).await.unwrap() {
        crate::accept_follow_request(bob.user().unwrap(), &r, true, poster.as_ref(), store.clone(), mutable.as_ref()).await.unwrap();
    }
    for r in crate::get_follow_requests(alice.user().unwrap(), poster.as_ref()).await.unwrap() {
        crate::process_follow_reply(alice.user().unwrap(), &r, poster.as_ref(), store.clone(), mutable.as_ref()).await.unwrap();
    }
    let share = |ctx: UserContext, path: &'static str| {
        let (store, mutable) = (store.clone(), mutable.clone());
        async move {
            let cap = ctx.get_by_path(path).await.unwrap().unwrap().capability().clone();
            crate::share_read_access(ctx.user().unwrap(), path, &cap, "bob", store, mutable.as_ref()).await.unwrap();
        }
    };
    share(alice.clone(), "docs/old.txt").await;
    server.set_auth_keys(true);

    rotate_login(&server).await;
    let alice = sign_in(&server, "alice", "pw").await;
    share(alice, "docs/new.txt").await;
    let bob = sign_in(&server, "bob", "pw").await;
    assert_eq!(read(&bob, "/alice/docs/old.txt").await, b"old");
    assert_eq!(read(&bob, "/alice/docs/new.txt").await, b"new");

    // where the replaced identity finds nothing, the entry point we hold is looked up under the current one
    server.set_serve_replaced(false);
    let (user, store) = (bob.user().unwrap(), store.clone());
    let alice_now = server.identities("alice")[1].clone();
    let stale = crate::get_friends(user, store.clone(), mutable.as_ref()).await.unwrap().remove(0);
    assert_ne!(stale.pointer.owner, alice_now);
    assert!(crate::retrieve_file_metadata(&stale.pointer, store.clone(), mutable.as_ref()).await.is_err());
    let current = crate::social::get_current_friends(user, poster.as_ref(), store.clone(), mutable.as_ref()).await.unwrap().remove(0);
    assert_eq!(current.pointer.owner, alice_now);
    assert!(crate::retrieve_file_metadata(&current.pointer, store, mutable.as_ref()).await.is_ok());
}
