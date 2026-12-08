//! The mock e2e flows with SLH-DSA identities and hybrid writers switched on. A
//! test binary of its own, as the switches are process wide.

use peergos_core::keys::{set_hybrid_writers, set_slhdsa_identities, PublicSigningKey};
use peergos_fs::UserContext;
use peergos_mock_server::MockServer;

#[tokio::test]
async fn slhdsa_identity_signup_write_and_follow() {
    set_slhdsa_identities(true);
    set_hybrid_writers(true);
    let server = MockServer::new();
    let (poster, store, mutable) = server.connect();
    for (u, p) in [("alice", "apw"), ("bob", "bpw")] {
        UserContext::sign_up(u, p, None, poster.clone(), store.clone(), mutable.clone()).await.unwrap();
    }

    let ctx = UserContext::sign_in("alice", "apw", None, poster.clone(), store.clone(), mutable.clone()).await.unwrap();
    let alice = peergos_fs::login("alice", "apw", poster.as_ref(), store.clone(), mutable.as_ref(), None).await.unwrap();
    assert!(alice.identity.is_identity() && !alice.identity.is_ed25519());
    let key = peergos_core::get_signing_key(store.as_ref(), &alice.identity, &alice.identity).await.unwrap().unwrap();
    assert!(matches!(key, PublicSigningKey::Slhdsa(_)));

    let home = ctx.get_home().await.unwrap();
    home.mkdir("docs").await.unwrap().upload("note.txt", b"stateless").await.unwrap();
    let ctx = UserContext::sign_in("alice", "apw", None, poster.clone(), store.clone(), mutable.clone()).await.unwrap();
    let file = ctx.get_home().await.unwrap().child("docs").await.unwrap().unwrap().child("note.txt").await.unwrap().unwrap();
    assert_eq!(file.read().await.unwrap(), b"stateless");

    peergos_fs::send_follow_request(&alice, "bob", true, poster.as_ref(), store.clone(), mutable.as_ref()).await.unwrap();
    let bob = peergos_fs::login("bob", "bpw", poster.as_ref(), store.clone(), mutable.as_ref(), None).await.unwrap();
    let reqs = peergos_fs::get_follow_requests(&bob, poster.as_ref()).await.unwrap();
    assert!(reqs.iter().any(|r| r.sender() == Some("alice")));
    assert!(ctx.get_quota().await.unwrap() > 0);

    peergos_fs::change_password("alice", "apw", "apw2", None, poster.as_ref(), store.clone(), mutable.as_ref()).await.unwrap();
    peergos_fs::login("alice", "apw2", poster.as_ref(), store.clone(), mutable.as_ref(), None).await.unwrap();
}
