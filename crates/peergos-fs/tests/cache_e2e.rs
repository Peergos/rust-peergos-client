//! What a session keeps cached when its files change.

use futures::future::BoxFuture;
use peergos_core::keys::PublicKeyHash;
use peergos_core::mutable::{MutablePointers, SignedPointerUpdate};
use peergos_fs::{FileWrapper, UserContext};
use peergos_mock_server::MockServer;
use std::sync::{Arc, Mutex};

/// Has another session change a file after a number of pointer reads.
struct ChangeAfterReads {
    mutable: Arc<dyn MutablePointers>,
    /// The number of reads to let by first, and the change.
    change: Mutex<Option<(usize, BoxFuture<'static, ()>)>>,
}

impl ChangeAfterReads {
    fn overwrite_after(&self, reads: usize, file: &FileWrapper, contents: &str) {
        let (file, contents) = (file.clone(), contents.to_string());
        let change = async move { file.overwrite_section(0, contents.as_bytes()).await.unwrap() };
        *self.change.lock().unwrap() = Some((reads, Box::pin(change)));
    }

    fn is_waiting(&self) -> bool {
        self.change.lock().unwrap().is_some()
    }

    /// The change, if this is the read it comes after.
    fn next_read(&self) -> Option<BoxFuture<'static, ()>> {
        let mut waiting = self.change.lock().unwrap();
        match waiting.take()? {
            (0, change) => Some(change),
            (reads, change) => {
                *waiting = Some((reads - 1, change));
                None
            }
        }
    }
}

#[async_trait::async_trait]
impl MutablePointers for ChangeAfterReads {
    async fn set_pointer(&self, owner: &PublicKeyHash, writer: &PublicKeyHash, signed: Vec<u8>) -> peergos_core::Result<bool> {
        self.mutable.set_pointer(owner, writer, signed).await
    }

    async fn set_pointers(&self, owner: &PublicKeyHash, updates: Vec<SignedPointerUpdate>) -> peergos_core::Result<bool> {
        self.mutable.set_pointers(owner, updates).await
    }

    async fn get_pointer(&self, owner: &PublicKeyHash, writer: &PublicKeyHash) -> peergos_core::Result<Option<Vec<u8>>> {
        let pointer = self.mutable.get_pointer(owner, writer).await?;
        if let Some(change) = self.next_read() {
            change.await;
        }
        Ok(pointer)
    }
}

/// A file one session has read, and another can change.
struct SharedFile {
    home: FileWrapper,
    file: FileWrapper,
    others_file: FileWrapper,
    pointers: Arc<ChangeAfterReads>,
}

async fn shared_file() -> SharedFile {
    let server = MockServer::new();
    let (poster, store, mutable) = server.connect();
    let pointers = Arc::new(ChangeAfterReads { mutable: mutable.clone(), change: Mutex::new(None) });
    let ctx = UserContext::sign_up("alice", "apw", None, poster.clone(), store.clone(), pointers.clone()).await.unwrap();
    let home = ctx.get_home().await.unwrap();
    let file = home.upload("a.txt", b"old").await.unwrap();
    assert_eq!(file.read().await.unwrap(), b"old");

    let other = UserContext::sign_in("alice", "apw", None, poster, store, mutable).await.unwrap();
    let others_file = other.get_by_path("a.txt").await.unwrap().unwrap();
    SharedFile { home, file, others_file, pointers }
}

/// The other session saves just as this one starts to save something else.
#[tokio::test]
async fn another_sessions_change_is_seen_after_a_save() {
    let SharedFile { home, file, others_file, pointers } = shared_file().await;

    pointers.overwrite_after(0, &others_file, "new");
    home.mkdir("dir").await.unwrap();

    assert_eq!(file.read().await.unwrap(), b"new");
}

/// Cutting a file to the size it already is saves nothing, so any save is the other
/// session's, at whichever point it comes.
#[tokio::test]
async fn another_sessions_change_is_seen_after_saving_nothing() {
    let SharedFile { file, others_file, pointers, .. } = shared_file().await;

    for reads in 0.. {
        let contents = format!("{reads:03}");
        pointers.overwrite_after(reads, &others_file, &contents);
        file.truncate(3).await.unwrap();
        if pointers.is_waiting() {
            break; // it was done before that many reads
        }
        assert_eq!(file.read().await.unwrap(), contents.as_bytes(), "after {reads} reads");
    }
}

/// With no other session, only what was saved has to be read again.
#[tokio::test]
async fn other_files_stay_cached_after_a_save() {
    let server = MockServer::new();
    let (poster, store, mutable) = server.connect();
    let ctx = UserContext::sign_up("alice", "apw", None, poster, store, mutable).await.unwrap();
    let home = ctx.get_home().await.unwrap();
    let file = home.upload("a.txt", b"old").await.unwrap();
    home.mkdir("dir").await.unwrap();

    let lookups = server.request_count("api/v0/champ/get/bulk");
    assert!(lookups > 0);
    assert_eq!(file.read().await.unwrap(), b"old");
    assert_eq!(server.request_count("api/v0/champ/get/bulk"), lookups);
}
