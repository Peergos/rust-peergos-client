//! What the test files share.

// each test file uses only some of it
#![allow(dead_code)]

use peergos_core::mutable::MutablePointers;
use peergos_core::{ContentAddressedStorage, HttpPoster};
use peergos_mock_server::MockServer;
use std::sync::atomic::{AtomicBool, AtomicI64, Ordering};
use std::sync::Arc;

/// A connection that can drop at a chosen commit.
pub struct DroppingPoster {
    inner: Arc<dyn HttpPoster>,
    commits_left: AtomicI64,
    /// Whether the commit reaches the server, so only the reply to it is lost.
    reaches_server: AtomicBool,
    /// Whether every commit after it is dropped too.
    stays_down: AtomicBool,
    reads_left: AtomicI64,
}

impl DroppingPoster {
    pub fn connect(
        server: &MockServer,
    ) -> (Arc<DroppingPoster>, Arc<dyn HttpPoster>, Arc<dyn ContentAddressedStorage>, Arc<dyn MutablePointers>) {
        let connection = Arc::new(DroppingPoster {
            inner: server.poster(),
            commits_left: AtomicI64::new(i64::MAX),
            reaches_server: AtomicBool::new(false),
            stays_down: AtomicBool::new(false),
            reads_left: AtomicI64::new(0),
        });
        let poster: Arc<dyn HttpPoster> = connection.clone();
        let store: Arc<dyn ContentAddressedStorage> = Arc::new(peergos_core::HttpStorage::new(poster.clone(), true));
        let mutable: Arc<dyn MutablePointers> = Arc::new(peergos_core::mutable::HttpMutablePointers::new(poster.clone()));
        (connection, poster, store, mutable)
    }

    /// Drop the connection at the `nth` commit from now.
    pub fn drop_at(&self, nth: i64, reaches_server: bool) {
        self.reaches_server.store(reaches_server, Ordering::SeqCst);
        self.commits_left.store(nth, Ordering::SeqCst);
    }

    /// Drop the connection at the `nth` commit from now, and every one after, until it's
    /// reconnected.
    pub fn cut_at(&self, nth: i64, reaches_server: bool) {
        self.drop_at(nth, reaches_server);
        self.stays_down.store(true, Ordering::SeqCst);
    }

    /// Returns whether it got as far as dropping.
    pub fn reconnect(&self) -> bool {
        self.stays_down.store(false, Ordering::SeqCst);
        self.commits_left.swap(i64::MAX, Ordering::SeqCst) <= 0
    }

    /// Drop only the `nth` read from now. Returns whether there's one still to be dropped.
    pub fn drop_read(&self, nth: i64) -> bool {
        self.reads_left.swap(nth, Ordering::SeqCst) > 0
    }
}

#[async_trait::async_trait]
impl HttpPoster for DroppingPoster {
    async fn get(&self, url: &str) -> peergos_core::Result<Vec<u8>> {
        if self.reads_left.fetch_sub(1, Ordering::SeqCst) == 1 {
            return Err(peergos_core::Error::Http("connection dropped".into()));
        }
        self.inner.get(url).await
    }
    async fn post(&self, url: &str, payload: Vec<u8>, unzip: bool, timeout_ms: i32) -> peergos_core::Result<Vec<u8>> {
        let is_commit = url.contains("mutable/setPointer") || url.contains("bulk/commit");
        if is_commit {
            let commits_left = self.commits_left.fetch_sub(1, Ordering::SeqCst);
            if commits_left == 1 && self.reaches_server.load(Ordering::SeqCst) {
                self.inner.post(url, payload.clone(), unzip, timeout_ms).await?;
            }
            if commits_left == 1 || (commits_left < 1 && self.stays_down.load(Ordering::SeqCst)) {
                return Err(peergos_core::Error::Http("connection dropped".into()));
            }
        }
        self.inner.post(url, payload, unzip, timeout_ms).await
    }
    async fn put(&self, url: &str, body: Vec<u8>, headers: Vec<(String, String)>) -> peergos_core::Result<Vec<u8>> {
        self.inner.put(url, body, headers).await
    }
}
