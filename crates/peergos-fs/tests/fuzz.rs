//! Random changes by Alice, with the connection sometimes cut part way, checked against a model
//! after each one (like Java's `AccessControlFuzz`). Whatever happens:
//!
//! - a change that's interrupted either happens or doesn't, and if not, trying again works
//! - the files are all there, with the right contents, and shared with the right friends
//! - friends can open what's shared with them, and nothing else, even with access they kept
//!   from before, and see one version of each thing
//! - they can write where they should, and nowhere else, with a key the server accepts
//!
//! If a run of changes fails, a shorter one that also does is found. To try more of them:
//!
//! ```sh
//! PROPTEST_CASES=1000 cargo test --release -p peergos-fs --test fuzz
//! ```

use peergos_core::keys::SigningPrivateKeyAndPublicHash;
use peergos_core::mutable::MutablePointers;
use peergos_core::ContentAddressedStorage;
use peergos_fs::capability::AbsoluteCapability;
use peergos_fs::login::LoggedInUser;
use peergos_fs::{Access, FileWrapper, UserContext};
use peergos_mock_server::MockServer;
use proptest::prelude::*;
use proptest::sample::Index;
use proptest::test_runner::TestRunner;
use std::collections::{BTreeMap, BTreeSet};
use std::fmt::Debug;
use std::sync::Arc;

mod common;
use common::DroppingPoster;

type Result<T> = std::result::Result<T, Box<dyn std::error::Error>>;

const FRIENDS: [&str; 2] = ["bob", "carol"];
/// The folder that everything happens in.
const ROOT: &str = "root";
/// The same few names are used again and again, for files and folders.
const NAMES: [&str; 3] = ["x", "y", "z"];
const MAX_DEPTH: usize = 4;

/// The contents of a file, or `None` for a folder.
type Contents = Option<String>;
/// The path, the friend it's shared with, and whether they can write to it.
type Shares = BTreeSet<(String, String, bool)>;

fn parent(path: &str) -> &str {
    path.rsplit_once('/').map_or("", |(parent, _)| parent)
}

fn name(path: &str) -> &str {
    path.rsplit_once('/').map_or(path, |(_, name)| name)
}

fn is_at_or_below(path: &str, ancestor: &str) -> bool {
    path.strip_prefix(ancestor).is_some_and(|rest| rest.is_empty() || rest.starts_with('/'))
}

fn pick<T>(from: impl IntoIterator<Item = T>, n: Index) -> Option<T> {
    let mut from: Vec<T> = from.into_iter().collect();
    if from.is_empty() {
        return None;
    }
    Some(from.swap_remove(n.index(from.len())))
}

fn access(writable: bool) -> Access {
    if writable {
        Access::Write
    } else {
        Access::Read
    }
}

fn ensure_eq<T: PartialEq + Debug>(what: &str, actual: T, expected: T) -> Result<()> {
    if actual == expected {
        return Ok(());
    }
    Err(format!("{what}:\n  {actual:?}\nshould be:\n  {expected:?}").into())
}

#[derive(Clone, Debug)]
enum Change {
    Mkdir { path: String },
    Upload { path: String, contents: String },
    Delete { path: String },
    Rename { from: String, to: String },
    Move { from: String, to: String, keep_access: bool },
    Share { path: String, friend: String, access: Access },
    Unshare { path: String, friend: String, access: Access },
}

/// What to change, with indexes to pick from what's there at the time.
#[derive(Clone, Copy, Debug)]
enum Choice {
    Mkdir { folder: Index, name: usize },
    Upload { folder: Index, name: usize },
    Delete { item: Index },
    Rename { item: Index, name: usize },
    Move { item: Index, folder: Index, keep_access: bool },
    Share { item: Index, friend: usize, writable: bool },
    Unshare { share: Index },
}

/// Where the connection is cut.
#[derive(Clone, Copy, Debug)]
enum Cut {
    BeforeCommit(i64),
    /// Once the commit has reached the server, so only the reply is lost.
    AfterCommit(i64),
}

impl Cut {
    /// Which commit, and whether it reaches the server.
    fn at(self) -> (i64, bool) {
        match self {
            Cut::BeforeCommit(nth) => (nth, false),
            Cut::AfterCommit(nth) => (nth, true),
        }
    }
}

#[derive(Clone, Debug)]
struct Step {
    choice: Choice,
    cut: Option<Cut>,
}

fn step() -> impl Strategy<Value = Step> {
    // from however many there are, as that isn't known yet
    let n = any::<Index>;
    let choice = prop_oneof![
        3 => (n(), 0..NAMES.len()).prop_map(|(folder, name)| Choice::Mkdir { folder, name }),
        3 => (n(), 0..NAMES.len()).prop_map(|(folder, name)| Choice::Upload { folder, name }),
        1 => n().prop_map(|item| Choice::Delete { item }),
        2 => (n(), 0..NAMES.len()).prop_map(|(item, name)| Choice::Rename { item, name }),
        3 => (n(), n(), any::<bool>()).prop_map(|(item, folder, keep_access)| Choice::Move { item, folder, keep_access }),
        4 => (n(), 0..FRIENDS.len(), any::<bool>()).prop_map(|(item, friend, writable)| Choice::Share { item, friend, writable }),
        2 => n().prop_map(|share| Choice::Unshare { share }),
    ];
    // most changes only make one or two commits
    let nth = prop_oneof![4 => Just(1i64), 2 => Just(2), 1 => 3..8i64];
    let cut = (nth, any::<bool>()).prop_map(|(nth, before)| if before { Cut::BeforeCommit(nth) } else { Cut::AfterCommit(nth) });
    (choice, prop::option::of(cut)).prop_map(|(choice, cut)| Step { choice, cut })
}

#[derive(Clone, Default)]
struct Item {
    contents: Contents,
    readers: BTreeSet<String>,
    writers: BTreeSet<String>,
    /// Who could open it through a folder it has since been moved out of, and whether they could
    /// write to it. They still can, if they kept what they had, until its keys are rotated.
    lingering: BTreeMap<String, bool>,
}

impl Item {
    fn shared_with(&mut self, access: Access) -> &mut BTreeSet<String> {
        match access {
            Access::Read => &mut self.readers,
            Access::Write => &mut self.writers,
        }
    }
}

/// How everything should be.
#[derive(Clone)]
struct Model {
    items: BTreeMap<String, Item>,
}

impl Model {
    fn new() -> Model {
        Model { items: BTreeMap::from([(ROOT.to_string(), Item::default())]) }
    }

    fn folders(&self) -> impl Iterator<Item = String> + '_ {
        self.items.iter().filter(|(_, item)| item.contents.is_none()).map(|(path, _)| path.clone())
    }

    fn files(&self) -> BTreeMap<String, Contents> {
        self.items.iter().map(|(path, item)| (path.clone(), item.contents.clone())).collect()
    }

    fn shares(&self) -> Shares {
        let mut shares = Shares::new();
        for (path, item) in &self.items {
            shares.extend(item.readers.iter().map(|friend| (path.clone(), friend.clone(), false)));
            shares.extend(item.writers.iter().map(|friend| (path.clone(), friend.clone(), true)));
        }
        shares
    }

    /// The paths a friend can open, and whether they can write to them.
    fn opens(&self, friend: &str, lingering: bool) -> BTreeMap<String, bool> {
        let mut opens = BTreeMap::new();
        // a folder comes before what's in it
        for (path, item) in &self.items {
            let inherited = opens.get(parent(path)).copied();
            let read = item.readers.contains(friend).then_some(false);
            let write = item.writers.contains(friend).then_some(true);
            let lingering = item.lingering.get(friend).copied().filter(|_| lingering);
            if let Some(writable) = inherited.max(read).max(write).max(lingering) {
                opens.insert(path.clone(), writable);
            }
        }
        opens
    }

    /// The change to make, unless it isn't possible.
    fn choose(&self, choice: Choice, step: usize) -> Option<Change> {
        let items = || self.items.keys().filter(|path| *path != ROOT).cloned();
        let free = |path: String| {
            let is_free = !self.items.contains_key(&path) && path.matches('/').count() <= MAX_DEPTH;
            is_free.then_some(path)
        };
        match choice {
            Choice::Mkdir { folder, name } => {
                let path = free(format!("{}/{}", pick(self.folders(), folder)?, NAMES[name]))?;
                Some(Change::Mkdir { path })
            }
            Choice::Upload { folder, name } => {
                let path = free(format!("{}/{}", pick(self.folders(), folder)?, NAMES[name]))?;
                Some(Change::Upload { path, contents: format!("uploaded in step {step}") })
            }
            Choice::Delete { item } => Some(Change::Delete { path: pick(items(), item)? }),
            Choice::Rename { item, name } => {
                let from = pick(items(), item)?;
                let to = free(format!("{}/{}", parent(&from), NAMES[name]))?;
                Some(Change::Rename { from, to })
            }
            Choice::Move { item, folder, keep_access } => {
                let from = pick(items(), item)?;
                let folder = pick(self.folders(), folder)?;
                let to = free(format!("{folder}/{}", name(&from)))?;
                if is_at_or_below(&folder, &from) {
                    return None;
                }
                Some(Change::Move { from, to, keep_access })
            }
            Choice::Share { item, friend, writable } => {
                let path = pick(self.items.keys().cloned(), item)?;
                let friend = FRIENDS[friend].to_string();
                if self.shares().contains(&(path.clone(), friend.clone(), writable)) {
                    return None;
                }
                Some(Change::Share { path, friend, access: access(writable) })
            }
            Choice::Unshare { share } => {
                let (path, friend, writable) = pick(self.shares(), share)?;
                Some(Change::Unshare { path, friend, access: access(writable) })
            }
        }
    }

    fn after(&self, change: &Change) -> Model {
        let mut after = self.clone();
        let items = &mut after.items;
        match change {
            Change::Mkdir { path } => {
                items.insert(path.clone(), Item::default());
            }
            Change::Upload { path, contents } => {
                items.insert(path.clone(), Item { contents: Some(contents.clone()), ..Item::default() });
            }
            Change::Delete { path } => items.retain(|p, _| !is_at_or_below(p, path)),
            Change::Rename { from, to } | Change::Move { from, to, .. } => {
                let rotates_keys = matches!(change, Change::Move { keep_access: false, .. });
                let opens = FRIENDS.map(|friend| (friend, self.opens(friend, true)));
                for (path, item) in self.items.iter().filter(|(path, _)| is_at_or_below(path, from)) {
                    items.remove(path);
                    let mut item = item.clone();
                    if rotates_keys {
                        item = Item { contents: item.contents, ..Item::default() };
                    } else {
                        for (friend, opens) in &opens {
                            item.lingering.extend(opens.get(path).map(|writable| (friend.to_string(), *writable)));
                        }
                    }
                    items.insert(format!("{to}{}", &path[from.len()..]), item);
                }
            }
            Change::Share { path, friend, access } => {
                items.get_mut(path).unwrap().shared_with(*access).insert(friend.clone());
            }
            Change::Unshare { path, friend, access } => {
                items.get_mut(path).unwrap().shared_with(*access).remove(friend);
                // this rotates its keys
                for (_, item) in items.iter_mut().filter(|(p, _)| is_at_or_below(p, path)) {
                    item.lingering.clear();
                }
            }
        }
        after
    }
}

/// What every run of changes starts from.
struct Start {
    server: MockServer,
    alice: LoggedInUser,
    /// Where each friend finds what Alice has shared with them.
    sharing_folders: Vec<AbsoluteCapability>,
}

impl Start {
    async fn new() -> Result<Start> {
        let server = MockServer::new();
        let (poster, store, mutable) = server.connect();
        let login = |username| peergos_fs::login(username, "password", poster.as_ref(), store.clone(), mutable.as_ref(), None);

        let mut sharing_folders = Vec::new();
        let ctx = UserContext::sign_up("alice", "password", None, poster.clone(), store.clone(), mutable.clone()).await?;
        ctx.get_home().await?.mkdir(ROOT).await?;
        for username in FRIENDS {
            UserContext::sign_up(username, "password", None, poster.clone(), store.clone(), mutable.clone()).await?;
            let (alice, friend) = (login("alice").await?, login(username).await?);
            peergos_fs::send_follow_request(&alice, username, true, poster.as_ref(), store.clone(), mutable.as_ref()).await?;
            for request in peergos_fs::get_follow_requests(&friend, poster.as_ref()).await? {
                peergos_fs::accept_follow_request(&friend, &request, true, poster.as_ref(), store.clone(), mutable.as_ref()).await?;
            }
            let alice = login("alice").await?;
            for reply in peergos_fs::get_follow_requests(&alice, poster.as_ref()).await? {
                if reply.sender() == Some(username) {
                    peergos_fs::process_follow_reply(&alice, &reply, poster.as_ref(), store.clone(), mutable.as_ref()).await?;
                }
            }
            let friends = peergos_fs::get_friends(&login(username).await?, store.clone(), mutable.as_ref()).await?;
            let from_alice = friends.into_iter().find(|entry| entry.owner_name == "alice").ok_or("they aren't friends")?;
            sharing_folders.push(from_alice.pointer);
        }
        let alice = login("alice").await?;
        Ok(Start { server, alice, sharing_folders })
    }

    async fn run(&self, steps: &[Step]) -> std::result::Result<(), TestCaseError> {
        let server = self.server.fork();
        let (connection, poster, store, mutable) = DroppingPoster::connect(&server);
        let mut run = Run {
            server,
            connection,
            alice: UserContext::from_session(self.alice.clone(), poster, store.clone(), mutable.clone()),
            store,
            mutable,
            sharing_folders: &self.sharing_folders,
            kept: vec![Vec::new(); FRIENDS.len()],
            log: Vec::new(),
        };
        let result = run.make_changes(steps).await;
        result.map_err(|e| TestCaseError::fail(format!("after:\n  {}\n{e}", run.log.join("\n  "))))
    }
}

/// A run of changes.
struct Run<'a> {
    server: MockServer,
    connection: Arc<DroppingPoster>,
    store: Arc<dyn ContentAddressedStorage>,
    mutable: Arc<dyn MutablePointers>,
    alice: UserContext,
    sharing_folders: &'a [AbsoluteCapability],
    /// Everything each friend has ever been able to open.
    kept: Vec<Vec<AbsoluteCapability>>,
    log: Vec<String>,
}

impl Run<'_> {
    async fn make_changes(&mut self, steps: &[Step]) -> Result<()> {
        let mut model = Model::new();
        for (i, step) in steps.iter().enumerate() {
            let Some(change) = model.choose(step.choice, i) else { continue };
            let after = model.after(&change);
            let mut log = format!("{change:?}");
            if let Some((nth, reaches_server)) = step.cut.map(Cut::at) {
                self.connection.cut_at(nth, reaches_server);
            }
            let result = self.make(&change).await;
            let was_cut = self.connection.reconnect();
            if let Some(cut) = step.cut.filter(|_| was_cut) {
                log += &format!(", with the connection cut {cut:?}");
            }
            self.log.push(log);

            if let Err(e) = result {
                if !was_cut {
                    return Err(format!("it failed: {e}").into());
                }
                if self.check(&after).await.is_err() {
                    self.check(&model).await.map_err(|e| format!("it was interrupted, and only partly happened. {e}"))?;
                    self.make(&change).await.map_err(|e| format!("it was interrupted, and trying again failed: {e}"))?;
                }
            }
            self.check(&after).await?;
            model = after;
        }
        Ok(())
    }

    async fn get(&self, path: &str) -> Result<FileWrapper> {
        Ok(self.alice.get_by_path(path).await?.ok_or_else(|| format!("there's nothing at {path}"))?)
    }

    async fn make(&self, change: &Change) -> Result<()> {
        match change {
            Change::Mkdir { path } => {
                self.get(parent(path)).await?.mkdir(name(path)).await?;
            }
            Change::Upload { path, contents } => {
                self.get(parent(path)).await?.upload(name(path), contents.as_bytes()).await?;
            }
            Change::Delete { path } => self.get(parent(path)).await?.remove_child(name(path)).await?,
            Change::Rename { from, to } => self.get(parent(from)).await?.rename_child(name(from), name(to)).await?,
            Change::Move { from, to, keep_access } => {
                let target = self.get(parent(to)).await?;
                self.get(parent(from)).await?.move_child(name(from), &target, *keep_access).await?;
            }
            Change::Share { path, friend, access: Access::Read } => self.alice.share_read_access(path, friend).await?,
            Change::Share { path, friend, access: Access::Write } => self.alice.share_write_access(path, friend).await?,
            Change::Unshare { path, friend, access: Access::Read } => {
                self.alice.unshare_read_access(path, std::slice::from_ref(friend)).await?
            }
            Change::Unshare { path, friend, access: Access::Write } => {
                self.alice.unshare_write_access(path, std::slice::from_ref(friend)).await?
            }
        }
        Ok(())
    }

    async fn check(&mut self, model: &Model) -> Result<()> {
        ensure_eq("the files are", self.files().await?, model.files())?;
        ensure_eq("the shares (path, friend, writable) are", self.shares().await?, model.shares())?;
        for (i, friend) in FRIENDS.iter().enumerate() {
            let (should_open, may_open) = (model.opens(friend, false), model.opens(friend, true));
            let opens = self.opens(i).await?;
            for (path, (writable, contents)) in &opens {
                if may_open.get(path) < Some(writable) {
                    let can = if *writable { "write to" } else { "open" };
                    return Err(format!("{friend} can {can} {path}, but shouldn't be able to").into());
                }
                ensure_eq(&format!("what {friend} sees at {path} is"), contents, &model.items[path].contents)?;
            }
            for (path, writable) in &should_open {
                if opens.get(path).map(|(writable, _)| writable) < Some(writable) {
                    let cannot = if *writable { "write to" } else { "open" };
                    return Err(format!("{friend} can't {cannot} {path}, but should be able to").into());
                }
            }
        }
        Ok(())
    }

    async fn files(&self) -> Result<BTreeMap<String, Contents>> {
        let mut files = BTreeMap::new();
        let mut todo = vec![(ROOT.to_string(), self.get(ROOT).await?)];
        while let Some((path, file)) = todo.pop() {
            let contents = open(&file, &path, &mut todo).await?;
            files.insert(path, contents);
        }
        Ok(files)
    }

    async fn shares(&self) -> Result<Shares> {
        let mut shares = Shares::new();
        let user = self.alice.user().ok_or("not signed in")?;
        for (folder, state) in peergos_fs::get_all_shares(user, self.store.clone(), self.mutable.as_ref()).await? {
            for (writable, by_name) in [(false, state.read_shares()), (true, state.write_shares())] {
                for (name, friends) in by_name {
                    let path = if folder.is_empty() { name.clone() } else { format!("{folder}/{name}") };
                    shares.extend(friends.iter().map(|friend| (path.clone(), friend.clone(), writable)));
                }
            }
        }
        shares.retain(|(path, _, _)| is_at_or_below(path, ROOT));
        Ok(shares)
    }

    /// What a friend can open with everything they've ever been able to: whether they can write
    /// to it, and what they see.
    async fn opens(&mut self, friend: usize) -> Result<BTreeMap<String, (bool, Contents)>> {
        let folder = &self.sharing_folders[friend];
        let mut caps = self.kept[friend].clone();
        caps.extend(peergos_fs::read_shared_capabilities(folder, self.store.clone(), self.mutable.as_ref()).await?);
        caps.extend(peergos_fs::read_write_shared_capabilities(folder, self.store.clone(), self.mutable.as_ref()).await?);

        let mut opens: BTreeMap<String, (bool, Contents)> = BTreeMap::new();
        let mut seen: Vec<AbsoluteCapability> = Vec::new();
        for cap in caps {
            if seen.contains(&cap) {
                continue;
            }
            seen.push(cap.clone());
            let file = match FileWrapper::from_cap(cap.clone(), "", "", None, None, self.store.clone(), self.mutable.clone()).await {
                Ok(file) => file,
                Err(e) if is_gone(&e) => continue,
                Err(e) => return Err(format!("{} couldn't open something shared with them: {e}", FRIENDS[friend]).into()),
            };
            let path = peergos_fs::reconstruct_link_path(&cap, self.store.clone(), self.mutable.as_ref()).await?;
            let path = path.trim_start_matches("/alice/").to_string();
            // being friends shares some things elsewhere
            if !is_at_or_below(&path, ROOT) {
                continue;
            }
            let mut todo = vec![(path, file, None)];
            while let Some((path, file, reached_with)) = todo.pop() {
                let cap = file.capability().clone();
                if !seen.contains(&cap) {
                    seen.push(cap.clone());
                }
                let signer = self.signer_for(&cap, reached_with).await;
                // with a signer the server would accept, which it doesn't once Alice stops it
                let writable = match &signer {
                    Some(signer) => {
                        signer.public_key_hash == cap.writer && self.server.is_authorized(&cap.owner, &cap.writer).await?
                    }
                    None => false,
                };
                let contents = if file.is_directory() {
                    for child in file.children().await? {
                        todo.push((format!("{path}/{}", child.name()), child, signer.clone()));
                    }
                    None
                } else {
                    Some(String::from_utf8(file.read().await?)?)
                };
                match opens.get_mut(&path) {
                    None => {
                        opens.insert(path, (writable, contents));
                    }
                    // as Java's fuzzer checks
                    Some((_, before)) if *before != contents => {
                        let friend = FRIENDS[friend];
                        return Err(format!("{friend} sees {path} as both {before:?} and {contents:?}").into());
                    }
                    Some((could_write, _)) => *could_write |= writable,
                }
            }
        }
        self.kept[friend] = seen;
        Ok(opens)
    }

    /// The signer a friend would write to `cap` with: its writing space's own, if it's the top of
    /// one, or else the one it was reached with.
    async fn signer_for(
        &self,
        cap: &AbsoluteCapability,
        reached_with: Option<SigningPrivateKeyAndPublicHash>,
    ) -> Option<SigningPrivateKeyAndPublicHash> {
        cap.w_base_key.as_ref()?;
        match peergos_fs::recover_signer(cap, self.store.clone(), self.mutable.as_ref()).await {
            Ok(own) => Some(own),
            Err(_) => reached_with,
        }
    }
}

/// Whether opening something failed because it isn't there any more, as when its keys have been
/// changed or it's been deleted, rather than for some other reason.
fn is_gone(e: &peergos_core::Error) -> bool {
    matches!(e, peergos_core::Error::Protocol(m) if m == "map key not found in tree" || m.ends_with(" has no pointer"))
}

/// Read a file, or add what's in a folder to `todo`.
async fn open(file: &FileWrapper, path: &str, todo: &mut Vec<(String, FileWrapper)>) -> Result<Contents> {
    if !file.is_directory() {
        return Ok(Some(String::from_utf8(file.read().await?)?));
    }
    for child in file.children().await? {
        todo.push((format!("{path}/{}", child.name()), child));
    }
    Ok(None)
}

#[test]
fn random_changes() {
    let runtime = tokio::runtime::Runtime::new().unwrap();
    let start = runtime.block_on(Start::new()).unwrap();
    let mut config = ProptestConfig { failure_persistence: None, ..ProptestConfig::default() };
    config.max_shrink_iters = 1000;
    config.max_shrink_time = 5 * 60 * 1000;
    if std::env::var_os("PROPTEST_CASES").is_none() {
        config.cases = 20;
    }
    let steps = prop::collection::vec(step(), 1..30);
    let result = TestRunner::new(config).run(&steps, |steps| runtime.block_on(start.run(&steps)));
    result.unwrap_or_else(|e| panic!("{e}"));
}
