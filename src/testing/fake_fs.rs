//! This module provides a deterministic in-memory filesystem for tests.
//!
//! [`FakeFileSystem`] implements [`FileSystem`] over an in-memory tree
//! (RFC §10.5). Tests mutate the tree with or without watcher events,
//! inject failures and panics, charge simulated worker time to operations,
//! and assign paths to storage domains with their own capabilities.

use std::collections::{BTreeMap, BTreeSet, HashMap, VecDeque};
use std::path::{Path, PathBuf};
use std::sync::{Arc, Mutex};
use std::time::{Duration, SystemTime};

use crate::domain::{
    DeclaredProbe, DomainCapabilities, DomainIdentity, DomainKey, DomainProbe, IdentitySource, IdentitySpace,
    IdentitySpaceKey, KindSource, ProbeResult, WeakDomainKey,
};
use crate::entry::{EntryKind, FileIdentity, Metadata, MetadataFields};
use crate::fs::{
    CancellationToken, Ceilings, Continuation, DirEntry, DirectoryListing, Enrichment, EnrichmentBatch, EntryInfo,
    FileSystem, FsCapabilities, FsError, HintKind, Lease, ListingSession, Observation, ObservedKind, SessionCost,
    SessionOutcome, WatcherEvent, WatcherKind, WatcherSink, entry_bytes,
};
use crate::ids::WatchId;
use crate::path::{CaseSensitivity, RelativePath};

/// `FakeOp` names a [`FakeFileSystem`] operation.
///
/// Tests can make each operation fail, give it a cost, or count it.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub enum FakeOp {
    /// `Metadata` names a metadata read of one path.
    Metadata,
    /// `ReadDir` names the first lease of a listing session.
    ///
    /// This lease opens the directory.
    ReadDir,
    /// `Chunk` names a later lease of a listing session.
    ///
    /// Tests use it only for costs.
    Chunk,
    /// `ResolveKind` names a per-child kind resolution inside a listing.
    ResolveKind,
    /// `ResolveIdentity` names a per-child identity read inside a listing.
    ResolveIdentity,
    /// `ResolveDomain` names a storage-domain resolution.
    ResolveDomain,
    /// `Enrich` names a metadata enrichment of a directory or one child.
    Enrich,
    /// `Watch` names a watcher registration.
    Watch,
}

/// `DomainId` labels a fake storage domain.
///
/// Paths without an assigned domain belong to [`DomainId::ROOT`].
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct DomainId(u64);

impl DomainId {
    /// `ROOT` labels the domain of every path without an assigned domain.
    pub const ROOT: DomainId = DomainId(0);

    /// `new` creates the domain label `value`.
    pub const fn new(value: u64) -> DomainId {
        DomainId(value)
    }

    /// `get` returns the numeric label.
    pub const fn get(self) -> u64 {
        self.0
    }
}

impl std::fmt::Display for DomainId {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(f, "domain {}", self.0)
    }
}

/// `CostScope` scopes a simulated cost for [`FakeFileSystem::set_cost`].
///
/// A path cost overrides a domain cost, and a domain cost overrides the
/// cost for everything.
#[derive(Clone, Debug, PartialEq, Eq, Hash)]
pub enum CostScope {
    /// `Path` covers operations on exactly this path.
    Path(RelativePath),
    /// `Domain` covers operations on paths in this domain.
    Domain(DomainId),
    /// `Everything` covers every operation without a narrower cost.
    Everything,
}

impl CostScope {
    /// `path` builds a path scope from a test path string.
    ///
    /// # Panics
    ///
    /// `path` panics when `p` fails to parse as a [`RelativePath`].
    pub fn path(p: &str) -> CostScope {
        CostScope::Path(FakeFileSystem::path(p))
    }
}

/// `FailureMode` sets how often an injected failure fires.
#[derive(Clone, Debug)]
pub enum FailureMode {
    /// `Once` fails the next matching operation, and later ones succeed.
    Once(FsError),
    /// `Times` fails the next `n` matching operations.
    Times(u32, FsError),
    /// `Always` fails every matching operation until the test clears it.
    ///
    /// [`FakeFileSystem::clear_failures`] clears it.
    Always(FsError),
}

struct Failure {
    path: RelativePath,
    op: FakeOp,
    mode: FailureMode,
}

struct Watch {
    path: RelativePath,
    recursive: bool,
    sink: Arc<dyn WatcherSink>,
}

struct InjectedChild {
    dir: RelativePath,
    name: std::ffi::OsString,
    info: EntryInfo,
}

/// `InjectedPosition` places injected children in the enumeration order.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum InjectedPosition {
    /// `Last` places injected children after the real children.
    Last,
    /// `First` places injected children before the real children.
    First,
}

struct Inner {
    nodes: BTreeMap<RelativePath, EntryInfo>,
    root_present: bool,
    caps: FsCapabilities,
    failures: Vec<Failure>,
    panics: Vec<(RelativePath, FakeOp)>,
    injected: Vec<InjectedChild>,
    injected_position: InjectedPosition,
    watches: HashMap<WatchId, Watch>,
    next_watch: u64,
    next_inode: u128,
    clock: SystemTime,
    drop_events: bool,
    paused: bool,
    paused_queue: VecDeque<(WatchId, WatcherEvent)>,
    ops: Vec<(FakeOp, RelativePath)>,
    root_kind: EntryKind,
    costs: HashMap<(CostScope, FakeOp), Duration>,
    domains: Vec<(RelativePath, DomainId)>,
    capabilities: HashMap<DomainId, DomainCapabilities>,
    default_capabilities: DomainCapabilities,
    identity_spaces: HashMap<DomainId, u64>,
    directory_cases: HashMap<RelativePath, CaseSensitivity>,
    unknown_identities: BTreeSet<DomainId>,
    weak_identities: HashMap<DomainId, WeakDomainKey>,
    known_identities: HashMap<DomainId, DomainKey>,
    non_domain_roots: BTreeSet<DomainId>,
    inline_domains: bool,
    unknown_kinds: BTreeSet<RelativePath>,
    chunk: usize,
    ignore_cancellation: bool,
    path_scoped_costs: usize,
    domain_scoped_costs: usize,
    per_child_cost_ops: usize,
    synthetic: HashMap<RelativePath, usize>,
    own_identities: HashMap<RelativePath, FileIdentity>,
}

/// `FakeFileSystem` is an in-memory [`FileSystem`] for tests.
///
/// It supports injected faults, costs, and storage domains. It covers the
/// test implementation requirements of RFC §10.5.
///
/// The fake starts with an empty root directory at `/fake`. Its clock starts
/// at a fixed time and advances one second per timestamped mutation. Each
/// mutation method states whether it sends a watcher hint. The `*_silently`
/// methods send no hint and leave every existing mtime unchanged.
///
/// [`FakeFileSystem::set_cost`] sets simulated worker time.
/// [`crate::testing::Harness`] charges it without sleeping. Every method
/// with a `&str` path panics when the path fails to parse.
pub struct FakeFileSystem {
    root: PathBuf,
    inner: Arc<Mutex<Inner>>,
}

const DEFAULT_CHUNK: usize = 1024;

fn lock(inner: &Mutex<Inner>) -> std::sync::MutexGuard<'_, Inner> {
    match inner.lock() {
        Ok(guard) => guard,
        Err(poisoned) => poisoned.into_inner(),
    }
}

impl FakeFileSystem {
    /// `new` creates a case-sensitive fake with the `watcher` backend.
    pub fn new(watcher: WatcherKind) -> FakeFileSystem {
        FakeFileSystem::with_capabilities(FsCapabilities { case: CaseSensitivity::Sensitive, watcher })
    }

    /// `with_capabilities` creates a fake with tree-wide capabilities `caps`.
    ///
    /// Every domain starts with [`DomainCapabilities::inline`], and listings
    /// report child domains inline.
    pub fn with_capabilities(caps: FsCapabilities) -> FakeFileSystem {
        let base = SystemTime::UNIX_EPOCH + Duration::from_secs(1_700_000_000);
        let mut nodes = BTreeMap::new();
        nodes.insert(
            RelativePath::root(),
            EntryInfo {
                kind: EntryKind::Directory,
                metadata: Metadata {
                    modified: Some(base),
                    created: Some(base),
                    size: Some(0),
                    permissions: Some(0o755),
                },
                identity: Some(FileIdentity { device: 1, inode: 1 }),
            },
        );
        FakeFileSystem {
            root: PathBuf::from("/fake"),
            inner: Arc::new(Mutex::new(Inner {
                nodes,
                root_present: true,
                caps,
                failures: Vec::new(),
                panics: Vec::new(),
                injected: Vec::new(),
                injected_position: InjectedPosition::Last,
                watches: HashMap::new(),
                next_watch: 1,
                next_inode: 2,
                clock: base,
                drop_events: false,
                paused: false,
                paused_queue: VecDeque::new(),
                ops: Vec::new(),
                root_kind: EntryKind::Directory,
                costs: HashMap::new(),
                domains: Vec::new(),
                capabilities: HashMap::new(),
                default_capabilities: DomainCapabilities::inline(),
                identity_spaces: HashMap::new(),
                directory_cases: HashMap::new(),
                unknown_identities: BTreeSet::new(),
                weak_identities: HashMap::new(),
                known_identities: HashMap::new(),
                non_domain_roots: BTreeSet::new(),
                inline_domains: true,
                unknown_kinds: BTreeSet::new(),
                chunk: DEFAULT_CHUNK,
                ignore_cancellation: false,
                path_scoped_costs: 0,
                domain_scoped_costs: 0,
                per_child_cost_ops: 0,
                synthetic: HashMap::new(),
                own_identities: HashMap::new(),
            })),
        }
    }

    /// `set_synthetic_children` makes listings of `p` yield `count` files.
    ///
    /// The files carry the names `f0`, `f1`, and so on. They exist only in
    /// listings, and they replace the real children of `p`.
    pub fn set_synthetic_children(&self, p: &str, count: usize) {
        let path = Self::path(p);
        lock(&self.inner).synthetic.insert(path, count);
    }

    /// `report_own_identity` makes reads of `p` report `identity` for `p`.
    pub fn report_own_identity(&self, p: &str, identity: FileIdentity) {
        let path = Self::path(p);
        lock(&self.inner).own_identities.insert(path, identity);
    }

    fn own_info(inner: &Inner, path: &RelativePath) -> Result<EntryInfo, FsError> {
        let mut info = Self::lookup(inner, path)?;
        if let Some(identity) = inner.own_identities.get(path) {
            info.identity = Some(*identity);
        }
        Ok(info)
    }

    /// `root` returns the native root path, `/fake`.
    pub fn root(&self) -> &Path {
        &self.root
    }

    /// `path` parses a test path string into a [`RelativePath`].
    ///
    /// # Panics
    ///
    /// `path` panics when `p` fails to parse.
    pub fn path(p: &str) -> RelativePath {
        RelativePath::parse(p).expect("valid test path")
    }

    fn tick(inner: &mut Inner) -> SystemTime {
        inner.clock += Duration::from_secs(1);
        inner.clock
    }

    fn touch_parent(inner: &mut Inner, path: &RelativePath) {
        let Some(parent) = path.parent() else { return };
        let now = Self::tick(inner);
        if let Some(info) = inner.nodes.get_mut(&parent) {
            info.metadata.modified = Some(now);
        }
    }

    /// `mkdir` creates the directory `p` and sends a Create hint.
    ///
    /// The parent mtime advances.
    pub fn mkdir(&self, p: &str) {
        let path = Self::path(p);
        let mut inner = lock(&self.inner);
        let now = Self::tick(&mut inner);
        let inode = inner.next_inode;
        inner.next_inode += 1;
        inner.nodes.insert(
            path.clone(),
            EntryInfo {
                kind: EntryKind::Directory,
                metadata: Metadata { modified: Some(now), created: Some(now), size: Some(0), permissions: Some(0o755) },
                identity: Some(FileIdentity { device: 1, inode }),
            },
        );
        Self::touch_parent(&mut inner, &path);
        Self::emit(&mut inner, vec![path], HintKind::Create);
    }

    /// `create_file` creates the file `p` with `size` bytes.
    ///
    /// It delegates to [`Self::create_kind`].
    pub fn create_file(&self, p: &str, size: u64) {
        self.create_kind(p, EntryKind::File, size);
    }

    /// `create_symlink` creates the symbolic link `p`.
    ///
    /// It delegates to [`Self::create_kind`].
    pub fn create_symlink(&self, p: &str) {
        self.create_kind(p, EntryKind::Symlink, 0);
    }

    /// `create_kind` creates `p` with `kind` and `size`.
    ///
    /// It sends a Create hint, and the parent mtime advances. The new entry
    /// replaces any existing entry at `p`, and the old descendants stay.
    pub fn create_kind(&self, p: &str, kind: EntryKind, size: u64) {
        let path = Self::path(p);
        let mut inner = lock(&self.inner);
        let now = Self::tick(&mut inner);
        let inode = inner.next_inode;
        inner.next_inode += 1;
        inner.nodes.insert(
            path.clone(),
            EntryInfo {
                kind,
                metadata: Metadata {
                    modified: Some(now),
                    created: Some(now),
                    size: Some(size),
                    permissions: Some(0o644),
                },
                identity: Some(FileIdentity { device: 1, inode }),
            },
        );
        Self::touch_parent(&mut inner, &path);
        Self::emit(&mut inner, vec![path], HintKind::Create);
    }

    /// `remove` removes `p` and its descendants, and sends a Remove hint.
    ///
    /// The parent mtime advances.
    pub fn remove(&self, p: &str) {
        let path = Self::path(p);
        let mut inner = lock(&self.inner);
        let keys: Vec<RelativePath> = inner.nodes.keys().filter(|k| k.starts_with(&path)).cloned().collect();
        for key in keys {
            inner.nodes.remove(&key);
        }
        Self::touch_parent(&mut inner, &path);
        Self::emit(&mut inner, vec![path], HintKind::Remove);
    }

    /// `rename` moves `from` and its descendants to `to`.
    ///
    /// The moved entries keep their identities. Both parent mtimes advance,
    /// and one Rename hint names both paths.
    pub fn rename(&self, from: &str, to: &str) {
        let from = Self::path(from);
        let to = Self::path(to);
        let mut inner = lock(&self.inner);
        let moved: Vec<(RelativePath, EntryInfo)> =
            inner.nodes.iter().filter(|(k, _)| k.starts_with(&from)).map(|(k, v)| (k.clone(), *v)).collect();
        for (key, _) in &moved {
            inner.nodes.remove(key);
        }
        for (key, info) in moved {
            if let Some(rebased) = key.rebase(&from, &to) {
                inner.nodes.insert(rebased, info);
            }
        }
        Self::touch_parent(&mut inner, &from);
        Self::touch_parent(&mut inner, &to);
        Self::emit(&mut inner, vec![from, to], HintKind::Rename);
    }

    /// `set_size_silently` sets the size of `p`.
    ///
    /// It sends no hint and leaves every mtime unchanged.
    pub fn set_size_silently(&self, p: &str, size: u64) {
        let path = Self::path(p);
        let mut inner = lock(&self.inner);
        if let Some(info) = inner.nodes.get_mut(&path) {
            info.metadata.size = Some(size);
        }
    }

    /// `add_silently` creates `p` with `kind`.
    ///
    /// It sends no hint and leaves the parent mtime unchanged.
    pub fn add_silently(&self, p: &str, kind: EntryKind) {
        let path = Self::path(p);
        let mut inner = lock(&self.inner);
        let now = inner.clock;
        let inode = inner.next_inode;
        inner.next_inode += 1;
        inner.nodes.insert(
            path,
            EntryInfo {
                kind,
                metadata: Metadata { modified: Some(now), created: Some(now), size: Some(0), permissions: Some(0o644) },
                identity: Some(FileIdentity { device: 1, inode }),
            },
        );
    }

    /// `remove_silently` removes `p` and its descendants.
    ///
    /// It sends no hint and leaves the parent mtime unchanged.
    pub fn remove_silently(&self, p: &str) {
        let path = Self::path(p);
        let mut inner = lock(&self.inner);
        let keys: Vec<RelativePath> = inner.nodes.keys().filter(|k| k.starts_with(&path)).cloned().collect();
        for key in keys {
            inner.nodes.remove(&key);
        }
    }

    /// `clear_identity` removes the file identity of `p` without a hint.
    pub fn clear_identity(&self, p: &str) {
        let path = Self::path(p);
        let mut inner = lock(&self.inner);
        if let Some(info) = inner.nodes.get_mut(&path) {
            info.identity = None;
        }
    }

    /// `set_mtime` sets the mtime of `p` without a hint.
    ///
    /// The time can lie in the future or before the current mtime.
    pub fn set_mtime(&self, p: &str, mtime: SystemTime) {
        let path = Self::path(p);
        let mut inner = lock(&self.inner);
        if let Some(info) = inner.nodes.get_mut(&path) {
            info.metadata.modified = Some(mtime);
        }
    }

    /// `mtime` returns the mtime of `p`, or `None` when `p` is absent.
    pub fn mtime(&self, p: &str) -> Option<SystemTime> {
        let path = Self::path(p);
        lock(&self.inner).nodes.get(&path).and_then(|i| i.metadata.modified)
    }

    /// `touch` advances the mtime of `p` and sends a Modify hint.
    pub fn touch(&self, p: &str) {
        let path = Self::path(p);
        let mut inner = lock(&self.inner);
        let now = Self::tick(&mut inner);
        if let Some(info) = inner.nodes.get_mut(&path) {
            info.metadata.modified = Some(now);
        }
        Self::emit(&mut inner, vec![path], HintKind::Modify);
    }

    /// `replace_with_kind` replaces `p` with a new entry of `kind`.
    ///
    /// It removes the descendants of `p`, gives the new entry a fresh
    /// identity, and sends an Unknown hint. The parent mtime stays unchanged.
    pub fn replace_with_kind(&self, p: &str, kind: EntryKind) {
        let path = Self::path(p);
        let mut inner = lock(&self.inner);
        let keys: Vec<RelativePath> =
            inner.nodes.keys().filter(|k| k.starts_with(&path) && **k != path).cloned().collect();
        for key in keys {
            inner.nodes.remove(&key);
        }
        let now = Self::tick(&mut inner);
        let inode = inner.next_inode;
        inner.next_inode += 1;
        inner.nodes.insert(
            path.clone(),
            EntryInfo {
                kind,
                metadata: Metadata { modified: Some(now), created: Some(now), size: Some(0), permissions: Some(0o644) },
                identity: Some(FileIdentity { device: 1, inode }),
            },
        );
        Self::emit(&mut inner, vec![path], HintKind::Unknown);
    }

    /// `remove_root` makes every read return NotFound.
    ///
    /// It sends a Remove hint for the root.
    pub fn remove_root(&self) {
        let mut inner = lock(&self.inner);
        inner.root_present = false;
        Self::emit(&mut inner, vec![RelativePath::root()], HintKind::Remove);
    }

    /// `restore_root` brings the root back empty with a fresh identity.
    ///
    /// It sends no hint.
    pub fn restore_root(&self) {
        let mut inner = lock(&self.inner);
        inner.root_present = true;
        inner.nodes.retain(|k, _| k.is_root());
        let now = Self::tick(&mut inner);
        let inode = inner.next_inode;
        inner.next_inode += 1;
        if let Some(root) = inner.nodes.get_mut(&RelativePath::root()) {
            root.identity = Some(FileIdentity { device: 1, inode });
            root.metadata.modified = Some(now);
        }
    }

    /// `set_root_kind` makes the root report `kind` without a hint.
    pub fn set_root_kind(&self, kind: EntryKind) {
        let mut inner = lock(&self.inner);
        inner.root_kind = kind;
        if let Some(root) = inner.nodes.get_mut(&RelativePath::root()) {
            root.kind = kind;
        }
    }

    /// `fail` makes `op` on exactly `p` fail according to `mode`.
    ///
    /// [`FakeOp::Chunk`] never fails. Failures for one path and operation
    /// fire in insertion order.
    pub fn fail(&self, p: &str, op: FakeOp, mode: FailureMode) {
        let path = Self::path(p);
        lock(&self.inner).failures.push(Failure { path, op, mode });
    }

    /// `clear_failures` removes every injected failure.
    pub fn clear_failures(&self) {
        lock(&self.inner).failures.clear();
    }

    /// `panic_once` makes the next `op` on `p` panic inside the adapter.
    ///
    /// Metadata, ReadDir, ResolveDomain, Watch, and directory Enrich
    /// operations support panics.
    pub fn panic_once(&self, p: &str, op: FakeOp) {
        let path = Self::path(p);
        lock(&self.inner).panics.push((path, op));
    }

    fn take_panic(inner: &mut Inner, path: &RelativePath, op: FakeOp) -> bool {
        match inner.panics.iter().position(|(p, o)| p == path && *o == op) {
            Some(index) => {
                inner.panics.remove(index);
                true
            }
            None => false,
        }
    }

    /// `inject_child` adds the child `name` to listings of `dir` only.
    ///
    /// The fake keeps the name verbatim, and tests can inject invalid names
    /// this way. Metadata reads of the child return NotFound.
    pub fn inject_child(&self, dir: &str, name: impl Into<std::ffi::OsString>, kind: EntryKind) {
        let dir = Self::path(dir);
        let mut inner = lock(&self.inner);
        let now = Self::tick(&mut inner);
        let inode = inner.next_inode;
        inner.next_inode += 1;
        inner.injected.push(InjectedChild {
            dir,
            name: name.into(),
            info: EntryInfo {
                kind,
                metadata: Metadata { modified: Some(now), created: Some(now), size: Some(0), permissions: Some(0o644) },
                identity: Some(FileIdentity { device: 1, inode }),
            },
        });
    }

    /// `clear_injected_children` removes every injected child.
    pub fn clear_injected_children(&self) {
        lock(&self.inner).injected.clear();
    }

    /// `set_injected_position` sets the position of injected children.
    ///
    /// The real children of the directory are the reference point.
    pub fn set_injected_position(&self, position: InjectedPosition) {
        lock(&self.inner).injected_position = position;
    }

    /// `drop_events` discards every later hint while `drop` is true.
    pub fn drop_events(&self, drop: bool) {
        lock(&self.inner).drop_events = drop;
    }

    /// `pause_events` queues later hints.
    ///
    /// [`FakeFileSystem::resume_events`] delivers them.
    pub fn pause_events(&self) {
        lock(&self.inner).paused = true;
    }

    /// `resume_events` delivers queued hints in order and resumes delivery.
    pub fn resume_events(&self) {
        let mut inner = lock(&self.inner);
        inner.paused = false;
        let queued: Vec<(WatchId, WatcherEvent)> = inner.paused_queue.drain(..).collect();
        for (watch, event) in queued {
            if let Some(w) = inner.watches.get(&watch) {
                w.sink.deliver(event);
            }
        }
    }

    /// `set_cost` charges `cost` of simulated worker time to `op` in `scope`.
    pub fn set_cost(&self, scope: CostScope, op: FakeOp, cost: Duration) {
        let mut inner = lock(&self.inner);
        let counted = match scope {
            CostScope::Path(_) => Some(true),
            CostScope::Domain(_) => Some(false),
            CostScope::Everything => None,
        };
        let per_child = matches!(op, FakeOp::ResolveKind | FakeOp::ResolveIdentity);
        if inner.costs.insert((scope, op), cost).is_none() {
            match counted {
                Some(true) => inner.path_scoped_costs += 1,
                Some(false) => inner.domain_scoped_costs += 1,
                None => {}
            }
            if per_child {
                inner.per_child_cost_ops += 1;
            }
        }
    }

    /// `cost_of` returns the cost of `op` on `path` after scope precedence.
    pub fn cost_of(&self, op: FakeOp, path: &RelativePath) -> Duration {
        Self::scoped_cost(&lock(&self.inner), op, path)
    }

    /// `set_capabilities` sets the declared capabilities of `domain`.
    pub fn set_capabilities(&self, domain: DomainId, capabilities: DomainCapabilities) {
        lock(&self.inner).capabilities.insert(domain, capabilities);
    }

    /// `set_default_capabilities` sets the fallback domain capabilities.
    ///
    /// Every domain without its own capabilities uses them.
    pub fn set_default_capabilities(&self, capabilities: DomainCapabilities) {
        lock(&self.inner).default_capabilities = capabilities;
    }

    /// `set_identity_space` places `domain` in identity space `space`.
    ///
    /// The default space is 0.
    pub fn set_identity_space(&self, domain: DomainId, space: u64) {
        lock(&self.inner).identity_spaces.insert(domain, space);
    }

    /// `report_directory_case` makes domain probes of `p` report `case`.
    ///
    /// The probe reports it as a per-directory case sensitivity.
    pub fn report_directory_case(&self, p: &str, case: CaseSensitivity) {
        let path = Self::path(p);
        lock(&self.inner).directory_cases.insert(path, case);
    }

    /// `report_unknown_domain_identity` gives `domain` an Unknown identity.
    pub fn report_unknown_domain_identity(&self, domain: DomainId) {
        lock(&self.inner).unknown_identities.insert(domain);
    }

    /// `report_weak_domain_identity` gives `domain` the weak identity `key`.
    pub fn report_weak_domain_identity(&self, domain: DomainId, key: WeakDomainKey) {
        lock(&self.inner).weak_identities.insert(domain, key);
    }

    /// `report_domain_key` makes `domain` report the known identity `key`.
    ///
    /// Without this call a domain reports [`FakeFileSystem::domain_key`].
    pub fn report_domain_key(&self, domain: DomainId, key: DomainKey) {
        lock(&self.inner).known_identities.insert(domain, key);
    }

    /// `report_not_domain_root` makes probes in `domain` deny a domain root.
    pub fn report_not_domain_root(&self, domain: DomainId) {
        lock(&self.inner).non_domain_roots.insert(domain);
    }

    /// `report_inline_domains` sets inline reporting of child domains.
    pub fn report_inline_domains(&self, inline: bool) {
        lock(&self.inner).inline_domains = inline;
    }

    /// `report_unknown_kind` makes listings report the kind of `p` as unknown.
    ///
    /// This applies when the domain kind source is Sometimes or Unknown.
    /// The listing then resolves the kind with a [`FakeOp::ResolveKind`].
    pub fn report_unknown_kind(&self, p: &str) {
        let path = Self::path(p);
        lock(&self.inner).unknown_kinds.insert(path);
    }

    /// `domain_key` returns the default declared key of `domain`.
    pub fn domain_key(domain: DomainId) -> DomainKey {
        DomainKey::declared(domain.get())
    }

    /// `capabilities_of` returns the domain capabilities at `path`.
    pub fn capabilities_of(&self, path: &RelativePath) -> DomainCapabilities {
        let inner = lock(&self.inner);
        Self::capabilities_for(&inner, path)
    }

    fn capabilities_for(inner: &Inner, path: &RelativePath) -> DomainCapabilities {
        Self::capabilities_of_domain(inner, Self::domain_for(inner, path))
    }

    fn capabilities_of_domain(inner: &Inner, domain: DomainId) -> DomainCapabilities {
        let mut capabilities =
            inner.capabilities.get(&domain).cloned().unwrap_or_else(|| inner.default_capabilities.clone());
        let space = inner.identity_spaces.get(&domain).copied().unwrap_or(0);
        capabilities.identity_space = IdentitySpace::Known(IdentitySpaceKey::declared(space));
        capabilities
    }

    fn domain_root_of(inner: &Inner, path: &RelativePath, domain: DomainId) -> bool {
        if inner.non_domain_roots.contains(&domain) {
            return false;
        }
        if path.depth() == 0 {
            return true;
        }
        let above = inner
            .domains
            .iter()
            .filter(|(prefix, _)| prefix.depth() < path.depth() && path.starts_with(prefix))
            .max_by_key(|(prefix, _)| prefix.depth())
            .map(|(_, domain)| *domain)
            .unwrap_or(DomainId::ROOT);
        above != domain
    }

    fn probe_for(inner: &Inner, path: &RelativePath, parent: Option<&ProbeResult>) -> ProbeResult {
        let domain = Self::domain_for(inner, path);
        let identity = match inner.weak_identities.get(&domain) {
            Some(weak) => DomainIdentity::Weak(weak.clone()),
            None if inner.unknown_identities.contains(&domain) => DomainIdentity::Unknown,
            None => DomainIdentity::Known(
                inner.known_identities.get(&domain).cloned().unwrap_or_else(|| Self::domain_key(domain)),
            ),
        };
        let probe = DeclaredProbe::new(
            identity,
            Self::capabilities_of_domain(inner, domain),
            Self::domain_root_of(inner, path, domain),
        )
        .with_directory_case(inner.directory_cases.get(path).copied());
        match probe.probe(Path::new("."), parent) {
            Ok(result) => result,
            Err(_) => ProbeResult::unknown(),
        }
    }

    fn enumerated_kind(inner: &Inner, path: &RelativePath, kind: EntryKind) -> ObservedKind {
        match Self::capabilities_for(inner, path).kind_source {
            KindSource::Always => ObservedKind::Resolved(kind),
            KindSource::Never => ObservedKind::Unresolved,
            KindSource::Sometimes | KindSource::Unknown => {
                if inner.unknown_kinds.contains(path) {
                    ObservedKind::Unresolved
                } else {
                    ObservedKind::Resolved(kind)
                }
            }
        }
    }

    fn observe(inner: &mut Inner, path: &RelativePath, info: EntryInfo) -> (Observation, ChildWork) {
        let sources = Self::capabilities_for(inner, path);
        let metadata = info.metadata.project(sources.metadata_sources.inline());
        let mut work = ChildWork::default();
        let kind = match Self::enumerated_kind(inner, path, info.kind) {
            ObservedKind::Resolved(kind) => ObservedKind::Resolved(kind),
            ObservedKind::Unresolved => {
                work.kind_resolutions += 1;
                work.blocking += Self::scoped_cost(inner, FakeOp::ResolveKind, path);
                inner.ops.push((FakeOp::ResolveKind, path.clone()));
                match Self::take_failure(inner, path, FakeOp::ResolveKind) {
                    Some(_) => ObservedKind::Unresolved,
                    None => match Self::lookup(inner, path) {
                        Ok(resolved) => ObservedKind::Resolved(resolved.kind),
                        Err(_) => ObservedKind::Unresolved,
                    },
                }
            }
        };
        let identity = match sources.identity_source {
            IdentitySource::Inline => info.identity,
            IdentitySource::None | IdentitySource::Unknown => None,
            IdentitySource::PerChildRead => {
                work.identity_reads += 1;
                work.blocking += Self::scoped_cost(inner, FakeOp::ResolveIdentity, path);
                inner.ops.push((FakeOp::ResolveIdentity, path.clone()));
                match Self::take_failure(inner, path, FakeOp::ResolveIdentity) {
                    Some(_) => None,
                    None => Self::lookup(inner, path).ok().and_then(|resolved| resolved.identity),
                }
            }
        };
        (Observation { kind, metadata, identity }, work)
    }

    fn child_operations(inner: &Inner, path: &RelativePath, kind: EntryKind) -> usize {
        let sources = Self::capabilities_for(inner, path);
        let unresolved = usize::from(Self::enumerated_kind(inner, path, kind) == ObservedKind::Unresolved);
        let identity = usize::from(sources.identity_source == IdentitySource::PerChildRead);
        unresolved + identity
    }

    fn child_cost(inner: &Inner, path: &RelativePath, kind: EntryKind) -> Duration {
        let sources = Self::capabilities_for(inner, path);
        let mut total = Duration::ZERO;
        if Self::enumerated_kind(inner, path, kind) == ObservedKind::Unresolved {
            total += Self::scoped_cost(inner, FakeOp::ResolveKind, path);
        }
        if sources.identity_source == IdentitySource::PerChildRead {
            total += Self::scoped_cost(inner, FakeOp::ResolveIdentity, path);
        }
        total
    }

    /// `domain_resolution_cost` returns the domain resolution cost at `path`.
    pub fn domain_resolution_cost(&self, path: &RelativePath) -> Duration {
        Self::scoped_cost(&lock(&self.inner), FakeOp::ResolveDomain, path)
    }

    /// `ignore_cancellation` makes later sessions ignore cancellation.
    ///
    /// The setting applies while `ignore` is true.
    pub fn ignore_cancellation(&self, ignore: bool) {
        lock(&self.inner).ignore_cancellation = ignore;
    }

    /// `set_chunk_size` sets the entry count of one listing chunk.
    ///
    /// The fake raises values below 1 to 1. The default is 1024.
    pub fn set_chunk_size(&self, chunk: usize) {
        lock(&self.inner).chunk = chunk.max(1);
    }

    /// `chunk_size` returns the entry count of one listing chunk.
    pub fn chunk_size(&self) -> usize {
        lock(&self.inner).chunk
    }

    /// `lease_cost` returns the simulated cost of one listing lease of `path`.
    ///
    /// `first` selects the ReadDir cost over the Chunk cost. The lease
    /// covers `entries` children after the first `skip`. The per-child
    /// costs stop after the lease spends `operations` per-child operations.
    pub fn lease_cost(
        &self,
        path: &RelativePath,
        first: bool,
        skip: usize,
        entries: usize,
        operations: usize,
    ) -> Duration {
        let inner = lock(&self.inner);
        let mut total = Self::scoped_cost(&inner, if first { FakeOp::ReadDir } else { FakeOp::Chunk }, path);
        if inner.per_child_cost_ops == 0 {
            return total;
        }
        let mut left = operations;
        for (_, child, info) in Self::enumeration_order(&inner, path).iter().skip(skip).take(entries) {
            let Some(child) = child else {
                continue;
            };
            let needed = Self::child_operations(&inner, &child, info.kind);
            if needed > left {
                break;
            }
            left -= needed;
            total += Self::child_cost(&inner, &child, info.kind);
        }
        total
    }

    fn enumeration_order(inner: &Inner, path: &RelativePath) -> Order {
        if let Some(count) = inner.synthetic.get(path) {
            return Order::Synthetic { dir: path.clone(), count: *count };
        }
        let depth = path.depth() + 1;
        let real: Vec<(std::ffi::OsString, Option<RelativePath>, EntryInfo)> = inner
            .nodes
            .iter()
            .filter(|(k, _)| k.depth() == depth && k.starts_with(path))
            .filter_map(|(k, info)| Some((k.file_name()?.to_os_string(), Some(k.clone()), *info)))
            .collect();
        let injected: Vec<(std::ffi::OsString, Option<RelativePath>, EntryInfo)> = inner
            .injected
            .iter()
            .filter(|c| c.dir == *path)
            .map(|c| (c.name.clone(), path.join(&c.name).ok(), c.info))
            .collect();
        Order::Listed(match inner.injected_position {
            InjectedPosition::Last => real.into_iter().chain(injected).collect(),
            InjectedPosition::First => injected.into_iter().chain(real).collect(),
        })
    }

    /// `enrichment_cost` returns the simulated cost of `batch` under `path`.
    pub fn enrichment_cost(&self, path: &RelativePath, batch: &EnrichmentBatch) -> Duration {
        let inner = lock(&self.inner);
        let mut total = if batch.directory { Self::scoped_cost(&inner, FakeOp::Enrich, path) } else { Duration::ZERO };
        for name in &batch.children {
            if let Ok(child) = path.join(name) {
                total += Self::scoped_cost(&inner, FakeOp::Enrich, &child);
            }
        }
        total
    }

    fn scoped_cost(inner: &Inner, op: FakeOp, path: &RelativePath) -> Duration {
        if inner.path_scoped_costs > 0
            && let Some(cost) = inner.costs.get(&(CostScope::Path(path.clone()), op))
        {
            return *cost;
        }
        if inner.domain_scoped_costs > 0 {
            let domain = Self::domain_for(inner, path);
            if let Some(cost) = inner.costs.get(&(CostScope::Domain(domain), op)) {
                return *cost;
            }
        }
        inner.costs.get(&(CostScope::Everything, op)).copied().unwrap_or(Duration::ZERO)
    }

    /// `set_domain` assigns `prefix` and every path beneath it to `domain`.
    ///
    /// The deepest assigned prefix of a path decides its domain.
    pub fn set_domain(&self, prefix: &str, domain: DomainId) {
        let path = Self::path(prefix);
        let mut inner = lock(&self.inner);
        Self::assign_domain(&mut inner, path, domain);
    }

    /// `remount` moves the existing subtree at `prefix` to `domain`.
    ///
    /// It sends no hint.
    ///
    /// # Panics
    ///
    /// `remount` panics when `prefix` is absent.
    pub fn remount(&self, prefix: &str, domain: DomainId) {
        let path = Self::path(prefix);
        let mut inner = lock(&self.inner);
        assert!(inner.nodes.contains_key(&path), "remount of {path}, which the fake filesystem does not contain");
        Self::assign_domain(&mut inner, path, domain);
    }

    /// `domain_of` returns the domain at `path`.
    pub fn domain_of(&self, path: &RelativePath) -> DomainId {
        Self::domain_for(&lock(&self.inner), path)
    }

    fn assign_domain(inner: &mut Inner, path: RelativePath, domain: DomainId) {
        match inner.domains.iter_mut().find(|(prefix, _)| *prefix == path) {
            Some(slot) => slot.1 = domain,
            None => inner.domains.push((path, domain)),
        }
    }

    fn domain_for(inner: &Inner, path: &RelativePath) -> DomainId {
        inner
            .domains
            .iter()
            .filter(|(prefix, _)| path.starts_with(prefix))
            .max_by_key(|(prefix, _)| prefix.depth())
            .map(|(_, domain)| *domain)
            .unwrap_or(DomainId::ROOT)
    }

    /// `emit_storm` sends `repeat` hints of `kind` for all of `paths`.
    ///
    /// The tree stays unchanged. `emit_storm` returns `repeat` times the
    /// number of paths.
    pub fn emit_storm(&self, paths: &[&str], kind: HintKind, repeat: usize) -> usize {
        let targets: Vec<RelativePath> = paths.iter().map(|p| Self::path(p)).collect();
        let mut inner = lock(&self.inner);
        for _ in 0..repeat {
            Self::emit(&mut inner, targets.clone(), kind);
        }
        repeat * targets.len()
    }

    /// `emit_overflow` sends an Overflow event to every watch.
    pub fn emit_overflow(&self) {
        let inner = lock(&self.inner);
        for watch in inner.watches.values() {
            watch.sink.deliver(WatcherEvent::Overflow);
        }
    }

    /// `emit_watcher_failure` fails and removes every watch with `message`.
    pub fn emit_watcher_failure(&self, message: &str) {
        let mut inner = lock(&self.inner);
        let watches: Vec<Arc<dyn WatcherSink>> = inner.watches.drain().map(|(_, w)| w.sink).collect();
        for sink in watches {
            sink.deliver(WatcherEvent::Failed { message: message.to_string(), path: None });
        }
    }

    /// `emit_watcher_failure_under` fails the watches at or beneath `prefix`.
    ///
    /// It also removes them. Each failure names `prefix` as its scope. The
    /// method returns the number of failed watches.
    pub fn emit_watcher_failure_under(&self, prefix: &str, message: &str) -> usize {
        let scope = Self::path(prefix);
        let mut inner = lock(&self.inner);
        let failing: Vec<WatchId> =
            inner.watches.iter().filter(|(_, w)| w.path.starts_with(&scope)).map(|(id, _)| *id).collect();
        let mut delivered = 0;
        for id in failing {
            let Some(watch) = inner.watches.remove(&id) else {
                continue;
            };
            watch.sink.deliver(WatcherEvent::Failed { message: message.to_string(), path: Some(scope.clone()) });
            delivered += 1;
        }
        delivered
    }

    /// `watch_count` counts the registered watches.
    pub fn watch_count(&self) -> usize {
        lock(&self.inner).watches.len()
    }

    /// `ops` returns every recorded operation in call order.
    ///
    /// The log records every [`FakeOp`] except Chunk.
    pub fn ops(&self) -> Vec<(FakeOp, RelativePath)> {
        lock(&self.inner).ops.clone()
    }

    /// `clear_ops` empties the operation log.
    pub fn clear_ops(&self) {
        lock(&self.inner).ops.clear();
    }

    /// `count_ops` returns how often `op` ran on exactly `p`.
    pub fn count_ops(&self, op: FakeOp, p: &str) -> usize {
        let path = Self::path(p);
        lock(&self.inner).ops.iter().filter(|(o, k)| *o == op && *k == path).count()
    }

    /// `contains` reports whether the tree holds an entry at `p`.
    pub fn contains(&self, p: &str) -> bool {
        lock(&self.inner).nodes.contains_key(&Self::path(p))
    }

    fn emit(inner: &mut Inner, paths: Vec<RelativePath>, kind: HintKind) {
        if inner.drop_events {
            return;
        }
        let targets: Vec<(WatchId, Arc<dyn WatcherSink>)> = inner
            .watches
            .iter()
            .filter(|(_, w)| {
                paths.iter().any(|p| {
                    if w.recursive {
                        p.starts_with(&w.path)
                    } else {
                        *p == w.path || p.parent().map(|parent| parent == w.path).unwrap_or(false)
                    }
                })
            })
            .map(|(id, w)| (*id, w.sink.clone()))
            .collect();
        for (id, sink) in targets {
            let event = WatcherEvent::Hint { paths: paths.clone(), kind };
            if inner.paused {
                inner.paused_queue.push_back((id, event));
            } else {
                sink.deliver(event);
            }
        }
    }

    fn take_failure(inner: &mut Inner, path: &RelativePath, op: FakeOp) -> Option<FsError> {
        let index = inner.failures.iter().position(|f| f.path == *path && f.op == op)?;
        let error = match &mut inner.failures[index].mode {
            FailureMode::Always(err) => err.clone(),
            FailureMode::Once(err) => {
                let err = err.clone();
                inner.failures.remove(index);
                err
            }
            FailureMode::Times(n, err) => {
                let err = err.clone();
                *n -= 1;
                if *n == 0 {
                    inner.failures.remove(index);
                }
                err
            }
        };
        Some(error)
    }

    fn lookup(inner: &Inner, path: &RelativePath) -> Result<EntryInfo, FsError> {
        if !inner.root_present {
            return Err(FsError::NotFound);
        }
        if path.is_root() {
            let mut info = inner.nodes.get(path).copied().ok_or(FsError::NotFound)?;
            info.kind = inner.root_kind;
            return Ok(info);
        }
        let mut cursor = path.parent();
        while let Some(candidate) = cursor {
            match inner.nodes.get(&candidate) {
                Some(info) if info.kind == EntryKind::Directory => {}
                Some(_) => return Err(FsError::NotDirectory),
                None => return Err(FsError::NotFound),
            }
            cursor = candidate.parent();
        }
        inner.nodes.get(path).copied().ok_or(FsError::NotFound)
    }
}

impl FileSystem for FakeFileSystem {
    fn capabilities(&self) -> FsCapabilities {
        lock(&self.inner).caps
    }

    fn canonicalize(&self, root: &Path) -> Result<PathBuf, FsError> {
        Ok(root.to_path_buf())
    }

    fn metadata(&self, _root: &Path, path: &RelativePath) -> Result<EntryInfo, FsError> {
        let mut inner = lock(&self.inner);
        inner.ops.push((FakeOp::Metadata, path.clone()));
        if Self::take_panic(&mut inner, path, FakeOp::Metadata) {
            drop(inner);
            panic!("injected metadata panic for {path}");
        }
        if let Some(err) = Self::take_failure(&mut inner, path, FakeOp::Metadata) {
            return Err(err);
        }
        Self::own_info(&inner, path)
    }

    fn open_listing(
        &self,
        _root: &Path,
        path: &RelativePath,
        ceilings: Ceilings,
        cancel: CancellationToken,
    ) -> Box<dyn ListingSession> {
        let (chunk, observes_cancellation) = {
            let inner = lock(&self.inner);
            (inner.chunk, !inner.ignore_cancellation)
        };
        Box::new(FakeSession {
            inner: self.inner.clone(),
            path: path.clone(),
            ceilings,
            cancel,
            chunk,
            observes_cancellation,
            opened: None,
            cursor: 0,
            entries: Vec::new(),
            bytes: 0,
        })
    }

    fn resolve_domain(
        &self,
        _root: &Path,
        path: &RelativePath,
        parent: Option<&ProbeResult>,
    ) -> Result<ProbeResult, FsError> {
        let mut inner = lock(&self.inner);
        inner.ops.push((FakeOp::ResolveDomain, path.clone()));
        if Self::take_panic(&mut inner, path, FakeOp::ResolveDomain) {
            drop(inner);
            panic!("injected domain resolution panic for {path}");
        }
        if let Some(err) = Self::take_failure(&mut inner, path, FakeOp::ResolveDomain) {
            return Err(err);
        }
        Self::lookup(&inner, path)?;
        Ok(Self::probe_for(&inner, path, parent))
    }

    fn enrich(&self, _root: &Path, path: &RelativePath, batch: &EnrichmentBatch) -> Result<Enrichment, FsError> {
        let mut inner = lock(&self.inner);
        let fields = batch.fields;
        let mut metadata_operations = 0;
        let directory = if batch.directory {
            inner.ops.push((FakeOp::Enrich, path.clone()));
            if Self::take_panic(&mut inner, path, FakeOp::Enrich) {
                drop(inner);
                panic!("injected enrichment panic for {path}");
            }
            if let Some(err) = Self::take_failure(&mut inner, path, FakeOp::Enrich) {
                return Err(err);
            }
            metadata_operations += 1;
            Some(Self::lookup(&inner, path)?.metadata.project(fields))
        } else {
            Self::lookup(&inner, path)?;
            None
        };
        let mut children = Vec::new();
        let mut failed = Vec::new();
        for name in &batch.children {
            let Ok(child) = path.join(name) else {
                continue;
            };
            inner.ops.push((FakeOp::Enrich, child.clone()));
            metadata_operations += 1;
            if let Some(err) = Self::take_failure(&mut inner, &child, FakeOp::Enrich) {
                failed.push((name.clone(), err));
                continue;
            }
            let Ok(info) = Self::lookup(&inner, &child) else {
                continue;
            };
            children.push((name.clone(), info.metadata.project(fields)));
        }
        Ok(Enrichment { directory, children, failed, supplied_fields: fields, metadata_operations })
    }

    fn watch(
        &self,
        _root: &Path,
        path: &RelativePath,
        recursive: bool,
        sink: Arc<dyn WatcherSink>,
    ) -> Result<WatchId, FsError> {
        let mut inner = lock(&self.inner);
        inner.ops.push((FakeOp::Watch, path.clone()));
        if Self::take_panic(&mut inner, path, FakeOp::Watch) {
            drop(inner);
            panic!("injected watch panic for {path}");
        }
        if let Some(err) = Self::take_failure(&mut inner, path, FakeOp::Watch) {
            return Err(err);
        }
        if !inner.caps.watcher.is_present() {
            return Err(FsError::Unsupported("no watcher".into()));
        }
        let id = WatchId::new(inner.next_watch);
        inner.next_watch += 1;
        inner.watches.insert(id, Watch { path: path.clone(), recursive, sink });
        Ok(id)
    }

    fn retire_watches(&self, sink: Arc<dyn WatcherSink>) {
        lock(&self.inner).watches.retain(|_, watch| !Arc::ptr_eq(&watch.sink, &sink));
    }

    fn unwatch(&self, watch: WatchId) {
        lock(&self.inner).watches.remove(&watch);
    }
}

#[derive(Clone, Copy, Debug, Default)]
struct ChildWork {
    kind_resolutions: u32,
    identity_reads: u32,
    blocking: Duration,
}

type Listed = (std::ffi::OsString, Option<RelativePath>, EntryInfo);

enum Order {
    Listed(Vec<Listed>),
    Synthetic { dir: RelativePath, count: usize },
}

impl Order {
    fn len(&self) -> usize {
        match self {
            Order::Listed(items) => items.len(),
            Order::Synthetic { count, .. } => *count,
        }
    }

    fn get(&self, index: usize) -> Option<Listed> {
        match self {
            Order::Listed(items) => items.get(index).cloned(),
            Order::Synthetic { dir, count } => {
                if index >= *count {
                    return None;
                }
                let name = std::ffi::OsString::from(format!("f{index}"));
                let info = EntryInfo {
                    kind: EntryKind::File,
                    metadata: Metadata::default(),
                    identity: Some(FileIdentity { device: 1, inode: u128::try_from(index).unwrap_or(u128::MAX) }),
                };
                Some((name.clone(), dir.join(&name).ok(), info))
            }
        }
    }

    fn iter(&self) -> impl Iterator<Item = Listed> + '_ {
        (0..self.len()).filter_map(|index| self.get(index))
    }
}

struct OpenedDirectory {
    directory: EntryInfo,
    supplied_fields: MetadataFields,
    domain: ProbeResult,
    inline_domains: bool,
    order: Order,
}

struct FakeSession {
    inner: Arc<Mutex<Inner>>,
    path: RelativePath,
    ceilings: Ceilings,
    cancel: CancellationToken,
    chunk: usize,
    observes_cancellation: bool,
    opened: Option<OpenedDirectory>,
    cursor: usize,
    entries: Vec<DirEntry>,
    bytes: u64,
}

impl FakeSession {
    fn open(&mut self, cost: &mut SessionCost, blocking: &mut Duration) -> Result<(), FsError> {
        if self.opened.is_some() {
            *blocking += FakeFileSystem::scoped_cost(&lock(&self.inner), FakeOp::Chunk, &self.path);
            return Ok(());
        }
        cost.listing_operations += 1;
        let mut inner = lock(&self.inner);
        *blocking += FakeFileSystem::scoped_cost(&inner, FakeOp::ReadDir, &self.path);
        inner.ops.push((FakeOp::ReadDir, self.path.clone()));
        if FakeFileSystem::take_panic(&mut inner, &self.path, FakeOp::ReadDir) {
            drop(inner);
            panic!("injected listing panic for {}", self.path);
        }
        if let Some(err) = FakeFileSystem::take_failure(&mut inner, &self.path, FakeOp::ReadDir) {
            return Err(err);
        }
        let directory = FakeFileSystem::own_info(&inner, &self.path)?;
        if directory.kind != EntryKind::Directory {
            return Err(FsError::NotDirectory);
        }
        let supplied_fields = FakeFileSystem::capabilities_for(&inner, &self.path).metadata_sources.inline();
        let domain = FakeFileSystem::probe_for(&inner, &self.path, None);
        let inline_domains = inner.inline_domains;
        let order = FakeFileSystem::enumeration_order(&inner, &self.path);
        self.opened = Some(OpenedDirectory { directory, supplied_fields, domain, inline_domains, order });
        Ok(())
    }

    fn affordable(&self, entries: usize, operations: usize) -> (usize, usize) {
        let Some(opened) = self.opened.as_ref() else {
            return (0, 0);
        };
        let inner = lock(&self.inner);
        let window = self.chunk.min(entries).min(opened.order.len() - self.cursor);
        let mut needed = 0;
        let mut fits = 0;
        for offset in 0..window {
            let Some((_, child, info)) = opened.order.get(self.cursor + offset) else {
                break;
            };
            let extra = match child {
                Some(child) => FakeFileSystem::child_operations(&inner, &child, info.kind),
                None => 0,
            };
            if needed + extra > operations {
                break;
            }
            needed += extra;
            fits = offset + 1;
        }
        (fits, needed)
    }

    fn consume(&mut self, count: usize, cost: &mut SessionCost, blocking: &mut Duration) {
        let Some(opened) = self.opened.as_ref() else {
            return;
        };
        let inline_domains = opened.inline_domains;
        let parent = opened.domain.clone();
        let mut inner = lock(&self.inner);
        for offset in 0..count {
            let Some((name, child, info)) = opened.order.get(self.cursor + offset) else {
                break;
            };
            let (observation, domain) = match child {
                Some(child) => {
                    let (observation, work) = FakeFileSystem::observe(&mut inner, &child, info);
                    cost.kind_resolutions += work.kind_resolutions;
                    cost.metadata_operations += work.kind_resolutions;
                    cost.identity_reads += work.identity_reads;
                    *blocking += work.blocking;
                    let domain = if inline_domains && info.kind == EntryKind::Directory {
                        Some(Box::new(FakeFileSystem::probe_for(&inner, &child, Some(&parent))))
                    } else {
                        None
                    };
                    (observation, domain)
                }
                None => (Observation::resolved(info), None),
            };
            self.bytes += entry_bytes(&name);
            self.entries.push(DirEntry { name, info: observation, domain });
        }
        drop(inner);
        self.cursor += count;
        cost.entries_enumerated += u64::try_from(count).unwrap_or(u64::MAX);
    }

    fn exhausted(&self) -> bool {
        self.opened.as_ref().map(|o| self.cursor >= o.order.len()).unwrap_or(true)
    }

    fn complete(&mut self) -> SessionOutcome {
        let Some(opened) = self.opened.as_ref() else {
            return SessionOutcome::Failed(FsError::NotFound);
        };
        SessionOutcome::Complete(DirectoryListing {
            directory: opened.directory,
            entries: std::mem::take(&mut self.entries),
            supplied_fields: opened.supplied_fields,
            domain: Box::new(opened.domain.clone()),
            anchor: None,
        })
    }
}

impl ListingSession for FakeSession {
    fn resume(mut self: Box<Self>, lease: Lease) -> (Continuation, SessionCost) {
        let mut cost = SessionCost::default();
        let mut blocking = Duration::ZERO;
        let finish = |cost: &mut SessionCost, bytes: u64, blocking: Duration, outcome: SessionOutcome| {
            cost.blocking = Some(blocking);
            cost.bytes = bytes;
            (Continuation::Finished(outcome), *cost)
        };
        if let Err(err) = self.open(&mut cost, &mut blocking) {
            return finish(&mut cost, self.bytes, blocking, SessionOutcome::Failed(err));
        }
        let mut entries_left = lease.entries;
        let mut operations_left = lease.operations;
        loop {
            if self.observes_cancellation && self.cancel.is_cancelled() {
                return finish(&mut cost, self.bytes, blocking, SessionOutcome::Cancelled);
            }
            if self.exhausted() {
                let outcome = self.complete();
                return finish(&mut cost, self.bytes, blocking, outcome);
            }
            let (take, needed) = self.affordable(entries_left, operations_left);
            if take == 0 {
                cost.blocking = Some(blocking);
                cost.bytes = self.bytes;
                return (Continuation::Suspended(self), cost);
            }
            self.consume(take, &mut cost, &mut blocking);
            entries_left -= take;
            operations_left -= needed;
            if let Some(limited) = self.ceilings.exceeded_by(self.entries.len(), self.bytes) {
                return finish(&mut cost, self.bytes, blocking, SessionOutcome::ResourceLimited(limited));
            }
        }
    }
}
