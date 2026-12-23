//! Native registrations feed the existing bounded tree sink. The callback
//! does no filesystem work and takes no registration locks.

use std::collections::HashMap;
use std::path::{Path, PathBuf};
use std::sync::{Arc, Mutex, Weak};

use notify::event::ModifyKind;
use notify::{Event, EventKind, RecommendedWatcher, RecursiveMode, Watcher};

use super::{FsError, RelativePath, WatchId, WatcherKind, WatcherSink};
use crate::fs::{HintKind, WatcherEvent};
use crate::ids::IdMap;

pub(super) struct Watches {
    pub(super) kind: WatcherKind,
    registry: Mutex<Registry>,
}

#[derive(Default)]
struct Registry {
    next: WatchId,
    trees: Vec<Weak<TreeWatcher>>,
    registrations: IdMap<WatchId, (Arc<TreeWatcher>, PathBuf)>,
}

// Each live tree supplies one sink. Sharing an adapter, even on the same
// root, must not let one tree release another tree's watches.
struct TreeWatcher {
    root: PathBuf,
    sink: Arc<dyn WatcherSink>,
    backend: Mutex<Backend>,
}

struct Backend<W = RecommendedWatcher> {
    watcher: W,
    owners: HashMap<PathBuf, usize>,
}

impl<W: Watcher> Backend<W> {
    fn register(&mut self, path: &Path, mode: RecursiveMode) -> Result<(), FsError> {
        // Re-arm even an owned path: a replacement can name a different inode.
        if let Err(error) = self.watcher.watch(path, mode) {
            // kqueue can insert the descriptor before kernel registration
            // fails. Rolling back a shared path would break its other owners.
            if W::kind() == notify::WatcherKind::Kqueue && !self.owners.contains_key(path) {
                let _ = self.watcher.unwatch(path);
            }
            return Err(registration_error(error));
        }
        *self.owners.entry(path.to_owned()).or_default() += 1;
        Ok(())
    }

    fn release(&mut self, path: &Path) {
        // Workers may finish in either order. Only the last release can
        // remove the shared backend watch, even if the last worker was stale.
        let Some(count) = self.owners.get_mut(path) else { return };
        *count -= 1;
        if *count == 0 {
            self.owners.remove(path);
            let _ = self.watcher.unwatch(path);
        }
    }
}

impl Registry {
    fn tree(&mut self, root: &Path, sink: Arc<dyn WatcherSink>) -> Result<Arc<TreeWatcher>, FsError> {
        self.trees.retain(|tree| tree.strong_count() != 0);
        for tree in self.trees.iter().filter_map(Weak::upgrade) {
            if tree.root == root && Arc::ptr_eq(&tree.sink, &sink) {
                return Ok(tree);
            }
        }

        let base = root.to_owned();
        let target = sink.clone();
        let watcher = RecommendedWatcher::new(
            move |result| {
                if let Some(event) = normalize(&base, result) {
                    target.deliver(event);
                }
            },
            notify::Config::default().with_follow_symlinks(false),
        )
        .map_err(registration_error)?;
        let tree = Arc::new(TreeWatcher {
            root: root.to_owned(),
            sink,
            backend: Mutex::new(Backend { watcher, owners: HashMap::new() }),
        });
        self.trees.push(Arc::downgrade(&tree));
        Ok(tree)
    }
}

impl Watches {
    pub(super) fn new() -> Option<Self> {
        let kind = match RecommendedWatcher::kind() {
            notify::WatcherKind::Inotify | notify::WatcherKind::Kqueue => WatcherKind::NonRecursive,
            notify::WatcherKind::Fsevent | notify::WatcherKind::ReadDirectoryChangesWatcher => WatcherKind::Recursive,
            _ => return None,
        };
        Some(Self { kind, registry: Mutex::default() })
    }

    pub(super) fn watch(
        &self,
        root: &Path,
        path: &RelativePath,
        recursive: bool,
        sink: Arc<dyn WatcherSink>,
    ) -> Result<WatchId, FsError> {
        // Never let notify emulate recursion by walking an entire subtree
        // outside the governor's directory and watch budgets.
        if recursive && self.kind.is_per_directory() {
            return Err(FsError::Unsupported("native watcher requires per-directory registration".into()));
        }
        let full = path.under(root);
        let mode = if recursive { RecursiveMode::Recursive } else { RecursiveMode::NonRecursive };
        let (tree, id) = {
            let mut registry = self.registry.lock().unwrap();
            let tree = registry.tree(root, sink)?;
            registry.next = registry.next.next();
            (tree, registry.next)
        };
        tree.backend.lock().unwrap().register(&full, mode)?;
        self.registry.lock().unwrap().registrations.insert(id, (tree, full));
        Ok(id)
    }

    pub(super) fn unwatch(&self, id: WatchId) {
        let registration = self.registry.lock().unwrap().registrations.remove(&id);
        let Some((tree, path)) = registration else { return };
        tree.backend.lock().unwrap().release(&path);
    }

    pub(super) fn retire(&self, sink: &Arc<dyn WatcherSink>) {
        // Detach the whole backend without issuing unwatch calls. Keep it
        // alive until after unlocking, since dropping it can stop a thread.
        let mut registry = self.registry.lock().unwrap();
        let retired: Vec<_> = registry.registrations.extract_if(|_, (tree, _)| Arc::ptr_eq(&tree.sink, sink)).collect();
        drop(registry);
        drop(retired);
    }
}

fn registration_error(error: notify::Error) -> FsError {
    match error.kind {
        notify::ErrorKind::PathNotFound => FsError::NotFound,
        notify::ErrorKind::Io(error) => error.into(),
        _ => FsError::Transient(error.to_string()),
    }
}

fn relative(root: &Path, path: &Path) -> Option<RelativePath> {
    RelativePath::parse(path.strip_prefix(root).ok()?).ok()
}

fn normalize(root: &Path, result: notify::Result<Event>) -> Option<WatcherEvent> {
    let event = match result {
        Ok(event) => event,
        Err(error) => {
            let path = error.paths.first().and_then(|path| relative(root, path));
            return Some(WatcherEvent::Failed { path, message: error.to_string() });
        }
    };
    if event.need_rescan() {
        return Some(match event.paths.first().and_then(|path| relative(root, path)) {
            Some(path) => WatcherEvent::Rescan { path },
            None => WatcherEvent::Overflow,
        });
    }
    let kind = match event.kind {
        // Directory reads performed by reconciliation can themselves emit
        // access events.
        EventKind::Access(_) => return None,
        EventKind::Create(_) => HintKind::Create,
        EventKind::Remove(_) => HintKind::Remove,
        EventKind::Modify(ModifyKind::Name(_)) => HintKind::Rename,
        EventKind::Modify(ModifyKind::Metadata(_)) => HintKind::Metadata,
        EventKind::Modify(ModifyKind::Data(_)) => HintKind::Modify,
        _ => HintKind::Unknown,
    };
    if event.paths.is_empty() {
        return Some(WatcherEvent::Rescan { path: RelativePath::root() });
    }
    let paths: Vec<_> = event.paths.iter().filter_map(|path| relative(root, path)).collect();
    if paths.is_empty() {
        return None;
    }
    Some(WatcherEvent::Hint { paths, kind })
}

#[cfg(test)]
mod tests {
    use std::sync::mpsc;
    use std::time::{Duration, Instant};

    use notify::event::{AccessKind, Flag, RenameMode};

    use super::*;
    use crate::fs::FileSystem;
    use crate::std_fs::StdFileSystem;

    #[test]
    fn only_in_tree_rename_paths_reach_the_sink() {
        let root = Path::new("tree");
        let event = Event::new(EventKind::Modify(ModifyKind::Name(RenameMode::Both)))
            .add_path(root.join("a/old"))
            .add_path(root.join("b/new"))
            .add_path(root.join("../outside"))
            .add_path(PathBuf::from("other/tree"));
        assert_eq!(
            normalize(root, Ok(event)),
            Some(WatcherEvent::Hint {
                paths: vec![RelativePath::parse("a/old").unwrap(), RelativePath::parse("b/new").unwrap()],
                kind: HintKind::Rename,
            })
        );
    }

    #[test]
    fn reads_are_quiet_and_event_loss_is_distinct_from_failure() {
        let root = Path::new("tree");
        let read = Event::new(EventKind::Access(AccessKind::Read)).add_path(root.to_owned());
        assert_eq!(normalize(root, Ok(read.clone())), None);
        assert_eq!(
            normalize(root, Ok(read.set_flag(Flag::Rescan))),
            Some(WatcherEvent::Rescan { path: RelativePath::root() })
        );
        let overflow = Event::new(EventKind::Other).set_flag(Flag::Rescan);
        assert_eq!(normalize(root, Ok(overflow)), Some(WatcherEvent::Overflow));
        assert_eq!(
            normalize(root, Ok(Event::new(EventKind::Any))),
            Some(WatcherEvent::Rescan { path: RelativePath::root() })
        );
        let error = notify::Error::generic("lost watch").add_path(root.join("sub"));
        assert!(matches!(
            normalize(root, Err(error)),
            Some(WatcherEvent::Failed { path: Some(path), .. }) if path == RelativePath::parse("sub").unwrap()
        ));
    }

    #[derive(Default)]
    struct PartialKqueue {
        installed: bool,
        fail: bool,
    }

    impl Watcher for PartialKqueue {
        fn new<F: notify::EventHandler>(_: F, _: notify::Config) -> notify::Result<Self> {
            Ok(Self::default())
        }

        fn kind() -> notify::WatcherKind {
            notify::WatcherKind::Kqueue
        }

        fn watch(&mut self, _: &Path, _: RecursiveMode) -> notify::Result<()> {
            self.installed = true;
            if self.fail { Err(notify::Error::generic("registration failed")) } else { Ok(()) }
        }

        fn unwatch(&mut self, _: &Path) -> notify::Result<()> {
            self.installed = false;
            Ok(())
        }
    }

    #[test]
    fn a_partial_kqueue_failure_only_rolls_back_an_unowned_path() {
        let mut backend = Backend { watcher: PartialKqueue::default(), owners: HashMap::new() };
        let path = Path::new("child");
        let mode = RecursiveMode::NonRecursive;
        backend.watcher.fail = true;
        assert!(backend.register(path, mode).is_err());
        assert!(!backend.watcher.installed);
        backend.watcher.fail = false;
        backend.register(path, mode).unwrap();
        backend.watcher.fail = true;
        assert!(backend.register(path, mode).is_err());
        assert!(backend.watcher.installed);
        backend.release(path);
        assert!(!backend.watcher.installed);
    }

    #[test]
    fn a_late_registration_can_be_released_before_the_accepted_one() {
        let fs = StdFileSystem::new().with_native_watcher();
        let Some(watches) = &fs.watches else { return };
        let temp = tempfile::tempdir().unwrap();
        let root = temp.path().canonicalize().unwrap();
        let path = RelativePath::root();
        let sink: Arc<dyn WatcherSink> = Arc::new(|_| {});
        let accepted = fs.watch(&root, &path, false, sink.clone()).unwrap();
        let late = fs.watch(&root, &path, false, sink.clone()).unwrap();
        fs.unwatch(late);
        let independent = fs.watch(&root, &path, false, Arc::new(|_| {})).unwrap();
        let tree = watches.registry.lock().unwrap().registrations[&accepted].0.clone();
        assert_eq!(tree.backend.lock().unwrap().owners.get(&root), Some(&1));
        let weak = Arc::downgrade(&tree);
        drop(tree);
        fs.retire_watches(sink);
        assert!(weak.upgrade().is_none());
        assert!(watches.registry.lock().unwrap().registrations.contains_key(&independent));
        fs.unwatch(independent);
    }

    #[test]
    fn shutdown_retires_the_native_backend_even_if_the_release_worker_is_discarded() {
        use crate::testing::{BlockingMode, DeterministicRuntime};
        use crate::{Config, HostGovernor, LoadAll, Tree};

        let fs = Arc::new(StdFileSystem::new().with_native_watcher());
        let Some(watches) = &fs.watches else { return };
        let temp = tempfile::tempdir().unwrap();
        let runtime = Arc::new(DeterministicRuntime::new());
        let (tree, _updates) = runtime
            .block_on(Tree::open_outside_host_governor(
                fs.clone(),
                temp.path().to_owned(),
                Arc::new(LoadAll),
                Config::default(),
                runtime.clone(),
                HostGovernor::independent(&Default::default()),
            ))
            .unwrap();
        runtime.block_on(tree.initial_scan_complete()).unwrap();
        assert_eq!(watches.registry.lock().unwrap().registrations.len(), 1);
        runtime.set_blocking_mode(BlockingMode::Discarded);
        runtime.block_on(tree.shutdown()).unwrap();
        runtime.run_until_stalled();
        let registry = watches.registry.lock().unwrap();
        assert!(registry.registrations.is_empty());
        assert!(registry.trees.iter().all(|tree| tree.upgrade().is_none()));
    }

    #[test]
    fn a_failed_registration_leaves_no_watch_behind() {
        let fs = StdFileSystem::new().with_native_watcher();
        let Some(watches) = &fs.watches else { return };
        let temp = tempfile::tempdir().unwrap();
        let root = temp.path().canonicalize().unwrap();
        let missing = RelativePath::parse("missing").unwrap();
        assert!(fs.watch(&root, &missing, false, Arc::new(|_| {})).is_err());
        let registry = watches.registry.lock().unwrap();
        assert!(registry.registrations.is_empty());
        assert!(registry.trees.iter().all(|tree| tree.upgrade().is_none()));
    }

    #[test]
    fn native_delivery_survives_releasing_another_tree_on_the_same_root() {
        let fs = StdFileSystem::new();
        assert_eq!(fs.capabilities().watcher, WatcherKind::None);
        let fs = fs.with_native_watcher();
        let Some(watches) = &fs.watches else { return };
        let temp = tempfile::tempdir().unwrap();
        let root = temp.path().canonicalize().unwrap();
        let (tx, rx) = mpsc::channel();
        let sink: Arc<dyn WatcherSink> = Arc::new(move |event| {
            let _ = tx.send(event);
        });
        let path = RelativePath::root();
        let first = fs.watch(&root, &path, false, Arc::new(|_| {})).unwrap();
        let second = fs.watch(&root, &path, false, sink.clone()).unwrap();
        fs.unwatch(first);
        let replacement = fs.watch(&root, &path, false, sink).unwrap();
        fs.unwatch(second);

        std::fs::write(root.join("new"), b"hello").unwrap();
        let deadline = Instant::now() + Duration::from_secs(10);
        loop {
            let event = rx.recv_timeout(deadline.saturating_duration_since(Instant::now())).unwrap();
            if let WatcherEvent::Hint { paths, .. } = event
                && paths.iter().any(|path| path.is_root() || path == &RelativePath::parse("new").unwrap())
            {
                break;
            }
        }
        fs.unwatch(replacement);
        let registry = watches.registry.lock().unwrap();
        assert!(registry.registrations.is_empty());
        assert!(registry.trees.iter().all(|tree| tree.upgrade().is_none()));
    }

    #[cfg(feature = "tokio")]
    #[tokio::test]
    async fn live_tree_publishes_nested_changes_before_periodic_reconciliation_and_releases_watches() {
        use crate::{Config, LoadAll, Tree, UpdateEvent, runtime::TokioRuntime};

        let fs = Arc::new(StdFileSystem::new().with_native_watcher());
        let Some(watches) = &fs.watches else { return };
        let temp = tempfile::tempdir().unwrap();
        std::fs::create_dir(temp.path().join("language")).unwrap();
        let mut config = Config { minimum_period: Duration::from_secs(60), ..Config::default() };
        config.metadata_fields.size = true;
        let (tree, mut updates) = Tree::open(
            fs.clone(),
            temp.path().to_owned(),
            Arc::new(LoadAll),
            config,
            Arc::new(TokioRuntime::current()),
        )
        .await
        .unwrap();
        tree.initial_scan_complete().await.unwrap();
        {
            let registry = watches.registry.lock().unwrap();
            let expected = if watches.kind.is_per_directory() { 2 } else { 1 };
            assert_eq!(registry.registrations.len(), expected);
            assert_eq!(registry.trees.len(), 1);
        }

        let path = RelativePath::parse("language/highlights.scm").unwrap();
        for contents in ["(name) @variable", "(name) @function.call"] {
            std::fs::write(path.under(temp.path()), contents).unwrap();
            tokio::time::timeout(Duration::from_secs(10), async {
                loop {
                    if let UpdateEvent::Delta(update) = updates.next().await.expect("stream closed").unwrap()
                        && let Some(entry) = update.snapshot.get(&path)
                        && entry.metadata.size == Some(contents.len() as u64)
                    {
                        break;
                    }
                }
            })
            .await
            .expect("no native update before the next baseline round");
            // A kqueue directory watch cannot see writes to existing children.
            if RecommendedWatcher::kind() == notify::WatcherKind::Kqueue {
                break;
            }
        }
        tree.shutdown().await.unwrap();
        // Shutdown acknowledges before blocking release workers finish (RFC
        // §9).
        tokio::time::timeout(Duration::from_secs(10), async {
            while watches.registry.lock().unwrap().trees.iter().any(|tree| tree.strong_count() != 0) {
                tokio::time::sleep(Duration::from_millis(10)).await;
            }
        })
        .await
        .expect("native watches still registered after shutdown");
    }
}
