//! Directory snapshots and progress sinks shared by the safety tests.

use romux::{CancelToken, IoPolicy, JobContext, ProgressEvent, ProgressSink};
use std::collections::BTreeMap;
use std::path::Path;
use std::sync::Arc;
use std::sync::atomic::{AtomicUsize, Ordering};

/// Every path below `dir` with a digest of its content (directories map to "dir").
pub fn snapshot(dir: &Path) -> BTreeMap<String, String> {
    fn walk(root: &Path, d: &Path, out: &mut BTreeMap<String, String>) {
        for e in std::fs::read_dir(d).unwrap() {
            let p = e.unwrap().path();
            let rel = p.strip_prefix(root).unwrap().to_string_lossy().replace('\\', "/");
            if p.is_dir() {
                out.insert(rel, "dir".into());
                walk(root, &p, out);
            } else {
                out.insert(rel, digest(&p));
            }
        }
    }
    let mut out = BTreeMap::new();
    walk(dir, dir, &mut out);
    out
}

/// SHA-256 of a file, streamed.
pub fn digest(p: &Path) -> String {
    let s = romux::open(p).unwrap();
    let len = s.len().unwrap();
    romux::hex(&romux::crypto::hash_range(s.as_ref(), 0, len, romux::crypto::HashAlg::Sha256, None).unwrap())
}

pub fn overwriting() -> JobContext {
    JobContext::default().with_io(IoPolicy { overwrite: true, no_sync: true, ..Default::default() })
}

pub fn plain() -> JobContext {
    JobContext::default().with_io(IoPolicy { no_sync: true, ..Default::default() })
}

/// Runs an action at the n-th progress event and counts all of them.
pub struct AtEvent {
    seen: AtomicUsize,
    at: usize,
    action: Box<dyn Fn() + Send + Sync>,
}

impl AtEvent {
    pub fn new(at: usize, action: impl Fn() + Send + Sync + 'static) -> Arc<Self> {
        Arc::new(AtEvent { seen: AtomicUsize::new(0), at, action: Box::new(action) })
    }
    pub fn count() -> Arc<Self> {
        Self::new(usize::MAX, || {})
    }
    pub fn cancelling(at: usize) -> (Arc<Self>, CancelToken) {
        let token = CancelToken::new();
        let t = token.clone();
        (Self::new(at, move || t.cancel()), token)
    }
    pub fn seen(&self) -> usize {
        self.seen.load(Ordering::SeqCst)
    }
}

impl ProgressSink for AtEvent {
    fn report(&self, _: &ProgressEvent) {
        if self.seen.fetch_add(1, Ordering::SeqCst) == self.at {
            (self.action)();
        }
    }
}
