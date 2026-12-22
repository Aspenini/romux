//! Safe output: atomic files and sandboxed extraction directories.
//!
//! Outputs are written to a sibling temporary path and renamed into place only after the
//! writer succeeds. Partially written outputs are removed on drop. Input files are never
//! overwritten, even with `overwrite` enabled.

use crate::error::{Error, Result};
use crate::job::IoPolicy;
use crate::path::{collision_key, sanitize_components};
use std::collections::HashSet;
use std::fs::{self, File, OpenOptions};
use std::io::{self, BufWriter, Seek, SeekFrom, Write};
use std::path::{Path, PathBuf};
use std::sync::Mutex;
use std::sync::atomic::{AtomicU64, Ordering};

static COUNTER: AtomicU64 = AtomicU64::new(0);

/// Longest part of the target's name repeated in a staging name. Filesystems cap a name at
/// 255 bytes, so a long (but valid) target must not make its staging file impossible.
const MAX_STAGED_NAME: usize = 120;

fn process_id() -> u32 {
    // WASI has no processes and `std::process::id` panics there.
    if cfg!(target_family = "wasm") { 0 } else { std::process::id() }
}

/// A sibling staging path that is unique within this process: `.<name>.<tag>-<pid>-<n>`.
fn staging_name(target: &Path, tag: &str) -> PathBuf {
    let n = COUNTER.fetch_add(1, Ordering::Relaxed);
    let mut name = target.file_name().map(|s| s.to_string_lossy().into_owned()).unwrap_or_else(|| "out".into());
    let mut cut = name.len().min(MAX_STAGED_NAME);
    while !name.is_char_boundary(cut) {
        cut -= 1;
    }
    name.truncate(cut);
    target.with_file_name(format!(".{name}.{tag}-{}-{n}", process_id()))
}

/// Create a staging file. Never opens, truncates or follows anything that already exists.
fn create_staging(target: &Path, tag: &str) -> Result<(PathBuf, File)> {
    for _ in 0..64 {
        let path = staging_name(target, tag);
        match OpenOptions::new().write(true).read(true).create_new(true).open(&path) {
            Ok(f) => return Ok((path, f)),
            // A leftover of a killed process that had the same id: try the next number.
            Err(e) if e.kind() == io::ErrorKind::AlreadyExists => continue,
            Err(e) => return Err(Error::from(e).with_file(path.display().to_string())),
        }
    }
    Err(Error::conflict(format!("too many stale staging files next to {}", target.display())))
}

/// Whether two paths name the same file. Falls back to comparing the paths themselves where
/// they cannot be resolved.
fn same_file(a: &Path, b: &Path) -> bool {
    match (fs::canonicalize(a), fs::canonicalize(b)) {
        (Ok(x), Ok(y)) => x == y,
        _ => a.components().eq(b.components()),
    }
}

/// Move a finished staging file to its target.
///
/// The existing target is only ever replaced by the rename itself, never deleted first: if
/// the rename fails, whatever was at `target` is still there.
fn publish(staged: &Path, target: &Path, overwrite: bool) -> Result<()> {
    match fs::symlink_metadata(target) {
        Ok(_) if !overwrite => {
            return Err(Error::conflict(format!("output {} appeared while it was being written", target.display()))
                .with_suggestion("choose a new output path or pass --overwrite"));
        }
        Ok(m) if m.is_dir() => return Err(Error::conflict(format!("output {} is an existing directory", target.display()))),
        Ok(_) => {}
        Err(e) if e.kind() == io::ErrorKind::NotFound => {}
        Err(e) => return Err(e.into()),
    }
    fs::rename(staged, target).map_err(|e| Error::from(e).with_file(target.display().to_string()))
}

/// Refuse to write `target` if it is one of the inputs or exists without overwrite.
pub fn check_output_target(target: &Path, policy: &IoPolicy, inputs: &[PathBuf]) -> Result<()> {
    // A target that does not exist cannot be an existing input.
    if fs::symlink_metadata(target).is_ok() && inputs.iter().any(|i| same_file(i, target)) {
        return Err(Error::conflict(format!("output {} would overwrite an input file", target.display())));
    }
    match fs::symlink_metadata(target) {
        Ok(m) => {
            if m.is_dir() {
                return Err(Error::conflict(format!("output {} is an existing directory", target.display())));
            }
            if !policy.overwrite {
                return Err(Error::conflict(format!("output {} already exists", target.display()))
                    .with_suggestion("choose a new output path or pass --overwrite"));
            }
            if m.file_type().is_symlink() {
                return Err(Error::unsafe_path(format!("output {} is a symlink", target.display())));
            }
        }
        Err(e) if e.kind() == io::ErrorKind::NotFound => {}
        Err(e) => return Err(e.into()),
    }
    Ok(())
}

/// A file written to a temporary sibling path and atomically renamed on `finish`.
pub struct AtomicFile {
    target: PathBuf,
    temp: PathBuf,
    writer: Option<BufWriter<File>>,
    sync: bool,
    overwrite: bool,
    finished: bool,
}

impl AtomicFile {
    pub fn create(target: impl AsRef<Path>, policy: &IoPolicy, inputs: &[PathBuf]) -> Result<Self> {
        let target = target.as_ref().to_path_buf();
        check_output_target(&target, policy, inputs)?;
        if let Some(parent) = target.parent() {
            if !parent.as_os_str().is_empty() && !parent.exists() {
                fs::create_dir_all(parent)?;
            }
        }
        let (temp, file) = create_staging(&target, "romux-tmp")?;
        Ok(AtomicFile {
            target,
            temp,
            writer: Some(BufWriter::with_capacity(1 << 20, file)),
            sync: !policy.no_sync,
            overwrite: policy.overwrite,
            finished: false,
        })
    }

    pub fn target(&self) -> &Path {
        &self.target
    }
    pub fn temp_path(&self) -> &Path {
        &self.temp
    }

    fn w(&mut self) -> io::Result<&mut BufWriter<File>> {
        self.writer.as_mut().ok_or_else(|| io::Error::other("atomic file already finished"))
    }

    /// Flush and return the underlying file for read-back verification before finishing.
    pub fn flush_for_verify(&mut self) -> Result<&File> {
        let w = self.w()?;
        w.flush()?;
        Ok(w.get_ref())
    }

    /// Flush, optionally fsync, and rename into place.
    pub fn finish(mut self) -> Result<PathBuf> {
        let mut w = self.writer.take().ok_or_else(|| Error::internal("finish called twice"))?;
        w.flush()?;
        let file = w.into_inner().map_err(|e| Error::from(e.into_error()))?;
        if self.sync {
            file.sync_all()?;
        }
        drop(file);
        publish(&self.temp, &self.target, self.overwrite)?;
        self.finished = true;
        Ok(self.target.clone())
    }
}

impl Write for AtomicFile {
    fn write(&mut self, buf: &[u8]) -> io::Result<usize> {
        self.w()?.write(buf)
    }
    fn flush(&mut self) -> io::Result<()> {
        self.w()?.flush()
    }
}

impl Seek for AtomicFile {
    fn seek(&mut self, pos: SeekFrom) -> io::Result<u64> {
        self.w()?.seek(pos)
    }
}

impl Drop for AtomicFile {
    fn drop(&mut self) {
        if !self.finished {
            self.writer.take();
            let _ = fs::remove_file(&self.temp);
        }
    }
}

/// A sandboxed output directory for extraction.
pub struct SafeOutputDir {
    root: PathBuf,
    overwrite: bool,
    max_component_len: usize,
    seen: Mutex<HashSet<String>>,
    protected: Mutex<Vec<PathBuf>>,
}

impl SafeOutputDir {
    /// Create (or reuse an empty) directory. A non-empty directory requires `overwrite`.
    pub fn create(root: impl AsRef<Path>, policy: &IoPolicy) -> Result<Self> {
        let root = root.as_ref().to_path_buf();
        match fs::symlink_metadata(&root) {
            Ok(m) => {
                if m.file_type().is_symlink() {
                    return Err(Error::unsafe_path(format!("output directory {} is a symlink", root.display())));
                }
                if !m.is_dir() {
                    return Err(Error::conflict(format!("output {} exists and is not a directory", root.display())));
                }
                if fs::read_dir(&root)?.next().is_some() && !policy.overwrite {
                    return Err(Error::conflict(format!("output directory {} is not empty", root.display()))
                        .with_suggestion("choose an empty directory or pass --overwrite"));
                }
            }
            Err(e) if e.kind() == io::ErrorKind::NotFound => fs::create_dir_all(&root)?,
            Err(e) => return Err(e.into()),
        }
        Ok(SafeOutputDir {
            root,
            overwrite: policy.overwrite,
            max_component_len: 255,
            seen: Mutex::new(HashSet::new()),
            protected: Mutex::new(Vec::new()),
        })
    }

    /// Never write over these files, even when overwriting is allowed. Every operation that
    /// may extract next to its own inputs must name them here.
    pub fn protecting(self, inputs: impl IntoIterator<Item = PathBuf>) -> Self {
        self.protect(inputs);
        self
    }

    pub(crate) fn protect(&self, inputs: impl IntoIterator<Item = PathBuf>) {
        let mut protected = self.protected.lock().unwrap_or_else(std::sync::PoisonError::into_inner);
        for i in inputs {
            if !protected.contains(&i) {
                protected.push(i);
            }
        }
    }

    fn is_protected(&self, path: &Path) -> bool {
        self.protected.lock().unwrap_or_else(std::sync::PoisonError::into_inner).iter().any(|p| same_file(p, path))
    }

    /// Whether existing files may be replaced.
    pub fn overwrites(&self) -> bool {
        self.overwrite
    }

    pub fn root(&self) -> &Path {
        &self.root
    }

    /// Resolve a logical path to a safe filesystem path, creating parent directories.
    pub fn resolve(&self, logical: &str, is_dir: bool) -> Result<PathBuf> {
        let comps = sanitize_components(logical, self.max_component_len)?;
        let key = collision_key(&comps);
        {
            let mut seen = self.seen.lock().map_err(|_| Error::internal("collision set poisoned"))?;
            if !is_dir && !seen.insert(key.clone()) {
                return Err(Error::conflict(format!("entry {logical:?} collides with another entry (case-insensitive)")));
            }
            if is_dir {
                seen.insert(format!("{key}/"));
            }
        }
        let mut cur = self.root.clone();
        let dir_count = if is_dir { comps.len() } else { comps.len() - 1 };
        for c in &comps[..dir_count] {
            cur.push(c);
            match fs::symlink_metadata(&cur) {
                Ok(m) if m.file_type().is_symlink() => {
                    return Err(Error::unsafe_path(format!("symlink in output path: {}", cur.display())));
                }
                Ok(m) if m.is_dir() => {}
                Ok(_) => return Err(Error::conflict(format!("{} exists and is not a directory", cur.display()))),
                Err(e) if e.kind() == io::ErrorKind::NotFound => fs::create_dir(&cur)?,
                Err(e) => return Err(e.into()),
            }
        }
        if !is_dir {
            cur.push(&comps[comps.len() - 1]);
        }
        Ok(cur)
    }

    /// Create a file for a logical path. The returned writer stages into a new
    /// `.<name>.romux-part-<pid>-<n>` file that is renamed when [`ExtractedFile::finish`] is
    /// called.
    pub fn create_file(&self, logical: &str) -> Result<ExtractedFile> {
        let path = self.resolve(logical, false)?;
        match fs::symlink_metadata(&path) {
            Ok(m) if m.file_type().is_symlink() => {
                return Err(Error::unsafe_path(format!("refusing to write through symlink {}", path.display())));
            }
            Ok(m) if m.is_dir() => return Err(Error::conflict(format!("{} is an existing directory", path.display()))),
            Ok(_) if !self.overwrite => return Err(Error::conflict(format!("{} already exists", path.display()))),
            Ok(_) if self.is_protected(&path) => {
                return Err(Error::conflict(format!("extracting {logical:?} would overwrite the input file {}", path.display()))
                    .with_suggestion("extract into a different directory"));
            }
            Ok(_) => {}
            Err(e) if e.kind() == io::ErrorKind::NotFound => {}
            Err(e) => return Err(e.into()),
        }
        let (part, f) = create_staging(&path, "romux-part")?;
        Ok(ExtractedFile { path, part, writer: Some(BufWriter::with_capacity(1 << 20, f)), overwrite: self.overwrite, finished: false })
    }

    pub fn create_dir(&self, logical: &str) -> Result<PathBuf> {
        self.resolve(logical, true)
    }
}

/// A file being extracted.
pub struct ExtractedFile {
    path: PathBuf,
    part: PathBuf,
    writer: Option<BufWriter<File>>,
    overwrite: bool,
    finished: bool,
}

impl ExtractedFile {
    pub fn finish(mut self) -> Result<PathBuf> {
        let mut w = self.writer.take().ok_or_else(|| Error::internal("finish called twice"))?;
        w.flush()?;
        drop(w);
        publish(&self.part, &self.path, self.overwrite)?;
        self.finished = true;
        Ok(self.path.clone())
    }
}

impl Write for ExtractedFile {
    fn write(&mut self, buf: &[u8]) -> io::Result<usize> {
        self.writer.as_mut().ok_or_else(|| io::Error::other("finished"))?.write(buf)
    }
    fn flush(&mut self) -> io::Result<()> {
        self.writer.as_mut().ok_or_else(|| io::Error::other("finished"))?.flush()
    }
}

impl Drop for ExtractedFile {
    fn drop(&mut self) {
        if !self.finished {
            self.writer.take();
            let _ = fs::remove_file(&self.part);
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn atomic_file_no_partial_output() {
        let d = tempfile::tempdir().unwrap();
        let target = d.path().join("out.bin");
        {
            let mut f = AtomicFile::create(&target, &IoPolicy::default(), &[]).unwrap();
            f.write_all(b"abc").unwrap();
            // dropped without finish
        }
        assert!(!target.exists());
        assert_eq!(fs::read_dir(d.path()).unwrap().count(), 0);
        let mut f = AtomicFile::create(&target, &IoPolicy::default(), &[]).unwrap();
        f.write_all(b"abc").unwrap();
        f.finish().unwrap();
        assert_eq!(fs::read(&target).unwrap(), b"abc");
        assert!(AtomicFile::create(&target, &IoPolicy::default(), &[]).is_err());
        assert!(AtomicFile::create(&target, &IoPolicy { overwrite: true, ..Default::default() }, std::slice::from_ref(&target)).is_err());
    }

    #[test]
    fn missing_folders_are_made_and_folders_are_never_replaced() {
        let d = tempfile::tempdir().unwrap();
        let target = d.path().join("new/deeper/out.bin");
        AtomicFile::create(&target, &IoPolicy::default(), &[]).unwrap().finish().unwrap();
        assert!(target.is_file());

        // A folder that takes the target's place meanwhile, with permission to overwrite.
        let policy = IoPolicy { overwrite: true, ..Default::default() };
        let taken = d.path().join("taken");
        let f = AtomicFile::create(&taken, &policy, &[]).unwrap();
        fs::create_dir(&taken).unwrap();
        assert_eq!(f.finish().unwrap_err().code(), crate::ErrorCode::ConflictingOutput);
        assert!(taken.is_dir());
        assert_eq!(fs::read_dir(d.path()).unwrap().count(), 2, "staging file left behind");
    }

    /// A killed run leaves its staging file behind; a later one must step around it.
    #[test]
    fn stale_staging_files_are_neither_reused_nor_fatal() {
        let d = tempfile::tempdir().unwrap();
        let target = d.path().join("out.bin");
        // Other tests take numbers too, so occupy the next few and use them all.
        let next = COUNTER.load(Ordering::Relaxed);
        let stale: Vec<_> = (next..next + 60).map(|n| d.path().join(format!(".out.bin.romux-tmp-{}-{n}", process_id()))).collect();
        for s in &stale {
            fs::write(s, b"stale").unwrap();
        }
        let (path, file) = create_staging(&target, "romux-tmp").unwrap();
        assert!(!stale.contains(&path));
        drop(file);
        assert!(stale.iter().all(|s| fs::read(s).unwrap() == b"stale"));
        // Any other failure is reported at once, as what it is.
        let e = create_staging(&d.path().join("missing/out.bin"), "romux-tmp").unwrap_err();
        assert!(!e.to_string().contains("stale"), "{e}");
    }

    #[test]
    fn staging_names_are_cut_between_characters() {
        for len in 100..140 {
            for c in ["a", "\u{e9}", "\u{30dd}", "\u{1f3ae}"] {
                let name = format!("{}{}", "x".repeat(len % 4), c.repeat(len));
                let staged = staging_name(Path::new(&name), "t").to_string_lossy().into_owned();
                let kept = staged[1..].split(".t-").next().unwrap();
                assert!(name.starts_with(kept) && kept.len() <= MAX_STAGED_NAME && kept.len() + 4 > MAX_STAGED_NAME.min(name.len()));
                assert!(cfg!(target_family = "wasm") || staged.contains(&format!("-{}-", std::process::id())));
            }
        }
    }

    #[test]
    fn safe_dir_collisions_and_traversal() {
        let d = tempfile::tempdir().unwrap();
        let out = SafeOutputDir::create(d.path().join("x"), &IoPolicy::default()).unwrap();
        out.create_file("a/B.txt").unwrap().finish().unwrap();
        assert!(out.create_file("A/b.TXT").is_err());
        assert!(out.create_file("../evil").is_err());
    }
}
