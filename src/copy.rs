//! Streaming copy and generic extraction helpers.

use crate::error::{Error, ErrorCode, Result};
use crate::filter::glob_match;
use crate::job::{ByteProgress, JobContext, Phase, ResourceLimits};
use crate::model::NodeKind;
use crate::output::SafeOutputDir;
use crate::reader::PackageReader;
use crate::source::{DataSource, FileSource};
use serde::Serialize;
use std::io::Write;
use std::path::{Path, PathBuf};

/// Chunk size for streaming copies.
pub const CHUNK: usize = 1 << 20;

/// Copy `len` bytes at `offset` from a source into a writer, chunked, with cancellation.
pub fn copy_range(source: &dyn DataSource, offset: u64, len: u64, out: &mut dyn Write, progress: &mut ByteProgress<'_>) -> Result<()> {
    let mut buf = vec![0u8; len.clamp(1, CHUNK as u64) as usize];
    let mut done = 0u64;
    while done < len {
        let n = (len - done).min(buf.len() as u64) as usize;
        source.read_exact_at(offset + done, &mut buf[..n])?;
        out.write_all(&buf[..n])?;
        done += n as u64;
        progress.advance(n as u64)?;
    }
    Ok(())
}

/// Copy a whole source.
pub fn copy_all(source: &dyn DataSource, out: &mut dyn Write, progress: &mut ByteProgress<'_>) -> Result<()> {
    copy_range(source, 0, source.len()?, out, progress)
}

/// Fail with `VerificationFailed` unless both sources hold exactly the same bytes.
#[allow(dead_code)] // used by the writers of the enabled consoles
pub(crate) fn require_equal(want: &dyn DataSource, got: &dyn DataSource, what: &str, job: &JobContext) -> Result<()> {
    compare(want, got, what, job, |_| {})
}

/// As [`require_equal`], returning the hash of what was compared.
#[allow(dead_code)]
pub(crate) fn require_equal_hashed(
    want: &dyn DataSource,
    got: &dyn DataSource,
    what: &str,
    alg: crate::crypto::HashAlg,
    job: &JobContext,
) -> Result<Vec<u8>> {
    let mut h = crate::crypto::StreamHasher::new(alg);
    compare(want, got, what, job, |b| h.update(b))?;
    Ok(h.finish())
}

fn compare(want: &dyn DataSource, got: &dyn DataSource, what: &str, job: &JobContext, mut each: impl FnMut(&[u8])) -> Result<()> {
    let differs = |detail: String| Error::new(ErrorCode::VerificationFailed, format!("{what}: written data {detail}; output discarded"));
    let len = want.len()?;
    if got.len()? != len {
        return Err(differs(format!("is {} bytes, expected {len}", got.len()?)));
    }
    let mut a = vec![0u8; len.clamp(1, CHUNK as u64) as usize];
    let mut b = a.clone();
    let mut pos = 0u64;
    let mut progress = ByteProgress::new(job, Phase::Verifying, Some(len));
    while pos < len {
        let n = (len - pos).min(a.len() as u64) as usize;
        want.read_exact_at(pos, &mut a[..n])?;
        got.read_exact_at(pos, &mut b[..n])?;
        if a[..n] != b[..n] {
            return Err(differs(format!("differs from the source within 0x{pos:x}+0x{n:x}")));
        }
        each(&a[..n]);
        pos += n as u64;
        progress.advance(n as u64)?;
    }
    Ok(())
}

/// Fail unless `reader` lists exactly `files` (relative path, source file), byte for byte.
#[allow(dead_code)]
pub(crate) fn require_same_tree(reader: &dyn PackageReader, files: &[(String, PathBuf)], job: &JobContext) -> Result<()> {
    let mut written = std::collections::HashMap::new();
    for n in reader.entries()? {
        let n = n?;
        if !matches!(n.kind, NodeKind::Directory | NodeKind::Partition) {
            written.insert(n.path, n.id);
        }
    }
    if written.len() != files.len() {
        return Err(Error::new(
            ErrorCode::VerificationFailed,
            format!("rebuilt image lists {} files, expected {}; output discarded", written.len(), files.len()),
        ));
    }
    for (rel, path) in files {
        let id = written.get(rel).ok_or_else(|| {
            Error::new(ErrorCode::VerificationFailed, format!("rebuilt image does not list {rel:?} under that name; output discarded"))
        })?;
        require_equal(&FileSource::open(path)?, reader.open_entry(*id)?.as_ref(), rel, job)?;
    }
    Ok(())
}

/// Recursively collect regular files under `dir` as (relative path, path), rejecting symlinks
/// and names that cannot be represented exactly.
#[allow(dead_code)]
pub(crate) fn collect_dir(dir: &Path, limits: &ResourceLimits) -> Result<Vec<(String, PathBuf)>> {
    let mut out = Vec::new();
    let mut stack = vec![(dir.to_path_buf(), String::new(), 0u32)];
    while let Some((d, rel, depth)) = stack.pop() {
        if depth > limits.max_depth {
            return Err(Error::limit("directory nesting exceeds limit"));
        }
        for e in std::fs::read_dir(&d)? {
            let e = e?;
            let ft = e.file_type()?;
            let name = e
                .file_name()
                .into_string()
                .map_err(|n| Error::invalid_arg(format!("file name {n:?} in {} is not valid Unicode", d.display())))?;
            let r = if rel.is_empty() { name } else { format!("{rel}/{name}") };
            if ft.is_symlink() {
                return Err(Error::unsafe_path(format!("symlink {r} is not followed")));
            } else if ft.is_dir() {
                stack.push((e.path(), r, depth + 1));
            } else if ft.is_file() {
                out.push((r, e.path()));
            }
            if out.len() as u64 > limits.max_entries {
                return Err(Error::limit("too many files"));
            }
        }
    }
    out.sort();
    Ok(out)
}

/// Write `n` zero bytes.
#[cfg_attr(not(any(feature = "psp", feature = "switch", feature = "wii", feature = "wiiu", feature = "xbox")), allow(dead_code))]
pub fn write_zeros(out: &mut dyn Write, mut n: u64) -> Result<()> {
    let z = [0u8; 4096];
    while n > 0 {
        let k = n.min(z.len() as u64) as usize;
        out.write_all(&z[..k])?;
        n -= k as u64;
    }
    Ok(())
}

/// One skipped entry with the reason.
#[derive(Debug, Clone, Serialize)]
pub struct SkippedEntry {
    pub path: String,
    pub reason: String,
}

/// Summary of an extraction.
#[derive(Debug, Clone, Serialize, Default)]
pub struct ExtractReport {
    pub files: usize,
    pub directories: usize,
    pub bytes: u64,
    pub written: Vec<PathBuf>,
    pub skipped: Vec<SkippedEntry>,
}

/// Extract readable entries (optionally filtered) into a sandboxed directory.
pub fn extract_to_dir(reader: &dyn PackageReader, out: &SafeOutputDir, filters: &[String], job: &JobContext) -> Result<ExtractReport> {
    let mut nodes = Vec::new();
    for n in reader.entries()? {
        nodes.push(n?);
        if nodes.len() as u64 > job.limits.max_entries {
            return Err(Error::limit("entry count exceeds configured limit"));
        }
    }
    let selected: Vec<_> = nodes.into_iter().filter(|n| filters.is_empty() || filters.iter().any(|f| glob_match(f, &n.path))).collect();
    let total: u64 =
        selected.iter().filter(|n| !matches!(n.kind, NodeKind::Directory | NodeKind::Partition) && n.readable).map(|n| n.length).sum();
    if out.overwrites() {
        // Tracks and data parts live in their own files next to the one that was opened, and
        // must not be replaced by what is extracted from them.
        for n in selected.iter().filter(|n| n.readable && !matches!(n.kind, NodeKind::Directory | NodeKind::Partition)) {
            if let Some(p) = reader.open_entry(n.id).ok().and_then(|s| s.identity().path) {
                out.protect([p]);
            }
        }
    }
    let mut rep = ExtractReport::default();
    let mut prog = ByteProgress::new(job, Phase::Writing, Some(total));
    for n in selected {
        job.check_cancel()?;
        match n.kind {
            NodeKind::Directory | NodeKind::Partition => {
                out.create_dir(&n.path)?;
                rep.directories += 1;
            }
            _ => {
                if !n.readable {
                    rep.skipped.push(SkippedEntry {
                        path: n.path.clone(),
                        reason: if n.encrypted == Some(true) {
                            "encrypted and required key material is unavailable".into()
                        } else {
                            "entry data is not accessible".into()
                        },
                    });
                    continue;
                }
                let src = match reader.open_entry(n.id) {
                    Ok(s) => s,
                    Err(e) => {
                        rep.skipped.push(SkippedEntry { path: n.path.clone(), reason: e.to_string() });
                        continue;
                    }
                };
                let mut f = out.create_file(&n.path)?;
                copy_all(src.as_ref(), &mut f, &mut prog)?;
                rep.written.push(f.finish()?);
                rep.files += 1;
                rep.bytes += n.length;
            }
        }
    }
    job.progress(Phase::Finalizing, rep.bytes, Some(total));
    Ok(rep)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::capability::CapabilitySet;
    use crate::format::FormatId;
    use crate::job::IoPolicy;
    use crate::model::{ContentNode, EntryId, PackageInfo};
    use crate::reader::EntryIter;
    use crate::source::{MemorySource, SharedSource};
    use crate::verify::{VerifyLevel, VerifyReport};
    use std::sync::Arc;

    /// Lists whatever it is told to, so that a faulty writer can be imitated.
    struct Fake(Vec<(ContentNode, Vec<u8>)>);

    impl Fake {
        fn new(files: &[(&str, &[u8])]) -> Self {
            Fake(files.iter().enumerate().map(|(i, (p, d))| (ContentNode::file(i as u64, *p, d.len() as u64), d.to_vec())).collect())
        }
    }

    impl PackageReader for Fake {
        fn format(&self) -> FormatId {
            unimplemented!()
        }
        fn info(&self) -> Result<PackageInfo> {
            unimplemented!()
        }
        fn entries(&self) -> Result<EntryIter<'_>> {
            Ok(Box::new(self.0.iter().map(|(n, _)| Ok(n.clone()))))
        }
        fn open_entry(&self, id: EntryId) -> Result<SharedSource> {
            Ok(Arc::new(MemorySource::new(self.0[id.0 as usize].1.clone())))
        }
        fn verify(&self, _: VerifyLevel, _: &JobContext) -> Result<VerifyReport> {
            unimplemented!()
        }
        fn capabilities(&self) -> Result<CapabilitySet> {
            unimplemented!()
        }
    }

    fn limited(max_entries: u64, max_depth: u32) -> ResourceLimits {
        ResourceLimits { max_entries, max_depth, ..Default::default() }
    }

    #[test]
    fn read_back_catches_any_difference() {
        let job = JobContext::default();
        let eq = |a: &[u8], b: &[u8]| require_equal(&MemorySource::new(a), &MemorySource::new(b), "x", &job);
        for len in [0, 1, CHUNK - 1, CHUNK, CHUNK + 1, 2 * CHUNK, 2 * CHUNK + 5] {
            let good: Vec<u8> = (0..len).map(|i| (i / 3) as u8).collect();
            eq(&good, &good).unwrap();
            for at in [0, len / 2, CHUNK - 1, CHUNK, len.wrapping_sub(1)] {
                if at < len {
                    let mut bad = good.clone();
                    bad[at] ^= 1;
                    let e = eq(&good, &bad).unwrap_err();
                    assert_eq!(e.code(), ErrorCode::VerificationFailed, "length {len}, byte {at}");
                }
            }
            let mut long = good.clone();
            long.push(0);
            assert_eq!(eq(&good, &long).unwrap_err().code(), ErrorCode::VerificationFailed);
            assert_eq!(eq(&long, &good).unwrap_err().code(), ErrorCode::VerificationFailed);
        }
    }

    #[test]
    fn ranges_are_copied_exactly_and_hashed_as_compared() {
        let job = JobContext::default();
        let data: Vec<u8> = (0..2 * CHUNK + 777).map(|i| (i ^ (i >> 9)) as u8).collect();
        let src = MemorySource::new(data.clone());
        for (offset, len) in [(0, data.len()), (3, 0), (5, 1), (7, CHUNK), (9, 2 * CHUNK + 700)] {
            let mut out = Vec::new();
            let mut p = ByteProgress::new(&job, Phase::Writing, None);
            copy_range(&src, offset as u64, len as u64, &mut out, &mut p).unwrap();
            assert!(out == data[offset..offset + len], "{offset}+{len}");
        }
        let h = require_equal_hashed(&src, &src, "x", crate::crypto::HashAlg::Sha256, &job).unwrap();
        assert_eq!(h, crate::crypto::sha256(&data));
    }

    #[test]
    fn read_back_catches_any_change_to_a_tree() {
        let d = tempfile::tempdir().unwrap();
        std::fs::create_dir(d.path().join("s")).unwrap();
        std::fs::write(d.path().join("a"), b"one").unwrap();
        std::fs::write(d.path().join("s/b"), b"two").unwrap();
        let files = collect_dir(d.path(), &ResourceLimits::default()).unwrap();
        let check = |listed: &[(&str, &[u8])]| require_same_tree(&Fake::new(listed), &files, &JobContext::default());
        check(&[("s/b", b"two"), ("a", b"one")]).unwrap();
        for (what, listed) in [
            ("missing", &[("a", b"one" as &[u8])][..]),
            ("extra", &[("a", b"one"), ("s/b", b"two"), ("c", b"")]),
            ("renamed", &[("a", b"one"), ("s/B", b"two")]),
            ("swapped", &[("a", b"two"), ("s/b", b"one")]),
            ("shortened", &[("a", b"one"), ("s/b", b"tw")]),
            ("listed twice", &[("a", b"one"), ("a", b"one")]),
        ] {
            assert_eq!(check(listed).unwrap_err().code(), ErrorCode::VerificationFailed, "{what}");
        }
    }

    #[test]
    fn limits_hold_exactly() {
        let d = tempfile::tempdir().unwrap();
        std::fs::create_dir_all(d.path().join("1/2")).unwrap();
        for f in ["a", "1/b", "1/2/c"] {
            std::fs::write(d.path().join(f), f).unwrap();
        }
        assert_eq!(collect_dir(d.path(), &limited(3, 2)).unwrap().len(), 3);
        assert!(collect_dir(d.path(), &limited(2, 2)).is_err());
        assert!(collect_dir(d.path(), &limited(3, 1)).is_err());

        let reader = Fake::new(&[("a", b"1"), ("b", b"2")]);
        for (max, ok) in [(1, false), (2, true)] {
            let out = SafeOutputDir::create(d.path().join(format!("out{max}")), &IoPolicy::default()).unwrap();
            let r = extract_to_dir(&reader, &out, &[], &JobContext::new().with_limits(limited(max, 64)));
            assert_eq!(r.is_ok(), ok, "limit {max}");
            assert_eq!(std::fs::read_dir(out.root()).unwrap().count(), if ok { 2 } else { 0 });
        }
    }

    /// The report is what a user decides on before deleting the original.
    #[test]
    fn extraction_reports_exactly_what_it_did() {
        let d = tempfile::tempdir().unwrap();
        let mut reader = Fake::new(&[("s/a", b"one"), ("s/b", b"three"), ("locked", b"xx"), ("gone", b"y"), ("empty", b"")]);
        reader.0[2].0 = reader.0[2].0.clone().readable(false).encrypted(true);
        reader.0[3].0 = reader.0[3].0.clone().readable(false);
        reader.0.push((ContentNode::dir(5, "bare"), Vec::new()));
        for overwrite in [false, true] {
            let policy = IoPolicy { overwrite, ..Default::default() };
            let out = SafeOutputDir::create(d.path().join("out"), &policy).unwrap();
            let r = extract_to_dir(&reader, &out, &[], &JobContext::default()).unwrap();
            assert_eq!((r.files, r.directories, r.bytes, r.written.len()), (3, 1, 8, 3));
            let skipped: Vec<_> = r.skipped.iter().map(|s| (s.path.as_str(), s.reason.contains("encrypted"))).collect();
            assert_eq!(skipped, [("locked", true), ("gone", false)]);
            assert_eq!(std::fs::read(out.root().join("s/b")).unwrap(), b"three");
            assert!(out.root().join("bare").is_dir() && !out.root().join("locked").exists());
        }
    }

    /// Entries that are views of real files (tracks, data parts) guard those files.
    #[test]
    fn overwriting_never_replaces_a_file_that_backs_an_entry() {
        struct Backed(PathBuf);
        impl PackageReader for Backed {
            fn format(&self) -> FormatId {
                unimplemented!()
            }
            fn info(&self) -> Result<PackageInfo> {
                unimplemented!()
            }
            fn entries(&self) -> Result<EntryIter<'_>> {
                let nodes = [ContentNode::file(0, "track.bin", 5), ContentNode::file(1, "other", 5)];
                Ok(Box::new(nodes.into_iter().map(Ok)))
            }
            fn open_entry(&self, _: EntryId) -> Result<SharedSource> {
                Ok(Arc::new(FileSource::open(&self.0)?))
            }
            fn verify(&self, _: VerifyLevel, _: &JobContext) -> Result<VerifyReport> {
                unimplemented!()
            }
            fn capabilities(&self) -> Result<CapabilitySet> {
                unimplemented!()
            }
        }
        let d = tempfile::tempdir().unwrap();
        let track = d.path().join("track.bin");
        std::fs::write(&track, b"track").unwrap();
        let out = SafeOutputDir::create(d.path(), &IoPolicy { overwrite: true, ..Default::default() }).unwrap();
        let e = extract_to_dir(&Backed(track.clone()), &out, &[], &JobContext::default()).unwrap_err();
        assert_eq!(e.code(), ErrorCode::ConflictingOutput);
        assert_eq!(std::fs::read(&track).unwrap(), b"track");
    }

    #[test]
    fn zeros_are_counted_exactly() {
        for n in [0, 1, 4095, 4096, 4097, 10_000] {
            let mut v = Vec::new();
            write_zeros(&mut v, n).unwrap();
            assert_eq!(v, vec![0u8; n as usize]);
        }
    }
}
