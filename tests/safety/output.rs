//! The two primitives every write goes through: `AtomicFile` and `SafeOutputDir`.

use crate::support::*;
use romux::{AtomicFile, ErrorCode, IoPolicy, SafeOutputDir};
use std::io::{Seek, SeekFrom, Write};
use std::path::PathBuf;

fn overwrite() -> IoPolicy {
    IoPolicy { overwrite: true, ..Default::default() }
}

#[test]
fn nothing_is_visible_at_the_target_until_finish() {
    let d = tempfile::tempdir().unwrap();
    let t = d.path().join("game.iso");
    std::fs::write(&t, b"old").unwrap();
    let mut f = AtomicFile::create(&t, &overwrite(), &[]).unwrap();
    f.write_all(b"new content").unwrap();
    f.flush().unwrap();
    assert_eq!(std::fs::read(&t).unwrap(), b"old");
    assert_eq!(f.temp_path().parent(), t.parent(), "staging must be on the target's filesystem");
    f.seek(SeekFrom::Start(0)).unwrap();
    f.write_all(b"NEW").unwrap();
    f.finish().unwrap();
    assert_eq!(std::fs::read(&t).unwrap(), b"NEW content");
    assert_eq!(snapshot(d.path()).len(), 1);
}

#[test]
fn a_dropped_or_panicking_writer_leaves_the_old_file_alone() {
    let d = tempfile::tempdir().unwrap();
    let t = d.path().join("game.iso");
    std::fs::write(&t, b"old").unwrap();
    let before = snapshot(d.path());
    let mut f = AtomicFile::create(&t, &overwrite(), &[]).unwrap();
    f.write_all(&vec![1; 3 << 20]).unwrap();
    drop(f);
    assert_eq!(snapshot(d.path()), before);
    let t2 = t.clone();
    let r = std::thread::spawn(move || {
        let mut f = AtomicFile::create(&t2, &IoPolicy { overwrite: true, ..Default::default() }, &[]).unwrap();
        f.write_all(b"half").unwrap();
        panic!("worker died");
    })
    .join();
    assert!(r.is_err());
    assert_eq!(snapshot(d.path()), before);
}

#[test]
fn a_target_that_appears_while_writing_is_not_replaced() {
    let d = tempfile::tempdir().unwrap();
    let t = d.path().join("game.iso");
    let mut f = AtomicFile::create(&t, &IoPolicy::default(), &[]).unwrap();
    f.write_all(b"ours").unwrap();
    std::fs::write(&t, b"theirs").unwrap();
    assert_eq!(f.finish().unwrap_err().code(), ErrorCode::ConflictingOutput);
    assert_eq!(std::fs::read(&t).unwrap(), b"theirs");
    assert_eq!(snapshot(d.path()).len(), 1, "staging file left behind");
}

#[test]
fn a_target_that_became_a_directory_is_not_replaced() {
    let d = tempfile::tempdir().unwrap();
    let t = d.path().join("game.iso");
    let mut f = AtomicFile::create(&t, &overwrite(), &[]).unwrap();
    f.write_all(b"ours").unwrap();
    std::fs::create_dir(&t).unwrap();
    std::fs::write(t.join("keep"), b"x").unwrap();
    let before = std::fs::read(t.join("keep")).unwrap();
    assert!(f.finish().is_err());
    assert_eq!(std::fs::read(t.join("keep")).unwrap(), before);
    assert_eq!(snapshot(d.path()).len(), 2);
}

/// Regression: a failed replacement used to delete the existing file before retrying, so a
/// second failure lost both the old and the new data.
#[cfg(windows)]
#[test]
fn a_failed_replacement_keeps_the_existing_file() {
    use std::os::windows::fs::OpenOptionsExt;
    const FILE_SHARE_READ: u32 = 1;
    let d = tempfile::tempdir().unwrap();
    let t = d.path().join("game.iso");
    std::fs::write(&t, b"the only copy").unwrap();
    // An emulator has the file open and does not allow it to be replaced.
    let held = std::fs::OpenOptions::new().read(true).share_mode(FILE_SHARE_READ).open(&t).unwrap();
    let mut f = AtomicFile::create(&t, &overwrite(), &[]).unwrap();
    f.write_all(b"new").unwrap();
    assert!(f.finish().is_err());
    let out = SafeOutputDir::create(d.path(), &overwrite()).unwrap();
    let mut x = out.create_file("game.iso").unwrap();
    x.write_all(b"new").unwrap();
    assert!(x.finish().is_err());
    drop(held);
    assert_eq!(std::fs::read(&t).unwrap(), b"the only copy");
    assert_eq!(snapshot(d.path()).len(), 1, "staging file left behind");
}

/// The same on Unix, where the directory decides whether a rename may happen.
#[cfg(unix)]
#[test]
fn a_failed_replacement_keeps_the_existing_file() {
    use std::os::unix::fs::PermissionsExt;
    let d = tempfile::tempdir().unwrap();
    let dir = d.path().join("lib");
    std::fs::create_dir(&dir).unwrap();
    let t = dir.join("game.iso");
    std::fs::write(&t, b"the only copy").unwrap();
    let mut f = AtomicFile::create(&t, &overwrite(), &[]).unwrap();
    f.write_all(b"new").unwrap();
    std::fs::set_permissions(&dir, std::fs::Permissions::from_mode(0o555)).unwrap();
    let probe = std::fs::write(dir.join("probe"), b"").is_ok();
    let r = f.finish();
    std::fs::set_permissions(&dir, std::fs::Permissions::from_mode(0o755)).unwrap();
    if probe {
        return; // running as root: permissions do not apply
    }
    assert!(r.is_err());
    assert_eq!(std::fs::read(&t).unwrap(), b"the only copy");
}

#[test]
fn every_input_is_protected_even_with_overwrite() {
    let d = tempfile::tempdir().unwrap();
    let inputs: Vec<PathBuf> = ["a.bin", "b.bin", "c.bin"].iter().map(|n| d.path().join(n)).collect();
    for i in &inputs {
        std::fs::write(i, b"input").unwrap();
    }
    std::fs::create_dir(d.path().join("s")).unwrap();
    let before = snapshot(d.path());
    for i in &inputs {
        let e = AtomicFile::create(i, &overwrite(), &inputs).err().unwrap();
        assert_eq!(e.code(), ErrorCode::ConflictingOutput);
        let alias = d.path().join("s").join("..").join(i.file_name().unwrap());
        assert!(AtomicFile::create(&alias, &overwrite(), &inputs).is_err());
        if cfg!(windows) {
            let upper = d.path().join(i.file_name().unwrap().to_str().unwrap().to_uppercase());
            assert!(AtomicFile::create(&upper, &overwrite(), &inputs).is_err(), "case variant of an input accepted");
        }
    }
    assert_eq!(snapshot(d.path()), before);
}

#[test]
fn a_hard_link_to_an_input_does_not_lead_back_to_it() {
    let d = tempfile::tempdir().unwrap();
    let (a, b) = (d.path().join("a"), d.path().join("b"));
    std::fs::write(&a, b"input").unwrap();
    if std::fs::hard_link(&a, &b).is_err() {
        return;
    }
    let mut f = AtomicFile::create(&b, &overwrite(), std::slice::from_ref(&a)).unwrap();
    f.write_all(b"output").unwrap();
    f.finish().unwrap();
    assert_eq!(std::fs::read(&a).unwrap(), b"input");
}

#[cfg(unix)]
#[test]
fn symlinked_targets_are_refused() {
    let d = tempfile::tempdir().unwrap();
    let real = d.path().join("real");
    std::fs::write(&real, b"precious").unwrap();
    let link = d.path().join("link");
    std::os::unix::fs::symlink(&real, &link).unwrap();
    assert!(AtomicFile::create(&link, &overwrite(), &[]).is_err());
    std::os::unix::fs::symlink(d.path().join("missing"), d.path().join("dangling")).unwrap();
    assert!(AtomicFile::create(d.path().join("dangling"), &overwrite(), &[]).is_err());
    // Extraction: neither the root, nor a directory, nor a file may be a symlink.
    let outside = d.path().join("outside");
    std::fs::create_dir(&outside).unwrap();
    let root = d.path().join("root");
    std::fs::create_dir(&root).unwrap();
    std::os::unix::fs::symlink(&outside, root.join("dir")).unwrap();
    std::os::unix::fs::symlink(&real, root.join("file")).unwrap();
    let out = SafeOutputDir::create(&root, &overwrite()).unwrap();
    assert_eq!(out.create_file("dir/x").err().unwrap().code(), ErrorCode::UnsafePath);
    assert_eq!(out.create_file("file").err().unwrap().code(), ErrorCode::UnsafePath);
    std::os::unix::fs::symlink(&outside, d.path().join("rootlink")).unwrap();
    assert!(SafeOutputDir::create(d.path().join("rootlink"), &overwrite()).is_err());
    assert_eq!(std::fs::read(&real).unwrap(), b"precious");
    assert_eq!(std::fs::read_dir(&outside).unwrap().count(), 0);
}

/// Regression: extraction staged into `<name>.romux-part`, truncating a file of that name.
#[test]
fn staging_never_touches_existing_files() {
    let d = tempfile::tempdir().unwrap();
    std::fs::write(d.path().join("a.romux-part"), b"mine").unwrap();
    let out = SafeOutputDir::create(d.path(), &overwrite()).unwrap();
    let mut a = out.create_file("a").unwrap();
    // An archive may also hold both names at once.
    let mut b = out.create_file("b.romux-part").unwrap();
    let mut c = out.create_file("b").unwrap();
    for (f, v) in [(&mut a, b"1"), (&mut b, b"2"), (&mut c, b"3")] {
        f.write_all(v).unwrap();
    }
    a.finish().unwrap();
    c.finish().unwrap();
    b.finish().unwrap();
    let read = |n: &str| std::fs::read(d.path().join(n)).unwrap();
    assert_eq!((read("a"), read("b.romux-part"), read("b")), (b"1".to_vec(), b"2".to_vec(), b"3".to_vec()));
    assert_eq!(read("a.romux-part"), b"mine");
    assert_eq!(snapshot(d.path()).len(), 4);
}

/// Regression: the staging name was longer than the target's and could exceed the limit.
#[test]
fn the_longest_valid_names_can_be_written() {
    let d = tempfile::tempdir().unwrap();
    let name = "é".repeat(100) + &"x".repeat(50);
    let mut f = AtomicFile::create(d.path().join(&name), &IoPolicy::default(), &[]).unwrap();
    f.write_all(b"1").unwrap();
    f.finish().unwrap();
    let out = SafeOutputDir::create(d.path().join("o"), &IoPolicy::default()).unwrap();
    out.create_file(&"y".repeat(if cfg!(windows) { 150 } else { 255 })).unwrap().finish().unwrap();
}

#[test]
fn an_abandoned_extraction_file_is_removed() {
    let d = tempfile::tempdir().unwrap();
    std::fs::write(d.path().join("a"), b"old").unwrap();
    let before = snapshot(d.path());
    let out = SafeOutputDir::create(d.path(), &overwrite()).unwrap();
    let mut f = out.create_file("a").unwrap();
    f.write_all(b"partial").unwrap();
    drop(f);
    assert_eq!(snapshot(d.path()), before);
}

#[test]
fn staging_files_match_the_ignore_rules() {
    // Leftovers of a killed process must be recognisable (and are listed in .gitignore).
    let d = tempfile::tempdir().unwrap();
    let f = AtomicFile::create(d.path().join("g.iso"), &IoPolicy::default(), &[]).unwrap();
    let n = f.temp_path().file_name().unwrap().to_str().unwrap().to_string();
    assert!(n.starts_with(".g.iso.romux-tmp-"), "{n}");
}

/// No archive path, however it is put together, may name anything outside the root.
#[test]
fn no_generated_path_escapes_the_root() {
    let parts = [
        "..",
        ".",
        "",
        "a",
        "CON",
        "con.txt",
        "nul",
        "C:",
        "c:x",
        "\\",
        "/",
        "//",
        "~",
        "a ",
        "a.",
        "...",
        "\0",
        "\n",
        "a:b",
        "COM1",
        "LPT9.x",
        "..\\",
        "%2e%2e",
        "\u{202e}",
        "é",
        "COM\u{b9}",
        "CONIN$",
        "a\u{7f}b",
        "x*",
        "..;",
    ];
    let d = tempfile::tempdir().unwrap();
    let root = d.path().join("root");
    let out = SafeOutputDir::create(&root, &overwrite()).unwrap();
    let real = std::fs::canonicalize(&root).unwrap();
    let mut accepted = 0;
    for a in parts {
        for b in parts {
            for c in parts {
                for sep in ["/", "\\"] {
                    let logical = [a, b, c].join(sep);
                    if let Ok(p) = out.resolve(&logical, true) {
                        accepted += 1;
                        assert!(std::fs::canonicalize(&p).unwrap().starts_with(&real), "{logical:?} -> {}", p.display());
                    }
                }
            }
        }
    }
    assert!(accepted > 0);
    assert_eq!(std::fs::read_dir(d.path()).unwrap().count(), 1, "something was created outside the root");
}

#[test]
fn device_names_are_refused_in_every_spelling() {
    for bad in ["CONIN$", "conout$", "COM\u{b9}", "com\u{b2}.txt", "LPT\u{b3}", "NUL", "nul.tar.gz", "CON .txt", "dir/AUX/x"] {
        assert!(romux::path::sanitize_components(bad, 255).is_err(), "{bad}");
    }
}
