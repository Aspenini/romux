//! Extraction from every readable fixture, and extraction next to its own inputs.

use crate::fixtures;
use crate::support::*;
use romux::{ErrorCode, NodeKind, OpenContext, VerifyLevel};

/// Extracted files are exactly the listed, readable entries, byte for byte.
#[test]
fn extraction_reproduces_every_entry_exactly() {
    for (name, _, bytes) in fixtures::all() {
        let src = fixtures::mem(bytes);
        let ctx = OpenContext::default();
        let r = romux::open_reader(&src, &ctx).unwrap();
        let d = tempfile::tempdir().unwrap();
        let rep = romux::extract(&src, &ctx, d.path().join("o"), &[], &plain()).unwrap();
        let mut files = 0;
        for n in r.entries().unwrap() {
            let n = n.unwrap();
            if matches!(n.kind, NodeKind::Directory | NodeKind::Partition) || !n.readable {
                continue;
            }
            files += 1;
            let s = r.open_entry(n.id).unwrap();
            assert_eq!(s.len().unwrap(), n.length, "{name}: {} length", n.path);
            let want = romux::read_vec(s.as_ref(), 0, n.length, 1 << 30).unwrap();
            assert!(std::fs::read(d.path().join("o").join(&n.path)).unwrap() == want, "{name}: {} differs", n.path);
        }
        assert_eq!(rep.files, files, "{name}");
        let on_disk = snapshot(&d.path().join("o")).values().filter(|v| *v != "dir").count();
        assert_eq!(on_disk, files, "{name}: extra or missing files");
    }
}

/// Regression: an archive holding an entry with its own file name replaced itself when
/// extracted in place with `--overwrite`.
#[test]
fn extraction_never_replaces_the_archive_it_reads() {
    let d = tempfile::tempdir().unwrap();
    let p = d.path().join("game.nsp");
    std::fs::write(&p, fixtures::pfs0(&[("game.nsp", vec![1; 100]), ("other.bin", vec![2; 100])])).unwrap();
    let before = digest(&p);
    let src = romux::open(&p).unwrap();
    let e = romux::extract(&src, &OpenContext::default(), d.path(), &[], &overwriting()).unwrap_err();
    assert_eq!(e.code(), ErrorCode::ConflictingOutput, "{e}");
    assert_eq!(digest(&p), before);
    assert!(!snapshot(d.path()).keys().any(|k| k.contains("romux-part")));
}

/// The track files behind a cue sheet are inputs too.
#[test]
fn extraction_never_replaces_track_files() {
    let d = tempfile::tempdir().unwrap();
    let iso = fixtures::iso(&[("A.TXT", b"alpha")]);
    let raw: Vec<u8> = iso
        .chunks_exact(2048)
        .enumerate()
        .flat_map(|(i, s)| romux::disc::testkit::make_mode1_sector(i as u32, s.try_into().unwrap()))
        .collect();
    // Find out what the entries are called, then name the track file like one of them.
    let write = |bin: &str| {
        std::fs::write(d.path().join(bin), &raw).unwrap();
        let cue = d.path().join("g.cue");
        std::fs::write(&cue, format!("FILE \"{bin}\" BINARY\r\n  TRACK 01 MODE1/2352\r\n    INDEX 01 00:00:00\r\n")).unwrap();
        cue
    };
    let src = romux::open(write("x.bin")).unwrap();
    let r = romux::open_reader(&src, &OpenContext::default()).unwrap();
    let names: Vec<String> =
        r.entries().unwrap().map(|n| n.unwrap()).filter(|n| n.readable && !n.path.contains('/')).map(|n| n.path).collect();
    assert!(!names.is_empty());
    for n in names {
        let src = romux::open(write(&n)).unwrap();
        let _ = romux::extract(&src, &OpenContext::default(), d.path(), &[], &overwriting());
        assert!(std::fs::read(d.path().join(&n)).unwrap() == raw, "extracting replaced the track file {n}");
    }
}

#[test]
fn cancelled_extraction_leaves_only_complete_files() {
    let files: Vec<(String, Vec<u8>)> = (0..8).map(|i| (format!("f{i}.bin"), vec![i as u8 + 1; 5 << 20])).collect();
    let refs: Vec<(&str, Vec<u8>)> = files.iter().map(|(n, d)| (n.as_str(), d.clone())).collect();
    let src = fixtures::mem(fixtures::pfs0(&refs));
    for at in 0..8 {
        let d = tempfile::tempdir().unwrap();
        let (sink, token) = AtEvent::cancelling(at);
        let r = romux::extract(&src, &OpenContext::default(), d.path().join("o"), &[], &plain().with_progress(sink).with_cancel(token));
        assert_eq!(r.unwrap_err().code(), ErrorCode::Cancelled);
        for (name, _) in snapshot(&d.path().join("o")) {
            let (_, want) = files.iter().find(|(n, _)| *n == name).unwrap_or_else(|| panic!("leftover {name}"));
            assert!(std::fs::read(d.path().join("o").join(&name)).unwrap() == *want, "{name} is incomplete");
        }
    }
}

/// Verification has to notice damage wherever the format gives it the means to. A flipped
/// bit may go unmentioned only if every entry still reads back exactly the same (compressed
/// streams have bits that do not matter).
#[test]
fn verification_catches_payload_damage() {
    let entries = |b: Vec<u8>| -> Vec<(String, Vec<u8>)> {
        let r = romux::open_reader(&fixtures::mem(b), &OpenContext::default()).unwrap();
        let readable: Vec<_> = r.entries().unwrap().map(|n| n.unwrap()).filter(|n| n.readable).collect();
        readable
            .into_iter()
            .filter_map(|n| Some((n.path, romux::read_vec(r.open_entry(n.id).ok()?.as_ref(), 0, n.length, 1 << 30).ok()?)))
            .collect()
    };
    for (name, _, bytes) in fixtures::all() {
        let checked = match name {
            "chd" => 124..bytes.len(),
            "vpk" => 0x40..0x60,
            "cci" => 0x4000 + 0x400 + 0x10..0x4000 + 0x400 + 0x20,
            _ => continue,
        };
        let good = entries(bytes.clone());
        let mut caught = 0;
        for at in checked.clone() {
            let mut b = bytes.clone();
            b[at] ^= 0x10;
            let ok = romux::verify(&fixtures::mem(b.clone()), &OpenContext::default(), VerifyLevel::All, &plain())
                .is_ok_and(|v| v.no_failures());
            if ok {
                assert!(entries(b) == good, "{name}: damage at 0x{at:x} went unnoticed");
            } else {
                caught += 1;
            }
        }
        assert!(caught * 10 >= checked.len() * 9, "{name}: only {caught} of {} flips were noticed", checked.len());
    }
}
