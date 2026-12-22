//! Every declared conversion, held to the same safety rules.

use crate::fixtures;
use crate::support::*;
use romux::switch::testkit::{ContentType, Section, Spec, TestKeys, build, build_binary, content_name, pfs0_image};
use romux::{ErrorCode, FormatId, JobContext, OpenContext, OutputGuarantee, VerifyLevel};
use std::collections::BTreeMap;
use std::io::{Read, Seek, SeekFrom, Write};
use std::path::{Path, PathBuf};

/// Conversions with no synthetic fixture. Adding to this list is a decision to ship a writer
/// whose safety nobody checks: it must state why.
const UNTESTED: &[(&str, &str, &str)] = &[
    ("wii.wia", "wii.iso", "Romux has no WIA writer; decoding shares the tested RVZ path"),
    ("wii.wia", "gamecube.iso", "Romux has no WIA writer; decoding shares the tested RVZ path"),
    ("xbox360.stfs", "xbox360.xiso", "no Games on Demand package builder; SVOD layout has unit tests"),
];

macro_rules! edges {
    ($($(#[$m:meta])* $name:ident: $from:literal => $to:literal,)*) => {
        const TESTED: &[(&str, &str)] = &[("wii.wbfs", "wii.iso"), ("wii.wbfs", "wii.rvz"), $(($from, $to)),*];
        $($(#[$m])* #[test] fn $name() { check_edge($from, $to) })*
    };
}

edges! {
    xci_to_nsp: "switch.xci" => "switch.nsp",
    nsp_to_xci: "switch.nsp" => "switch.xci",
    xcz_to_nsz: "switch.xcz" => "switch.nsz",
    nsz_to_xcz: "switch.nsz" => "switch.xcz",
    nsp_to_nsz: "switch.nsp" => "switch.nsz",
    xci_to_xcz: "switch.xci" => "switch.xcz",
    nsz_to_nsp: "switch.nsz" => "switch.nsp",
    xcz_to_xci: "switch.xcz" => "switch.xci",
    nsz_to_xci: "switch.nsz" => "switch.xci",
    xcz_to_nsp: "switch.xcz" => "switch.nsp",
    nca_to_ncz: "switch.nca" => "switch.ncz",
    ncz_to_nca: "switch.ncz" => "switch.nca",
    nsp_to_nx: "switch.nsp" => "switch.nx",
    nsp_to_nup: "switch.nsp" => "switch.nup",
    nsz_to_nx: "switch.nsz" => "switch.nx",
    nsz_to_nup: "switch.nsz" => "switch.nup",
    xci_to_nx: "switch.xci" => "switch.nx",
    xci_to_nup: "switch.xci" => "switch.nup",
    xcz_to_nx: "switch.xcz" => "switch.nx",
    xcz_to_nup: "switch.xcz" => "switch.nup",
    cci_to_cia: "3ds.cci" => "3ds.cia",
    gc_to_rvz: "gamecube.iso" => "wii.rvz",
    rvz_to_gc: "wii.rvz" => "gamecube.iso",
    rvz_to_wii: "wii.rvz" => "wii.iso",
    wii_to_rvz: "wii.iso" => "wii.rvz",
    wii_to_wbfs: "wii.iso" => "wii.wbfs",
    wud_to_wux: "wiiu.wud" => "wiiu.wux",
    wux_to_wud: "wiiu.wux" => "wiiu.wud",
    psp_iso_to_cso: "psp.iso" => "psp.cso",
    iso_to_cso: "disc.iso9660" => "psp.cso",
    cso_to_psp_iso: "psp.cso" => "psp.iso",
    xbox_disc_to_xiso: "xbox.disc" => "xbox.xiso",
    xbox360_disc_to_xiso: "xbox360.disc" => "xbox360.xiso",
    z64_to_v64: "n64.z64" => "n64.v64",
    z64_to_n64: "n64.z64" => "n64.n64",
    v64_to_z64: "n64.v64" => "n64.z64",
    v64_to_n64: "n64.v64" => "n64.n64",
    n64_to_z64: "n64.n64" => "n64.z64",
    n64_to_v64: "n64.n64" => "n64.v64",
    smc_to_sfc: "snes.smc" => "snes.sfc",
    sfc_to_smc: "snes.sfc" => "snes.smc",
    iso_to_chd: "disc.iso9660" => "disc.chd",
    cue_to_chd: "disc.cue" => "disc.chd",
    chd_to_iso: "disc.chd" => "disc.iso9660",
    chd_to_cue: "disc.chd" => "disc.cue",
    bin_to_iso: "disc.bin" => "disc.iso9660",
    cue_to_iso: "disc.cue" => "disc.iso9660",
}

#[test]
fn every_declared_conversion_is_accounted_for() {
    let mut declared: Vec<(String, String)> =
        romux::registry().conversions().iter().map(|e| (e.from.to_string(), e.to.to_string())).collect();
    let mut covered: Vec<(String, String)> = TESTED
        .iter()
        .map(|(a, b)| (a.to_string(), b.to_string()))
        .chain(UNTESTED.iter().map(|(a, b, _)| (a.to_string(), b.to_string())))
        .collect();
    declared.sort();
    covered.sort();
    assert_eq!(covered, declared, "every conversion needs an entry in `edges!` (or a reason in `UNTESTED`)");
}

// ------------------------------------------------------------------------------------------
// Fixtures
// ------------------------------------------------------------------------------------------

const TITLE: u64 = 0x0100_0000_00E0_0000;

fn noise(n: usize, seed: u32) -> Vec<u8> {
    let mut x = seed | 1;
    (0..n)
        .map(|_| {
            x ^= x << 13;
            x ^= x >> 17;
            x ^= x << 5;
            x as u8
        })
        .collect()
}

/// Compressible, incompressible and repeated data, so that every storage mode is exercised.
fn mixed(n: usize) -> Vec<u8> {
    let mut v = noise(n / 3, 7);
    v.extend((0..n / 3).map(|i| (i / 97) as u8));
    v.resize(n, 0);
    v
}

fn program_nca(k: &TestKeys) -> Vec<u8> {
    let mut romfs = romux::switch::RomfsBuilder::new();
    romfs.add_file("data/a.bin", fixtures::mem(mixed(1_300_000))).unwrap();
    romfs.add_file("b.txt", fixtures::mem(b"hello".to_vec())).unwrap();
    build(
        &Spec {
            content_type: ContentType::Program,
            program_id: TITLE,
            sections: vec![
                Section::Pfs0(pfs0_image(&[("main", mixed(0x9000)), ("main.npdm", b"META".to_vec())])),
                Section::RomFs(romfs.layout().unwrap().to_vec().unwrap()),
            ],
            titlekey: None,
            distribution: 0,
        },
        k,
    )
}

fn nsp(k: &TestKeys) -> Vec<u8> {
    let content = program_nca(k);
    let cname = content_name(&content, false);
    let sha = romux::hex(&romux::crypto::sha256(&content));
    let cnmt = build_binary(TITLE, 0, 0x80, TITLE | 0x800, &[(cname.trim_end_matches(".nca").into(), sha, content.len() as u64, 1)]);
    let meta = build(
        &Spec {
            content_type: ContentType::Meta,
            program_id: TITLE,
            sections: vec![Section::Pfs0(pfs0_image(&[("a.cnmt", cnmt)]))],
            titlekey: None,
            distribution: 0,
        },
        k,
    );
    pfs0_image(&[(&content_name(&meta, true), meta), (&cname, content)])
}

fn key_file() -> String {
    let k = TestKeys::sample();
    let mut text = format!(
        "header_key = {}\nkey_area_key_application_00 = {}\ntitlekek_00 = {}\n",
        romux::hex(&k.header_key),
        romux::hex(&k.kak_app),
        romux::hex(&k.titlekek)
    );
    text.push_str(&format!("wii_common_key = {}\n", romux::hex(&romux::wii::testkit::wii_disc(1).1)));
    text
}

fn context() -> OpenContext {
    let d = tempfile::tempdir().unwrap();
    let p = d.path().join("test.keys");
    std::fs::write(&p, key_file()).unwrap();
    OpenContext::default().with_keys(romux::load_keys(&p).unwrap())
}

fn n64(order: &str) -> Vec<u8> {
    let mut rom = noise(0x10_2000, 3);
    rom[..4].copy_from_slice(&[0x80, 0x37, 0x12, 0x40]);
    rom[0x20..0x34].copy_from_slice(b"SAFETY FIXTURE      ");
    rom[0x3B..0x3F].copy_from_slice(b"NSFE");
    for w in rom.chunks_exact_mut(4) {
        match order {
            "n64.v64" => {
                w.swap(0, 1);
                w.swap(2, 3);
            }
            "n64.n64" => w.reverse(),
            _ => {}
        }
    }
    rom
}

/// Raw 2352-byte sectors holding an ISO9660 image.
fn raw_cd() -> Vec<u8> {
    let iso = fixtures::iso(&[("A.TXT", b"alpha"), ("DIR/B.BIN", &mixed(60_000))]);
    iso.chunks_exact(2048).enumerate().flat_map(|(i, s)| romux::disc::testkit::make_mode1_sector(i as u32, s.try_into().unwrap())).collect()
}

/// A sparse full disc: the filesystem starts far into the image.
fn sparse_disc(path: &Path, offset: u64, image: &[u8]) {
    let mut f = std::fs::File::create(path).unwrap();
    f.seek(SeekFrom::Start(offset)).unwrap();
    f.write_all(image).unwrap();
    f.write_all(&[0xEE; 4096]).unwrap();
}

fn xiso360() -> Vec<u8> {
    let mut b = romux::xbox::testkit::XisoBuilder::new();
    b.add_file("default.xex", fixtures::mem(romux::xbox::testkit::xex(0x4142_0001, 1))).unwrap();
    b.add_file("media/a.bin", fixtures::mem(mixed(50_000))).unwrap();
    let mut c = std::io::Cursor::new(Vec::new());
    b.write(&mut c, &JobContext::default()).unwrap();
    c.into_inner()
}

/// Create an input of format `from` (chosen so that it can become `to`) in `dir`.
fn make_input(from: &str, to: &str, dir: &Path, ctx: &OpenContext) -> PathBuf {
    let k = TestKeys::sample();
    let write = |name: &str, data: Vec<u8>| {
        let p = dir.join(name);
        std::fs::write(&p, data).unwrap();
        p
    };
    // Formats that only Romux's own converters produce start from their source format.
    let derived = |src: &str, name: &str| {
        let t = tempfile::tempdir().unwrap();
        let i = make_input(src, from, t.path(), ctx);
        let o = dir.join(name);
        convert(&i, from, &o, ctx, &plain()).unwrap();
        o
    };
    match from {
        "switch.nsp" => write("in.nsp", nsp(&k)),
        "switch.nca" => write("in.nca", program_nca(&k)),
        "switch.xci" => derived("switch.nsp", "in.xci"),
        "switch.nsz" => derived("switch.nsp", "in.nsz"),
        "switch.xcz" => derived("switch.xci", "in.xcz"),
        "switch.ncz" => derived("switch.nca", "in.ncz"),
        "3ds.cci" => write("in.3ds", fixtures::cci()),
        "gamecube.iso" => write("in.iso", romux::wii::testkit::gc_disc("GFIX", "Fixture", &[("a.bin", mixed(300_000))])),
        "wii.iso" => write("in.iso", romux::wii::testkit::wii_disc(100).0),
        "wii.rvz" if to == "gamecube.iso" => derived("gamecube.iso", "in.rvz"),
        "wii.rvz" => derived("wii.iso", "in.rvz"),
        "wii.wbfs" => derived("wii.iso", "in.wbfs"),
        "wiiu.wud" => {
            let mut img = mixed(0x8000 * 6 + 0x1234);
            img[..10].copy_from_slice(b"WUP-P-FIXT");
            write("in.wud", img)
        }
        "wiiu.wux" => derived("wiiu.wud", "in.wux"),
        "psp.iso" => write("in.iso", fixtures::psp_iso()),
        "psp.cso" => derived("psp.iso", "in.cso"),
        "disc.iso9660" => write("in.iso", fixtures::iso(&[("A.TXT", b"alpha"), ("DIR/B.BIN", &mixed(200_000))])),
        "disc.chd" if to == "disc.cue" => derived("disc.cue", "in.chd"),
        "disc.chd" => derived("disc.iso9660", "in.chd"),
        "disc.bin" => write("in.bin", raw_cd()),
        "disc.cue" => {
            write("in track.bin", raw_cd());
            write("in.cue", b"FILE \"in track.bin\" BINARY\r\n  TRACK 01 MODE1/2352\r\n    INDEX 01 00:00:00\r\n".to_vec())
        }
        "xbox.disc" => {
            let p = dir.join("in.iso");
            sparse_disc(&p, 0x1830_0000, &fixtures::xiso());
            p
        }
        "xbox360.disc" => {
            let p = dir.join("in.iso");
            sparse_disc(&p, 0x0208_0000, &xiso360());
            p
        }
        "n64.z64" | "n64.v64" | "n64.n64" => write("in.rom", n64(from)),
        "snes.sfc" => write("in.sfc", romux::snes::testkit::rom(0x8_0000, romux::snes::testkit::Mapping::LoRom, "SAFETY", None)),
        "snes.smc" => derived("snes.sfc", "in.smc"),
        other => panic!("no fixture for {other}"),
    }
}

// ------------------------------------------------------------------------------------------
// The rules
// ------------------------------------------------------------------------------------------

fn fmt(id: &str) -> FormatId {
    romux::registry().find_format(id).unwrap()
}

fn plan(input: &Path, to: &str, output: &Path, ctx: &OpenContext, overwrite: bool) -> romux::Result<Box<dyn romux::PlannedOperation>> {
    let mut options = BTreeMap::from([("level".to_string(), "3".to_string())]);
    if overwrite {
        options.insert("overwrite".into(), "true".into());
    }
    romux::plan_convert(input, fmt(to), output, ctx, options)
}

fn convert(input: &Path, to: &str, output: &Path, ctx: &OpenContext, job: &JobContext) -> romux::Result<romux::OperationReport> {
    plan(input, to, output, ctx, job.io.overwrite)?.execute(job)
}

/// The bytes an image stands for: the track data for a cue sheet, the file itself otherwise.
fn payload(p: &Path) -> String {
    if p.extension().is_some_and(|e| e == "cue") {
        let text = std::fs::read_to_string(p).unwrap();
        let name = text.split('"').nth(1).unwrap().to_string();
        return digest(&p.with_file_name(name));
    }
    digest(p)
}

/// Conversions whose result comes back exactly, by promise or by the nature of the change.
fn is_lossless(from: &str, to: &str) -> bool {
    let declared = romux::registry()
        .find_conversion(fmt(from), fmt(to))
        .is_some_and(|e| e.guarantees.contains(&OutputGuarantee::ByteIdenticalRoundTrip));
    declared
        || from.starts_with("n64.")
        || matches!((from, to), ("snes.sfc", "snes.smc") | ("disc.cue", "disc.chd") | ("disc.chd", "disc.cue"))
}

/// Containers whose stored hashes must catch any change to the payload.
fn detects_damage(from: &str) -> bool {
    matches!(from, "disc.chd" | "switch.nsp" | "switch.xci" | "switch.nsz" | "switch.xcz")
}

fn check_edge(from: &str, to: &str) {
    let ctx = context();
    let d = tempfile::tempdir().unwrap();
    let dir = d.path();
    let input = make_input(from, to, dir, &ctx);
    let ext = to.rsplit('.').next().unwrap();
    let out = dir.join(format!("out.{ext}"));
    let start = snapshot(dir);
    let input_name = input.file_name().unwrap().to_string_lossy().into_owned();
    assert_eq!(romux::probe(&romux::open(&input).unwrap()).unwrap().format, Some(fmt(from)), "fixture is not a {from}");
    let only_inputs = |what: &str| assert_eq!(snapshot(dir), start, "{from} -> {to}: {what}");

    // Planning (what --dry-run shows) writes nothing.
    drop(plan(&input, to, &out, &ctx, false).unwrap());
    only_inputs("planning changed the directory");

    // A normal run: inputs untouched, no stray files, output recognised and sound.
    let counter = AtEvent::count();
    let rep = convert(&input, to, &out, &ctx, &plain().with_progress(counter.clone())).unwrap();
    let events = counter.seen();
    let done = snapshot(dir);
    for (name, digest) in &start {
        assert_eq!(done.get(name), Some(digest), "{from} -> {to} modified its input {name}");
    }
    let mut reported: Vec<String> = rep.outputs.iter().map(|o| o.path.file_name().unwrap().to_string_lossy().into_owned()).collect();
    let mut created: Vec<String> = done.keys().filter(|k| !start.contains_key(*k)).cloned().collect();
    reported.sort();
    created.sort();
    assert_eq!(created, reported, "{from} -> {to}: files on disk are not the files reported");
    for o in &rep.outputs {
        assert_eq!(std::fs::metadata(&o.path).unwrap().len(), o.size, "{from} -> {to}: reported size");
    }
    let src = romux::open(&out).unwrap();
    let found = romux::probe(&src).unwrap().format.map(|f| f.to_string());
    if (from, to) != ("psp.cso", "psp.iso") || found.as_deref() != Some("disc.iso9660") {
        assert_eq!(found.as_deref(), Some(to), "{from} -> {to}: output is not recognised");
    }
    // The Wii fixture deliberately holds a sector with a bad hash, which must survive as is:
    // a conversion may carry over a defect of its input but never add one.
    let failures = |s: &romux::SharedSource| -> Vec<String> {
        let v = romux::verify(s, &ctx, VerifyLevel::All, &JobContext::default()).unwrap();
        v.checks.into_iter().filter(|c| c.status == romux::CheckStatus::Failed).map(|c| format!("{}: {:?}", c.name, c.detail)).collect()
    };
    let bad = failures(&src);
    if !bad.is_empty() {
        assert!(from.starts_with("wii.") && bad.len() == 1 && bad[0].contains("1 of 100 clusters"), "{from} -> {to}: {bad:#?}");
    }
    drop(src);
    let reference = digest(&out);

    // Worker threads never change a single byte.
    let threaded = dir.join(format!("threaded.{ext}"));
    if to != "disc.cue" {
        convert(&input, to, &threaded, &ctx, &plain().with_threads(4)).unwrap();
        assert_eq!(digest(&threaded), reference, "{from} -> {to}: output depends on the thread count");
        std::fs::remove_file(&threaded).unwrap();
    }

    // Converting back restores the input exactly.
    if is_lossless(from, to) {
        let t = tempfile::tempdir().unwrap();
        let back = t.path().join(format!("back.{}", from.rsplit('.').next().unwrap()));
        let target = if from == "disc.iso9660" && to == "psp.cso" { "psp.iso" } else { from };
        convert(&out, target, &back, &ctx, &plain()).unwrap();
        assert_eq!(payload(&back), payload(&input), "{from} -> {to} -> {from} is not byte-identical");
    }

    // An existing output is refused, whenever it is noticed, and stays as it was.
    let e = convert(&input, to, &out, &ctx, &plain()).unwrap_err();
    assert_eq!(e.code(), ErrorCode::ConflictingOutput, "{from} -> {to}: {e}");
    assert_eq!(snapshot(dir), done, "{from} -> {to}: a refused overwrite changed files");
    for o in &rep.outputs {
        std::fs::write(&o.path, b"someone's save data").unwrap();
    }
    let occupied = snapshot(dir);
    convert(&input, to, &out, &ctx, &plain()).unwrap_err();
    assert_eq!(snapshot(dir), occupied, "{from} -> {to}: a refused overwrite changed files");

    // Cancelling at any point keeps the old output and leaves nothing behind.
    let points: std::collections::BTreeSet<usize> = (0..events.min(6)).chain((0..6).map(|i| i * events / 6)).chain([events - 1]).collect();
    for at in points {
        let (sink, token) = AtEvent::cancelling(at);
        match convert(&input, to, &out, &ctx, &overwriting().with_progress(sink).with_cancel(token)) {
            Err(e) => {
                assert_eq!(e.code(), ErrorCode::Cancelled, "{from} -> {to} at event {at}: {e}");
                assert_eq!(snapshot(dir), occupied, "{from} -> {to}: cancelling at event {at} left traces");
            }
            // Too late to stop: then it must have finished properly.
            Ok(_) => {
                assert_eq!(digest(&out), reference, "{from} -> {to}: cancelled at event {at} but published a different file");
                for o in &rep.outputs {
                    std::fs::write(&o.path, b"someone's save data").unwrap();
                }
            }
        }
    }

    // With permission the output is replaced, and is the same file as before.
    convert(&input, to, &out, &ctx, &overwriting()).unwrap();
    assert_eq!(snapshot(dir), done, "{from} -> {to}: overwriting gave a different result");

    // Never onto the input, whatever the flags or the spelling of the path.
    for alias in [input.clone(), dir.join(".").join(&input_name), dir.join("sub").join("..").join(&input_name)] {
        std::fs::create_dir_all(dir.join("sub")).unwrap();
        let e = convert(&input, to, &alias, &ctx, &overwriting()).unwrap_err();
        assert!(matches!(e.code(), ErrorCode::ConflictingOutput | ErrorCode::InvalidArgument), "{from} -> {to}: {e}");
        std::fs::remove_dir(dir.join("sub")).unwrap();
        assert_eq!(snapshot(dir), done, "{from} -> {to}: writing onto the input ({}) was not harmless", alias.display());
    }
    for o in &rep.outputs {
        std::fs::remove_file(&o.path).unwrap();
    }

    // A file that appears at the target while we work belongs to someone else.
    let intruder = out.clone();
    let sink = AtEvent::new(events / 2, move || std::fs::write(&intruder, b"intruder").unwrap());
    let r = convert(&input, to, &out, &ctx, &plain().with_progress(sink));
    assert_eq!(r.unwrap_err().code(), ErrorCode::ConflictingOutput, "{from} -> {to}: replaced a file that appeared meanwhile");
    assert_eq!(std::fs::read(&out).unwrap(), b"intruder");
    std::fs::remove_file(&out).unwrap();
    if to == "disc.cue" {
        let _ = std::fs::remove_file(out.with_extension("bin"));
    }
    only_inputs("a refused publication left traces");

    damaged_input(from, to, &input, dir, &out, &ctx, &reference);

    // An input that changes between planning and execution is refused.
    let p = plan(&input, to, &out, &ctx, false).unwrap();
    let mut f = std::fs::OpenOptions::new().append(true).open(&input).unwrap();
    f.write_all(&[0u8; 2048]).unwrap();
    drop(f);
    let changed = snapshot(dir);
    let e = p.execute(&plain()).unwrap_err();
    assert_eq!(e.code(), ErrorCode::ConflictingOutput, "{from} -> {to}: ran on an input that changed after planning");
    assert_eq!(snapshot(dir), changed, "{from} -> {to}: a refused plan wrote something");
}

/// Flip bytes and cut the input short. Any outcome is fine except a panic, leftovers, a
/// touched input, or (for containers that carry hashes) wrong data presented as good.
fn damaged_input(from: &str, to: &str, input: &Path, dir: &Path, out: &Path, ctx: &OpenContext, reference: &str) {
    let len = std::fs::metadata(input).unwrap().len();
    let heavy = len > 16 << 20;
    let mut spots: Vec<u64> = if heavy { vec![0, 0x20, len - 1] } else { vec![0, 5, 9, 0x18, 0x21, 0x40, 0x108, 0x204, len - 1] };
    if !heavy {
        spots.extend((1..16).map(|i| len * i / 16 + 3));
    }
    let clean: BTreeMap<_, _> = snapshot(dir);
    let mut f = std::fs::OpenOptions::new().read(true).write(true).open(input).unwrap();
    for at in spots.into_iter().filter(|a| *a < len) {
        let mut b = [0u8];
        f.seek(SeekFrom::Start(at)).unwrap();
        f.read_exact(&mut b).unwrap();
        f.seek(SeekFrom::Start(at)).unwrap();
        f.write_all(&[b[0] ^ 0x41]).unwrap();
        f.sync_all().unwrap();
        let before = if heavy { None } else { Some(digest(input)) };
        let r = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| convert(input, to, out, ctx, &plain())))
            .unwrap_or_else(|_| panic!("{from} -> {to}: panicked with byte 0x{at:x} damaged"));
        if let Some(b) = before {
            assert_eq!(digest(input), b, "{from} -> {to}: modified a damaged input");
        }
        match r {
            Ok(rep) => {
                if detects_damage(from) {
                    let got = if to == "disc.cue" { digest(&out.with_extension("bin")) } else { digest(out) };
                    let want = if to == "disc.cue" { None } else { Some(reference) };
                    if let Some(w) = want {
                        assert!(got == w || !rep.warnings.is_empty(), "{from} -> {to}: byte 0x{at:x} was damaged and nothing was said");
                    }
                }
                for o in &rep.outputs {
                    std::fs::remove_file(&o.path).unwrap();
                }
            }
            Err(e) => assert_ne!(e.code(), ErrorCode::InternalInvariant, "{from} -> {to}: byte 0x{at:x}: {e}"),
        }
        f.seek(SeekFrom::Start(at)).unwrap();
        f.write_all(&b).unwrap();
    }
    drop(f);
    assert_eq!(snapshot(dir), clean, "{from} -> {to}: failures on damaged input left traces");
    if heavy {
        return;
    }
    let whole = std::fs::read(input).unwrap();
    for cut in [0, 1, 16, 512, whole.len() / 2, whole.len() - 1].into_iter().filter(|c| *c < whole.len()) {
        std::fs::write(input, &whole[..cut]).unwrap();
        let r = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| convert(input, to, out, ctx, &plain())))
            .unwrap_or_else(|_| panic!("{from} -> {to}: panicked on an input cut to {cut} bytes"));
        assert_eq!(std::fs::read(input).unwrap(), &whole[..cut]);
        if let Ok(rep) = r {
            assert!(!detects_damage(from) || !rep.warnings.is_empty(), "{from} -> {to}: accepted an input cut to {cut} bytes");
            for o in &rep.outputs {
                std::fs::remove_file(&o.path).unwrap();
            }
        }
    }
    std::fs::write(input, &whole).unwrap();
    assert_eq!(snapshot(dir), clean, "{from} -> {to}: failures on truncated input left traces");
}

/// WBFS restores a whole 4.4 GiB layer, so it gets one pass per rule instead of a sweep.
#[test]
#[ignore = "writes several full-size discs; run with --ignored"]
fn wbfs_restores_full_discs() {
    let ctx = context();
    let d = tempfile::tempdir().unwrap();
    let dir = d.path();
    let input = make_input("wii.wbfs", "wii.iso", dir, &ctx);
    let start = snapshot(dir);
    let (iso, rvz) = (dir.join("o.iso"), dir.join("o.rvz"));
    let counter = AtEvent::count();
    convert(&input, "wii.iso", &iso, &ctx, &plain().with_progress(counter.clone())).unwrap();
    assert_eq!(digest(&input), start["in.wbfs"]);
    // The original image, then zeros up to the size of the layer.
    let original = romux::wii::testkit::wii_disc(100).0;
    let s = romux::open(&iso).unwrap();
    assert_eq!(s.len().unwrap(), 0x1_1824_0000);
    assert!(romux::read_vec(s.as_ref(), 0, original.len() as u64, 1 << 30).unwrap() == original);
    let tail = s.len().unwrap() - original.len() as u64;
    let hash = |s: &dyn romux::DataSource, at, n| romux::crypto::hash_range(s, at, n, romux::crypto::HashAlg::Sha1, None).unwrap();
    assert_eq!(hash(s.as_ref(), original.len() as u64, tail), hash(&romux::ZeroSource(tail), 0, tail));
    drop(s);
    let e = convert(&input, "wii.iso", &iso, &ctx, &plain()).unwrap_err();
    assert_eq!(e.code(), ErrorCode::ConflictingOutput);
    let restored = digest(&iso);
    let (sink, token) = AtEvent::cancelling(counter.seen() / 8);
    let e = convert(&input, "wii.iso", &iso, &ctx, &overwriting().with_progress(sink).with_cancel(token)).unwrap_err();
    assert_eq!(e.code(), ErrorCode::Cancelled);
    assert_eq!(digest(&iso), restored);
    std::fs::remove_file(&iso).unwrap();
    convert(&input, "wii.rvz", &rvz, &ctx, &plain().with_threads(4)).unwrap();
    std::fs::remove_file(&input).unwrap();
    convert(&rvz, "wii.iso", &iso, &ctx, &plain()).unwrap();
    assert_eq!(digest(&iso), restored);
    assert_eq!(std::fs::read_dir(dir).unwrap().count(), 2, "stray files");
}

/// Regression: members with the same name were taken for duplicates when only their sizes
/// matched, so a damaged copy in one input could silently replace the good one in another.
#[test]
fn same_named_members_with_different_bytes_are_refused() {
    let ctx = context();
    let d = tempfile::tempdir().unwrap();
    let base = make_input("switch.nsp", "", d.path(), &ctx);
    let mut bytes = std::fs::read(&base).unwrap();
    let n = bytes.len();
    bytes[n - 5000] ^= 1;
    let twin = d.path().join("twin.nsp");
    std::fs::write(&twin, bytes).unwrap();
    let before = snapshot(d.path());
    let r = romux::switch::BundleBuilder::new(&base)
        .dlc(&twin)
        .allow_unverified_relationships(true)
        .context(ctx)
        .plan()
        .and_then(|p| p.execute(d.path().join("out.nsp"), &plain()));
    assert!(r.is_err(), "bundled two different files under one name");
    assert_eq!(snapshot(d.path()), before);
}

/// Damage in the source is reported when it is carried into the output.
#[test]
fn damaged_titles_are_reported_when_converted() {
    let ctx = context();
    for to in ["switch.xci", "switch.nx", "switch.nup"] {
        let d = tempfile::tempdir().unwrap();
        let input = make_input("switch.nsp", to, d.path(), &ctx);
        let out = d.path().join("out");
        assert!(convert(&input, to, &out, &ctx, &plain()).unwrap().warnings.iter().all(|w| !w.contains("content ID")), "false alarm");
        let mut bytes = std::fs::read(&input).unwrap();
        let n = bytes.len();
        bytes[n - 100_000] ^= 1;
        std::fs::write(&input, bytes).unwrap();
        if let Ok(r) = convert(&input, to, &out, &ctx, &overwriting()) {
            assert!(r.warnings.iter().any(|w| w.contains("does not match its content ID")), "{to}: {:?}", r.warnings);
        }
    }
}

/// Keys are never needed silently: without them an encrypted title is refused, not mangled.
#[test]
fn protected_content_without_keys_writes_nothing() {
    let ctx = context();
    for (from, to) in [
        ("switch.nsp", "switch.nsz"),
        ("switch.nsp", "switch.nx"),
        ("switch.nsp", "switch.nup"),
        ("switch.nca", "switch.ncz"),
        ("wii.iso", "wii.rvz"),
    ] {
        let d = tempfile::tempdir().unwrap();
        let input = make_input(from, to, d.path(), &ctx);
        let before = snapshot(d.path());
        let e = convert(&input, to, &d.path().join("out"), &OpenContext::default(), &plain()).unwrap_err();
        assert_eq!(e.code(), ErrorCode::NeedsKeyMaterial, "{from} -> {to}: {e}");
        assert_eq!(snapshot(d.path()), before);
    }
}

/// Regression (NSP to NSZ): the wrong key must never produce output that looks right.
#[test]
fn wrong_keys_write_nothing() {
    let good = context();
    let d = tempfile::tempdir().unwrap();
    let k = d.path().join("wrong.keys");
    let (a, b) = ("5a".repeat(32), "5a".repeat(16));
    std::fs::write(&k, format!("header_key = {a}\nkey_area_key_application_00 = {b}\ntitlekek_00 = {b}\nwii_common_key = {b}\n")).unwrap();
    let wrong = OpenContext::default().with_keys(romux::load_keys(&k).unwrap());
    for (from, to) in
        [("switch.nsp", "switch.nsz"), ("switch.nsp", "switch.nx"), ("switch.nsp", "switch.nup"), ("switch.nca", "switch.ncz")]
    {
        let d = tempfile::tempdir().unwrap();
        let input = make_input(from, to, d.path(), &good);
        let before = snapshot(d.path());
        assert!(convert(&input, to, &d.path().join("out"), &wrong, &plain()).is_err(), "{from} -> {to} accepted wrong keys");
        assert_eq!(snapshot(d.path()), before);
    }
}

/// Writes every input above to `ROMUX_FIXTURES`, one folder per conversion, for the tests that
/// drive the command line and the web build from outside.
#[test]
#[ignore = "writes fixtures for the web tests; see CONTRIBUTING.md"]
fn export_fixtures() {
    let root = PathBuf::from(std::env::var_os("ROMUX_FIXTURES").expect("set ROMUX_FIXTURES to an empty folder"));
    let ctx = context();
    std::fs::create_dir_all(&root).unwrap();
    std::fs::write(root.join("test.keys"), key_file()).unwrap();
    let mut list = Vec::new();
    // Restoring a WBFS writes a full-size disc; the other suites cover it.
    for (from, to) in TESTED.iter().filter(|(from, _)| *from != "wii.wbfs") {
        let name = format!("{from}-{to}");
        let dir = root.join(&name);
        std::fs::create_dir(&dir).unwrap();
        let input = make_input(from, to, &dir, &ctx);
        list.push(format!("{name}\t{from}\t{to}\t{}", input.file_name().unwrap().to_str().unwrap()));
    }
    std::fs::write(root.join("list.tsv"), list.join("\n")).unwrap();
}
