//! Building images from folders: contents survive exactly and the folder is never touched.

use crate::support::*;
use romux::{ErrorCode, IoPolicy, OpenContext, PlannedOperation};
use std::path::Path;

type Plan = fn(&Path, &Path, &IoPolicy) -> romux::Result<Box<dyn PlannedOperation>>;

const BUILDERS: &[(&str, Plan)] = &[
    ("iso", |d, o, p| romux::disc::plan_repack_iso(d, o, "SAFETY", p)),
    ("zar", |d, o, p| romux::disc::plan_repack_zar(d, o, 3, p)),
    ("u8", romux::wii::plan_repack_u8),
    ("xiso", romux::xbox::plan_repack_xiso),
    ("vpk", romux::vita::plan_repack_vpk),
];

fn tree(root: &Path) {
    let put = |rel: &str, data: &[u8]| {
        let p = root.join(rel);
        std::fs::create_dir_all(p.parent().unwrap()).unwrap();
        std::fs::write(p, data).unwrap();
    };
    let mut sfo = romux::ps4::sfo::Psf::default();
    sfo.entries.insert("TITLE_ID".into(), romux::ps4::sfo::PsfValue::Text("SAFE00001".into()));
    sfo.entries.insert("PSP2_SYSTEM_VER".into(), romux::ps4::sfo::PsfValue::Int(0));
    put("sce_sys/param.sfo", &sfo.to_bytes());
    put("eboot.bin", &(0..100_000u32).map(|i| (i ^ (i >> 7)) as u8).collect::<Vec<_>>());
    put("data/Mixed Case.txt", b"text");
    put("data/one", b"1");
    put("data/sector.bin", &[9; 2048]);
    put("data/sector_plus.bin", &[8; 2049]);
    put("data/deep/er/still/x.dat", &[7; 5000]);
    put("default.xbe", &romux::xbox::testkit::xbe(0x5341_0001, "Safety"));
}

#[test]
fn every_builder_round_trips_and_protects_its_folder() {
    for (ext, plan) in BUILDERS {
        let d = tempfile::tempdir().unwrap();
        let src = d.path().join("src");
        tree(&src);
        let folder = snapshot(&src);
        let out = d.path().join(format!("out.{ext}"));
        plan(&src, &out, &IoPolicy::default()).unwrap().execute(&plain()).unwrap();
        assert_eq!(snapshot(&src), folder, "{ext}: the source folder changed");
        let first = digest(&out);
        let x = d.path().join("x");
        romux::extract(&romux::open(&out).unwrap(), &OpenContext::default(), &x, &[], &plain()).unwrap();
        assert_eq!(snapshot(&x), folder, "{ext}: extracting does not give the folder back");

        // Refused without permission, identical with it.
        assert_eq!(plan(&src, &out, &IoPolicy::default()).err().unwrap().code(), ErrorCode::ConflictingOutput);
        plan(&src, &out, &overwriting().io).unwrap().execute(&overwriting()).unwrap();
        assert_eq!(digest(&out), first, "{ext}: not deterministic");

        // Regression: repacking onto one of the source files replaced it.
        let victim = src.join("eboot.bin");
        let r = plan(&src, &victim, &overwriting().io).and_then(|p| p.execute(&overwriting()));
        assert_eq!(r.unwrap_err().code(), ErrorCode::ConflictingOutput, "{ext}: overwrote a source file");
        assert_eq!(snapshot(&src), folder, "{ext}");

        // A file that changes after planning is refused.
        let out2 = d.path().join("late");
        let p = plan(&src, &out2, &IoPolicy::default()).unwrap();
        std::fs::write(&victim, b"changed").unwrap();
        assert_eq!(p.execute(&plain()).unwrap_err().code(), ErrorCode::ConflictingOutput, "{ext}: packed a changed file");
        assert!(!out2.exists());
    }
}

#[test]
fn cancelled_builders_leave_nothing() {
    for (ext, plan) in BUILDERS {
        let d = tempfile::tempdir().unwrap();
        let src = d.path().join("src");
        tree(&src);
        let before = snapshot(d.path());
        let (sink, token) = AtEvent::cancelling(0);
        token.cancel();
        let p = plan(&src, &d.path().join("out"), &IoPolicy::default()).unwrap();
        let e = p.execute(&plain().with_progress(sink).with_cancel(token)).unwrap_err();
        assert_eq!(e.code(), ErrorCode::Cancelled, "{ext}");
        assert_eq!(snapshot(d.path()), before, "{ext}");
    }
}

/// Regression: `chd -> cue` with an output called `.bin` wrote the tracks and then replaced
/// them with the cue sheet, reporting success.
#[test]
fn a_cue_sheet_never_lands_on_its_own_track_data() {
    let d = tempfile::tempdir().unwrap();
    let raw: Vec<u8> = (0..20).flat_map(|i| romux::disc::testkit::make_mode1_sector(i, &[i as u8; 2048])).collect();
    std::fs::write(d.path().join("t.bin"), &raw).unwrap();
    let cue = d.path().join("t.cue");
    std::fs::write(&cue, "FILE \"t.bin\" BINARY\r\n  TRACK 01 MODE1/2352\r\n    INDEX 01 00:00:00\r\n").unwrap();
    let chd = d.path().join("t.chd");
    let ctx = OpenContext::default();
    romux::plan_convert(&cue, romux::disc::CHD, &chd, &ctx, Default::default()).unwrap().execute(&plain()).unwrap();
    let before = snapshot(d.path());
    for name in ["out.bin", "out.BIN"] {
        let opts = [("overwrite".to_string(), "true".to_string())].into();
        let r = romux::plan_convert(&chd, romux::disc::CUE, d.path().join(name), &ctx, opts).and_then(|p| p.execute(&overwriting()));
        assert_eq!(r.unwrap_err().code(), ErrorCode::InvalidArgument);
        assert_eq!(snapshot(d.path()), before);
    }
    // An unrelated .bin next to the new sheet is not collateral damage either.
    std::fs::write(d.path().join("new.bin"), b"someone's file").unwrap();
    let before = snapshot(d.path());
    let r =
        romux::plan_convert(&chd, romux::disc::CUE, d.path().join("new.cue"), &ctx, Default::default()).and_then(|p| p.execute(&plain()));
    assert_eq!(r.unwrap_err().code(), ErrorCode::ConflictingOutput);
    assert_eq!(snapshot(d.path()), before);
}

#[test]
fn wiiu_overlay_never_writes_into_its_sources() {
    let d = tempfile::tempdir().unwrap();
    let put = |rel: &str, data: &[u8]| {
        let p = d.path().join(rel);
        std::fs::create_dir_all(p.parent().unwrap()).unwrap();
        std::fs::write(p, data).unwrap();
    };
    put("base/code/a.rpx", b"base code");
    put("base/meta/meta.xml", b"<title_id>0005000010101000</title_id>");
    put("update/code/a.rpx", b"new code");
    put("update/meta/meta.xml", b"<title_id>0005000e10101000</title_id>");
    let (base, update) = (d.path().join("base"), d.path().join("update"));
    let before = snapshot(d.path());
    for target in [&base, &update] {
        let r = romux::wiiu::plan_apply_update_tree(&base, &update, target, &overwriting().io).and_then(|p| p.execute(&overwriting()));
        assert_eq!(r.unwrap_err().code(), ErrorCode::ConflictingOutput);
        assert_eq!(snapshot(d.path()), before, "an update was applied in place");
    }
    let out = d.path().join("out");
    romux::wiiu::plan_apply_update_tree(&base, &update, &out, &IoPolicy::default()).unwrap().execute(&plain()).unwrap();
    assert_eq!(std::fs::read(out.join("code/a.rpx")).unwrap(), b"new code");
}
