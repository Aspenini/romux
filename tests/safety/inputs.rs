//! Reading must be exact at every offset and size, including beyond 4 GiB.

use crate::fixtures;
use romux::{ConcatSource, DataSource, ErrorCode, JobContext, OpenContext, Phase, SourceReader, SubSource, ZeroSource};
use std::io::Read;
use std::sync::Arc;

/// Counts bytes without storing them.
#[derive(Default)]
struct Sink(u64);
impl std::io::Write for Sink {
    fn write(&mut self, b: &[u8]) -> std::io::Result<usize> {
        self.0 += b.len() as u64;
        Ok(b.len())
    }
    fn flush(&mut self) -> std::io::Result<()> {
        Ok(())
    }
}

/// Regression: lengths were narrowed to `usize` before being clamped. On 32-bit builds
/// (including the web version) a remainder of exactly 4 GiB became 0 and looped forever, or
/// a slice was cut short. Meaningful on i686 and wasm32; cheap everywhere.
#[test]
fn copies_of_four_gibibytes_and_more_are_complete() {
    for len in [1u64 << 32, (1 << 32) + 5] {
        let job = JobContext::default();
        let mut p = romux::ByteProgress::new(&job, Phase::Writing, Some(len));
        let mut out = Sink::default();
        romux::copy_all(&ZeroSource(len), &mut out, &mut p).unwrap();
        assert_eq!(out.0, len);
    }
    let zeros: romux::SharedSource = Arc::new(ZeroSource(1 << 32));
    let tail = fixtures::mem(b"tail".to_vec());
    let c = ConcatSource::new(vec![zeros.clone(), tail]).unwrap();
    let mut b = [1u8; 8];
    c.read_exact_at(0, &mut b).unwrap();
    assert_eq!(b, [0; 8]);
    c.read_exact_at((1 << 32) - 4, &mut b).unwrap();
    assert_eq!(&b, b"\0\0\0\0tail");
    let mut r = SourceReader::new(zeros).unwrap();
    assert_eq!(r.read(&mut b).unwrap(), 8);
}

/// Any window of an entry equals the same window of the whole entry.
#[test]
fn random_access_agrees_with_sequential_reads() {
    let mut x = 0x9E37_79B9u64;
    let mut rnd = |n: u64| {
        x ^= x << 13;
        x ^= x >> 7;
        x ^= x << 17;
        x % n.max(1)
    };
    for (name, _, bytes) in fixtures::all() {
        let src = fixtures::mem(bytes);
        let r = romux::open_reader(&src, &OpenContext::default()).unwrap();
        for n in r.entries().unwrap().map(|n| n.unwrap()).filter(|n| n.readable && n.length > 0) {
            let Ok(s) = r.open_entry(n.id) else { continue };
            let whole = romux::read_vec(s.as_ref(), 0, n.length, 1 << 30).unwrap();
            for _ in 0..40 {
                let off = rnd(n.length);
                let len = rnd((n.length - off).min(70_000) + 1);
                let mut b = vec![0u8; len as usize];
                s.read_exact_at(off, &mut b).unwrap();
                assert!(b == whole[off as usize..(off + len) as usize], "{name}: {} at {off}+{len}", n.path);
            }
            for (off, len) in [(n.length, 1usize), (n.length - 1, 2), (u64::MAX, 1), (u64::MAX - 1, 8)] {
                assert!(s.read_exact_at(off, &mut vec![0u8; len]).is_err(), "{name}: {} read past its end", n.path);
            }
        }
    }
}

#[test]
fn sub_ranges_cannot_leave_their_parent() {
    let m = fixtures::mem(vec![1; 100]);
    for (o, l) in [(0, 101), (100, 1), (u64::MAX, 1), (50, u64::MAX), (1, u64::MAX)] {
        assert_eq!(SubSource::new(m.clone(), o, l).err().unwrap().code(), ErrorCode::BoundsViolation);
    }
    let s = SubSource::new(m, 10, 20).unwrap();
    assert!(s.read_exact_at(19, &mut [0; 2]).is_err());
}
