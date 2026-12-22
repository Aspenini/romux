// The storage under the web build, compared with a plain buffer.
import { test } from "node:test";
import assert from "node:assert/strict";
import { Allocator, BlockCache, BytesSource, DiskArena, MemoryArena, NoSpace, ScratchFile } from "../storage.js";

function rng(seed) {
  let x = seed;
  return (n) => {
    x ^= x << 13;
    x ^= x >>> 17;
    x ^= x << 5;
    return (x >>> 0) % n;
  };
}

/** No byte of the arena may belong to two owners, and none may be lost. */
function checkSpace(allocator, live) {
  const ranges = [...allocator.free.map(([a, n]) => [a, n]), ...live.flatMap((f) => f.extents.map((e) => [e.pos, e.cap]))];
  ranges.sort((a, b) => a[0] - b[0]);
  let at = 0;
  for (const [start, len] of ranges.filter((r) => r[1])) {
    assert.equal(start, at, "arena ranges overlap or leak");
    at += len;
  }
  assert.equal(at, allocator.end);
}

/** The browser's file handle, over a buffer. */
class Handle {
  constructor(limit = Infinity) {
    this.data = new Uint8Array(0);
    this.limit = limit;
  }
  write(b, { at }) {
    if (at + b.length > this.limit) throw Object.assign(new Error(), { name: "QuotaExceededError" });
    if (at + b.length > this.data.length) {
      const next = new Uint8Array(at + b.length);
      next.set(this.data);
      this.data = next;
    }
    this.data.set(b, at);
    return b.length;
  }
  read(b, { at }) {
    const part = this.data.subarray(at, at + b.length);
    b.set(part);
    return part.length;
  }
}

for (const [kind, open] of [["memory", () => new MemoryArena()], ["disk", () => new DiskArena(Array.from({ length: 40 }, () => new Handle()), 1 << 20)]]) test(`files behave like flat buffers under random use (${kind})`, () => {
  for (let seed = 1; seed <= 40; seed++) {
    const r = rng(seed * 7919);
    const arena = open();
    const allocator = new Allocator();
    const live = [];
    for (let step = 0; step < 300; step++) {
      const op = r(20);
      if (!live.length || op === 0) {
        live.push({ file: new ScratchFile(arena, allocator), model: new Uint8Array(0) });
        continue;
      }
      const i = r(live.length);
      const f = live[i];
      if (op === 1) {
        f.file.discard();
        live.splice(i, 1);
      } else if (op === 2) {
        f.file.trim();
      } else if (op < 5) {
        const size = r(40000);
        const next = new Uint8Array(size);
        next.set(f.model.subarray(0, size));
        f.file.resize(size);
        f.model = next;
      } else {
        const at = op < 13 ? f.model.length : r(40000);
        const data = new Uint8Array(r(6000)).map(() => 1 + r(255));
        f.file.write(at, data);
        if (data.length) {
          const next = new Uint8Array(Math.max(f.model.length, at + data.length));
          next.set(f.model);
          next.set(data, at);
          f.model = next;
        }
      }
      checkSpace(allocator, live.map((l) => l.file));
      const any = live[r(live.length || 1)];
      if (any?.model.length) {
        const from = r(any.model.length);
        const got = new Uint8Array(Math.min(r(9000), any.model.length - from));
        any.file.read(from, got);
        assert.ok(Buffer.from(got).equals(Buffer.from(any.model.subarray(from, from + got.length))), "stale or wrong bytes");
      }
    }
    for (const { file, model } of live) {
      assert.equal(file.size, model.length);
      const got = new Uint8Array(model.length).fill(0xaa);
      file.read(0, got);
      assert.deepEqual(got, model);
      // What the page builds its download from: extents, with zeros between them.
      const composed = new Uint8Array(model.length);
      for (const [at, len, pos] of file.layout()) arena.read(pos, composed.subarray(at, at + len));
      assert.deepEqual(composed, model);
    }
  }
});

test("offsets beyond 4 GiB are exact", () => {
  const f = new ScratchFile(new MemoryArena(), new Allocator());
  const at = 5 * 2 ** 30 + 3;
  f.write(at, new Uint8Array([1, 2, 3]));
  f.write(1, new Uint8Array([9]));
  assert.equal(f.size, at + 3);
  const b = new Uint8Array(5);
  f.read(at - 1, b.subarray(0, 4));
  assert.deepEqual([...b], [0, 1, 2, 3, 0]);
  f.read(0, b.subarray(0, 3));
  assert.deepEqual([...b.subarray(0, 3)], [0, 9, 0]);
});

test("running out of space is an error, not a short file", () => {
  for (const arena of [new MemoryArena(10000), new DiskArena([new Handle(10000)]), new DiskArena([new Handle()], 1 << 14)]) {
    const f = new ScratchFile(arena, new Allocator());
    assert.throws(() => f.write(0, new Uint8Array(20000)), NoSpace);
  }
});

test("the read cache returns the right bytes and rejects short reads", () => {
  const data = new Uint8Array(5 << 20).map((_, i) => (i * 31) ^ (i >> 9));
  const cache = new BlockCache(2);
  const r = rng(5);
  for (let i = 0; i < 300; i++) {
    const at = r(data.length);
    const out = new Uint8Array(Math.min(r(3 << 20), data.length - at));
    cache.read(1, new BytesSource(data), at, out);
    assert.ok(Buffer.from(out).equals(Buffer.from(data.subarray(at, at + out.length))));
  }
  const shrunk = { size: 100, read: () => new Uint8Array(40) };
  assert.throws(() => cache.read(2, shrunk, 0, new Uint8Array(10)), /could not be read/);
});

test("scratch space continues across its files", () => {
  const handles = [new Handle(), new Handle(), new Handle(), new Handle()];
  const arena = new DiskArena(handles, 1 << 20);
  const data = new Uint8Array(3_500_000).map((_, i) => (i * 7) ^ (i >> 11));
  arena.write(300_000, data);
  assert.deepEqual(handles.map((h) => h.data.length), [1 << 20, 1 << 20, 1 << 20, 300_000 + 3_500_000 - 3 * (1 << 20)]);
  const out = new Uint8Array(data.length);
  arena.read(300_000, out);
  assert.ok(Buffer.from(out).equals(Buffer.from(data)));
  assert.throws(() => arena.write(4 * (1 << 20) - 5, new Uint8Array(10)), NoSpace);
  // Some browsers report a full disk as a huge number of bytes written.
  handles[0].write = () => 4294967288;
  assert.throws(() => arena.write(0, new Uint8Array(10)), NoSpace);
});
