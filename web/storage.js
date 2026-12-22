// Where virtual files live: read-only sources (dropped files, earlier results) and the
// scratch space that receives what one command writes.

const BLOCK = 1 << 20;

/** Reads a Blob synchronously. Only works in a worker (`FileReaderSync`). */
export class BlobSource {
  constructor(blob) {
    this.blob = blob;
    this.size = blob.size;
    this.reader = new FileReaderSync();
  }
  read(offset, length) {
    return new Uint8Array(this.reader.readAsArrayBuffer(this.blob.slice(offset, offset + length)));
  }
}

/** Bytes held in memory. */
export class BytesSource {
  constructor(bytes) {
    this.bytes = bytes;
    this.size = bytes.length;
  }
  read(offset, length) {
    return this.bytes.subarray(offset, offset + length);
  }
}

/** Keeps recently used blocks, because parsers read a few bytes at a time. */
export class BlockCache {
  constructor(blocks = 48) {
    this.limit = blocks;
    this.map = new Map();
  }
  /** Copy from `source` (identified by `id`) at `offset` into `out`. */
  read(id, source, offset, out) {
    let done = 0;
    while (done < out.length) {
      const at = offset + done;
      const index = Math.floor(at / BLOCK);
      const start = index * BLOCK;
      const key = `${id}:${index}`;
      let block = this.map.get(key);
      if (block) {
        this.map.delete(key);
      } else {
        const want = Math.min(BLOCK, source.size - start);
        block = source.read(start, want);
        // A short read means the file changed or vanished under us. Never pad it.
        if (block.length !== want) throw new Error("the input could not be read completely");
        if (this.map.size >= this.limit) this.map.delete(this.map.keys().next().value);
      }
      this.map.set(key, block);
      const from = at - start;
      const n = Math.min(block.length - from, out.length - done);
      out.set(block.subarray(from, from + n), done);
      done += n;
    }
  }
}

/** Scratch space in memory, for browsers without private file storage and for tests. */
export class MemoryArena {
  constructor(limit = Infinity) {
    this.chunks = new Map();
    this.limit = limit;
  }
  each(offset, length, fn) {
    for (let done = 0; done < length; ) {
      const at = offset + done;
      const index = Math.floor(at / BLOCK);
      const from = at - index * BLOCK;
      const n = Math.min(BLOCK - from, length - done);
      fn(index, from, n, done);
      done += n;
    }
  }
  write(offset, bytes) {
    if (offset + bytes.length > this.limit) throw new NoSpace();
    this.each(offset, bytes.length, (index, from, n, done) => {
      let c = this.chunks.get(index);
      if (!c) {
        try {
          c = new Uint8Array(BLOCK);
        } catch {
          throw new NoSpace();
        }
        this.chunks.set(index, c);
      }
      c.set(bytes.subarray(done, done + n), from);
    });
  }
  read(offset, out) {
    this.each(offset, out.length, (index, from, n, done) => {
      const c = this.chunks.get(index);
      if (c) out.set(c.subarray(from, from + n), done);
      else out.fill(0, done, done + n);
    });
  }
  flush() {}
  close() {}
}

/** Size of one scratch file. Browsers may refuse to let a single one grow past 2000 MiB. */
export const SEGMENT = 1 << 30;

/**
 * Scratch space in the browser's private file system: results never have to fit in memory.
 * It is spread over several files, which must all be open beforehand: opening one takes a
 * promise, and nothing can wait for a promise while a command runs.
 */
export class DiskArena {
  constructor(handles, segment = SEGMENT) {
    this.handles = handles;
    this.segment = segment; // a multiple of BLOCK
    // Results are read back in small pieces to check them, and each call into the browser is
    // slow. Holds what the file holds: a write drops the blocks it touches.
    this.blocks = new Map();
  }
  write(offset, bytes) {
    if (!bytes.length) return;
    const last = Math.floor((offset + bytes.length - 1) / BLOCK);
    for (const index of this.blocks.keys()) if (index >= Math.floor(offset / BLOCK) && index <= last) this.blocks.delete(index);
    for (const [index, from, n, done] of this.pieces(offset, bytes.length)) {
      if (index >= this.handles.length) throw new NoSpace();
      let written;
      try {
        written = this.handles[index].write(bytes.subarray(done, done + n), { at: from });
      } catch (e) {
        if (e?.name === "QuotaExceededError") throw new NoSpace();
        throw e;
      }
      // A full disk shows as a short count, or as a nonsensical one.
      if (written !== n) throw new NoSpace();
    }
  }
  /** `[segment, offset in it, length, bytes before]` for each segment a range touches. */
  pieces(offset, length) {
    const out = [];
    for (let done = 0; done < length; ) {
      const index = Math.floor((offset + done) / this.segment);
      const from = offset + done - index * this.segment;
      const n = Math.min(this.segment - from, length - done);
      out.push([index, from, n, done]);
      done += n;
    }
    return out;
  }
  read(offset, out) {
    for (let done = 0; done < out.length; ) {
      const at = offset + done;
      const index = Math.floor(at / BLOCK);
      let block = this.blocks.get(index);
      if (!block) {
        block = new Uint8Array(BLOCK);
        block = block.subarray(0, this.load(index * BLOCK, block));
        if (this.blocks.size >= 16) this.blocks.delete(this.blocks.keys().next().value);
        this.blocks.set(index, block);
      }
      const from = at - index * BLOCK;
      const n = Math.min(block.length - from, out.length - done);
      if (n <= 0) throw new Error("scratch storage is damaged");
      out.set(block.subarray(from, from + n), done);
      done += n;
    }
  }
  load(offset, block) {
    const index = Math.floor(offset / this.segment);
    return this.handles[index]?.read(block, { at: offset - index * this.segment }) ?? 0;
  }
  flush() {
    for (const h of this.handles) if (h.getSize()) h.flush();
  }
  close() {
    for (const h of this.handles) h.close();
  }
}

export class NoSpace extends Error {
  constructor() {
    super("no space left in the browser's storage");
  }
}

/** Hands out ranges of the arena and takes them back. */
export class Allocator {
  constructor() {
    this.end = 0;
    this.free = []; // [offset, length], sorted, never adjacent
  }
  alloc(length) {
    const i = this.free.findIndex((f) => f[1] >= length);
    if (i < 0) {
      this.end += length;
      return this.end - length;
    }
    const f = this.free[i];
    const at = f[0];
    f[0] += length;
    f[1] -= length;
    if (!f[1]) this.free.splice(i, 1);
    return at;
  }
  release(offset, length) {
    if (!length) return;
    let i = this.free.findIndex((f) => f[0] > offset);
    if (i < 0) i = this.free.length;
    this.free.splice(i, 0, [offset, length]);
    if (i + 1 < this.free.length && offset + length === this.free[i + 1][0]) {
      this.free[i][1] += this.free[i + 1][1];
      this.free.splice(i + 1, 1);
    }
    if (i > 0 && this.free[i - 1][0] + this.free[i - 1][1] === offset) {
      this.free[i - 1][1] += this.free[i][1];
      this.free.splice(i, 1);
      i--;
    }
    const last = this.free[i];
    if (last[0] + last[1] === this.end) {
      this.end = last[0];
      this.free.splice(i, 1);
    }
  }
}

/** A file being written. Ranges never written are holes and read as zeros. */
export class ScratchFile {
  constructor(arena, allocator) {
    this.arena = arena;
    this.allocator = allocator;
    this.size = 0;
    this.extents = []; // { at, len, cap, pos }: file offset, bytes written, bytes reserved, arena offset
  }
  /** Index of the last extent starting at or before `offset`, or -1. */
  find(offset) {
    let lo = 0;
    let hi = this.extents.length;
    while (lo < hi) {
      const mid = (lo + hi) >> 1;
      if (this.extents[mid].at <= offset) lo = mid + 1;
      else hi = mid;
    }
    return lo - 1;
  }
  write(offset, bytes) {
    let done = 0;
    while (done < bytes.length) {
      const at = offset + done;
      const left = bytes.length - done;
      const i = this.find(at);
      const e = this.extents[i];
      const next = this.extents[i + 1];
      const gap = next ? next.at - at : Infinity;
      if (e && at < e.at + e.len) {
        const n = Math.min(left, e.at + e.len - at);
        this.arena.write(e.pos + (at - e.at), bytes.subarray(done, done + n));
        done += n;
      } else if (e && at === e.at + e.len && e.len < e.cap) {
        const n = Math.min(left, e.cap - e.len, gap);
        this.arena.write(e.pos + e.len, bytes.subarray(done, done + n));
        e.len += n;
        done += n;
      } else {
        const n = Math.min(left, gap);
        // Growing files reserve ahead so that they stay in few pieces.
        const cap = next ? n : Math.max(n, Math.min(1 << 26, Math.max(4096, this.size)));
        const pos = this.allocator.alloc(cap);
        this.extents.splice(i + 1, 0, { at, len: 0, cap, pos });
      }
      this.size = Math.max(this.size, offset + done);
    }
  }
  read(offset, out) {
    let done = 0;
    while (done < out.length) {
      const at = offset + done;
      const left = out.length - done;
      const i = this.find(at);
      const e = this.extents[i];
      if (e && at < e.at + e.len) {
        const n = Math.min(left, e.at + e.len - at);
        this.arena.read(e.pos + (at - e.at), out.subarray(done, done + n));
        done += n;
      } else {
        const next = this.extents[i + 1];
        const n = Math.min(left, next ? next.at - at : Infinity);
        out.fill(0, done, done + n);
        done += n;
      }
    }
  }
  resize(size) {
    while (this.extents.length) {
      const e = this.extents[this.extents.length - 1];
      if (e.at + e.len <= size) break;
      if (e.at >= size) {
        this.allocator.release(e.pos, e.cap);
        this.extents.pop();
      } else {
        e.len = size - e.at;
      }
    }
    this.size = size;
  }
  /** Give back what was reserved but not used. */
  trim() {
    for (const e of this.extents) {
      this.allocator.release(e.pos + e.len, e.cap - e.len);
      e.cap = e.len;
    }
  }
  discard() {
    for (const e of this.extents) this.allocator.release(e.pos, e.cap);
    this.extents = [];
    this.size = 0;
  }
  /** `[file offset, length, arena offset]` of everything written. */
  layout() {
    return this.extents.filter((e) => e.len).map((e) => [e.at, e.len, e.pos]);
  }
}
