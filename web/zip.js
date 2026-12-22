// A store-only ZIP around existing blobs, so that a folder can be downloaded as one file
// without copying its contents into memory. ZIP64 fields are used where sizes need them.

const TABLES = (() => {
  const t = Array.from({ length: 8 }, () => new Uint32Array(256));
  for (let i = 0; i < 256; i++) {
    let c = i;
    for (let k = 0; k < 8; k++) c = c & 1 ? 0xedb88320 ^ (c >>> 1) : c >>> 1;
    t[0][i] = c >>> 0;
  }
  for (let i = 0; i < 256; i++) for (let k = 1; k < 8; k++) t[k][i] = (t[0][t[k - 1][i] & 255] ^ (t[k - 1][i] >>> 8)) >>> 0;
  return t;
})();

export function crc32(b, crc = 0) {
  const [t0, t1, t2, t3, t4, t5, t6, t7] = TABLES;
  let c = ~crc;
  let i = 0;
  for (const end = b.length - (b.length % 8); i < end; i += 8) {
    c ^= b[i] | (b[i + 1] << 8) | (b[i + 2] << 16) | (b[i + 3] << 24);
    c =
      t7[c & 255] ^ t6[(c >>> 8) & 255] ^ t5[(c >>> 16) & 255] ^ t4[c >>> 24] ^
      t3[b[i + 4]] ^ t2[b[i + 5]] ^ t1[b[i + 6]] ^ t0[b[i + 7]];
  }
  for (; i < b.length; i++) c = t0[(c ^ b[i]) & 255] ^ (c >>> 8);
  return ~c >>> 0;
}

const MAX32 = 0xffffffff;

class Record {
  constructor() {
    this.bytes = [];
  }
  u16(...v) {
    for (const x of v) this.bytes.push(x & 255, (x >>> 8) & 255);
    return this;
  }
  u32(...v) {
    for (const x of v) this.bytes.push(x & 255, (x >>> 8) & 255, (x >>> 16) & 255, (x >>> 24) & 255);
    return this;
  }
  u64(...v) {
    for (const x of v) this.u32(x % 2 ** 32, Math.floor(x / 2 ** 32));
    return this;
  }
  raw(b) {
    for (const x of b) this.bytes.push(x);
    return this;
  }
  done() {
    return new Uint8Array(this.bytes);
  }
}

/**
 * `files`: `[{ name, size, crc, data }]`, where `data` is anything a Blob is made of.
 * Returns the parts of the archive in order.
 */
export function zipParts(files) {
  const parts = [];
  const central = [];
  let at = 0;
  let centralSize = 0;
  const push = (list, part, size) => {
    list.push(part);
    return size;
  };
  for (const f of files) {
    const name = new TextEncoder().encode(f.name);
    if (name.length > 65535) throw new Error(`name too long for a ZIP: ${f.name}`);
    const big = f.size >= MAX32;
    const far = at >= MAX32;
    const version = big || far ? 45 : 20;
    const size = big ? MAX32 : f.size;
    // UTF-8 names, stored, 1 January 1980: the archive depends only on its contents.
    const common = (r) => r.u16(0x0800, 0, 0, 0x21).u32(f.crc, size, size).u16(name.length);
    const local = common(new Record().u32(0x04034b50).u16(version)).u16(big ? 20 : 0).raw(name);
    if (big) local.u16(1, 16).u64(f.size, f.size);
    const extra = new Record();
    if (big || far) {
      extra.u16(1, (big ? 16 : 0) + (far ? 8 : 0));
      if (big) extra.u64(f.size, f.size);
      if (far) extra.u64(at);
    }
    const entry = common(new Record().u32(0x02014b50).u16(version, version))
      .u16(extra.bytes.length, 0, 0, 0)
      .u32(0, far ? MAX32 : at)
      .raw(name)
      .raw(extra.bytes)
      .done();
    centralSize += push(central, entry, entry.length);
    const head = local.done();
    at += push(parts, head, head.length);
    at += push(parts, f.data, f.size);
  }
  const end = new Record();
  const n = files.length;
  if (n >= 65535 || at >= MAX32 || centralSize >= MAX32) {
    end.u32(0x06064b50).u64(44).u16(45, 45).u32(0, 0).u64(n, n, centralSize, at);
    end.u32(0x07064b50, 0).u64(at + centralSize).u32(1);
  }
  const n16 = Math.min(n, 65535);
  end.u32(0x06054b50).u16(0, 0, n16, n16).u32(Math.min(centralSize, MAX32), Math.min(at, MAX32)).u16(0);
  return [...parts, ...central, end.done()];
}
