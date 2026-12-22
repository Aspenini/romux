// ZIP files are checked with an independent reader (Python's zipfile).
import { test } from "node:test";
import assert from "node:assert/strict";
import fs from "node:fs";
import os from "node:os";
import path from "node:path";
import zlib from "node:zlib";
import { execFileSync } from "node:child_process";
import { crc32, zipParts } from "../zip.js";

const python = process.env.PYTHON ?? (process.platform === "win32" ? "python" : "python3");
const entry = (name, data) => ({ name, size: data.length, crc: crc32(data), data });

function readBack(parts) {
  const dir = fs.mkdtempSync(path.join(os.tmpdir(), "romux-zip-"));
  try {
    const file = path.join(dir, "t.zip");
    const fd = fs.openSync(file, "w");
    for (const p of parts) fs.writeSync(fd, p);
    fs.closeSync(fd);
    const script =
      "import sys,zipfile,json,hashlib\nz=zipfile.ZipFile(sys.argv[1])\nassert z.testzip() is None\n" +
      "print(json.dumps([[i.filename,i.file_size,hashlib.sha256(z.read(i)).hexdigest()] for i in z.infolist()]))";
    return JSON.parse(execFileSync(python, ["-I", "-c", script, file], { maxBuffer: 1 << 28 }).toString());
  } finally {
    fs.rmSync(dir, { recursive: true });
  }
}

test("crc32 agrees with zlib at every length and alignment", () => {
  const b = new Uint8Array(300).map((_, i) => (i * 73) ^ 0xa5);
  for (let i = 0; i < 20; i++) for (let n = 0; n < 100; n++) assert.equal(crc32(b.subarray(i, i + n)), zlib.crc32(b.subarray(i, i + n)));
  assert.equal(crc32(b.subarray(100), crc32(b.subarray(0, 100))), zlib.crc32(b));
});

test("names and contents come back", async () => {
  const files = [entry("a.txt", Buffer.from("hello")), entry("empty", Buffer.alloc(0)), entry("dir/ポケモン.bin", Buffer.alloc(100_000, 7))];
  const { createHash } = await import("node:crypto");
  assert.deepEqual(readBack(zipParts(files)), files.map((f) => [f.name, f.size, createHash("sha256").update(f.data).digest("hex")]));
  assert.deepEqual(readBack(zipParts([])), []);
});

test("more than 65535 files", () => {
  const files = Array.from({ length: 66_000 }, (_, i) => entry(`f/${i}`, Buffer.from(String(i))));
  const back = readBack([Buffer.concat(zipParts(files))]);
  assert.equal(back.length, 66_000);
  assert.deepEqual(back.at(-1).slice(0, 2), ["f/65999", 5]);
});

test("files and offsets beyond 4 GiB use ZIP64 fields", () => {
  // Only the records are produced; the 5 GiB of data is described, not written.
  const size = 5 * 2 ** 30;
  const parts = zipParts([{ name: "big", size, crc: 1, data: null }, entry("after", Buffer.from("x"))]);
  const local = Buffer.from(parts[0]);
  assert.equal(local.readUInt32LE(18), 0xffffffff);
  assert.equal(local.readBigUInt64LE(30 + 3 + 4), BigInt(size));
  const second = Buffer.from(parts[5]);
  assert.equal(second.readUInt32LE(0), 0x02014b50);
  assert.equal(second.readUInt32LE(42), 0xffffffff);
  assert.equal(second.readBigUInt64LE(46 + 5 + 4), BigInt(size + local.length));
  const end = Buffer.from(parts.at(-1));
  assert.equal(end.readUInt32LE(0), 0x06064b50);
  assert.equal(end.readBigUInt64LE(24), 2n);
});
