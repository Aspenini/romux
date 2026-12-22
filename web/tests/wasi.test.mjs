// What the program may and may not do to files in the web version.
import { test } from "node:test";
import assert from "node:assert/strict";
import { BytesSource, MemoryArena, Allocator } from "../storage.js";
import { VirtualFs } from "../wasi.js";
import { digest, files, romux, workspace } from "./harness.mjs";

const text = (s) => new BytesSource(new TextEncoder().encode(s));
const read = (vfs, name) => {
  const f = [...vfs.walk()].find((f) => f.path === name).scratch;
  const b = new Uint8Array(f.size);
  f.read(0, b);
  return Buffer.from(b);
};
const noise = (n) => {
  let x = 1;
  return new Uint8Array(n).map(() => ((x = (Math.imul(x, 1103515245) + 12345) >>> 0) >>> 16));
};
async function ok(vfs, ...args) {
  const r = await romux(vfs, ...args);
  assert.equal(r.code, 0, `${args.join(" ")}\n${r.stdout}${r.stderr}`);
  return r;
}
async function iso(tree) {
  const vfs = workspace(Object.fromEntries(Object.entries(tree).map(([k, v]) => [`tree/${k}`, new BytesSource(v)])));
  await ok(vfs, "disc", "repack", "tree", "-o", "disc.iso");
  return new Uint8Array(read(vfs, "disc.iso"));
}

test("a folder survives repack, compression and extraction", async () => {
  const tree = { "a.txt": Buffer.from("alpha"), "empty": new Uint8Array(0), "dir/deep/b.bin": noise(2_500_001) };
  const vfs = workspace({ "disc.iso": new BytesSource(await iso(tree)) });
  await ok(vfs, "convert", "disc.iso", "--format", "disc.chd", "-o", "disc.chd");
  await ok(vfs, "verify", "disc.chd", "--level", "all");
  await ok(vfs, "convert", "disc.chd", "--format", "disc.iso9660", "-o", "back.iso");
  await ok(vfs, "extract", "back.iso", "-o", "out");
  for (const [name, bytes] of Object.entries(tree)) assert.ok(read(vfs, `out/${name}`).equals(Buffer.from(bytes)), name);
});

test("data beyond 4 GiB is found and read", async () => {
  // The smallest valid disc whose only file lies 5 GiB in: move its extent and pretend the
  // image is that large.
  const far = 5 * 2 ** 30;
  const payload = noise(300_000);
  const image = Buffer.from(await iso({ "FAR.BIN": payload }));
  const lba = Buffer.alloc(8);
  lba.writeUInt32LE(far / 2048, 0);
  lba.writeUInt32BE(far / 2048, 4);
  const names = [Buffer.from("FAR.BIN"), Buffer.from("FAR.BIN", "utf16le").swap16()];
  let patched = 0;
  for (const name of names) {
    for (let at = image.indexOf(name); at >= 0; at = image.indexOf(name, at + 1)) {
      const record = at - 33;
      if (image.readUInt32LE(record + 10) !== payload.length) continue;
      lba.copy(image, record + 2);
      patched++;
    }
  }
  assert.ok(patched > 0);
  const source = {
    size: far + 302_080,
    read(offset, length) {
      const b = new Uint8Array(length);
      if (offset < image.length) b.set(image.subarray(offset, offset + length));
      for (let i = Math.max(0, far - offset); i < length && offset + i - far < payload.length; i++) b[i] = payload[offset + i - far];
      return b;
    },
  };
  const vfs = workspace({ "big.iso": source });
  await ok(vfs, "extract", "big.iso", "-o", "out");
  assert.ok(read(vfs, "out/FAR.BIN").equals(Buffer.from(payload)));
});

test("inputs cannot be changed, replaced by name or deleted", async () => {
  const image = await iso({ "disc.iso": Buffer.from("evil"), "b.txt": Buffer.from("b") });
  const before = Buffer.from(image).toString("hex", 0, 65536);
  const vfs = workspace({ "disc.iso": new BytesSource(image) });
  // The disc holds a file with its own name; extracting in place must not replace it.
  const r = await romux(vfs, "--overwrite", "extract", "disc.iso", "-o", ".");
  assert.notEqual(r.code, 0);
  assert.match(r.stderr, /would overwrite the input/);
  assert.ok([...vfs.walk()].some((f) => f.path === "disc.iso" && f.input));
  assert.equal(Buffer.from(image).toString("hex", 0, 65536), before);
  assert.ok(!files(vfs).some((f) => f.includes("romux-")), "staging files were left behind");
});

test("a full disk is reported and leaves nothing", async () => {
  const vfs = new VirtualFs(new MemoryArena(600_000), new Allocator());
  vfs.addInput("disc.iso", new BytesSource(await iso({ "b.bin": noise(3_000_000) })));
  const r = await romux(vfs, "--json", "psp", "compress", "disc.iso", "-o", "x.cso");
  assert.notEqual(r.code, 0);
  assert.equal(r.json().status, "error");
  assert.deepEqual(files(vfs), []);
  assert.equal(vfs.allocator.end, 0, "space was not given back");
});

test("an input that stops being readable stops the command", async () => {
  const image = await iso({ "b.bin": noise(3_000_000) });
  let reads = 0;
  const vfs = workspace({ "disc.iso": { size: image.length, read: (o, n) => (reads++ > 1 ? new Uint8Array(0) : image.slice(o, o + n)) } });
  await assert.rejects(romux(vfs, "psp", "compress", "disc.iso", "-o", "x.cso"), /could not be read completely/);
  assert.deepEqual(files(vfs), []);
});

test("paths stay inside the workspace", async () => {
  const vfs = workspace({ "a.txt": text("a") });
  for (const p of ["../a.txt", "/../../a.txt", "x/../../a.txt"]) assert.notEqual((await romux(vfs, "probe", p)).code, 0, p);
  assert.notEqual((await romux(vfs, "probe", "nothere")).code, 0);
});

test("folders are listed completely", async () => {
  const names = Array.from({ length: 700 }, (_, i) => `d/file with a rather long name ${"x".repeat(i % 90)} ${i}.sfc`);
  const vfs = workspace(Object.fromEntries(names.map((n) => [n, text(n)])));
  const r = (await ok(vfs, "--json", "scan", "d", "--recursive")).json();
  const seen = JSON.stringify(r);
  for (const n of names) assert.ok(seen.includes(n.slice(2)), n);
});

test("results do not depend on the run", async () => {
  const image = await iso({ "b.bin": noise(900_000) });
  const once = async () => {
    const vfs = workspace({ "disc.iso": new BytesSource(image) });
    await ok(vfs, "convert", "disc.iso", "--format", "disc.chd", "-o", "d.chd");
    return digest(vfs, "d.chd");
  };
  assert.equal(await once(), await once());
});
