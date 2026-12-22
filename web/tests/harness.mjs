// Runs the web build of Romux outside a browser, over in-memory storage.
import fs from "node:fs";
import path from "node:path";
import { createHash } from "node:crypto";
import { runWasi, VirtualFs } from "../wasi.js";
import { Allocator, MemoryArena } from "../storage.js";

export const ROOT = path.resolve(import.meta.dirname, "../..");
export const WASM = process.env.ROMUX_WASM ?? path.join(ROOT, "target/wasm32-wasip1/release/romux.wasm");
export const module = new WebAssembly.Module(fs.readFileSync(WASM));

/** Reads a real file piece by piece, as a dropped file is read in the browser. */
export class DiskSource {
  constructor(file) {
    this.fd = fs.openSync(file, "r");
    this.size = fs.fstatSync(this.fd).size;
  }
  read(offset, length) {
    const b = new Uint8Array(length);
    const n = fs.readSync(this.fd, b, 0, length, offset);
    return b.subarray(0, n);
  }
}

export function workspace(inputs = {}) {
  const vfs = new VirtualFs(new MemoryArena(), new Allocator());
  for (const [name, source] of Object.entries(inputs)) vfs.addInput(name, source);
  return vfs;
}

export async function romux(vfs, ...args) {
  const out = [];
  const err = [];
  const faults = [];
  const code = await runWasi(module, {
    args: ["romux", ...args],
    fs: vfs,
    stdout: (b) => out.push(b),
    stderr: (b) => err.push(b),
    onError: (e) => faults.push(e),
  });
  if (faults.length) throw faults[0];
  const stdout = Buffer.concat(out).toString();
  return { code, stdout, stderr: Buffer.concat(err).toString(), json: () => JSON.parse(stdout) };
}

export function files(vfs) {
  return [...vfs.walk()].filter((f) => f.scratch).map((f) => f.path).sort();
}

export function digest(vfs, name) {
  const f = [...vfs.walk()].find((f) => f.path === name);
  if (!f?.scratch) throw new Error(`${name} was not written`);
  const h = createHash("sha256");
  const b = new Uint8Array(1 << 22);
  for (let at = 0; at < f.scratch.size; at += b.length) {
    const part = b.subarray(0, Math.min(b.length, f.scratch.size - at));
    f.scratch.read(at, part);
    h.update(part);
  }
  return h.digest("hex");
}

export function digestFile(file) {
  const s = new DiskSource(file);
  const h = createHash("sha256");
  for (let at = 0; at < s.size; at += 1 << 22) h.update(s.read(at, Math.min(1 << 22, s.size - at)));
  fs.closeSync(s.fd);
  return h.digest("hex");
}
