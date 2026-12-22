// Runs one Romux command (or builds one ZIP) at a time, away from the page.
//
// Every command writes to scratch storage of its own. The page keeps the result only if the
// command succeeded, so cancelling or failing can never damage what is already there.

import { Allocator, BlobSource, DiskArena, MemoryArena, SEGMENT } from "./storage.js";
import { VirtualFs, runWasi } from "./wasi.js";
import { crc32, zipParts } from "./zip.js";

const ZEROS = 1 << 24;
const text = new TextDecoder();
const post = (type, data) => self.postMessage({ type, ...data });

async function openArena(name) {
  if (!name) return { arena: new MemoryArena() };
  const root = await navigator.storage.getDirectory();
  const folder = await root.getDirectoryHandle(name, { create: true });
  const { quota } = await navigator.storage.estimate();
  const files = await Promise.all(
    Array.from({ length: Math.min(64, Math.ceil(quota / SEGMENT) + 1) }, (_, i) => folder.getFileHandle(`${i}`, { create: true })),
  );
  return { arena: new DiskArena(await Promise.all(files.map((f) => f.createSyncAccessHandle()))), files };
}

/** The finished file as a Blob that refers to scratch storage instead of copying it. */
function toBlob(scratch, backing, zeros) {
  const parts = [];
  let at = 0;
  const hole = (n) => {
    for (; n > 0; n -= ZEROS) parts.push(n >= ZEROS ? zeros : zeros.slice(0, n));
  };
  for (const [offset, length, pos] of scratch.layout()) {
    hole(offset - at);
    parts.push(...backing(pos, length));
    at = offset + length;
  }
  hole(scratch.size - at);
  const blob = new Blob(parts);
  if (blob.size !== scratch.size) throw new Error("a result was assembled with the wrong size");
  return blob;
}

/** Splits Romux's terminal progress line from everything else it prints. */
function stderrReader() {
  let pending = "";
  let log = "";
  return {
    push(bytes) {
      pending += text.decode(bytes, { stream: true });
      const pieces = pending.split(/(?=\r\x1b\[2K)|\n/);
      pending = pieces.pop();
      for (const p of pieces) this.line(p);
      if (pending.startsWith("\r\x1b[2K")) this.line(pending, true);
    },
    line(p, open = false) {
      const m = /^\r\x1b\[2K\[(.+?)\]\s+(?:([\d.]+)%|\.\.\.)\s*(\S+ \S+)?\s?(.*)$/.exec(p);
      if (m) post("progress", { phase: m[1], percent: m[2] === undefined ? null : Number(m[2]), done: m[3], item: m[4] });
      else if (!open && p.replace("\r\x1b[2K", "")) log += `${p.replace("\r\x1b[2K", "")}\n`;
    },
    end() {
      if (pending) this.line(pending);
      return log;
    },
  };
}

async function run({ module, args, files, scratch }) {
  const { arena, files: segments } = await openArena(scratch);
  let closed = false;
  try {
    const fs = new VirtualFs(arena, new Allocator());
    for (const f of files) fs.addInput(f.path, new BlobSource(f.blob), f.mtime);
    const out = [];
    const err = stderrReader();
    let fault = null;
    const code = await runWasi(module, {
      args: ["romux", ...args],
      fs,
      stdout: (b) => out.push(b),
      stderr: (b) => err.push(b),
      onError: (e) => (fault ??= e),
    });
    const stdout = await new Blob(out).text();
    const result = { code, stdout, stderr: err.end(), fault: fault && String(fault.message ?? fault), created: [], kept: [] };
    if (code === 0) {
      arena.flush();
      arena.close();
      closed = true;
      const zeros = new Blob([new Uint8Array(ZEROS)]);
      let backing;
      if (segments) {
        const whole = await Promise.all(segments.map((f) => f.getFile()));
        backing = (pos, length) => arena.pieces(pos, length).map(([index, from, n]) => whole[index].slice(from, from + n));
      } else {
        backing = (pos, length) => {
          const parts = [];
          arena.each(pos, length, (index, from, n) => parts.push(arena.chunks.get(index).subarray(from, from + n)));
          return parts;
        };
      }
      for (const n of fs.walk()) {
        if (n.scratch) result.created.push({ path: n.path, blob: toBlob(n.scratch, backing, zeros), mtime: n.mtime });
        else if (n.input) result.kept.push(n.path);
      }
    }
    post("done", { result });
  } finally {
    if (!closed) arena.close();
  }
}

/** Whether scratch files work here at all. */
async function probe({ scratch }) {
  const { arena } = await openArena(scratch);
  const b = new Uint8Array([1, 2, 3]);
  try {
    arena.write(5, b);
    arena.read(5, b);
  } finally {
    arena.close();
  }
  post("done", { result: b.join() === "1,2,3" });
}

async function zip({ files }) {
  const reader = new FileReaderSync();
  const total = files.reduce((n, f) => n + f.blob.size, 0) || 1;
  let done = 0;
  const entries = files.map((f) => {
    let crc = 0;
    for (let at = 0; at < f.blob.size; at += 1 << 22) {
      const b = new Uint8Array(reader.readAsArrayBuffer(f.blob.slice(at, at + (1 << 22))));
      crc = crc32(b, crc);
      done += b.length;
      post("progress", { phase: "Packing ZIP", percent: (done * 100) / total, item: f.path });
    }
    return { name: f.path, size: f.blob.size, crc, data: f.blob };
  });
  post("done", { result: { blob: new Blob(zipParts(entries), { type: "application/zip" }) } });
}

self.onmessage = async ({ data }) => {
  try {
    await { probe, run, zip }[data.type](data);
  } catch (e) {
    post("failed", { message: String(e?.message ?? e) });
  }
};
