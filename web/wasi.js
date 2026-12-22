// The small part of WASI preview 1 that Romux uses, over a virtual file system.
//
// Files that existed before the command are read-only here, whatever the program asks for:
// it can create files and replace a name, but never change the bytes of an input.

import { BlockCache, ScratchFile, NoSpace } from "./storage.js";

const E = {
  OK: 0, ACCES: 2, BADF: 8, EXIST: 20, INVAL: 28, IO: 29, ISDIR: 31, NOENT: 44, NOSPC: 51,
  NOTDIR: 54, NOTEMPTY: 55, SPIPE: 70, NOTCAPABLE: 76,
};
const TYPE = { CHAR: 2, DIR: 3, FILE: 4 };
const CREAT = 1, DIRECTORY = 2, EXCL = 4, TRUNC = 8;
const RIGHT_WRITE = 1n << 6n;
const ALL_RIGHTS = (1n << 30n) - 1n;
const RIGHTS_SEEK_TELL = (1n << 2n) | (1n << 5n);

class Errno extends Error {
  constructor(code) {
    super(`errno ${code}`);
    this.code = code;
  }
}
class Exit extends Error {
  constructor(code) {
    super(`exit ${code}`);
    this.code = code;
  }
}

/** A tree of directories and files. */
export class VirtualFs {
  constructor(arena, allocator) {
    this.arena = arena;
    this.allocator = allocator;
    this.nextId = 1;
    this.cache = new BlockCache();
    this.root = this.dir();
  }
  dir() {
    return { id: this.nextId++, children: new Map(), mtime: Date.now() };
  }
  static split(path) {
    const out = [];
    for (const c of path.split("/")) {
      if (c === "" || c === ".") continue;
      if (c === "..") {
        if (!out.length) throw new Errno(E.NOTCAPABLE);
        out.pop();
      } else out.push(c);
    }
    return out;
  }
  /** `{ parent, name, node }`; the parent must exist, the node may not. */
  lookup(base, path) {
    const parts = VirtualFs.split(base ? `${base}/${path}` : path);
    if (!parts.length) return { parent: null, name: "", node: this.root, parts };
    const name = parts[parts.length - 1];
    let parent = this.root;
    for (const p of parts.slice(0, -1)) {
      parent = parent.children.get(p);
      if (!parent) throw new Errno(E.NOENT);
      if (!parent.children) throw new Errno(E.NOTDIR);
    }
    return { parent, name, node: parent.children.get(name), parts };
  }
  mkdirs(path) {
    let d = this.root;
    for (const p of VirtualFs.split(path)) {
      let n = d.children.get(p);
      if (!n) d.children.set(p, (n = this.dir()));
      if (!n.children) throw new Error(`${path}: not a folder`);
      d = n;
    }
    return d;
  }
  /** Add a read-only file. */
  addInput(path, source, mtime = 0) {
    const parts = VirtualFs.split(path);
    const name = parts.pop();
    const d = this.mkdirs(parts.join("/"));
    if (d.children.has(name)) throw new Error(`${path} exists twice`);
    d.children.set(name, { id: this.nextId++, source, size: source.size, mtime });
  }
  /** Every directory and file: `{ path, dir }`, `{ path, input }` or `{ path, scratch }`. */
  *walk(d = this.root, prefix = "") {
    for (const [name, n] of d.children) {
      const path = prefix + name;
      if (n.children) {
        yield { path, dir: true };
        yield* this.walk(n, `${path}/`);
      } else if (n.scratch) yield { path, scratch: n.scratch, mtime: n.mtime };
      else yield { path, input: n.source };
    }
  }
}

const utf8 = new TextDecoder("utf-8", { fatal: true });
const enc = new TextEncoder();

/**
 * Run a command to completion.
 * `io`: `{ args, fs, stdout(bytes), stderr(bytes), env }`. Resolves to the exit code; a trap throws.
 */
export async function runWasi(module, io) {
  const { fs } = io;
  const args = io.args.map((a) => enc.encode(`${a}\0`));
  const env = Object.entries(io.env ?? {}).map(([k, v]) => enc.encode(`${k}=${v}\0`));
  let memory;
  const mem = () => new DataView(memory.buffer);
  const bytes = (p, n) => new Uint8Array(memory.buffer, p, n);
  const str = (p, n) => {
    try {
      return utf8.decode(bytes(p, n));
    } catch {
      throw new Errno(E.INVAL);
    }
  };

  const fds = new Map([
    [0, { read: () => 0, tty: true }],
    [1, { write: io.stdout, tty: false }],
    [2, { write: io.stderr, tty: true }],
    [3, { node: fs.root, path: "", preopen: "/" }],
  ]);
  const get = (fd) => {
    const f = fds.get(fd);
    if (!f) throw new Errno(E.BADF);
    return f;
  };
  const getDir = (fd) => {
    const f = get(fd);
    if (!f.node?.children) throw new Errno(E.NOTDIR);
    return f;
  };
  const at = (fd, p, n) => fs.lookup(getDir(fd).path, str(p, n));
  const isScratch = (n) => n.scratch !== undefined;
  const sizeOf = (n) => (n.children ? 0 : isScratch(n) ? n.scratch.size : n.size);
  // Dropped once nothing names it and nothing has it open.
  const drop = (n) => {
    if (isScratch(n) && n.unlinked && !n.open) n.scratch.discard();
  };

  const filestat = (p, n) => {
    const m = mem();
    const t = BigInt(Math.trunc(n?.mtime ?? 0)) * 1000000n;
    m.setBigUint64(p, 1n, true);
    m.setBigUint64(p + 8, BigInt(n?.id ?? 0), true);
    m.setBigUint64(p + 16, 0n, true);
    m.setUint8(p + 16, !n ? TYPE.CHAR : n.children ? TYPE.DIR : TYPE.FILE);
    m.setBigUint64(p + 24, 1n, true);
    m.setBigUint64(p + 32, BigInt(n ? sizeOf(n) : 0), true);
    for (const o of [40, 48, 56]) m.setBigUint64(p + o, t, true);
  };
  const strings = (list) => ({
    sizes(count, size) {
      mem().setUint32(count, list.length, true);
      mem().setUint32(size, list.reduce((a, b) => a + b.length, 0), true);
    },
    get(ptrs, buf) {
      for (const s of list) {
        mem().setUint32(ptrs, buf, true);
        bytes(buf, s.length).set(s);
        ptrs += 4;
        buf += s.length;
      }
    },
  });
  /** Calls `fn(view)` for each buffer until one is not filled or drained completely. */
  const vectors = (iovs, count, fn) => {
    let total = 0;
    for (let i = 0; i < count; i++) {
      const p = mem().getUint32(iovs + i * 8, true);
      const n = mem().getUint32(iovs + i * 8 + 4, true);
      if (!n) continue;
      const done = fn(bytes(p, n));
      total += done;
      if (done < n) break;
    }
    return total;
  };

  const calls = {
    args_sizes_get: strings(args).sizes,
    args_get: strings(args).get,
    environ_sizes_get: strings(env).sizes,
    environ_get: strings(env).get,
    clock_time_get(id, _precision, out) {
      const ms = id === 0 ? Date.now() : performance.now();
      mem().setBigUint64(out, BigInt(Math.round(ms * 1e6)), true);
    },
    random_get(p, n) {
      for (let i = 0; i < n; i += 65536) crypto.getRandomValues(bytes(p + i, Math.min(65536, n - i)));
    },
    proc_exit(code) {
      throw new Exit(code);
    },

    fd_close(fd) {
      const f = get(fd);
      if (fd <= 3) throw new Errno(E.BADF);
      fds.delete(fd);
      if (f.node && !f.node.children) {
        f.node.open--;
        if (!f.node.open && isScratch(f.node)) f.node.scratch.trim();
        drop(f.node);
      }
    },
    fd_fdstat_get(fd, p) {
      const f = get(fd);
      const m = mem();
      const type = f.node ? (f.node.children ? TYPE.DIR : TYPE.FILE) : f.tty ? TYPE.CHAR : TYPE.FILE;
      for (let i = 0; i < 24; i++) m.setUint8(p + i, 0);
      m.setUint8(p, type);
      m.setBigUint64(p + 8, f.node ? ALL_RIGHTS : ALL_RIGHTS & ~RIGHTS_SEEK_TELL, true);
      m.setBigUint64(p + 16, ALL_RIGHTS, true);
    },
    fd_filestat_get(fd, p) {
      filestat(p, get(fd).node);
    },
    fd_filestat_set_size(fd, size) {
      const f = get(fd);
      if (!f.writable) throw new Errno(E.INVAL);
      f.node.scratch.resize(Number(size));
      f.node.mtime = Date.now();
    },
    fd_prestat_get(fd, p) {
      const f = get(fd);
      if (f.preopen === undefined) throw new Errno(E.BADF);
      mem().setUint32(p, 0, true);
      mem().setUint32(p + 4, f.preopen.length, true);
    },
    fd_prestat_dir_name(fd, p, n) {
      bytes(p, n).set(enc.encode(get(fd).preopen).subarray(0, n));
    },
    fd_sync(fd) {
      if (get(fd).writable) fs.arena.flush();
    },
    fd_read(fd, iovs, count, out) {
      const f = get(fd);
      if (f.node?.children) throw new Errno(E.ISDIR);
      if (!f.node) {
        if (!f.read) throw new Errno(E.BADF);
        return void mem().setUint32(out, 0, true);
      }
      const n = vectors(iovs, count, (buf) => {
        const left = sizeOf(f.node) - f.pos;
        if (left <= 0) return 0;
        const part = buf.subarray(0, Math.min(buf.length, left));
        if (isScratch(f.node)) f.node.scratch.read(f.pos, part);
        else fs.cache.read(f.node.id, f.node.source, f.pos, part);
        f.pos += part.length;
        return part.length;
      });
      mem().setUint32(out, n, true);
    },
    fd_write(fd, iovs, count, out) {
      const f = get(fd);
      if (f.node && !f.writable) throw new Errno(E.BADF);
      if (!f.node && !f.write) throw new Errno(E.BADF);
      const n = vectors(iovs, count, (buf) => {
        if (f.write) f.write(buf.slice());
        else {
          f.node.scratch.write(f.pos, buf);
          f.pos += buf.length;
          f.node.mtime = Date.now();
        }
        return buf.length;
      });
      mem().setUint32(out, n, true);
    },
    fd_seek(fd, offset, whence, out) {
      const f = get(fd);
      if (!f.node || f.node.children) throw new Errno(E.SPIPE);
      const base = whence === 0 ? 0 : whence === 1 ? f.pos : whence === 2 ? sizeOf(f.node) : NaN;
      const pos = base + Number(offset);
      if (!Number.isSafeInteger(pos) || pos < 0) throw new Errno(E.INVAL);
      f.pos = pos;
      mem().setBigUint64(out, BigInt(pos), true);
    },
    fd_readdir(fd, buf, len, cookie, used) {
      const f = getDir(fd);
      const list = [[".", f.node], ["..", f.node], ...f.node.children];
      let pos = 0;
      for (let i = Number(cookie); i < list.length && pos < len; i++) {
        const [name, node] = list[i];
        const raw = enc.encode(name);
        const rec = new Uint8Array(24 + raw.length);
        const v = new DataView(rec.buffer);
        v.setBigUint64(0, BigInt(i + 1), true);
        v.setBigUint64(8, BigInt(node.id), true);
        v.setUint32(16, raw.length, true);
        v.setUint8(20, node.children ? TYPE.DIR : TYPE.FILE);
        rec.set(raw, 24);
        const n = Math.min(rec.length, len - pos);
        bytes(buf + pos, n).set(rec.subarray(0, n));
        pos += n;
      }
      mem().setUint32(used, pos, true);
    },

    path_open(fd, _dirflags, p, n, oflags, rights, _inheriting, _fdflags, out) {
      const { parent, name, node: found, parts } = at(fd, p, n);
      const write = (rights & RIGHT_WRITE) !== 0n;
      let node = found;
      if (node) {
        if (oflags & CREAT && oflags & EXCL) throw new Errno(E.EXIST);
        if (oflags & DIRECTORY && !node.children) throw new Errno(E.NOTDIR);
        if (write || oflags & TRUNC) {
          if (node.children) throw new Errno(E.ISDIR);
          if (!isScratch(node)) throw new Errno(E.ACCES);
          if (oflags & TRUNC) node.scratch.resize(0);
        }
      } else {
        if (!(oflags & CREAT) || oflags & DIRECTORY) throw new Errno(E.NOENT);
        node = { id: fs.nextId++, scratch: new ScratchFile(fs.arena, fs.allocator), mtime: Date.now() };
        parent.children.set(name, node);
      }
      if (!node.children) node.open = (node.open ?? 0) + 1;
      let next = 4;
      while (fds.has(next)) next++;
      fds.set(next, { node, path: parts.join("/"), pos: 0, writable: write });
      mem().setUint32(out, next, true);
    },
    path_filestat_get(fd, _flags, p, n, out) {
      const { node } = at(fd, p, n);
      if (!node) throw new Errno(E.NOENT);
      filestat(out, node);
    },
    path_create_directory(fd, p, n) {
      const { parent, name, node } = at(fd, p, n);
      if (node) throw new Errno(E.EXIST);
      parent.children.set(name, fs.dir());
    },
    path_readlink(fd, p, n) {
      // There are no symbolic links here.
      throw new Errno(at(fd, p, n).node ? E.INVAL : E.NOENT);
    },
    path_unlink_file(fd, p, n) {
      const { parent, name, node } = at(fd, p, n);
      if (!node) throw new Errno(E.NOENT);
      if (node.children) throw new Errno(E.ISDIR);
      if (!isScratch(node)) throw new Errno(E.ACCES);
      parent.children.delete(name);
      node.unlinked = true;
      drop(node);
    },
    path_rename(fd, p, n, fd2, p2, n2) {
      const from = at(fd, p, n);
      const to = at(fd2, p2, n2);
      if (!from.node) throw new Errno(E.NOENT);
      if (!from.parent || !to.parent) throw new Errno(E.ACCES);
      if (from.node.children || !isScratch(from.node)) throw new Errno(E.ACCES);
      if (to.node === from.node) return;
      if (to.node?.children) throw new Errno(E.ISDIR);
      from.parent.children.delete(from.name);
      to.parent.children.set(to.name, from.node);
      if (to.node) {
        to.node.unlinked = true;
        drop(to.node);
      }
    },
  };

  const imports = {};
  for (const [name, fn] of Object.entries(calls)) {
    imports[name] = (...a) => {
      try {
        fn(...a);
        return E.OK;
      } catch (e) {
        if (e instanceof Errno) return e.code;
        if (e instanceof NoSpace) return E.NOSPC;
        if (e instanceof Exit || e instanceof WebAssembly.RuntimeError) throw e;
        io.onError?.(e);
        return E.IO;
      }
    };
  }
  const instance = await WebAssembly.instantiate(module, { wasi_snapshot_preview1: imports });
  memory = instance.exports.memory;
  try {
    instance.exports._start();
    return 0;
  } catch (e) {
    if (e instanceof Exit) return e.code;
    throw e;
  }
}
