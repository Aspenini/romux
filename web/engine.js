// Starts commands in a worker, one after the other, and looks after scratch storage.

const PREFIX = "romux-scratch-";

export class Cancelled extends Error {}

export class Engine {
  constructor(onState) {
    this.onState = onState;
    this.queue = Promise.resolve();
    this.waiting = 0;
    this.worker = null;
    this.module = null;
    this.session = `${PREFIX}${crypto.randomUUID()}`;
    this.count = 0;
    this.disk = false;
  }

  /** Fetch and compile Romux, and find out where results can be stored. */
  async start(url) {
    const [module] = await Promise.all([this.compile(url), this.findStorage()]);
    this.module = module;
  }
  async compile(url) {
    const response = await fetch(url);
    if (!response.ok) throw new Error(`the server answered ${response.status}`);
    try {
      return await WebAssembly.compileStreaming(response.clone());
    } catch (e) {
      if (e instanceof WebAssembly.CompileError) throw e;
      return WebAssembly.compile(await response.arrayBuffer());
    }
  }
  async findStorage() {
    try {
      // Held while this page is open: it tells other tabs which scratch files are in use.
      await new Promise((resolve) => navigator.locks.request(this.session, () => (resolve(), new Promise(() => {}))));
      const root = await navigator.storage.getDirectory();
      const held = new Set((await navigator.locks.query()).held.map((l) => l.name));
      for await (const name of root.keys()) {
        if (name.startsWith(PREFIX) && !held.has(name.slice(0, this.session.length))) await root.removeEntry(name, { recursive: true }).catch(() => {});
      }
      // Only a worker may open such a file for writing in place, so ask one to try.
      const probe = `${this.session}-probe`;
      this.disk = await this.send({ type: "probe", scratch: probe });
      await this.release(probe);
    } catch {
      this.disk = false; // Private windows often have no such storage.
    }
  }

  async release(scratch) {
    if (!scratch) return;
    const root = await navigator.storage.getDirectory();
    // A stopped worker lets go of its file a moment later.
    for (let i = 0; i < 40; i++) {
      try {
        return await root.removeEntry(scratch, { recursive: true });
      } catch (e) {
        if (e.name === "NotFoundError") return;
        await new Promise((r) => setTimeout(r, 100));
      }
    }
  }

  /** `{ code, stdout, stderr, fault, created, kept, scratch }` once it is this command's turn. */
  run(label, args, files, { writes = true } = {}) {
    return this.enqueue(label, () => {
      const scratch = this.disk && writes ? `${this.session}-${this.count++}` : null;
      const message = { type: "run", module: this.module, args, files, scratch };
      return this.send(message).then(
        (r) => {
          if (!r.created.length) this.release(scratch);
          return { ...r, scratch };
        },
        (e) => {
          this.release(scratch);
          throw e;
        },
      );
    });
  }
  zip(label, files) {
    return this.enqueue(label, () => this.send({ type: "zip", files })).then((r) => r.blob);
  }
  enqueue(label, start) {
    this.waiting++;
    const job = this.queue.then(() => {
      this.onState({ busy: true, label });
      return start();
    });
    const done = () => {
      this.waiting--;
      if (!this.waiting) this.onState({ busy: false });
    };
    this.queue = job.then(done, done);
    return job;
  }
  send(message) {
    return new Promise((resolve, reject) => {
      this.worker ??= new Worker(new URL("./worker.js", import.meta.url), { type: "module" });
      const drop = (e) => {
        this.worker?.terminate();
        this.worker = null;
        this.stop = null;
        reject(e);
      };
      this.stop = () => drop(new Cancelled("Cancelled. Nothing was kept."));
      this.worker.onerror = (e) => drop(new Error(e.message || "the background worker could not start"));
      this.worker.onmessage = ({ data }) => {
        if (data.type === "progress") return this.onState({ busy: true, progress: data });
        this.stop = null;
        // After a crash the instance is gone with its memory; start afresh to be safe.
        if (data.type === "failed") return drop(new Error(data.message));
        resolve(data.result);
      };
      this.worker.postMessage(message);
    });
  }
  cancel() {
    this.stop?.();
  }
}
