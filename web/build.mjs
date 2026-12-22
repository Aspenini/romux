// Assembles the site: `node web/build.mjs [output folder]`.
// Builds Romux for WebAssembly first, unless ROMUX_WASM names a finished module.
import { execFileSync } from "node:child_process";
import { createHash } from "node:crypto";
import fs from "node:fs";
import path from "node:path";

const web = import.meta.dirname;
const root = path.dirname(web);
const out = path.resolve(process.argv[2] ?? path.join(root, "target/site"));
let wasm = process.env.ROMUX_WASM;
if (!wasm) {
  execFileSync("cargo", ["build", "--release", "--locked", "--target", "wasm32-wasip1", "-p", "romux-cli"], { cwd: root, stdio: "inherit" });
  wasm = path.join(process.env.CARGO_TARGET_DIR ?? path.join(root, "target"), "wasm32-wasip1/release/romux.wasm");
}
// Everything but the page itself goes into a folder named after its contents. A browser can
// then never combine cached parts of an older release with parts of this one.
const parts = ["style.css", "icon.svg", "app.js", "engine.js", "worker.js", "wasi.js", "storage.js", "zip.js", "text.js"]
  .map((f) => [f, fs.readFileSync(path.join(web, f))])
  .concat([["romux.wasm", fs.readFileSync(wasm)]]);
const hash = createHash("sha256");
for (const [name, bytes] of parts) hash.update(name).update(bytes);
const assets = `release-${hash.digest("hex").slice(0, 16)}`;

fs.mkdirSync(path.join(out, assets), { recursive: true });
for (const [name, bytes] of parts) fs.writeFileSync(path.join(out, assets, name), bytes);
const page = fs.readFileSync(path.join(web, "index.html"), "utf8");
const linked = page.replace(/(href|src)="(icon\.svg|style\.css|app\.js)"/g, `$1="${assets}/$2"`);
if (linked.split(assets).length !== 4) throw new Error("index.html no longer links its three assets as expected");
fs.writeFileSync(path.join(out, "index.html"), linked);
console.log(`site written to ${out}`);
