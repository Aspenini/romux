// Every conversion, through the web build: the result must be the file the native build writes.
//
// ROMUX_FIXTURES: folder written by the `export_fixtures` test. ROMUX_NATIVE: native binary.
import { test } from "node:test";
import assert from "node:assert/strict";
import fs from "node:fs";
import os from "node:os";
import path from "node:path";
import { execFileSync } from "node:child_process";
import { DiskSource, ROOT, digest, digestFile, files, romux, workspace } from "./harness.mjs";

const fixtures = process.env.ROMUX_FIXTURES ?? path.join(ROOT, "target/web-fixtures");
const native = process.env.ROMUX_NATIVE ?? path.join(ROOT, `target/release/romux${process.platform === "win32" ? ".exe" : ""}`);
const list = fs.readFileSync(path.join(fixtures, "list.tsv"), "utf8").split("\n").map((l) => l.split("\t"));

test("the fixtures cover the conversion table", async () => {
  const declared = (await romux(workspace(), "--json", "formats")).json().metadata.conversions.map((c) => `${c.from}-${c.to}`);
  const missing = declared.filter((d) => !list.some(([name]) => name === d)).sort();
  assert.deepEqual(missing, ["wii.wbfs-wii.iso", "wii.wbfs-wii.rvz", "wii.wia-gamecube.iso", "wii.wia-wii.iso", "xbox360.stfs-xbox360.xiso"]);
});

for (const [name, from, to, input] of list) {
  test(`${from} to ${to}`, async () => {
    const dir = path.join(fixtures, name);
    const inputs = fs.readdirSync(dir);
    const vfs = workspace({ keys: new DiskSource(path.join(fixtures, "test.keys")) });
    for (const f of inputs) vfs.addInput(f, new DiskSource(path.join(dir, f)));
    const out = `out.${to.split(".").pop()}`;
    const args = (o) => ["--json", "convert", input, "--format", to, "-o", o, "--option", "level=3"];

    const plan = await romux(vfs, "--dry-run", "--key-file", "keys", ...args(out));
    assert.equal(plan.code, 0, plan.stdout);
    assert.deepEqual(files(vfs), [], "planning wrote something");

    const run = await romux(vfs, "--key-file", "keys", ...args(out));
    assert.equal(run.code, 0, run.stdout + run.stderr);
    assert.equal(run.json().status, "ok");

    const tmp = fs.mkdtempSync(path.join(os.tmpdir(), "romux-web-"));
    try {
      const expected = path.join(tmp, out);
      execFileSync(native, ["--key-file", path.join(fixtures, "test.keys"), ...args(expected)], { cwd: dir, stdio: "pipe" });
      assert.deepEqual(files(vfs), fs.readdirSync(tmp).sort(), "the two builds wrote different files");
      for (const f of files(vfs)) assert.equal(digest(vfs, f), digestFile(path.join(tmp, f)), `${f} differs from the native build`);
    } finally {
      fs.rmSync(tmp, { recursive: true });
    }

    const written = files(vfs).map((f) => digest(vfs, f));
    const again = await romux(vfs, "--key-file", "keys", ...args(out));
    assert.notEqual(again.code, 0, "an existing result was overwritten without permission");
    assert.deepEqual(files(vfs).map((f) => digest(vfs, f)), written);

    // Onto the input itself, with every permission given.
    const self = await romux(vfs, "--overwrite", "--key-file", "keys", ...args(input));
    assert.notEqual(self.code, 0, "the input was accepted as output");
    const kept = [...vfs.walk()].filter((f) => f.input).map((f) => f.path).sort();
    assert.deepEqual(kept, ["keys", ...inputs].sort(), "an input was replaced");
  });
}
