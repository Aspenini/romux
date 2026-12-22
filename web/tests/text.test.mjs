import { test } from "node:test";
import assert from "node:assert/strict";
import { extension, freeName, operand, size, splitCommand, stem } from "../text.js";

test("sizes", () => {
  assert.equal(size(0), "0 B");
  assert.equal(size(1023), "1023 B");
  assert.equal(size(1536), "1.50 KiB");
  assert.equal(size(4.7e9), "4.38 GiB");
});

test("command lines", () => {
  assert.deepEqual(splitCommand(`convert "my game.iso" -o 'a "b".chd' ""`), ["convert", "my game.iso", "-o", 'a "b".chd', ""]);
  assert.deepEqual(splitCommand("  "), []);
  assert.throws(() => splitCommand('probe "x'), /closing/);
});

test("result names never reuse an existing name", () => {
  assert.equal(freeName("a.iso", []), "a.iso");
  assert.equal(freeName("a.iso", ["A.ISO"]), "a (2).iso");
  assert.equal(freeName("a.iso", ["a.iso", "a (2).iso"]), "a (3).iso");
  assert.equal(freeName("a", ["a/b.txt"]), "a (2)");
  assert.equal(freeName("a.xiso.iso", ["a.xiso.iso"]), "a (2).xiso.iso");
  assert.equal(freeName("a.cue", ["a.bin"]), "a (2).cue");
  assert.equal(freeName("v1.2 game.chd", []), "v1.2 game.chd");
  assert.equal(freeName(".hidden", [".hidden"]), " (2).hidden");
});

test("names", () => {
  assert.equal(stem("x/Game v1.0.iso"), "Game v1.0");
  assert.equal(stem("Game.xiso.iso"), "Game");
  assert.equal(stem("noext"), "noext");
  assert.equal(extension("disc.iso9660"), "iso");
  assert.equal(extension("switch.nsz"), "nsz");
  assert.equal(operand("-x.iso"), "./-x.iso");
  assert.equal(operand("x.iso"), "x.iso");
});
