// The page. It decides which command to run and shows the answer; Romux itself, compiled to
// WebAssembly, does everything else.

import { Cancelled, Engine } from "./engine.js";
import { extension, freeName, operand, size, splitCommand, stem } from "./text.js";

const $ = (id) => document.getElementById(id);
const KEYS = ".romux/keys.txt";
const PAGE = 200;

/** path → { path, blob, mtime, origin: "added" | "result", scratch, saved } */
const files = new Map();
/** path → { state: "wait" | "ok" | "error", ... } from `inspect`. */
const facts = new Map();
let conversions = [];
let formatNames = new Map();
let keys = null;
let selected = null; // a path, or a folder name
let ready = false;

/** Build an element. Strings become text, never markup. */
function el(tag, props = {}, ...children) {
  const n = document.createElement(tag);
  for (const [k, v] of Object.entries(props)) {
    if (v === undefined || v === null || v === false) continue;
    if (k.startsWith("on")) n.addEventListener(k.slice(2), v);
    else if (k === "class") n.className = v;
    else if (k in n && typeof v !== "string") n[k] = v;
    else n.setAttribute(k, v === true ? "" : v);
  }
  n.append(...children.flat().filter((c) => c !== null && c !== undefined && c !== false));
  return n;
}
const notice = (kind, ...children) => el("div", { class: `notice ${kind}`, role: kind === "bad" ? "alert" : "status" }, ...children);
const formatName = (id) => formatNames.get(id) ?? id;

// ---------------------------------------------------------------------------- running

const engine = new Engine(({ busy, label, progress }) => {
  $("status").hidden = !busy;
  if (label) {
    $("status-label").textContent = label;
    $("status-detail").textContent = "";
    $("status-bar").removeAttribute("value");
  }
  if (progress) {
    if (progress.percent === null) $("status-bar").removeAttribute("value");
    else $("status-bar").value = progress.percent;
    const parts = [progress.phase, progress.percent !== null && `${progress.percent.toFixed(0)}%`, progress.done, progress.item];
    $("status-detail").textContent = parts.filter(Boolean).join(" · ");
  }
});
$("cancel").onclick = () => engine.cancel();

/** Run a command over the current files and keep what it made. */
async function romux(label, args, { overwrite = false, writes = true } = {}) {
  const inputs = [...files.values()].map(({ path, blob, mtime }) => ({ path, blob, mtime }));
  if (keys) {
    inputs.push({ path: KEYS, blob: keys, mtime: 0 });
    if (!args.includes("--key-file")) args = ["--key-file", KEYS, ...args];
  }
  const r = await engine.run(label, args, inputs, { writes });
  if (r.code === 0) {
    const kept = new Set(r.kept);
    if (overwrite) for (const path of inputs.map((i) => i.path)) if (!kept.has(path)) forget(path);
    for (const c of r.created) {
      files.set(c.path, { ...c, origin: "result", scratch: r.scratch, saved: false });
      facts.delete(c.path);
    }
  }
  return r;
}

/** Like `romux`, for commands that answer in JSON. Throws `{ message, suggestion, code }`. */
async function ask(label, args) {
  const writes = !["formats", "inspect", "list", "verify"].includes(args[0]);
  const r = await romux(label, ["--json", ...args], { writes });
  let answer = null;
  try {
    answer = JSON.parse(r.stdout);
  } catch {
    // Reported below.
  }
  const d = answer?.diagnostics?.find((d) => d.severity === "error");
  if (r.fault) throw Object.assign(new Error(r.fault), { suggestion: "If the file was moved, renamed or edited, add it again." });
  if (!answer) throw new Error(r.stderr.trim() || `Romux stopped with code ${r.code}`);
  if (answer.status === "error") throw Object.assign(new Error(d?.message ?? "the command failed"), { suggestion: d?.suggestion, code: d?.code });
  return answer;
}

function problem(e) {
  if (e instanceof Cancelled) return notice("", el("p", {}, e.message));
  const needsKeys = e.code === "needs_key_material";
  return notice(
    "bad",
    el("p", {}, el("strong", {}, "That did not work: "), e.message),
    needsKeys
      ? el("p", {}, keys ? "Your key file does not hold the key this needs." : "This format is encrypted and needs keys that you supply.")
      : e.suggestion && !/--\w/.test(e.suggestion) && el("p", {}, `Hint: ${e.suggestion}`),
    needsKeys && el("button", { type: "button", onclick: () => $("keys").click() }, "Choose key file"),
  );
}

// ---------------------------------------------------------------------------- files

const paths = () => [...files.keys()];
const topOf = (path) => path.split("/")[0];
const inFolder = (folder) => paths().filter((p) => p.startsWith(`${folder}/`));
const isFolder = (name) => !files.has(name) && inFolder(name).length > 0;

function forget(path) {
  const f = files.get(path);
  if (!f) return;
  files.delete(path);
  facts.delete(path);
  if (f.scratch && ![...files.values()].some((o) => o.scratch === f.scratch)) engine.release(f.scratch);
}

/** `items`: `[{ path, blob }]` */
function add(items) {
  const renamed = new Map();
  let first = null;
  for (const { path, blob } of items) {
    const clean = path.split("/").filter((p) => p && p !== "." && p !== "..").join("/");
    if (!clean || topOf(clean) === ".romux") continue;
    const old = files.get(clean);
    if (old && old.blob.size === blob.size && old.mtime === blob.lastModified) {
      first ??= topOf(clean);
      continue;
    }
    const top = topOf(clean);
    if (!renamed.has(top)) renamed.set(top, freeName(top, paths()));
    const target = renamed.get(top) + clean.slice(top.length);
    files.set(target, { path: target, blob, mtime: blob.lastModified ?? 0, origin: "added", scratch: null, saved: true });
    first ??= renamed.get(top);
  }
  if (!first) return;
  select(first);
  for (const top of renamed.values()) if (files.has(top)) examine(top);
}

async function readDropped(transfer) {
  const out = [];
  const walk = async (entry, prefix) => {
    if (entry.isFile) {
      out.push({ path: prefix + entry.name, blob: await new Promise((ok, no) => entry.file(ok, no)) });
    } else {
      const reader = entry.createReader();
      for (;;) {
        const batch = await new Promise((ok, no) => reader.readEntries(ok, no));
        if (!batch.length) break;
        for (const e of batch) await walk(e, `${prefix}${entry.name}/`);
      }
    }
  };
  const entries = [...transfer.items].map((i) => i.webkitGetAsEntry?.()).filter(Boolean);
  if (!entries.length) return [...transfer.files].map((f) => ({ path: f.name, blob: f }));
  for (const e of entries) await walk(e, "");
  return out;
}

let depth = 0;
document.addEventListener("dragenter", () => (document.body.classList.add("over"), depth++));
document.addEventListener("dragleave", () => --depth || document.body.classList.remove("over"));
document.addEventListener("dragover", (e) => e.preventDefault());
document.addEventListener("drop", async (e) => {
  e.preventDefault();
  depth = 0;
  document.body.classList.remove("over");
  try {
    add(await readDropped(e.dataTransfer));
  } catch (err) {
    $("panel").prepend(problem(new Error(`the dropped files could not be read (${err.message})`)));
  }
});
$("pick").onclick = () => $("files").click();
$("pick-folder").onclick = () => $("folder").click();
$("files").onchange = (e) => (add([...e.target.files].map((f) => ({ path: f.name, blob: f }))), (e.target.value = ""));
$("folder").onchange = (e) => (add([...e.target.files].map((f) => ({ path: f.webkitRelativePath, blob: f }))), (e.target.value = ""));

$("pick-keys").onclick = () => $("keys").click();
$("keys").onchange = (e) => {
  if (e.target.files[0]) setKeys(e.target.files[0]);
  e.target.value = "";
};
$("drop-keys").onclick = () => setKeys(null);
function setKeys(file) {
  keys = file;
  $("key-state").textContent = file ? file.name : "None. Only encrypted formats need one.";
  $("drop-keys").hidden = !file;
  // What a file turned out to be may depend on the keys.
  facts.clear();
  for (const p of paths()) if (!p.includes("/")) examine(p);
  draw();
}

/** Identify a file in the background. */
async function examine(path) {
  if (!ready || facts.has(path)) return;
  const fact = { state: "wait" };
  facts.set(path, fact);
  try {
    const r = await ask(`Looking at ${path}`, ["inspect", operand(path)]);
    Object.assign(fact, { state: "ok", format: r.format, package: r.metadata.package, graph: r.metadata.content_graph, entries: r.metadata.entry_count, warnings: r.warnings });
  } catch (e) {
    Object.assign(fact, { state: "error", error: e });
    if (e instanceof Cancelled) facts.delete(path);
  }
  drawList();
  if (selected === path) draw();
}

// ---------------------------------------------------------------------------- saving

function download(blob, name) {
  const url = URL.createObjectURL(blob);
  const a = el("a", { href: url, download: name });
  document.body.append(a);
  a.click();
  a.remove();
  // Large files are still being copied long after the click.
  setTimeout(() => URL.revokeObjectURL(url), 3600_000);
}
function saveFile(path) {
  const f = files.get(path);
  download(f.blob, path.split("/").pop());
  f.saved = true;
  drawList();
}
async function saveFolder(folder, report) {
  const list = inFolder(folder).map((p) => files.get(p));
  try {
    download(await engine.zip(`Packing ${folder}.zip`, list.map(({ path, blob }) => ({ path, blob }))), `${folder}.zip`);
    for (const f of list) f.saved = true;
    drawList();
  } catch (e) {
    report(problem(e));
  }
}
window.addEventListener("beforeunload", (e) => {
  if ([...files.values()].some((f) => !f.saved)) e.preventDefault();
});

// ---------------------------------------------------------------------------- drawing

function select(name) {
  selected = name;
  if (files.has(name)) examine(name);
  draw();
}

function drawList() {
  const groups = [["Added", []], ["Results", []]];
  const seen = new Set();
  for (const f of files.values()) {
    const top = topOf(f.path);
    if (seen.has(top)) continue;
    seen.add(top);
    groups[f.origin === "added" ? 0 : 1][1].push(top);
  }
  const item = (name) => {
    let sub;
    if (files.has(name)) {
      const f = files.get(name);
      const k = facts.get(name);
      sub = [k?.format && formatName(k.format), size(f.blob.size), !f.saved && "not downloaded yet"].filter(Boolean).join(" · ");
    } else {
      const list = inFolder(name).map((p) => files.get(p));
      sub = `${list.length} files · ${size(list.reduce((n, f) => n + f.blob.size, 0))}${list.some((f) => !f.saved) ? " · not downloaded yet" : ""}`;
    }
    const current = selected === name || (selected && topOf(selected) === name);
    return el("li", {}, el("button", { type: "button", "aria-current": current ? "true" : undefined, onclick: () => select(name) }, el("span", { class: "path" }, files.has(name) ? name : `${name}/`), el("small", {}, sub)));
  };
  $("list").replaceChildren(...groups.flatMap(([title, names]) => (names.length ? [el("li", { class: "group" }, title), ...names.map(item)] : [])));
  $("work").hidden = !files.size;
}

function draw() {
  drawList();
  const panel = $("panel");
  if (selected && files.has(selected)) panel.replaceChildren(...filePanel(selected));
  else if (selected && isFolder(selected)) panel.replaceChildren(...folderPanel(selected));
  else {
    selected = null;
    panel.replaceChildren();
  }
}

/** A place under a heading that shows how the last action there went. */
function outcome() {
  const box = el("div");
  return { box, show: (...n) => box.replaceChildren(...n.flat().filter(Boolean)), busy: () => box.replaceChildren(el("p", { class: "soft" }, "Working…")) };
}

/** Run an action with its button disabled; the panel is only told if it is still shown. */
function action(label, out, fn, cls) {
  const b = el("button", { type: "button", class: cls }, label);
  b.onclick = async () => {
    b.disabled = true;
    out.busy();
    try {
      await fn();
    } catch (e) {
      out.show(problem(e));
    }
    b.disabled = false;
    drawList();
  };
  return b;
}

const VERIFIED = { passed: "Passed", failed: "Failed", warning: "Warning", skipped: "Skipped", not_checked: "Not checked" };
const checkList = (v) =>
  v?.checks?.length
    ? el("ul", { class: "checks" }, v.checks.slice(0, 500).map((c) => el("li", {}, el("span", { class: c.status }, VERIFIED[c.status] ?? c.status), el("span", {}, c.name, c.detail && el("span", { class: "soft" }, `: ${c.detail}`)))))
    : null;
const warningList = (w) => (w?.length ? [el("p", {}, el("strong", {}, "Romux warns:")), el("ul", {}, w.slice(0, 100).map((x) => el("li", {}, x)), w.length > 100 && el("li", {}, `and ${w.length - 100} more`))] : []);

/** What was written, with a way to get it. */
function written(r, saves) {
  const bad = r.warnings.length > 0;
  return notice(
    bad ? "" : "good",
    el("p", {}, el("strong", {}, "Done. "), r.outputs.map((o) => `${o.path}${o.size ? ` (${size(o.size)})` : ""}`).join(", ")),
    el("div", { class: "row" }, saves),
    ...warningList(r.warnings),
    r.verification?.checks?.length && el("details", {}, el("summary", {}, `Checks made on the result: ${r.verification.checks.length}`), checkList(r.verification)),
  );
}
const saveButtons = (outputs) => outputs.map((o) => files.has(o.path) && el("button", { type: "button", onclick: () => saveFile(o.path) }, `Download ${o.path.split("/").pop()}`));
const saveFolderButton = (folder, out) => el("button", { type: "button", onclick: () => saveFolder(folder, (n) => out.box.append(n)) }, "Download as ZIP");

function removeButton(name) {
  return el("button", { type: "button", onclick() {
    const list = files.has(name) ? [name] : inFolder(name);
    if (list.some((p) => !files.get(p).saved) && !confirm(`${name} has not been downloaded. Remove it?`)) return;
    list.forEach(forget);
    selected = files.size ? topOf(paths()[0]) : null;
    draw();
  } }, "Remove from list");
}

function filePanel(path) {
  const f = files.get(path);
  const k = facts.get(path);
  const head = el("section", {},
    el("h2", { class: "path" }, path),
    el("div", { class: "row" },
      f.origin === "result" && el("button", { type: "button", onclick: () => saveFile(path) }, "Download"),
      path.includes("/") && el("button", { type: "button", onclick: () => select(topOf(path)) }, `Back to ${topOf(path)}/`),
      removeButton(path)));
  if (!k || k.state === "wait") return [head, el("p", { class: "soft" }, "Looking at this file…")];
  if (k.state === "error") {
    const unknown = ["unknown_format", "ambiguous_format"].includes(k.error.code);
    return [head, unknown ? notice("bad", el("p", {}, el("strong", {}, "Romux does not recognise this file. "), k.error.message)) : problem(k.error)];
  }
  return [
    head,
    k.warnings.length || k.package.limitations?.length ? notice("", ...warningList(k.warnings), ...(k.package.limitations ?? []).map((l) => el("p", {}, l))) : null,
    detailsSection(k),
    convertSection(path, k),
    bundleSection(path, k),
    verifySection(path),
    contentsSection(path, k),
  ].filter(Boolean);
}

function convertSection(path, k) {
  const targets = conversions.filter((c) => c.from === k.format);
  if (!targets.length) return null;
  const out = outcome();
  const about = el("p", { class: "soft" });
  const level = el("select", { id: "level" }, el("option", { value: "" }, "Normal"), el("option", { value: "3" }, "Fast, slightly larger"));
  const levelLabel = el("label", { class: "pick" }, "Compression", level);
  const rights = el("input", { type: "checkbox", id: "rights" });
  const rightsLabel = el("label", { class: "tick" }, rights, "Rewrite title-key encryption where needed (signatures become invalid)");
  const target = el("select", { id: "target" }, targets.map((c) => el("option", { value: c.to }, formatName(c.to))));
  const update = () => {
    const c = targets.find((c) => c.to === target.value);
    const exact = c.guarantees.includes("byte_identical_round_trip");
    about.textContent = [exact && "Can be converted back to the exact original.", c.note && `${c.note[0].toUpperCase()}${c.note.slice(1)}.`].filter(Boolean).join(" ");
    levelLabel.hidden = !["compress", "rebuild"].includes(c.kind) || c.to.startsWith("3ds.") || c.to === "wii.wbfs" || c.to === "wiiu.wux";
    rightsLabel.hidden = !/^switch\.xc[iz]$/.test(c.to);
  };
  target.onchange = update;
  update();
  const go = action("Convert", out, async () => {
    const to = target.value;
    const name = freeName(`${stem(path)}.${extension(to)}`, paths());
    const args = ["convert", operand(path), "--format", to, "-o", operand(name)];
    if (level.value && !levelLabel.hidden) args.push("--option", `level=${level.value}`);
    if (rights.checked && !rightsLabel.hidden) args.push("--option", "convert_rights=true");
    const r = await ask(`Converting to ${formatName(to)}`, args);
    out.show(written(r, saveButtons(r.outputs)));
    examine(name);
  });
  return el("section", {}, el("h3", {}, "Convert"), el("div", { class: "row" }, el("label", { class: "pick" }, "To", target), levelLabel, go), rightsLabel, about, out.box);
}

const isSwitchPackage = (format) => /^switch\.(nsp|nsz|xci|xcz)$/.test(format ?? "");

function bundleSection(path, k) {
  if (!isSwitchPackage(k.format)) return null;
  const others = paths().filter((p) => p !== path && isSwitchPackage(facts.get(p)?.format));
  const several = (k.graph?.titles?.length ?? 0) > 1;
  if (!others.length && !several) return null;
  const out = outcome();
  const parts = [];
  if (others.length) {
    const guess = (p) => {
      const role = facts.get(p).graph?.titles?.[0]?.role ?? "";
      return role === "update" ? "--update" : /add|dlc/.test(role) ? "--dlc" : "";
    };
    const roles = others.map((p, i) => {
      const s = el("select", { id: `role-${i}` }, el("option", { value: "" }, "Leave out"), el("option", { value: "--update" }, "Update"), el("option", { value: "--dlc" }, "Add-on (DLC)"));
      s.value = guess(p);
      return { p, s };
    });
    const format = el("select", { id: "bundle-format" }, ["nsp", "nsz", "xci", "xcz", "nx", "nup"].map((x) => el("option", { value: x }, x.toUpperCase())));
    parts.push(
      roles.map(({ p, s }) => el("label", { class: "pick" }, s, el("span", { class: "path" }, p))),
      el("div", { class: "row" }, el("label", { class: "pick" }, "As", format), action("Combine", out, async () => {
        const chosen = roles.filter((r) => r.s.value);
        if (!chosen.length) throw new Error("no update or add-on is selected");
        const name = freeName(`${stem(path)} (bundle).${format.value}`, paths());
        const args = ["switch", "bundle", operand(path), ...chosen.flatMap((r) => [r.s.value, operand(r.p)]), "--format", format.value, "-o", operand(name)];
        const r = await ask("Combining packages", args);
        out.show(written(r, saveButtons(r.outputs)));
        examine(name);
      })),
    );
  }
  if (several) {
    parts.push(el("div", { class: "row" }, action("Split into separate packages", out, async () => {
      const name = freeName(`${stem(path)} (split)`, paths());
      const r = await ask("Splitting the package", ["switch", "split", operand(path), "-o", operand(name)]);
      out.show(written(r, saveFolderButton(name, out)));
    })));
  }
  return el("section", {}, el("h3", {}, "Updates and add-ons"), parts, out.box);
}

function verifySection(path) {
  const out = outcome();
  const run = action("Check this file", out, async () => {
    const r = await ask(`Checking ${path}`, ["verify", operand(path), "--level", "all"]);
    const s = r.metadata.summary;
    const text = s.failed
      ? `${s.failed} of ${s.failed + s.passed} checks failed. This file is damaged or was modified.`
      : `${s.passed} checks passed${s.not_checked ? `, ${s.not_checked} could not be made` : ""}.`;
    const order = ["failed", "warning", "not_checked", "skipped", "passed"];
    r.verification.checks.sort((a, b) => order.indexOf(a.status) - order.indexOf(b.status));
    out.show(notice(s.failed ? "bad" : "good", el("p", {}, el("strong", {}, text)), ...(r.verification.limitations ?? []).map((l) => el("p", { class: "soft" }, l))), checkList(r.verification));
  });
  return el("section", {}, el("h3", {}, "Check"), el("div", { class: "row" }, run), out.box);
}

/** Rows that grow on demand, so that a disc with 50,000 files stays quick. */
function rows(columns, list, row) {
  const body = el("tbody");
  const more = el("button", { type: "button" });
  let shown = 0;
  let current = list;
  const grow = () => {
    body.append(...current.slice(shown, shown + PAGE).map(row));
    shown = Math.min(shown + PAGE, current.length);
    more.hidden = shown >= current.length;
    more.textContent = `Show more (${current.length - shown} left)`;
  };
  more.onclick = grow;
  const set = (l) => {
    current = l;
    shown = 0;
    body.replaceChildren();
    grow();
  };
  set(list);
  return { set, nodes: [el("div", { class: "scroll" }, el("table", {}, el("thead", {}, el("tr", {}, columns.map(([t, c]) => el("th", { class: c, scope: "col" }, t)))), body)), more] };
}

function contentsSection(path, k) {
  if (!k.entries) return null;
  const out = outcome();
  const box = el("div", { class: "contents" });
  const extract = (label, filters) => async () => {
    const name = freeName(`${stem(path)} files`, paths());
    const r = await ask(label, ["extract", operand(path), "-o", operand(name), ...filters.flatMap((f) => ["--filter", f])]);
    const n = inFolder(name).length;
    if (!n) throw new Error(r.warnings[0] ?? "nothing could be extracted");
    out.show(written({ ...r, outputs: [{ path: `${name}/`, size: r.outputs[0].bytes }] }, n === 1 ? saveButtons([{ path: inFolder(name)[0] }]) : [saveFolderButton(name, out), el("button", { type: "button", onclick: () => select(name) }, "Show the files")]));
  };
  const list = action("Show contents", out, async () => {
    const r = await ask(`Reading ${path}`, ["list", operand(path)]);
    out.show();
    list.remove();
    const all = r.metadata.entries.filter((e) => !["directory", "partition"].includes(e.kind));
    const one = (e) => el("tr", {},
      el("td", { class: "path" }, e.path),
      el("td", { class: "num" }, size(e.length)),
      el("td", { class: "num" }, e.readable ? action("Extract", out, extract(`Extracting ${e.path}`, [e.path]), undefined) : el("span", { class: "soft" }, "Locked")));
    const table = rows([["Name"], ["Size", "num"], ["", "num"]], all, one);
    const count = el("p", { class: "soft" }, `${all.length} files`);
    const search = el("input", { type: "search", id: "entry-search", placeholder: "Part of a name", oninput() {
      const q = search.value.toLowerCase();
      const hits = all.filter((e) => e.path.toLowerCase().includes(q));
      count.textContent = q ? `${hits.length} of ${all.length} files` : `${all.length} files`;
      table.set(hits);
    } });
    box.replaceChildren(...[el("label", { class: "pick" }, "Find", search), count, ...table.nodes, ...warningList(r.warnings)]);
  });
  return el("section", {}, el("h3", {}, "Contents"), el("div", { class: "row" }, action("Extract everything", out, extract(`Extracting ${path}`, [])), list), out.box, box);
}

const pretty = (key) => key.replace(/^sfo\./, "SFO ").replaceAll("_", " ").replace(/^./, (c) => c.toUpperCase());
const value = (v) => (Array.isArray(v) ? v.map(value).join(", ") : v && typeof v === "object" ? Object.entries(v).map(([a, b]) => `${a}: ${value(b)}`).join(", ") : String(v));

function detailsSection(k) {
  const p = k.package;
  const list = [
    ["Format", formatName(k.format)], ["Platform", p.platform], ["Title", p.title], ["Title ID", p.title_id], ["Product code", p.product_code],
    ["Version", p.version], ["Region", p.region], ["Encrypted", p.encrypted === undefined || p.encrypted === null ? null : p.encrypted ? "Yes" : "No"],
    ["Size when unpacked", p.sizes.uncompressed && size(p.sizes.uncompressed)],
    ...Object.entries(p.fields ?? {}).map(([a, b]) => [pretty(a), value(b)]),
  ].filter(([, v]) => v !== undefined && v !== null && v !== "");
  return el("section", {}, el("h3", {}, "Details"), el("dl", {}, list.flatMap(([a, b]) => [el("dt", {}, a), el("dd", {}, b)])));
}

const BUILDS = [
  ["ISO 9660 disc image", "iso", (d, o) => ["disc", "repack", d, "-o", o]],
  ["ZArchive (Cemu, Xenia)", "zar", (d, o) => ["disc", "repack", d, "--format", "zar", "-o", o]],
  ["Original Xbox disc (XISO)", "xiso.iso", (d, o) => ["xbox", "repack", d, "-o", o]],
  ["PS Vita package (VPK)", "vpk", (d, o) => ["vita", "repack", d, "-o", o]],
  ["Wii U8 archive", "u8", (d, o) => ["wii", "repack", d, "-o", o]],
  ["Switch NUP from a decrypted dump", "nup", (d, o) => ["switch", "pack-nup", d, "-o", o]],
];

function folderPanel(folder) {
  const list = inFolder(folder);
  const out = outcome();
  const kind = el("select", { id: "build" }, BUILDS.map(([t], i) => el("option", { value: String(i) }, t)));
  const build = action("Build", out, async () => {
    const [title, ext, args] = BUILDS[Number(kind.value)];
    const name = freeName(`${folder}.${ext}`, paths());
    const r = await ask(`Building ${title}`, args(operand(folder), operand(name)));
    out.show(written(r, saveButtons(r.outputs)));
    examine(name);
  });
  const isResult = files.get(list[0]).origin === "result";
  const table = rows([["Name"], ["Size", "num"], ["", "num"]], list, (p) =>
    el("tr", {}, el("td", { class: "path" }, p.slice(folder.length + 1)), el("td", { class: "num" }, size(files.get(p).blob.size)),
      el("td", { class: "num" }, el("div", { class: "row" }, el("button", { type: "button", onclick: () => select(p) }, "Open"),
        isResult && el("button", { type: "button", onclick: () => saveFile(p) }, "Download")))));
  return [
    el("section", {}, el("h2", { class: "path" }, `${folder}/`), el("div", { class: "row" }, isResult && saveFolderButton(folder, out), removeButton(folder))),
    el("section", {}, el("h3", {}, "Build from this folder"), el("div", { class: "row" }, el("label", { class: "pick" }, "As", kind), build), out.box),
    el("section", {}, el("h3", {}, `${list.length} files`), ...table.nodes),
  ];
}

// ---------------------------------------------------------------------------- console

$("command-form").onsubmit = async (e) => {
  e.preventDefault();
  const pre = $("output");
  const button = e.target.querySelector("button");
  pre.hidden = false;
  button.disabled = true;
  pre.textContent = "Working…";
  try {
    const args = splitCommand($("command").value);
    if (args[0] === "romux") args.shift();
    if (!args.length) args.push("--help");
    const r = await romux(`romux ${args.join(" ")}`, args, { overwrite: true });
    pre.textContent = `${r.stdout}${r.stderr}${r.fault ? `${r.fault}\n` : ""}${r.code ? `Finished with exit code ${r.code}. Nothing was kept.` : ""}`.trimEnd() || "Done.";
    for (const c of r.created) if (!c.path.includes("/")) examine(c.path);
    if (r.created.length && !selected) selected = topOf(r.created[0].path);
    draw();
  } catch (err) {
    pre.textContent = err.message;
  }
  button.disabled = false;
};

// ---------------------------------------------------------------------------- start

(async () => {
  const loading = $("loading");
  try {
    await engine.start(new URL("./romux.wasm", import.meta.url));
    const info = await ask("Starting", ["formats"]);
    conversions = info.metadata.conversions;
    formatNames = new Map(info.metadata.formats.map((f) => [f.id, f.name]));
    $("version").textContent = (await romux("Starting", ["--version"], { writes: false })).stdout.trim();
    ready = true;
    loading.hidden = true;
    if (!engine.disk) {
      loading.hidden = false;
      loading.textContent = "This browser gives the page no private storage (a private window, perhaps), so results are held in memory. Large discs may not fit.";
    }
    for (const p of paths()) if (!p.includes("/")) examine(p);
  } catch (e) {
    loading.className = "notice bad";
    loading.textContent = `Romux could not start: ${e.message}. A current version of Firefox, Chrome, Edge or Safari is needed.`;
  }
})();
