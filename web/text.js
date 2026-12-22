// Small pure helpers shared by the page and its tests.

export function size(n) {
  const units = ["B", "KiB", "MiB", "GiB", "TiB"];
  let i = 0;
  while (n >= 1024 && i < units.length - 1) {
    n /= 1024;
    i++;
  }
  return `${i ? n.toFixed(n < 10 ? 2 : 1) : n} ${units[i]}`;
}

/** Split a command line: spaces separate, quotes group. Backslashes are ordinary. */
export function splitCommand(line) {
  const out = [];
  let word = null;
  let quote = "";
  for (const c of line) {
    if (quote) {
      if (c === quote) quote = "";
      else word += c;
    } else if (c === '"' || c === "'") {
      quote = c;
      word ??= "";
    } else if (/\s/.test(c)) {
      if (word !== null) out.push(word);
      word = null;
    } else word = (word ?? "") + c;
  }
  if (quote) throw new Error(`missing closing ${quote}`);
  if (word !== null) out.push(word);
  return out;
}

/** The file extension people expect for a format ID. */
export function extension(format) {
  return { "disc.iso9660": "iso", "xbox.xiso": "xiso.iso", "xbox360.xiso": "xiso.iso" }[format] ?? format.split(".").pop();
}

export function stem(name) {
  const base = name.split("/").pop();
  return base.replace(/(\.xiso)?\.[^.]+$/, "") || base;
}

/** `wanted`, or the first `wanted (2)`, `wanted (3)` … that no existing name clashes with. */
export function freeName(wanted, taken) {
  const used = new Set();
  for (const t of taken) {
    // A folder's own name counts as well as the files in it. Case never tells names apart.
    const parts = t.toLowerCase().split("/");
    for (let i = 1; i <= parts.length; i++) used.add(parts.slice(0, i).join("/"));
  }
  const [, base, ext] = /^(.*?)((?:\.xiso)?\.[^./]+)?$/.exec(wanted);
  // A cue sheet brings a .bin of the same name along.
  const clash = (b) => used.has((b + (ext ?? "")).toLowerCase()) || (ext === ".cue" && used.has(`${b}.bin`.toLowerCase()));
  let name = base;
  for (let i = 2; clash(name); i++) name = `${base} (${i})`;
  return name + (ext ?? "");
}

/** A name that can never be taken for an option. */
export const operand = (name) => (name.startsWith("-") ? `./${name}` : name);
