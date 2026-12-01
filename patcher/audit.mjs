// audit.mjs -- list the Chinese literals in a LiteSync bundle that
// table.json does NOT translate. Run this after a new upstream release
// to find out exactly which strings still need translating.
//
//   node audit.mjs <path-to-main.js> [table.json]
//
// IT MUST AGREE WITH THE PATCHER (litesync_en4.js) EXACTLY, because the
// table is keyed by what the patcher looks up. Two things had to match:
//
//   1. The CJK range. The patcher used U+4E00-U+9FFF, which does NOT
//      include CJK punctuation or the fullwidth forms -- so a label like
//      "vault：" (U+FF1A) was invisible to both the audit and the patcher
//      and kept its full-width colon in the English UI.
//   2. The KEY of a template chunk. The patcher decodes the escapes
//      (decodeEscapes) before looking the chunk up; the audit used the
//      RAW text. The upstream bundle escapes most of its Chinese as
//      \uXXXX, so the raw text of a chunk is ASCII -- the CJK test never
//      fired and the audit never reported those chunks, while the
//      patcher looked up a DECODED key that was not in the table. That is
//      how "已连接「${name}」" survived the build with the audit reporting
//      zero untranslated strings.
import fs from "node:fs";
import { createRequire } from "node:module";
const require = createRequire(import.meta.url);
const acorn = require(process.env.ACORN_PATH || "./vendor/acorn");
const [target, tablePath] = process.argv.slice(2);
if (!target) { console.error("usage: node audit.mjs <main.js> [table.json]"); process.exit(2); }
const table = tablePath ? JSON.parse(fs.readFileSync(tablePath, "utf8")) : {};
const src = fs.readFileSync(target, "utf8");
const ast = acorn.parse(src, { ecmaVersion: "latest", sourceType: "script",
  allowReturnOutsideFunction: true, allowAwaitOutsideFunction: true, allowHashBang: true });

const BS = String.fromCharCode(92);
// Must match the patcher's CJK range exactly.
const CJK = /[\u2E80-\u9FFF\uF900-\uFAFF\uFE30-\uFE4F\uFF00-\uFFEF]/;

// Must match the patcher's decodeEscapes exactly.
function decodeEscapes(text) {
  const out = [];
  let i = 0;
  const n = text.length;
  const re = new RegExp(BS + BS + "u\\{([0-9a-fA-F]+)\\}|" + BS + BS + "u([0-9a-fA-F]{4})|" + BS + BS + "x([0-9a-fA-F]{2})", "y");
  while (i < n) {
    if (text[i] === BS && i + 1 < n) {
      let b = 0;
      let j = i - 1;
      while (j >= 0 && text[j] === BS) { b++; j--; }
      if (b % 2 === 0) {
        re.lastIndex = 0;
        const m = re.exec(text.slice(i));
        if (m) {
          out.push(String.fromCodePoint(parseInt(m[1] || m[2] || m[3], 16)));
          i += m[0].length;
          continue;
        }
      }
    }
    out.push(text[i]);
    i++;
  }
  return out.join("");
}

const missing = new Set();
const context = new Map();
const visit = (n) => {
  if (!n || typeof n.type !== "string") return;
  if (n.type === "Literal" && typeof n.value === "string") {
    // Key it the way the PATCHER does: decodeEscapes() of the source slice.
    // acorn's n.value is decoded too, but it decodes \n into a real
    // newline while decodeEscapes deliberately keeps the two characters
    // backslash-n -- and the table is keyed in the patcher's form.
    const key = decodeEscapes(src.slice(n.start + 1, n.end - 1));
    if (CJK.test(key) && !(key in table)) {
      missing.add(key);
      if (!context.has(key)) context.set(key, n.value);
    }
    return;
  }
  if (n.type === "TemplateLiteral") {
    // The patcher keys a chunk by the DECODED text of its source range.
    const full = src.slice(n.start, n.end);
    for (const q of n.quasis) {
      const key = decodeEscapes(src.slice(q.start, q.end));
      if (CJK.test(key) && !(key in table)) {
        missing.add(key);
        if (!context.has(key)) context.set(key, full);
      }
    }
    for (const e of n.expressions) visit(e);
    return;
  }
  for (const k of Object.keys(n)) {
    if (["start","end","type","loc","range","raw"].includes(k)) continue;
    const c = n[k];
    if (Array.isArray(c)) c.forEach(visit);
    else if (c && typeof c.type === "string") visit(c);
  }
};
visit(ast);
const list = [...missing];
console.log(list.length + " untranslated CJK literal(s):");
for (const s of list) console.log("  " + JSON.stringify(s));

// The translation input: every missing chunk with the WHOLE string it
// belongs to, so a fragment can be translated in context.
if (process.env.AUDIT_JSON_OUT) {
  const recs = list.map((chunk) => ({ chunk, context: context.get(chunk) }));
  fs.writeFileSync(process.env.AUDIT_JSON_OUT, JSON.stringify(recs, null, 1));
  console.error("  wrote " + process.env.AUDIT_JSON_OUT + " (" + recs.length + " records)");
}
