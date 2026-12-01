// verify-english.js -- assert that a LiteSync bundle has NO Chinese left
// in any string literal or template chunk.
//
//   node verify-english.js <main.js>
//
// THIS IS THE CHECK THE AUDIT IS NOT. The audit answers "is every CJK
// literal covered by the table?"; it does not answer "is the built bundle
// actually English?", because the two can disagree -- the audit used to
// key template chunks by their RAW text while the patcher keyed them by
// the DECODED text, so every chunk the upstream bundle escapes as
// \uXXXX was invisible to the audit and survived the build.
//
// This walks the bundle with acorn, decodes every literal and every
// template chunk the way the patcher does, and reports any that still
// contain CJK. Comments are not literals and are not reported -- upstream
// keeps its source comments in Chinese, which is harmless.
//
// Exit code 0 = clean, 1 = Chinese found.
const fs = require("fs");
const path = require("path");
const acorn = require(
  process.env.ACORN_PATH || path.join(__dirname, "vendor/acorn")
);

const BS = String.fromCharCode(92);
// Must match the patcher's CJK range exactly.
const CJK = /[\u2E80-\u9FFF\uF900-\uFAFF\uFE30-\uFE4F\uFF00-\uFFEF]/;

function decodeEscapes(text) {
  const out = [];
  let i = 0;
  const n = text.length;
  const re = new RegExp(
    BS + BS + "u\\{([0-9a-fA-F]+)\\}|" + BS + BS + "u([0-9a-fA-F]{4})|" + BS + BS + "x([0-9a-fA-F]{2})",
    "y"
  );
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

const target = process.argv[2];
if (!target) {
  console.error("usage: verify-english.js <main.js>");
  process.exit(2);
}
const src = fs.readFileSync(target, "utf8");
const ast = acorn.parse(src, {
  ecmaVersion: "latest",
  sourceType: "script",
  allowReturnOutsideFunction: true,
  allowAwaitOutsideFunction: true,
  allowHashBang: true,
});

const bad = [];
let literals = 0;
let chunks = 0;
const visit = (n) => {
  if (!n || typeof n.type !== "string") return;
  if (n.type === "Literal" && typeof n.value === "string") {
    literals++;
    if (CJK.test(n.value)) bad.push({ kind: "literal", text: n.value });
    return;
  }
  if (n.type === "TemplateLiteral") {
    for (const q of n.quasis) {
      chunks++;
      const key = decodeEscapes(src.slice(q.start, q.end));
      if (CJK.test(key)) bad.push({ kind: "chunk", text: key });
    }
    for (const e of n.expressions) visit(e);
    return;
  }
  for (const k of Object.keys(n)) {
    if (k === "type" || k === "start" || k === "end" || k === "loc") continue;
    const c = n[k];
    if (Array.isArray(c)) c.forEach(visit);
    else if (c && typeof c.type === "string") visit(c);
  }
};
visit(ast);

console.log(
  "  literals checked: " + literals + "   template chunks checked: " + chunks
);
if (bad.length === 0) {
  console.log("  CLEAN: no Chinese in any string literal or template chunk.");
  process.exit(0);
}
console.log("  FOUND " + bad.length + " Chinese string(s):");
for (const b of bad.slice(0, 40)) console.log("    " + b.kind + ": " + JSON.stringify(b.text));
process.exit(1);
