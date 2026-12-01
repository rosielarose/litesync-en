// Build the translation input for the strings the fixed audit found missing:
// each missing chunk, plus the WHOLE template literal it belongs to, so a
// translator can translate the fragment in context.
const fs = require("fs");
const acorn = require("/home/adam/dev/GitHub/litesync-en/patcher/vendor/acorn");
const BS = String.fromCharCode(92);
const CJK = /[⺀-鿿豈-﫿︰-﹏＀-￯]/;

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

const src = fs.readFileSync("/tmp/ls020/main.js", "utf8");
const table = JSON.parse(fs.readFileSync("patcher/table.json", "utf8"));
const ast = acorn.parse(src, {
  ecmaVersion: "latest", sourceType: "script",
  allowReturnOutsideFunction: true, allowAwaitOutsideFunction: true, allowHashBang: true,
});

const recs = [];
const seen = new Set();
const visit = (n) => {
  if (!n || typeof n.type !== "string") return;
  if (n.type === "TemplateLiteral") {
    const full = src.slice(n.start, n.end);
    for (const q of n.quasis) {
      const key = decodeEscapes(src.slice(q.start, q.end));
      if (CJK.test(key) && !(key in table) && !seen.has(key)) {
        seen.add(key);
        recs.push({ chunk: key, context: full });
      }
    }
    for (const e of n.expressions) visit(e);
    return;
  }
  if (n.type === "Literal" && typeof n.value === "string") {
    if (CJK.test(n.value) && !(n.value in table) && !seen.has(n.value)) {
      seen.add(n.value);
      recs.push({ chunk: n.value, context: n.value });
    }
    return;
  }
  for (const k of Object.keys(n)) {
    if (k === "type" || k === "start" || k === "end" || k === "loc") continue;
    visit(n[k]);
  }
};
visit(ast);

fs.writeFileSync("patcher/untranslated-0.20.0b.json", JSON.stringify(recs, null, 1));
console.log("  records:", recs.length);
console.log("  sample:", JSON.stringify(recs[3]).slice(0, 240));
