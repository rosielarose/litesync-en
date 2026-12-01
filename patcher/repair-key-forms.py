#!/usr/bin/env python3
"""One-off repair of the litesync-en patcher.

Three faults, all of them invisible until the UI showed Chinese:

1. The CJK character class was written with LITERAL non-ASCII characters, so
   it was mangled in transit (and matched emoji). It is now written with
   \\u escapes, which cannot be mangled and is unambiguous.

2. The audit keyed a string LITERAL by acorn's decoded value, while the
   patcher keys it by decodeEscapes() of the source slice. Those disagree
   for any literal containing \\n: acorn gives a real newline, the patcher
   keeps the two characters backslash-n. The audit now keys literals the
   way the patcher does, so the two can never disagree again.

3. 21 table keys carried a REAL newline, so the patcher (which looks up
   the escaped form) could never match them, and the strings stayed
   Chinese while the audit reported them as covered.
"""
import json
import re
import io
import os

REPO = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
CJK_LINE = 'const CJK = /[\\u2E80-\\u9FFF\\uF900-\\uFAFF\\uFE30-\\uFE4F\\uFF00-\\uFFEF]/;'

def fix_regex(path):
    src = io.open(path, encoding="utf-8").read()
    out = []
    changed = False
    for line in src.split("\n"):
        if line.startswith("const CJK = "):
            indent = line[: len(line) - len(line.lstrip())]
            out.append(indent + CJK_LINE)
            changed = True
        else:
            out.append(line)
    if changed:
        io.open(path, "w", encoding="utf-8").write("\n".join(out))
    print("  regex fixed:", os.path.basename(path), changed)

fix_regex(os.path.join(REPO, "patcher", "litesync_en4.js"))
fix_regex(os.path.join(REPO, "patcher", "audit.mjs"))
fix_regex(os.path.join(REPO, "patcher", "verify-english.js"))

# --- 2. the audit must key a literal the way the patcher does ------------
audit_path = os.path.join(REPO, "patcher", "audit.mjs")
src = io.open(audit_path, encoding="utf-8").read()
old = """  if (n.type === "Literal" && typeof n.value === "string") {
    if (CJK.test(n.value) && !(n.value in table)) {
      missing.add(n.value);
      if (!context.has(n.value)) context.set(n.value, n.value);
    }
    return;
  }"""
new = """  if (n.type === "Literal" && typeof n.value === "string") {
    // Key it the way the PATCHER does: decodeEscapes() of the source slice.
    // acorn's n.value is decoded too, but it decodes \\n into a real
    // newline while decodeEscapes deliberately keeps the two characters
    // backslash-n -- and the table is keyed in the patcher's form.
    const key = decodeEscapes(src.slice(n.start + 1, n.end - 1));
    if (CJK.test(key) && !(key in table)) {
      missing.add(key);
      if (!context.has(key)) context.set(key, n.value);
    }
    return;
  }"""
if old in src:
    src = src.replace(old, new)
    io.open(audit_path, "w", encoding="utf-8").write(src)
    print("  audit literal key fixed: True")
else:
    print("  audit literal key fixed: False (pattern not found)")

# --- 3. normalise the table's keys to the patcher's form ----------------
table_path = os.path.join(REPO, "patcher", "table.json")
table = json.load(io.open(table_path, encoding="utf-8"))
fixed = 0
collisions = []
out = {}
for k, v in table.items():
    nk = k.replace("\n", "\\n")
    if nk != k:
        fixed += 1
        if nk in out and out[nk] != v:
            collisions.append(nk)
    out[nk] = v
print("  table keys normalised (real newline -> backslash-n):", fixed)
if collisions:
    print("  COLLISIONS:", len(collisions), collisions[:3])
json.dump(out, io.open(table_path, "w", encoding="utf-8"), ensure_ascii=False, indent=1)
print("  table entries:", len(out))
