#!/usr/bin/env node
// litesync-en: tests for the patched pendingDeletes semantics (2026-12-23).
//
// Proves BOTH directions the fix must preserve (the day's law):
//   - a GENUINE deletion still converges: a stale echo (an old copy of a
//     deleted file reappearing) stays suppressed inside the window, and the
//     apply path's markDeleted/clearPendingDelete still resolves the delete;
//   - a GENUINE re-create converges to the file: instantly when its mtime is
//     fresh (stat passed), and at the latest after the 10-minute TTL.
//
// The methods are extracted from the PATCHED bundle with acorn (same
// approach as test-trash-local.js) and exercised against a real store stub.
//
// Usage:  node patcher/test-pendingdelete-local.js [patched-main.js]

const fs = require("fs");
const path = require("path");
const acorn = require(
  process.env.ACORN_PATH || path.join(__dirname, "vendor/acorn")
);

const bundlePath =
  process.argv[2] || path.join(__dirname, "..", "main.js");
const src = fs.readFileSync(bundlePath, "utf8");

// ---- extract the four store methods from the bundle --------------------
function extractMethod(name) {
  const ast = acorn.parse(src, {
    ecmaVersion: "latest",
    sourceType: "script",
    allowReturnOutsideFunction: true,
    allowAwaitOutsideFunction: true,
    allowHashBang: true,
  });
  let found = null;
  const walk = (node) => {
    if (!node || typeof node !== "object") return;
    if (Array.isArray(node)) return node.forEach(walk);
    if (
      node.type === "MethodDefinition" &&
      node.key &&
      node.key.name === name
    ) {
      found = src.slice(node.start, node.end);
    }
    for (const k of Object.keys(node)) {
      if (k !== "parent") walk(node[k]);
    }
  };
  walk(ast);
  if (!found) throw new Error("method not found in bundle: " + name);
  // `name(args) { ... }` -> object-literal method form
  return found.replace(/^(get|set|async)\s+/, "");
}

const methods = ["viewOf", "hasPendingDelete", "setPendingDelete", "clearPendingDelete"]
  .map(extractMethod)
  .join(",\n  ");

const mkStore = () => {
  const store = {
    state: {
      files: {},
      conflicts: {},
      blockedChanges: {},
      pendingDeletes: {},
      bootstrap: { status: "ready" },
      markDeleted(p) { this.deleted = (this.deleted || []).concat(p); },
    },
  };
  // eslint-disable-next-line no-new-func
  const body = "return { state, " + methods + " };";
  return new Function("state", body)(store.state);
};

let failures = 0;
function check(label, actual, expected) {
  const ok = JSON.stringify(actual) === JSON.stringify(expected);
  if (!ok) failures++;
  console.log((ok ? "PASS " : "FAIL ") + label + " -- got " + JSON.stringify(actual) + (ok ? "" : ", want " + JSON.stringify(expected)));
}

const P = "Projects/X/Tasks/gate.md";
const MIN = 60 * 1000;

// T1 -- stale echo of a DELETED file stays suppressed inside the window
// (the row-vanish resurrection case: the delete must still converge).
{
  const s = mkStore();
  s.setPendingDelete(P);                       // stamp = now
  const stat = { mtimeMs: Date.now() - 24 * 60 * MIN }; // a day-old copy
  check("T1 stale echo suppressed (delete protection intact)",
    s.viewOf(P, stat).kind, "pending-delete");
}

// T2 -- the apply path's delete resolution still works untouched.
{
  const s = mkStore();
  s.setPendingDelete(P);
  s.state.markDeleted(P);                      // the delete-apply flow
  s.clearPendingDelete(P);
  check("T2 genuine delete resolves (markDeleted + clear)",
    s.viewOf(P, { mtimeMs: Date.now() }).kind, "untracked");
  check("T2b delete recorded", s.state.deleted, [P]);
}

// T3 -- a re-create with a FRESH mtime supersedes instantly (stat wired).
{
  const s = mkStore();
  s.setPendingDelete(P);
  const stat = { mtimeMs: Date.now() };        // restored at/after the stamp
  check("T3 fresh re-create supersedes instantly",
    s.viewOf(P, stat).kind, "untracked");
}

// T4 -- a persistent re-create converges at the TTL even without a stat
// (the weeks-long trap: entries now expire in minutes, not weeks).
{
  const s = mkStore();
  s.setPendingDelete(P);
  s.state.pendingDeletes[P] = Date.now() - 11 * MIN;
  check("T4 persistent re-create wins at TTL (no stat needed)",
    s.viewOf(P).kind, "untracked");
  check("T4b entry cleared", P in s.state.pendingDeletes, false);
}

// T5 -- inside the window with a stale mtime, suppression still holds.
{
  const s = mkStore();
  s.setPendingDelete(P);
  s.state.pendingDeletes[P] = Date.now() - 5 * MIN;
  const stat = { mtimeMs: Date.now() - 5 * MIN - 5000 };
  check("T5 within-window suppression unchanged",
    s.viewOf(P, stat).kind, "pending-delete");
}

// T6 -- viewOf stays backward compatible when callers pass no stat.
{
  const s = mkStore();
  s.setPendingDelete(P);
  check("T6 no-stat callers: suppression within window",
    s.viewOf(P).kind, "pending-delete");
}

console.log(failures === 0 ? "ALL TESTS PASS" : failures + " TEST(S) FAILED");
process.exit(failures === 0 ? 0 : 1);
