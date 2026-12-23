#!/usr/bin/env node
// litesync-en: patch #3 -- the pendingDeletes re-create fix (2026-12-23).
//
// The bug (measured, see plans/change-record-2026-12-23-litesync-pendingdelete-
// engine-fix.md): a path in `pendingDeletes` is classified `pending-delete`
// FOREVER -- the entry never expires and a re-created file cannot clear it,
// so a restored file is never uploaded and remains slated for deletion (one
// victim sat in the trap for two weeks; one was eaten twice in one day).
//
// The fix, keeping the delete path's real protections intact:
//   1. entries EXPIRE after 10 minutes (a reappearance that survives that
//      long is a deliberate restore, not a race echo);
//   2. a file with a FRESH mtime (at/after the stamp) supersedes the entry
//      instantly when the scanner passes its stat to viewOf(path, stat).
// Within the window, suppression is unchanged: stale echoes (the row-vanish
// resurrection case) are still held down and genuine deletes still converge
// through the untouched markDeleted/clearPendingDelete path.
//
// Idempotent: detects the patched form and exits 0 with "already patched".
// Usage:  node patcher/patch-pendingdelete.js [target-main.js]

const fs = require("fs");
const path = require("path");

const target =
  process.argv[2] || path.join(__dirname, "..", "main.js");

let src = fs.readFileSync(target, "utf8");

const BEFORE_METHOD = [
  "  hasPendingDelete(path) {",
  "    return this.state.pendingDeletes[path] !== void 0;",
  "  }",
].join("\n");

const AFTER_METHOD = [
  "  hasPendingDelete(path, stat) {",
  "    const t = this.state.pendingDeletes[path];",
  "    if (t === void 0) return false;",
  "    if (stat && typeof stat.mtimeMs === \"number\" && stat.mtimeMs >= t - 2000) {",
  "      delete this.state.pendingDeletes[path];",
  "      return false;",
  "    }",
  "    if (Date.now() - t > 600000) {",
  "      delete this.state.pendingDeletes[path];",
  "      return false;",
  "    }",
  "    return true;",
  "  }",
].join("\n");

const BEFORE_VIEW_SIG = "  viewOf(path) {";
const AFTER_VIEW_SIG = "  viewOf(path, stat) {";

const BEFORE_VIEW_LINE =
  '    if (this.state.pendingDeletes[path] !== void 0) return { kind: "pending-delete", path };';
const AFTER_VIEW_LINE =
  '    if (this.hasPendingDelete(path, stat)) return { kind: "pending-delete", path };';

function replaceOnce(hay, before, after, label) {
  if (hay.includes(after)) return { hay, changed: false };
  const first = hay.indexOf(before);
  if (first === -1) {
    if (hay.includes(before)) throw new Error("unreachable");
    console.error("MISSING anchor: " + label + " -- bundle differs from the expected 0.19.x shape; NOT writing");
    process.exit(2);
  }
  if (hay.indexOf(before, first + 1) !== -1) {
    console.error("AMBIGUOUS anchor (" + label + " occurs more than once); NOT writing");
    process.exit(2);
  }
  return { hay: hay.replace(before, after), changed: true };
}

if (src.includes(AFTER_METHOD) && src.includes(AFTER_VIEW_LINE)) {
  console.log("already patched: " + target);
  process.exit(0);
}

let changed = false;
({ hay: src, changed } = replaceOnce(src, BEFORE_METHOD, AFTER_METHOD, "hasPendingDelete"));
changed = true;
({ hay: src } = replaceOnce(src, BEFORE_VIEW_SIG, AFTER_VIEW_SIG, "viewOf signature"));
({ hay: src } = replaceOnce(src, BEFORE_VIEW_LINE, AFTER_VIEW_LINE, "viewOf pending-delete line"));

fs.writeFileSync(target, src);
console.log("patched pendingDeletes semantics: " + target);
