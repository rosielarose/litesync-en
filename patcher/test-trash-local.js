#!/usr/bin/env node
// litesync-en: tests for the patched `trashLocal`.
//
// The interesting cases are the ones that actually happen:
//
//   A. the Dell: Obsidian's fileManager.trashFile() resolves without moving
//      the file, and the OS trash refuses the path because the vault is
//      reached through a bind mount;
//   B. the Mac: fileManager.trashFile() works;
//   C. nothing works: the helper must return false, so LiteSync shows its
//      "Could not move to the trash" notice instead of silently lying.
//
// The bind-mount case uses the REAL /proc/self/mountinfo and REAL files, so
// it is skipped (not failed) when the machine has no bind-mounted vault.
//
// Usage:  node patcher/test-trash-local.js [patched-main.js]

const fs = require("fs");
const os = require("os");
const path = require("path");

const acorn = require(
  process.env.ACORN_PATH || path.join(__dirname, "vendor/acorn")
);

const bundlePath =
  process.argv[2] ||
  path.join(__dirname, "..", "main.js"); // the repo's patched bundle

function findTrashLocal(src) {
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
    if (Array.isArray(node)) {
      node.forEach(walk);
      return;
    }
    if (
      node.type === "FunctionDeclaration" &&
      node.id &&
      node.id.name === "trashLocal"
    ) {
      found = src.slice(node.start, node.end);
    }
    for (const key of Object.keys(node)) {
      if (key === "type" || key === "start" || key === "end" || key === "loc") continue;
      walk(node[key]);
    }
  };
  walk(ast);
  if (!found) throw new Error("no trashLocal function in " + bundlePath);
  return found;
}

// A fake adapter over a fake vault.
function makeApp(state, opts) {
  const calls = [];
  const adapter = {
    async stat(rel) {
      return state.exists(rel) ? { mtime: 0, size: 1 } : null;
    },
    getFullPath(rel) {
      // Obsidian's getFullPath is synchronous.
      return (opts.absPrefix || "/vault") + "/" + rel;
    },
    async trashSystem(p) {
      calls.push("trashSystem:" + p);
      if (opts.trashSystemFails && opts.trashSystemFails(p)) return false;
      const rel = p.slice((opts.absPrefix || "/vault").length + 1);
      if (!state.exists(rel)) return false;
      state.remove(rel);
      return true;
    },
    async trashLocal(rel) {
      calls.push("trashLocal:" + rel);
      if (opts.trashLocalFails) return false;
      if (!state.exists(rel)) return false;
      state.remove(rel);
      return true;
    },
  };
  const app = {
    vault: {
      adapter,
      getAbstractFileByPath(rel) {
        return state.exists(rel) ? { path: rel } : null;
      },
    },
    fileManager: {
      async trashFile() {
        calls.push("trashFile");
        if (opts.trashFileMoves) {
          // Obsidian's real behaviour on the Mac.
          state.remove(opts.trashFileMoves);
        }
        // On the Dell it resolves without moving anything.
      },
    },
  };
  return { app, calls };
}

function makeState(files) {
  const present = new Set(files);
  return {
    exists: (rel) => present.has(rel),
    remove: (rel) => present.delete(rel),
    has: (rel) => present.has(rel),
  };
}

let failures = 0;
function check(name, ok, detail) {
  console.log((ok ? "  PASS  " : "  FAIL  ") + name + (detail ? "  -- " + detail : ""));
  if (!ok) failures++;
}

async function main() {
  const src = fs.readFileSync(bundlePath, "utf8");
  const fnText = findTrashLocal(src);
  // Evaluate the patched function on its own. `require` is injected so the
  // function can reach node's fs and the "obsidian" module.
  const make = new Function(
    "require",
    fnText + "\nreturn trashLocal;"
  );
  const fakeRequire = (name) => {
    if (name === "obsidian") return { Platform: { isMobileApp: false } };
    return require(name);
  };
  const trashLocal = make(fakeRequire);

  // --- case C: nothing works -> must return false -------------------
  {
    const state = makeState(["a.md"]);
    const { app, calls } = makeApp(state, {
      trashFileMoves: null,
      trashSystemFails: () => true,
      trashLocalFails: true,
    });
    const r = await trashLocal(app, "a.md");
    check("C: returns false when no trash method works", r === false, "got " + r);
    check("C: the file is still there", state.has("a.md"));
    check("C: it tried the OS trash and the local trash",
      calls.some((c) => c.startsWith("trashSystem")) &&
      calls.some((c) => c.startsWith("trashLocal")),
      calls.join(", "));
  }

  // --- case B: fileManager.trashFile() works (the Mac) ---------------
  {
    const state = makeState(["b.md"]);
    const { app } = makeApp(state, {
      trashFileMoves: "b.md",
      absPrefix: "/Users/adam/Obsidian/Rosie",
    });
    const r = await trashLocal(app, "b.md");
    check("B: returns true when trashFile moves the file", r === true, "got " + r);
    check("B: the file is gone", !state.has("b.md"));
  }

  // --- case A: the Dell ---------------------------------------------
  // The real bind mount, real files, real /proc/self/mountinfo.
  const bindMount = "/home/adam/vault-dell";
  const realPath = "/home/adam/Obsidian/Rosie";
  const mountInfo = fs.existsSync("/proc/self/mountinfo")
    ? fs.readFileSync("/proc/self/mountinfo", "utf8")
    : "";
  const hasBind =
    mountInfo.includes(" " + bindMount + " ") &&
    fs.existsSync(bindMount) &&
    fs.existsSync(realPath);
  if (!hasBind) {
    console.log("  SKIP  A: no bind-mounted vault on this machine");
  } else {
    const rel = "zz-trash-local-test.md";
    const absMount = bindMount + "/" + rel;
    const absReal = realPath + "/" + rel;
    fs.writeFileSync(absReal, "---\ntype: note\n---\ntest\n");
    // The file is reachable through both paths; the mount path is what
    // Obsidian hands to the OS trash, and the OS trash refuses it.
    const state = makeState([rel]);
    const { app, calls } = makeApp(state, {
      trashFileMoves: null, // resolves without moving
      absPrefix: bindMount,
      trashSystemFails: (p) => p.startsWith(bindMount + "/"),
    });
    const r = await trashLocal(app, rel);
    check("A: returns true on the Dell", r === true, "got " + r);
    check("A: the file is gone from the vault", !state.has(rel));
    check("A: it tried the real path through the mount source",
      calls.includes("trashSystem:" + absReal),
      calls.join(", "));
    check("A: the file is still on disk (the OS trash took it)",
      fs.existsSync(absReal));
    fs.unlinkSync(absReal);
  }

  console.log(failures === 0 ? "\n  all tests passed" : "\n  " + failures + " FAILED");
  process.exit(failures === 0 ? 0 : 1);
}

main();
