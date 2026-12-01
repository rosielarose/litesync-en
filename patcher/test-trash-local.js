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
// The files are REAL files in a temp directory, because the patched helper
// decides whether a file is gone by looking at the filesystem (Obsidian's
// index lags behind a move). The bind-mount case uses the REAL
// /proc/self/mountinfo and the REAL vault, so it is skipped -- not failed --
// on a machine that has no bind-mounted vault.
//
// Usage:  node patcher/test-trash-local.js [patched-main.js]

const fs = require("fs");
const os = require("os");
const path = require("path");

const acorn = require(
  process.env.ACORN_PATH || path.join(__dirname, "vendor/acorn")
);

const bundlePath =
  process.argv[2] || path.join(__dirname, "..", "main.js"); // the patched bundle

const BIND_MOUNT = "/home/adam/vault-dell";
const REAL_VAULT = "/home/adam/Obsidian/Rosie";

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

// A fake Obsidian over a real directory.
function makeApp(root, opts) {
  const calls = [];
  const trashDir = path.join(root, "__trash__");
  fs.mkdirSync(trashDir, { recursive: true });
  const adapter = {
    async stat(rel) {
      return fs.existsSync(path.join(root, rel))
        ? { mtime: 0, size: 1 }
        : null;
    },
    getFullPath(rel) {
      // Obsidian's getFullPath is synchronous.
      return (opts.absPrefix || root) + "/" + rel;
    },
    async trashSystem(p) {
      calls.push("trashSystem:" + p);
      if (opts.trashSystemFails && opts.trashSystemFails(p)) return false;
      // The real path is the one the file is actually at.
      const real = opts.realPrefix ? opts.realPrefix + p.slice((opts.absPrefix || root).length) : p;
      if (!fs.existsSync(real)) return false;
      fs.renameSync(real, path.join(trashDir, path.basename(real)));
      return true;
    },
    async trashLocal(rel) {
      calls.push("trashLocal:" + rel);
      if (opts.trashLocalFails) return false;
      const p = path.join(root, rel);
      if (!fs.existsSync(p)) return false;
      const dest = path.join(root, ".trash", path.basename(rel));
      fs.mkdirSync(path.dirname(dest), { recursive: true });
      fs.renameSync(p, dest);
      return true;
    },
  };
  const app = {
    vault: {
      adapter,
      getAbstractFileByPath(rel) {
        return fs.existsSync(path.join(root, rel)) ? { path: rel } : null;
      },
    },
    fileManager: {
      async trashFile() {
        calls.push("trashFile");
        if (opts.trashFileMoves) {
          const p = path.join(root, opts.trashFileMoves);
          if (fs.existsSync(p)) fs.renameSync(p, path.join(trashDir, path.basename(p)));
        }
        // On the Dell it resolves without moving anything.
      },
    },
  };
  return { app, calls };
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
  const trashLocal = new Function(
    "require",
    fnText + "\nreturn trashLocal;"
  )((name) =>
    name === "obsidian" ? { Platform: { isMobileApp: false } } : require(name)
  );

  const tmp = fs.mkdtempSync(path.join(os.tmpdir(), "litesync-en-trash-"));

  // --- case C: nothing works -> must return false -------------------
  {
    const root = path.join(tmp, "c");
    fs.mkdirSync(root, { recursive: true });
    fs.writeFileSync(path.join(root, "a.md"), "x");
    const { app, calls } = makeApp(root, {
      trashFileMoves: null,
      trashSystemFails: () => true,
      trashLocalFails: true,
    });
    const r = await trashLocal(app, "a.md");
    check("C: returns false when no trash method works", r === false, "got " + r);
    check("C: the file is still there", fs.existsSync(path.join(root, "a.md")));
    check("C: it tried the OS trash and the local trash",
      calls.some((c) => c.startsWith("trashSystem")) &&
      calls.some((c) => c.startsWith("trashLocal")),
      calls.join(", "));
  }

  // --- case B: fileManager.trashFile() works (the Mac) ---------------
  {
    const root = path.join(tmp, "b");
    fs.mkdirSync(root, { recursive: true });
    fs.writeFileSync(path.join(root, "b.md"), "x");
    const { app } = makeApp(root, { trashFileMoves: "b.md" });
    const r = await trashLocal(app, "b.md");
    check("B: returns true when trashFile moves the file", r === true, "got " + r);
    check("B: the file is gone", !fs.existsSync(path.join(root, "b.md")));
  }

  // --- case A: the Dell ---------------------------------------------
  const mountInfo = fs.existsSync("/proc/self/mountinfo")
    ? fs.readFileSync("/proc/self/mountinfo", "utf8")
    : "";
  const hasBind =
    mountInfo.includes(" " + BIND_MOUNT + " ") &&
    fs.existsSync(BIND_MOUNT) &&
    fs.existsSync(REAL_VAULT);
  if (!hasBind) {
    console.log("  SKIP  A: no bind-mounted vault on this machine");
  } else {
    const rel = "zz-trash-local-test.md";
    fs.writeFileSync(path.join(REAL_VAULT, rel), "---\ntype: note\n---\ntest\n");
    const { app, calls } = makeApp(REAL_VAULT, {
      trashFileMoves: null, // resolves without moving
      absPrefix: BIND_MOUNT, // what Obsidian hands to the OS trash
      realPrefix: REAL_VAULT, // where the file really is
      trashSystemFails: (p) => p.startsWith(BIND_MOUNT + "/"),
    });
    const r = await trashLocal(app, rel);
    check("A: returns true on the Dell", r === true, "got " + r);
    check("A: the file is gone from the vault", !fs.existsSync(path.join(REAL_VAULT, rel)));
    check("A: it tried the real path through the mount source",
      calls.includes("trashSystem:" + REAL_VAULT + "/" + rel),
      calls.join(", "));
    check("A: the file was moved, not copied",
      !fs.existsSync(path.join(REAL_VAULT, rel)));
    if (fs.existsSync(path.join(REAL_VAULT, rel))) fs.unlinkSync(path.join(REAL_VAULT, rel));
  }

  fs.rmSync(tmp, { recursive: true, force: true });
  console.log(failures === 0 ? "\n  all tests passed" : "\n  " + failures + " FAILED");
  process.exit(failures === 0 ? 0 : 1);
}

main();
