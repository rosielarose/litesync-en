#!/usr/bin/env node
// litesync-en: splice a verified `trashLocal` implementation into the
// LiteSync bundle.
//
// See patcher/trash-local-impl.js for why this is needed.
//
// Usage:
//   ACORN_PATH=patcher/vendor/acorn node patcher/patch-trash.js <main.js>
//
// The patch is refused unless the result is provably sound:
//   - acorn must parse the result;
//   - `node --check` must pass;
//   - the bundle must contain exactly one `trashLocal` function, and it must
//     be the one that was replaced;
//   - re-running on an already-patched bundle is a no-op.
//
// The original bundle is kept as <main.js>.pre-trash-backup (once).

const fs = require("fs");
const path = require("path");
const cp = require("child_process");

const acorn = require(
  process.env.ACORN_PATH || path.join(__dirname, "vendor/acorn")
);

// Bump this when the implementation changes, so an older patched bundle is
// re-patched instead of being mistaken for an up-to-date one.
const MARKER = "litesync-en:trash-fix/v2";

function parse(src, label) {
  try {
    return acorn.parse(src, {
      ecmaVersion: "latest",
      sourceType: "script",
      allowReturnOutsideFunction: true,
      allowAwaitOutsideFunction: true,
      allowHashBang: true,
      locations: true,
    });
  } catch (e) {
    console.error("  FATAL: " + label + " does not parse: " + e.message);
    process.exit(1);
  }
}

// Find every FunctionDeclaration named `name` in the program.
function findFunctions(ast, name) {
  const found = [];
  const walk = (node, parent) => {
    if (!node || typeof node !== "object") return;
    if (Array.isArray(node)) {
      for (const child of node) walk(child, parent);
      return;
    }
    if (
      node.type === "FunctionDeclaration" &&
      node.id &&
      node.id.name === name
    ) {
      found.push({ node, parent });
    }
    for (const key of Object.keys(node)) {
      if (key === "type" || key === "start" || key === "end") continue;
      if (key === "loc") continue;
      walk(node[key], node);
    }
  };
  walk(ast, null);
  return found;
}

function main() {
  const target = process.argv[2];
  if (!target) {
    console.error("usage: patch-trash.js <main.js>");
    process.exit(1);
  }
  const implPath = process.argv[3] || path.join(__dirname, "trash-local-impl.js");
  const src = fs.readFileSync(target, "utf8");

  if (src.includes(MARKER)) {
    console.log("  trash fix already applied -- nothing to do.");
    return;
  }

  const impl = fs.readFileSync(implPath, "utf8").trim();
  const ast = parse(src, "the original bundle");
  const found = findFunctions(ast, "trashLocal");
  if (found.length !== 1) {
    console.error(
      "  FATAL: expected exactly one trashLocal function, found " +
        found.length +
        " -- refusing to patch."
    );
    process.exit(1);
  }

  const fn = found[0].node;
  const out =
    src.slice(0, fn.start) + impl + src.slice(fn.end);

  // Validate: the result must parse.
  parse(out, "the patched bundle");

  // Validate: node must accept it.
  const tmp = path.join(require("os").tmpdir(), "litesync-en-trash-check.js");
  fs.writeFileSync(tmp, out);
  const check = cp.spawnSync("node", ["--check", tmp], { encoding: "utf8" });
  fs.unlinkSync(tmp);
  if (check.status !== 0) {
    console.error("  FATAL: node --check failed on the patched bundle:");
    console.error(check.stderr || check.stdout);
    process.exit(1);
  }

  // Validate: exactly one trashLocal, and it is ours.
  const ast2 = parse(out, "the patched bundle");
  const found2 = findFunctions(ast2, "trashLocal");
  if (found2.length !== 1) {
    console.error("  FATAL: the patched bundle has " + found2.length + " trashLocal functions.");
    process.exit(1);
  }
  if (!out.includes(MARKER)) {
    console.error("  FATAL: the patched bundle does not carry the fix marker.");
    process.exit(1);
  }
  if (!out.includes("adapter.trashSystem") || !out.includes("adapter.trashLocal")) {
    console.error("  FATAL: the patched bundle lost a trash call.");
    process.exit(1);
  }

  const backup = target + ".pre-trash-backup";
  if (!fs.existsSync(backup)) {
    fs.copyFileSync(target, backup);
    console.log("  backup written: " + backup);
  }

  fs.writeFileSync(target, out);
  console.log("  trash fix applied to " + target);
}

main();
