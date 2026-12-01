// litesync-en: the replacement for LiteSync's `trashLocal` helper.
//
// WHY THIS EXISTS
//   Upstream LiteSync removes a file that was deleted on another device by
//   calling `trashLocal(app, path)`. That helper trusts the promise it gets
//   back and never checks that the file actually moved:
//
//       async function trashLocal(app, path) {
//         const adapter = app.vault.adapter;
//         try {
//           const af = app.vault.getAbstractFileByPath(path);
//           if (af) { await app.fileManager.trashFile(af); return true; }
//           if (!Platform.isMobileApp && await adapter.trashSystem(path)) return true;
//           await adapter.trashLocal(path);
//           return true;
//         } catch { return false; }
//       }
//
//   Two things go wrong on the Dell:
//
//   1. Obsidian's `fileManager.trashFile()` RESOLVES without moving the file.
//      Measured on the Dell: the promise resolves, the file is still on disk,
//      nothing lands in the vault's `.trash/` and nothing lands in the OS
//      trash. LiteSync therefore believes the trash worked, marks the path
//      deleted in its store and reports the delete as "applied" -- while the
//      bytes stay in the vault. The file is then invisible to the sync (it
//      is never re-uploaded) but still visible in Obsidian and in the git
//      backup. That is exactly the "stale copy" state that had to be
//      hand-cleaned out of the vault.
//
//   2. The OS trash refuses a path that reaches the file through a bind
//      mount. The Dell opens the vault at `/home/adam/vault-dell`, which is
//      a bind mount of `/home/adam/Obsidian/Rosie`:
//
//          $ gio trash /home/adam/vault-dell/ZZ.md
//          Unable to trash file ... across filesystem boundaries
//
//      So `adapter.trashSystem()` fails for every file in the vault on the
//      Dell, and Obsidian's own trash API cannot cope with it either.
//
// MEASURED ON THE DELL
//   gio trash <real path>                  -> works
//   gio trash <bind-mount path>            -> "across filesystem boundaries"
//   adapter.trashSystem(<real path>)       -> works, the file lands in ~/.local/share/Trash
//   adapter.trashSystem(<bind-mount path>) -> fails
//   app.fileManager.trashFile(...)         -> resolves, the file does not move
//   app.vault.adapter.exists(...)          -> LAGS: still reports the file
//                                             after it has been moved
//
// THE FIX
//   Never trust the promise -- check that the file is really gone after every
//   attempt, using the FILESYSTEM as the source of truth (Obsidian's index
//   and its adapter can lag behind a move), and try the alternatives in
//   order:
//
//     1. `fileManager.trashFile()`  -- Obsidian's own trash (works on the Mac)
//     2. `adapter.trashSystem(<absolute path>)` -- the OS trash
//     3. `adapter.trashSystem(<path through the mount's source>)` -- the OS
//        trash again, addressed through the real path of the file. This is
//        what makes the OS trash work on the Dell. The candidate path is
//        only used when it resolves to the same inode and device, so it can
//        never point at a different file.
//     4. `adapter.trashLocal(<vault-relative path>)` -- the vault's own
//        `.trash/` folder. Always possible, because it is inside the vault.
//
//   The function returns true only when the file is really gone.
//
// THIS FILE IS SPLICED VERBATIM INTO THE BUNDLE
//   `patcher/patch-trash.js` finds the upstream `trashLocal` function with
//   acorn and replaces its source range with the text of this file. Keep it
//   a complete, self-contained function declaration -- it must not depend on
//   anything from the surrounding bundle scope.
async function trashLocal(app, path) {
  /* litesync-en:trash-fix/v2 -- every trash attempt is verified against the
     filesystem. Obsidian's index lags behind a move, so the disk decides. */
  const adapter = app.vault.adapter;
  const fs = require("fs");
  const gone = async () => {
    // Obsidian's index can lag behind a move, so the filesystem decides.
    try {
      const abs = await adapter.getFullPath(path);
      if (!fs.existsSync(abs)) return true;
    } catch {
      /* no absolute path to check */
    }
    try {
      return !(await adapter.stat(path));
    } catch {
      return true;
    }
  };
  const sysTrash = async (p) => {
    try {
      await adapter.trashSystem(p);
    } catch {
      /* the OS trash refused this path */
    }
  };
  // Map a path that reaches the file through a bind mount onto the mount's
  // own source path, so the OS trash will accept it. Only returns a
  // different path when it is provably the same file.
  const throughMount = (p) => {
    try {
      const entries = fs
        .readFileSync("/proc/self/mountinfo", "utf8")
        .split("\n")
        .map((line) => {
          const f = line.split(" ");
          return { id: f[0], parent: f[1], root: f[3], mp: f[4] };
        })
        .filter((e) => e.id && e.root !== undefined && e.mp !== undefined);
      const byId = new Map(entries.map((e) => [e.id, e]));
      for (const e of entries) {
        if (!e.mp || e.mp === "/" || !e.root) continue;
        if (p !== e.mp && !p.startsWith(e.mp + "/")) continue;
        const parent = byId.get(e.parent);
        const base = parent && parent.mp ? parent.mp : "/";
        const head = base.endsWith("/") ? base.slice(0, -1) : base;
        const tail = e.root.startsWith("/") ? e.root : "/" + e.root;
        const candidate = head + tail + p.slice(e.mp.length);
        if (candidate === p) continue;
        const a = fs.statSync(p);
        const b = fs.statSync(candidate);
        if (a.ino === b.ino && a.dev === b.dev) return candidate;
      }
    } catch {
      /* no mountinfo, or the path is not through a mount */
    }
    return p;
  };
  try {
    const af = app.vault.getAbstractFileByPath(path);
    if (af) {
      await app.fileManager.trashFile(af);
      if (await gone()) return true;
    }
    if (!require("obsidian").Platform.isMobileApp) {
      let abs = path;
      try {
        // Obsidian's getFullPath is synchronous today; await it anyway so a
        // promise can never be handed to trashSystem.
        abs = await adapter.getFullPath(path);
      } catch {
        /* keep the vault-relative path */
      }
      await sysTrash(abs);
      if (await gone()) return true;
      const real = throughMount(abs);
      if (real !== abs) {
        await sysTrash(real);
        if (await gone()) return true;
      }
    }
    await adapter.trashLocal(path);
    return await gone();
  } catch {
    return false;
  }
}
