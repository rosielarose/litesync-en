#!/usr/bin/env python3
"""lite-repair.py -- repair the Dell's LiteSync conflict for one path.

WHY
  The Dell is the canonical writer. Its Obsidian crashed on 2026-11-10
  22:41 (GPU trap) and stayed down for ~13 hours, so it stopped uploading.
  Files edited directly on disk during that window (the .md files the agent
  writes) never reached the engine. Meanwhile the Mac -- whose Obsidian was
  up -- uploaded its OWN older copy of the same path as revisions 14, 15
  and 16, and the server head became the STALE side.

  When the Dell's Obsidian came back it found:
      tracked record : revision 13, size 8866   (its own last upload)
      server head    : revision 16, size 8631   (the Mac's stale copy)
      conflict       : baseRevision 13 -> remoteRevision 16
  so it holds the path in conflict and the Dell's newer 30868-byte file
  never uploads.

  THE FIX, per references/litesync-sync-recovery.md:
    1. Containment check -- the Dell's local file must contain the remote's
       content, or the merge would drop work. Verified separately.
    2. Realign the Dell's tracked record to the server head revision and
       generation, keeping the SAME fileId (a fresh fileId would bind the
       ciphertext to an identity no client can decrypt -- a poison revision).
    3. Force the upload: pushUpsert skips when the tracked hash already
       matches the local file, so set the tracked hash to a sentinel.
    4. Clear the conflict.
    5. Let the plugin push a fresh revision built from the CANONICAL side
       (the Dell's local file), never from the server head.

  WHY THE STATE FILE IS EDITED DIRECTLY
    The plugin's store API is normally the right door, but Chromium's
    DevTools HTTP/WS endpoints are wedged on this host (they accept the
    connection and return nothing), and the state file carries a checksum
    over the payload. The checksum is sha256(JSON.stringify(payload)), so
    the payload can be edited in the plugin's OWN format and left valid --
    provided the serializer reproduces JS JSON.stringify byte for byte.
    That is VERIFIED against the unmodified file before anything is written,
    and the plugin is STOPPED so it cannot rewrite the file underneath us.

Usage: lite-repair.py <vault-rel-path>
"""
import hashlib
import json
import os
import secrets
import shutil
import subprocess
import sys
import time
import urllib.request

VAULT = "/home/adam/Obsidian/Rosie"
PLUGIN = os.path.join(VAULT, ".obsidian/plugins/litesync")
STATE_A = os.path.join(PLUGIN, "state-a.json")
STATE_B = os.path.join(PLUGIN, "state-b.json")
SERVER = "http://127.0.0.1:8080"


def js_json(obj):
    """Reproduce JS JSON.stringify(obj) byte for byte.

    JSON.stringify has no spaces, does NOT escape non-ASCII, and renders
    None/True/False as null/true/false. Python's json with
    separators=(',', ':') and ensure_ascii=False matches.
    """
    return json.dumps(obj, separators=(",", ":"), ensure_ascii=False).encode("utf-8")


def checksum(payload):
    return hashlib.sha256(js_json(payload)).hexdigest()


def server_token():
    out = subprocess.run(
        ["sudo", "-n", "grep", "-E", "^OBSYNC_TOKEN=", "/opt/litesync/.env"],
        capture_output=True, text=True,
    ).stdout.strip()
    if "=" not in out:
        # /opt/litesync/.env died with the infra move (2026-12); the token now
        # lives in the running container's env (obsidian-vault-sync skill).
        out = subprocess.run(
            ["sudo", "-n", "docker", "inspect", "litesync-obsync-1",
             "--format", "{{range .Config.Env}}{{println .}}{{end}}"],
            capture_output=True, text=True,
        ).stdout
        out = next((l for l in out.splitlines()
                    if l.startswith("OBSYNC_TOKEN=")), "").strip()
    return out.split("=", 1)[1] if "=" in out else ""


def vault_choice():
    with open(os.path.join(PLUGIN, "data.json")) as f:
        return json.load(f)["vaultChoice"]


def server_head(path, token):
    # 2026-12: the changes feed is PAGINATED (500/page, ascending by
    # sequence, `since` exclusive). The November one-shot since=0 only saw
    # page 1; page through to the end. Last change wins.
    # The feed is only meaningful WITH X-Vault-ID -- unscoped it serves a
    # mix of vaults (same paths, foreign fileIds -> false poison aborts).
    vid = vault_choice()
    head = None
    since = 0
    while True:
        req = urllib.request.Request(
            SERVER + "/api/v1/changes?since=%d" % since,
            headers={"Authorization": "Bearer " + token,
                     "X-Vault-ID": vid}
        )
        data = json.load(urllib.request.urlopen(req, timeout=15))
        changes = data.get("changes", [])
        for c in changes:
            if c.get("path") == path:
                head = c  # last change wins
        if not changes or not data.get("hasMore"):
            break
        nxt = max(c.get("sequence", 0) for c in changes)
        if nxt <= since:
            break
        since = nxt
    return head


def obsidian_running():
    r = subprocess.run(
        ["bash", "-c",
         "for p in $(pgrep -f '/opt/Obsidian/[o]bsidian'); do "
         "tr '\\0' ' ' < /proc/$p/cmdline 2>/dev/null | grep -q -- '--type=' || echo $p; done"],
        capture_output=True, text=True)
    return bool(r.stdout.strip())


def stop_obsidian():
    subprocess.run(
        ["bash", "-c",
         "for p in $(pgrep -f '/opt/Obsidian/[o]bsidian'); do kill -9 $p 2>/dev/null; done"]
    )
    for _ in range(20):
        if not obsidian_running():
            return True
        time.sleep(1)
    return False


def repair_delete_head(path, abs_path, token, head):
    """DELETE-HEAD REPAIR (2026-12-23, the pendingDeletes trap).

    State: no files{} record, server head is action:"delete", and the local
    file EXISTS (a restore/re-create swallowed by the engine's
    pendingDeletes grace -- see plans/change-record-2026-12-23-litesync-
    pendingdelete-repair.md). Clears the pendingDeletes entries and installs
    a sentinel-hash record carrying the HEAD'S fileId (a fresh fileId is a
    poison revision), so the engine uploads a fresh revision that beats the
    tombstone. Same discipline as the conflict flow above: checksum gate
    first, stop the app, back up, patch both twins, verify envelopes.
    """
    import secrets as _secrets
    local_size = os.path.getsize(abs_path)
    print("mode        : delete-head repair (pendingDeletes trap)")
    print("server head : rev %s fileId %s (action delete)"
          % (head.get("revision"), head.get("fileId")))
    print("dell file   : %d bytes on disk (canonical side)" % local_size)
    for slot, p in (("a", STATE_A), ("b", STATE_B)):
        e = json.load(open(p))
        mine = checksum(e["payload"])
        if mine != e.get("checksum"):
            raise SystemExit("ABORT: serializer gate failed for slot %s" % slot)
        print("  checksum %s : MATCH" % slot)
    if not stop_obsidian():
        raise SystemExit("could not stop Obsidian; refusing to edit state")
    print("obsidian    : stopped")
    stamp = time.strftime("%Y%m%d-%H%M%S")
    bdir = os.path.expanduser("~/.hermes/backups/litesync-repair-%s" % stamp)
    os.makedirs(bdir, exist_ok=True)
    for p in (STATE_A, STATE_B):
        shutil.copy2(p, os.path.join(bdir, os.path.basename(p)))
    shutil.copy2(abs_path, os.path.join(bdir, os.path.basename(path)))
    print("backup      : %s" % bdir)
    gens = []
    now_ms = int(time.time() * 1000)
    for p in (STATE_A, STATE_B):
        e = json.load(open(p))
        pay = e["payload"]
        (pay.get("pendingDeletes") or {}).pop(path, None)
        rec = pay.setdefault("files", {}).setdefault(path, {})
        rec["revision"] = head.get("revision")
        rec["generation"] = head.get("contentGeneration")
        rec["serverHash"] = head.get("hash")
        rec["fileId"] = head.get("fileId")
        rec["hash"] = "0" * 64
        rec["size"] = local_size
        rec["mtime"] = now_ms
        pay.setdefault("conflicts", {}).pop(path, None)
        e["generation"] = int(e.get("generation", 0)) + 1
        e["checksum"] = checksum(pay)
        e["owner"] = _secrets.token_hex(8)
        gens.append(e["generation"])
        with open(p, "w") as f:
            json.dump(e, f)
        if json.load(open(p))["checksum"] != checksum(json.load(open(p))["payload"]):
            raise SystemExit("post-write checksum verify FAILED for %s" % p)
    print("state       : pendingDeletes cleared, record realigned to rev %s, hash sentineled"
          % head.get("revision"))
    print("             : generations now %s, envelopes re-verified" % gens)
    subprocess.run([os.path.expanduser("~/.local/bin/launch-obsidian.sh")],
                   capture_output=True, text=True, timeout=60)
    print("obsidian    : restarted (push happens on its sync interval)")


def main():
    path = sys.argv[1]
    abs_path = os.path.join(VAULT, path)
    token = server_token()

    head = server_head(path, token)
    if not head:
        raise SystemExit("no server head for %s" % path)
    print("server head : rev %s gen %s" % (head.get("revision"), head.get("contentGeneration")))
    print("  fileId     : %s" % head.get("fileId"))
    print("  hash       : %s" % head.get("hash"))

    env = json.load(open(STATE_A))
    payload = env["payload"]
    tracked = payload.get("files", {}).get(path)
    if not tracked:
        # The pendingDeletes trap (2026-12-23): no record, delete head, local
        # file present = a swallowed re-create. One-command repair below.
        if head.get("action") == "delete" and os.path.exists(abs_path):
            return repair_delete_head(path, abs_path, token, head)
        raise SystemExit("no tracked record for %s (delete-head repair does not apply)" % path)
    print("dell tracked: rev %s gen %s size %s fileId %s"
          % (tracked.get("revision"), tracked.get("generation"),
             tracked.get("size"), tracked.get("fileId")))

    # --- identity check: the fileId must MATCH, or an upload is poison ---
    if tracked.get("fileId") != head.get("fileId"):
        raise SystemExit(
            "ABORT: fileId mismatch -- tracked %s vs server %s.\n"
            "Uploading now would bind the ciphertext to an identity no client "
            "can decrypt (poison revision)."
            % (tracked.get("fileId"), head.get("fileId"))
        )
    print("  identity   : OK (fileIds match -- upload will be readable)")

    conflicts = payload.get("conflicts", {}) or {}
    print("  conflict   : %s" % (json.dumps(conflicts.get(path)) if path in conflicts else "none"))

    local_size = os.path.getsize(abs_path)
    print("dell file   : %d bytes on disk (canonical side)" % local_size)

    # --- GATE: prove our serializer reproduces the plugin's own checksum ---
    for slot, p in (("a", STATE_A), ("b", STATE_B)):
        e = json.load(open(p))
        mine = checksum(e["payload"])
        ok = mine == e.get("checksum")
        print("  checksum %s : %s (ours=%s stored=%s)"
              % (slot, "MATCH" if ok else "MISMATCH", mine[:16], str(e.get("checksum"))[:16]))
        if not ok:
            raise SystemExit(
                "ABORT: our JSON serializer does not reproduce the plugin's "
                "checksum for slot %s -- editing the file would corrupt the "
                "state. Not writing." % slot
            )

    # --- stop the app so it cannot rewrite the state under us ---
    if not stop_obsidian():
        raise SystemExit("could not stop Obsidian; refusing to edit state")
    print("obsidian    : stopped")

    # --- back up ---
    stamp = time.strftime("%Y%m%d-%H%M%S")
    bdir = os.path.expanduser("~/.hermes/backups/litesync-repair-%s" % stamp)
    os.makedirs(bdir, exist_ok=True)
    for p in (STATE_A, STATE_B):
        shutil.copy2(p, os.path.join(bdir, os.path.basename(p)))
    shutil.copy2(abs_path, os.path.join(bdir, os.path.basename(path)))
    print("backup      : %s" % bdir)

    # --- patch BOTH slots: realign to the server head, sentinel the hash,
    #     drop the conflict. Preserve every other field and the envelope. ---
    gens = []
    for p in (STATE_A, STATE_B):
        e = json.load(open(p))
        pay = e["payload"]
        rec = pay.setdefault("files", {}).setdefault(path, {})
        rec["revision"] = head.get("revision")
        rec["generation"] = head.get("contentGeneration")
        rec["serverHash"] = head.get("hash")
        rec["fileId"] = head.get("fileId")
        rec["hash"] = "0" * 64          # sentinel: forces pushUpsert to upload
        rec["size"] = local_size
        rec["mtime"] = int(time.time() * 1000)
        pay.setdefault("conflicts", {}).pop(path, None)
        e["generation"] = int(e.get("generation", 0)) + 1
        e["checksum"] = checksum(pay)
        e["owner"] = secrets.token_hex(8)
        gens.append(e["generation"])
        with open(p, "w") as f:
            json.dump(e, f)
        # read back and prove the envelope still validates
        rb = json.load(open(p))
        if rb["checksum"] != checksum(rb["payload"]):
            raise SystemExit("post-write checksum verify FAILED for %s" % p)
    print("state       : realigned to rev %s / gen %s, hash sentineled, conflict cleared"
          % (head.get("revision"), head.get("contentGeneration")))
    print("             : generations now %s, envelopes re-verified" % gens)

    # --- start the app; its sync interval does the push ---
    subprocess.run([os.path.expanduser("~/.local/bin/launch-obsidian.sh")],
                   capture_output=True, text=True, timeout=60)
    print("obsidian    : restarted (push happens on its sync interval)")


if __name__ == "__main__":
    main()
