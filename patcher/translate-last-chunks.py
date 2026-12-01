#!/usr/bin/env python3
"""Translate the last 11 Chinese chunks the repaired audit found.

The keys are taken byte-for-byte from the audit's own output (never
retyped), and the English is matched to them by position.
"""
import io
import json
import os

REPO = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))

# The English for each unique chunk, in the order the audit lists them.
ENGLISH = [
    # "\n本地内容未被修改，下轮同步会自动重试"
    "\nThe local content was not modified; the next sync will retry automatically",
    # "\n本地版本已保存为 "
    "\nThe local version was saved as ",
    # " 在本平台上是同一个文件名\n请在任一设备上改名后自动恢复"
    " is the same file name on this platform\nRename it on any device and it recovers automatically",
    # "\n移走该文件夹后会自动补齐"
    "\nIt will be filled in automatically once that folder is moved out of the way",
    # "\n请手动删除"
    "\nPlease delete it manually",
    # "\n请运行 \"Resolve conflicts\" 处理"
    "\nRun \"Resolve conflicts\" to handle it",
    # "\n（该内容在其他设备上已被删除；如确需恢复请修改后再保存，或手动删除本地文件）"
    "\n(This content was deleted on another device; to restore it, edit and save it again, or delete the local file manually)",
    # "\n本地版本已另存为副本"
    "\nThe local version was saved as a copy",
    # " 在部分系统上会被视为同一个文件；\n"
    " is treated as the same file on some systems;\n",
    # " 个文件的路径已伪名化，服务器上的明文路径已抹除。\n其他设备下次同步会自动对账（需 0.12+ 并解锁 E2EE）"
    " files' paths have been pseudonymised and the plaintext paths on the server erased.\nOther devices will reconcile automatically on the next sync (requires 0.12+ and unlocked E2EE)",
    # "）。\nv0.12.1 不执行不可逆的明文抹除：..."
    ").\nv0.12.1 does not perform the irreversible plaintext erasure: the server still keeps the old plaintext path records (tombstone/history); the real erasure waits for v0.13.0's privacy tombstone ledger.\nYou can go back to plain at any time via \"Abandon path encryption migration\" in the settings.",
]

recs = json.load(io.open(os.path.join(REPO, "patcher", "untranslated-0.20.0c.json"), encoding="utf-8"))
seen = []
for r in recs:
    if r["chunk"] not in seen:
        seen.append(r["chunk"])

if len(seen) != len(ENGLISH):
    raise SystemExit("expected %d chunks, audit listed %d" % (len(ENGLISH), len(seen)))

additions = {chunk: ENGLISH[i] for i, chunk in enumerate(seen)}
path = os.path.join(REPO, "patcher", "table-0200c-additions.json")
json.dump(additions, io.open(path, "w", encoding="utf-8"), ensure_ascii=False, indent=1)
print("  wrote %d additions" % len(additions))

table_path = os.path.join(REPO, "patcher", "table.json")
table = json.load(io.open(table_path, encoding="utf-8"))
before = len(table)
table.update(additions)
json.dump(table, io.open(table_path, "w", encoding="utf-8"), ensure_ascii=False, indent=1)
print("  table: %d -> %d" % (before, len(table)))
