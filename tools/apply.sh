#!/usr/bin/env bash
# litesync-en-apply.sh -- apply the litesync-en patches to a LiteSync bundle.
#
# THREE PATCHES, IN THIS ORDER
#   1. the string translation (Chinese UI -> English), from patcher/table.json
#   2. the trash fix, from patcher/patch-trash.js
#   3. the pendingDeletes re-create fix, from patcher/patch-pendingdelete.js
#
# The order matters: the translation step refuses to run on a bundle whose
# literal count changed, and the trash fix changes the literals.
#
# WHY THE REPO IS PULLED EVERY TIME
#   Obsidian's community-plugin auto-updater overwrites main.js on any
#   LiteSync release, so the UI silently reverts to Chinese and the trash
#   fix disappears. Run this after every upstream release.
#
# USAGE
#   litesync-en-apply.sh                 # this machine's plugin
#   litesync-en-apply.sh <main.js path>  # a specific bundle
set -euo pipefail

REPO_DIR="${LITESYNC_EN_REPO:-$HOME/dev/GitHub/litesync-en}"
REPO_URL="https://github.com/rosielarose/litesync-en.git"

if [ ! -d "$REPO_DIR/patcher" ]; then
  echo "  cloning $REPO_URL"
  git clone --depth 1 "$REPO_URL" "$REPO_DIR"
elif [ -d "$REPO_DIR/.git" ]; then
  git -C "$REPO_DIR" pull --ff-only -q || echo "  (could not pull; using what is here)"
fi

TABLE="$REPO_DIR/patcher/table.json"
SCRIPT="$REPO_DIR/patcher/litesync_en4.js"
TRASH="$REPO_DIR/patcher/patch-trash.js"
PD="$REPO_DIR/patcher/patch-pendingdelete.js"
ACORN="$REPO_DIR/patcher/vendor/acorn"

TARGET="${1:-}"
if [[ -z "$TARGET" ]]; then
  # This machine's plugin (vault-dell on the Dell; the vault on the Mac).
  for c in "$HOME/vault-dell/.obsidian/plugins/litesync/main.js" \
           "$HOME/Obsidian/Rosie/.obsidian/plugins/litesync/main.js" \
           "$HOME/Library/Application Support/obsidian/plugins/litesync/main.js"; do
    [[ -f "$c" ]] && { TARGET="$c"; break; }
  done
fi
[[ -f "$TARGET" ]] || { echo "ERROR: no LiteSync main.js found (pass a path)"; exit 1; }

[[ -f "$TABLE" ]]  || { echo "ERROR: missing $TABLE"; exit 1; }
[[ -f "$SCRIPT" ]] || { echo "ERROR: missing $SCRIPT"; exit 1; }
[[ -f "$TRASH" ]]  || { echo "ERROR: missing $TRASH"; exit 1; }
[[ -f "$PD" ]]     || { echo "ERROR: missing $PD"; exit 1; }

if [[ ! -d "$ACORN" ]]; then
  echo "  acorn not vendored -- installing it locally"
  npm install acorn --prefix "$REPO_DIR/patcher/vendor" --no-audit --no-fund --silent
  ACORN="$REPO_DIR/patcher/vendor/node_modules/acorn"
fi
[[ -d "$ACORN" ]] || { echo "ERROR: no acorn at $ACORN"; exit 1; }

echo "  target: $TARGET"
echo "  repo:   $REPO_DIR"
ACORN_PATH="$ACORN" node "$SCRIPT" "$TARGET" "$TABLE"
ACORN_PATH="$ACORN" node "$TRASH" "$TARGET"
node "$PD" "$TARGET"
echo "  English UI + trash fix + pendingDeletes fix applied. Restart Obsidian to see it."
