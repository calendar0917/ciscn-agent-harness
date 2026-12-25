#!/usr/bin/env bash
set -euo pipefail

# Reproducibly fetch 2025 CISCN Quals release attachments into benchmark/2025-quals/.
# Usage: bash benchmark/2025-quals/fetch.sh
#
# Only writes under benchmark/2025-quals/. Safe to rerun: gh --skip-existing and
# extraction only happen when the target file/directory is missing.

HERE="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
REPO="CTF-Archives/2025-CCB-CISCN-Quals"
TAG="attachments"
ASSET="attachments.zip"
ASSET_DIR="$HERE/assets/$TAG"
EXTRACTED_DIR="$HERE/extracted"

mkdir -p "$ASSET_DIR"

# Release has a single asset: attachments.zip (81,641,704 bytes).
# GitHub release: https://github.com/CTF-Archives/2025-CCB-CISCN-Quals/releases/tag/attachments
if [[ ! -f "$ASSET_DIR/$ASSET" ]]; then
  gh release download "$TAG" \
    --repo "$REPO" \
    --dir "$ASSET_DIR" \
    --pattern "$ASSET" \
    --skip-existing
fi

# Preserve the original nested challenge zip filenames. Python's zipfile handles
# the UTF-8 names reliably across locales (unzip can mangle CJK names depending
# on LANG). The outer zip is not encrypted.
python3 - "$ASSET_DIR" <<'PY'
import os
import sys
import zipfile

asset_dir = sys.argv[1]
outer = os.path.join(asset_dir, "attachments.zip")
with zipfile.ZipFile(outer) as z:
    for info in z.infolist():
        name = info.filename
        if "/" in name or "\\" in name or name.startswith("."):
            raise SystemExit(f"unexpected path in outer zip: {name!r}")
        target = os.path.join(asset_dir, name)
        if not os.path.exists(target):
            z.extract(info, asset_dir)
            print(f"extracted nested asset: {name}")
PY

# Optional working extraction for triage/inspection (gitignored by benchmark/**/extracted/).
mkdir -p "$EXTRACTED_DIR"
python3 - "$ASSET_DIR" "$EXTRACTED_DIR" <<'PY'
import glob
import os
import sys
import zipfile

asset_dir, out_root = sys.argv[1], sys.argv[2]
for path in sorted(glob.glob(os.path.join(asset_dir, "*.zip"))):
    if os.path.basename(path) == "attachments.zip":
        continue
    stem = os.path.basename(path)[:-4]
    out = os.path.join(out_root, stem)
    if os.path.isdir(out):
        continue
    os.makedirs(out, exist_ok=True)
    with zipfile.ZipFile(path) as z:
        bad = z.testzip()
        if bad is not None:
            raise SystemExit(f"corrupt zip entry {bad} in {path}")
        z.extractall(out)
    print(f"extracted challenge files: {stem}")
PY
