#!/usr/bin/env bash
# Extract the QEMU pc-bios files bundled in the published qemu-wasm demo.
# They are GPLv2 QEMU assets, so they are fetched, never committed.
set -euo pipefail
BASE="https://ktock.github.io/qemu-wasm-demo/images/alpine-x86_64"
DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
LOAD_JS_SHA256="617e4dc685cb2cedada4844f097eb18a56cf0f8bbd4c4e2e9231b4f07d0d8a88"
LOAD_DATA_SHA256="15de099e1363ceb13a31b9d11836337bab974f9460836449330b20c0534d06c9"
SCRATCH="$(mktemp -d "${TMPDIR:-/tmp}/qemu-wasm-rom.XXXXXXXX")"
trap 'rm -rf -- "$SCRATCH"' EXIT
mkdir -p "${DIR}/rom"
curl --proto '=https' --tlsv1.2 -fsSL --max-time 120 -o "${SCRATCH}/load-rom.js" "${BASE}/load-rom.js"
curl --proto '=https' --tlsv1.2 -fsSL --max-time 120 -o "${SCRATCH}/load-rom.data" "${BASE}/load-rom.data"
printf '%s  %s\n' "$LOAD_JS_SHA256" "${SCRATCH}/load-rom.js" | sha256sum -c -
printf '%s  %s\n' "$LOAD_DATA_SHA256" "${SCRATCH}/load-rom.data" | sha256sum -c -
python3 - "${DIR}" "${SCRATCH}" <<'PY'
import json
import os
import pathlib
import re
import sys
import tempfile

base = pathlib.Path(sys.argv[1])
scratch = pathlib.Path(sys.argv[2])
meta = json.loads(
    re.search(r"loadPackage\((\{.*?\})\);", (scratch / "load-rom.js").read_text(), re.S).group(1)
)
data = (scratch / "load-rom.data").read_bytes()
rom_dir = base / "rom"
for item in meta["files"]:
    source = item["filename"]
    name = source.rsplit("/", 1)[-1]
    if not name or name in (".", "..") or "/" in name or "\\" in name:
        raise SystemExit(f"refusing unsafe ROM filename: {source!r}")
    start, end = item["start"], item["end"]
    if not isinstance(start, int) or not isinstance(end, int) or not (0 <= start <= end <= len(data)):
        raise SystemExit(f"refusing invalid ROM range for {name}")
    target = rom_dir / name
    fd, temporary = tempfile.mkstemp(prefix=".rom-", dir=rom_dir)
    try:
        with os.fdopen(fd, "wb") as handle:
            handle.write(data[start:end])
        os.chmod(temporary, 0o644)
        os.replace(temporary, target)
    except BaseException:
        try:
            os.unlink(temporary)
        except OSError:
            pass
        raise
    print("rom/" + name)
PY
