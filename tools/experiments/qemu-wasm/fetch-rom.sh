#!/usr/bin/env bash
# Extract the QEMU pc-bios files bundled in the published qemu-wasm demo.
# They are GPLv2 QEMU assets, so they are fetched, never committed.
set -euo pipefail
BASE="https://ktock.github.io/qemu-wasm-demo/images/alpine-x86_64"
DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
mkdir -p "${DIR}/rom"
curl -fsSL -o "${DIR}/load-rom.js" "${BASE}/load-rom.js"
curl -fsSL -o "${DIR}/load-rom.data" "${BASE}/load-rom.data"
python3 - "${DIR}" <<'PY'
import json, pathlib, re, sys
d = pathlib.Path(sys.argv[1])
meta = json.loads(re.search(r"loadPackage\((\{.*?\})\);", (d / "load-rom.js").read_text(), re.S).group(1))
data = (d / "load-rom.data").read_bytes()
for f in meta["files"]:
    name = f["filename"].rsplit("/", 1)[1]
    (d / "rom" / name).write_bytes(data[f["start"]:f["end"]])
    print("rom/" + name)
PY
rm -f "${DIR}/load-rom.js" "${DIR}/load-rom.data"
