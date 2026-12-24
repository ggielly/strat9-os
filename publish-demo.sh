#!/usr/bin/env bash
set -euo pipefail

ROOT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
cd "${ROOT_DIR}"

IMAGE=""
DO_BUILD=0
WITH_IMAGE=0
IMAGE_URL=""
IMAGE_REF=""
QEMU_SMP=1
QEMU_MEM=2G
NO_UPLOAD=0
VNC_WSS="${DEMO_VNC_WSS:-}"
PASSWORD_REQ=0
COMMIT_MSG="docs: publish live demo page"
DO_COMMIT=0
DO_PUSH=0

VHOST_SSH_ALIAS="${VHOST_SSH_ALIAS:-strat9web}"
VHOST_SSH_PORT="${VHOST_SSH_PORT:-2223}"
VHOST_REMOTE_PATH="${VHOST_REMOTE_PATH:-/var/www/ram_strat9/api.strat9-os.org/public}"
PUBLIC_URL="${PUBLIC_URL:-https://api.strat9-os.org/demo.html}"

die() {
    echo "Error: $*" >&2
    exit 1
}

validate_vhost_settings() {
    [[ "${VHOST_SSH_PORT}" =~ ^[0-9]{1,5}$ ]] || die "invalid VHOST_SSH_PORT: ${VHOST_SSH_PORT}"
    (( 10#${VHOST_SSH_PORT} >= 1 && 10#${VHOST_SSH_PORT} <= 65535 )) ||
        die "VHOST_SSH_PORT out of range: ${VHOST_SSH_PORT}"
    [[ "${VHOST_SSH_ALIAS}" =~ ^[A-Za-z0-9_.@:%\[\]-]+$ && "${VHOST_SSH_ALIAS}" != -* ]] ||
        die "invalid VHOST_SSH_ALIAS: ${VHOST_SSH_ALIAS}"
    [[ "${VHOST_REMOTE_PATH}" =~ ^/[A-Za-z0-9._/+:@-]+$ ]] ||
        die "invalid VHOST_REMOTE_PATH (absolute path without spaces/quotes expected): ${VHOST_REMOTE_PATH}"
    case "/${VHOST_REMOTE_PATH#/}/" in
        */../*) die "VHOST_REMOTE_PATH must not contain '..'" ;;
    esac
    [[ "${QEMU_SMP}" =~ ^[1-9][0-9]{0,3}$ ]] || die "invalid --smp: ${QEMU_SMP}"
    [[ "${QEMU_MEM}" =~ ^[1-9][0-9]*[KMGkmg]?$ ]] || die "invalid --mem: ${QEMU_MEM}"
}

usage() {
    cat <<'EOF'
Usage: ./publish-demo.sh [options]

Package the latest UEFI image into build/demo/build.json and publish the
"Live demo" page (demo.html + demo/ assets) to the remote vhost.

Options:
  --image PATH       Guest image (default: newest build/*-uefi.iso, else newest build/*-uefi.img)
  --build            Run 'cargo make iso-uefi-release' first
  --with-image       Also upload the image next to the page (needs free space on the vhost)
  --image-url URL    Absolute URL to the image for the download link (e.g. a GitHub release asset)
  --image-ref REF    Git ref the image was built from (default: current HEAD describe)
  --smp N            Guest vCPUs recorded in build.json (default: 1)
  --mem SIZE         Guest RAM recorded in build.json (default: 2G)
  --no-upload        Only generate build/demo/ (no mdbook build, no rsync)
  --vnc-wss URL      Live WebSocket endpoint (also DEMO_VNC_WSS)
  --vnc-password     Mark live.password_required=true (also DEMO_VNC_PASSWORD set-ness)
  -m, --message MSG  Commit message (ignored unless --commit)
  --commit           Commit the demo files
  --push             Also push after committing
  -h, --help         Show this help

Environment:
  DEMO_VNC_WSS       Live WebSocket endpoint
  DEMO_VNC_PASSWORD  When set, the live endpoint requires a password
  VHOST_SSH_ALIAS    SSH alias for the remote vhost (default: strat9web)
  VHOST_SSH_PORT     SSH port (default: 2223)
  VHOST_REMOTE_PATH  Remote path on the vhost

Examples:
  ./publish-demo.sh --no-upload
  ./publish-demo.sh --with-image --vnc-wss wss://demo.example.org/websockify
  ./publish-demo.sh --build --with-image --commit --push
EOF
}

die() {
    echo "Error: $*" >&2
    exit 1
}

while [[ $# -gt 0 ]]; do
    case "$1" in
        --image)
            [[ $# -ge 2 ]] || die "missing value for $1"
            IMAGE="$2"
            shift 2
            ;;
        --build)
            DO_BUILD=1
            shift
            ;;
        --with-image)
            WITH_IMAGE=1
            shift
            ;;
        --image-url)
            [[ $# -ge 2 ]] || die "missing value for $1"
            IMAGE_URL="$2"
            shift 2
            ;;
        --image-ref)
            [[ $# -ge 2 ]] || die "missing value for $1"
            IMAGE_REF="$2"
            shift 2
            ;;
        --smp)
            [[ $# -ge 2 ]] || die "missing value for $1"
            QEMU_SMP="$2"
            shift 2
            ;;
        --mem)
            [[ $# -ge 2 ]] || die "missing value for $1"
            QEMU_MEM="$2"
            shift 2
            ;;
        --no-upload)
            NO_UPLOAD=1
            shift
            ;;
        --vnc-wss)
            [[ $# -ge 2 ]] || die "missing value for $1"
            VNC_WSS="$2"
            shift 2
            ;;
        --vnc-password)
            PASSWORD_REQ=1
            shift
            ;;
        -m|--message)
            [[ $# -ge 2 ]] || die "missing value for $1"
            COMMIT_MSG="$2"
            shift 2
            ;;
        --commit)
            DO_COMMIT=1
            shift
            ;;
        --push)
            DO_PUSH=1
            DO_COMMIT=1
            shift
            ;;
        -h|--help)
            usage
            exit 0
            ;;
        *)
            die "unknown option: $1 (see --help)"
            ;;
    esac
done

if [[ -n "${DEMO_VNC_PASSWORD:-}" ]]; then
    PASSWORD_REQ=1
fi

validate_vhost_settings

if [[ "${DO_BUILD}" -eq 1 ]]; then
    echo "==> Building UEFI release image"
    cargo make iso-uefi-release
fi

if [[ -z "${IMAGE}" ]]; then
    if compgen -G "build/*-uefi.iso" >/dev/null; then
        IMAGE="$(ls -t build/*-uefi.iso | head -n 1)"
    elif compgen -G "build/*-uefi.img" >/dev/null; then
        IMAGE="$(ls -t build/*-uefi.img | head -n 1)"
    else
        die "no build/*-uefi.iso or build/*-uefi.img; run 'cargo make iso-uefi-release' or pass --image"
    fi
fi

[[ -f "${IMAGE}" ]] || die "image not found: ${IMAGE}"

mkdir -p build/demo
if [[ "${WITH_IMAGE}" -eq 1 ]]; then
    DEST="build/demo/$(basename "${IMAGE}")"
    if [[ ! "${IMAGE}" -ef "${DEST}" ]]; then
        echo "==> Copying image for static download"
        cp -f "${IMAGE}" "${DEST}"
    fi
fi

echo "==> Writing build/demo/build.json"
python3 - "${ROOT_DIR}" "${IMAGE}" "${VNC_WSS}" "${PASSWORD_REQ}" "${WITH_IMAGE}" "${IMAGE_URL}" "${IMAGE_REF}" "${QEMU_SMP}" "${QEMU_MEM}" <<'PY'
import hashlib
import json
import os
import re
import subprocess
import sys
from datetime import datetime, timezone

root, image_path, wss, password_req, with_image, image_url, image_ref, qemu_smp, qemu_mem = sys.argv[1:10]
os.chdir(root)


def git(*args):
    return subprocess.run(
        ["git", *args], check=False, capture_output=True, text=True
    ).stdout.strip()


def digest(path):
    if not os.path.isfile(path):
        return None, None
    h = hashlib.sha256()
    with open(path, "rb") as fh:
        for chunk in iter(lambda: fh.read(1 << 20), b""):
            h.update(chunk)
    return h.hexdigest(), os.path.getsize(path)


def first_existing(*paths):
    return next((p for p in paths if os.path.isfile(p)), paths[0])


def artifact(path):
    sha, size = digest(path)
    return {"sha256": sha, "size": size}


describe = git("describe", "--tags", "--always", "--dirty")
commit = git("rev-parse", "HEAD")
commit_short = git("rev-parse", "--short", "HEAD")
branch = git("rev-parse", "--abbrev-ref", "HEAD")
commit_date = git("log", "-1", "--format=%cI")

image_name = os.path.basename(image_path)
image_sha, image_size = digest(image_path)
if image_sha is None:
    sys.exit(f"image not found: {image_path}")

abi = None
abi_lib = "workspace/abi/src/lib.rs"
if os.path.isfile(abi_lib):
    with open(abi_lib, encoding="utf-8") as handle:
        text = handle.read()
    major = re.search(r"ABI_VERSION_MAJOR:\s*u16\s*=\s*(\d+)", text)
    minor = re.search(r"ABI_VERSION_MINOR:\s*u16\s*=\s*(\d+)", text)
    if major and minor:
        abi = f"{major.group(1)}.{minor.group(1)}"

data = {
    "generated_at": datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ"),
    "git": {
        "describe": describe,
        "commit": commit,
        "commit_short": commit_short,
        "branch": branch,
        "commit_date": commit_date,
        "dirty": describe.endswith("-dirty"),
    },
    "image": {
        "name": image_name,
        # Ref the image itself was built from; HEAD may have moved since.
        "build_ref": image_ref or describe,
        "size": image_size,
        "sha256": image_sha,
        # Absolute URL wins; otherwise a locally uploaded copy, which is
        # relative to the page (demo.html), one level above demo/.
        "url": image_url or (f"./demo/{image_name}" if with_image == "1" else None),
    },
    "kernel": artifact(first_existing(
        "target/x86_64-unknown-none/release/kernel",
        "target/x86_64-unknown-none/debug/kernel",
        "build/strat9-os-uefi-root/boot/kernel.elf",
    )),
    "bootloader": artifact(first_existing(
        "target/x86_64-unknown-uefi/release/strat9-bootloader.efi",
        "target/x86_64-unknown-uefi/debug/strat9-bootloader.efi",
        "build/strat9-os-uefi-root/efi/boot/BOOTX64.EFI",
    )),
    "qemu": {
        "machine": "q35",
        "cpu": "qemu64",
        "smp": int(qemu_smp),
        "mem": qemu_mem,
        "firmware": "OVMF",
    },
    "live": {
        "wss": wss or None,
        "password_required": password_req == "1",
    },
}
if abi:
    data["abi"] = abi

with open("build/demo/build.json", "w", encoding="utf-8") as fh:
    json.dump(data, fh, indent=2)
    fh.write("\n")
PY

cat build/demo/build.json

if [[ "${NO_UPLOAD}" -eq 1 ]]; then
    echo "==> Generated build/demo/ only (--no-upload)"
    exit 0
fi

echo "==> Building mdBook pages"
mdbook build docs-site

[[ -f docs-site/book/demo.html ]] || die "docs-site/book/demo.html missing after mdbook build"

echo "==> Uploading demo payload to ${VHOST_SSH_ALIAS}:${VHOST_REMOTE_PATH}"
SSH_BASE=(ssh -p "${VHOST_SSH_PORT}" -o BatchMode=yes -o ConnectTimeout=10)
RSYNC_SSH="ssh -p ${VHOST_SSH_PORT} -o BatchMode=yes -o ConnectTimeout=10"
"${SSH_BASE[@]}" -- "${VHOST_SSH_ALIAS}" "mkdir -p -- '${VHOST_REMOTE_PATH}/demo'" \
    || die "unable to join '${VHOST_SSH_ALIAS}' (port ${VHOST_SSH_PORT})"

rsync -az -e "${RSYNC_SSH}" docs-site/book/demo.html "${VHOST_SSH_ALIAS}:${VHOST_REMOTE_PATH}/demo.html"
# Page assets (js/css) come from the mdBook output; stage them next to build.json
# so a single rsync (with --delete) publishes a coherent demo/ directory.
cp -a docs-site/book/demo/. build/demo/
# Runtime files in build/demo (OVMF vars, pids, monitor socket) are not payload.
if [[ "${WITH_IMAGE}" -eq 1 ]]; then
    IMAGE_EXCLUDES=()
else
    # Images are big; the vhost is a small tmpfs. Only ship them on demand.
    IMAGE_EXCLUDES=(--exclude='*.iso' --exclude='*.img')
fi
rsync -az --delete \
    --exclude='*.fd' --exclude='*.pid' --exclude='*.sock' "${IMAGE_EXCLUDES[@]}" \
    -e "${RSYNC_SSH}" \
    build/demo/ "${VHOST_SSH_ALIAS}:${VHOST_REMOTE_PATH}/demo/"

echo "==> Published: ${PUBLIC_URL}"

if [[ "${DO_COMMIT}" -eq 1 ]]; then
    git add \
        docs-site/src/demo.md \
        docs-site/src/demo \
        docs-site/src/SUMMARY.md \
        tools/scripts/demo-vm.sh \
        tools/scripts/build-docs-site.sh \
        publish-demo.sh \
        docs-site/src/publishing.md
    if git diff --cached --quiet; then
        echo "==> No staged changes to commit"
    else
        git commit -m "${COMMIT_MSG}"
    fi
    if [[ "${DO_PUSH}" -eq 1 ]]; then
        git push origin "$(git rev-parse --abbrev-ref HEAD)"
    fi
fi

echo "Done."
