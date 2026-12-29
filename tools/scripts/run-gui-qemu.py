#!/usr/bin/env python3
"""Launch the Strat9 UEFI image in QEMU with GUI, detecting/installing QEMU."""

import os
from pathlib import Path
import platform
import re
import shutil
import subprocess
import sys
import urllib.request

SCRIPT_DIR = Path(__file__).resolve().parent
REPO_ROOT = SCRIPT_DIR.parents[1]
BUILD_DIR = REPO_ROOT / "build"
QEMU_CACHE_DIR = BUILD_DIR / "tools" / "qemu"
QEMU_WINDOWS_INDEX = "https://qemu.weilnetz.de/w64/"


def is_windows(platform_name=None):
    return (platform_name or platform.system()) == "Windows"


def find_qemu(env=None, cache_dir=None, platform_name=None):
    env = os.environ if env is None else env
    cache_dir = Path(cache_dir) if cache_dir is not None else QEMU_CACHE_DIR
    explicit = env.get("QEMU")
    if explicit and Path(explicit).is_file():
        return Path(explicit)
    names = (
        ["qemu-system-x86_64.exe", "qemu-system-x86_64"]
        if is_windows(platform_name)
        else ["qemu-system-x86_64"]
    )
    for name in names:
        found = shutil.which(name)
        if found:
            return Path(found)
    for name in names:
        if cache_dir.is_dir():
            matches = sorted(cache_dir.rglob(name))
            if matches:
                return matches[0]
    if is_windows(platform_name):
        bases = [env.get("ProgramFiles"), env.get("ProgramFiles(x86)")]
        for base in bases:
            if not base:
                continue
            for folder in ("qemu", "QEMU"):
                candidate = Path(base) / folder / "qemu-system-x86_64.exe"
                if candidate.is_file():
                    return candidate
    return None


def parse_latest_windows_installer(index_text, base_url=QEMU_WINDOWS_INDEX):
    matches = re.findall(r"(qemu-w64-setup-(\d{8})\.exe)", index_text)
    if not matches:
        raise ValueError("ERROR: could not find a Windows QEMU installer on " + base_url)
    filename, version = max(matches, key=lambda item: item[1])
    return base_url.rstrip("/") + "/" + filename, filename, version


def _open_url(request, timeout):
    try:
        import certifi
        import ssl

        context = ssl.create_default_context(cafile=certifi.where())
        return urllib.request.urlopen(request, timeout=timeout, context=context)
    except ImportError:
        return urllib.request.urlopen(request, timeout=timeout)


def fetch_text(url):
    request = urllib.request.Request(url, headers={"User-Agent": "strat9-os"})
    with _open_url(request, 30) as response:
        return response.read().decode("utf-8", "replace")


def download_file(url, destination):
    destination = Path(destination)
    destination.parent.mkdir(parents=True, exist_ok=True)
    temporary = destination.with_name(destination.name + ".part")
    request = urllib.request.Request(url, headers={"User-Agent": "strat9-os"})
    try:
        with _open_url(request, 60) as response, temporary.open("wb") as out:
            total = int(response.headers.get("Content-Length") or 0)
            done = 0
            while True:
                chunk = response.read(1024 * 1024)
                if not chunk:
                    break
                out.write(chunk)
                done += len(chunk)
                if total:
                    print(f"\rDownloading QEMU... {done * 100 // total}%", end="", flush=True)
        if total:
            print()
        os.replace(temporary, destination)
    except BaseException:
        try:
            temporary.unlink()
        except OSError:
            pass
        raise
    return destination


def prompt_download(url, version, destination, input_fn=input):
    print("QEMU was not found on this Windows host.")
    print(f"Latest QEMU for Windows: {version} ({url})")
    print(f"Download/install directory (untracked project temp): {destination}")
    try:
        answer = input_fn("Download and launch QEMU? [Y/n] ")
    except EOFError:
        return False
    return answer.strip().lower() not in ("n", "no", "non", "0")


def install_qemu_windows(installer, install_dir):
    installer = Path(installer).resolve()
    install_dir = Path(install_dir).resolve()
    install_dir.mkdir(parents=True, exist_ok=True)
    env = os.environ.copy()
    # The NSIS QEMU installer requests elevation even in silent mode. Run it
    # as the invoking user so it can install into the project temp directory.
    env["__COMPAT_LAYER"] = "RunAsInvoker"
    subprocess.run(
        [str(installer), "/S", f"/D={install_dir}"], env=env, check=True
    )
    return install_dir


def ensure_qemu(
    platform_name=None,
    env=None,
    cache_dir=None,
    input_fn=input,
    fetch_fn=fetch_text,
    download_fn=download_file,
    install_fn=install_qemu_windows,
):
    env = os.environ if env is None else env
    cache_dir = Path(cache_dir) if cache_dir is not None else QEMU_CACHE_DIR
    found = find_qemu(env=env, cache_dir=cache_dir, platform_name=platform_name)
    if found:
        return found
    if not is_windows(platform_name):
        raise ValueError(
            "ERROR: qemu-system-x86_64 not found; install QEMU or set QEMU=/path/to/binary"
        )
    url, filename, version = parse_latest_windows_installer(fetch_fn(QEMU_WINDOWS_INDEX))
    installer = cache_dir / filename
    install_dir = cache_dir / f"qemu-{version}"
    auto = env.get("STRAT9_QEMU_AUTO_DOWNLOAD", "").lower() in ("1", "true", "yes")
    if not auto and not prompt_download(url, version, install_dir, input_fn=input_fn):
        raise ValueError("ERROR: QEMU download declined")
    if not installer.is_file():
        download_fn(url, installer)
    install_fn(installer, install_dir)
    found = find_qemu(env=env, cache_dir=cache_dir, platform_name=platform_name)
    if not found:
        raise ValueError(
            "ERROR: QEMU installer finished but qemu-system-x86_64.exe was not found"
        )
    return found


def find_firmware(qemu_path, env=None, repo_root=None):
    env = os.environ if env is None else env
    repo_root = Path(REPO_ROOT if repo_root is None else repo_root)
    qemu_dir = Path(qemu_path).resolve().parent
    search_roots = [qemu_dir / "share", qemu_dir, repo_root / "build"]
    code_patterns = (
        "OVMF_CODE_4M.fd",
        "OVMF_CODE.fd",
        "edk2-x86_64-code.fd",
        "edk2-x86_64-code*.fd",
    )
    vars_patterns = (
        "OVMF_VARS_4M.fd",
        "OVMF_VARS.fd",
        "edk2-i386-vars.fd",
        "edk2-x86_64-vars.fd",
    )

    def find_one(explicit, patterns, system_paths):
        if explicit:
            candidate = Path(explicit)
            if candidate.is_file():
                return candidate
            raise ValueError(f"ERROR: firmware not found: {candidate}")
        for path in system_paths:
            candidate = Path(path)
            if candidate.is_file():
                return candidate
        for root in search_roots:
            if not root.is_dir():
                continue
            for pattern in patterns:
                matches = sorted(root.rglob(pattern))
                if matches:
                    return matches[0]
        return None

    code = find_one(
        env.get("OVMF_CODE"),
        code_patterns,
        [
            "/usr/share/OVMF/OVMF_CODE_4M.fd",
            "/usr/share/OVMF/OVMF_CODE.fd",
            "/usr/share/ovmf/OVMF_CODE.fd",
        ],
    )
    variables = find_one(
        env.get("OVMF_VARS_TEMPLATE"),
        vars_patterns,
        [
            "/usr/share/OVMF/OVMF_VARS_4M.fd",
            "/usr/share/OVMF/OVMF_VARS.fd",
            "/usr/share/ovmf/OVMF_VARS.fd",
        ],
    )
    if code is None or variables is None:
        raise ValueError(
            "ERROR: OVMF firmware not found; set OVMF_CODE and OVMF_VARS_TEMPLATE"
        )
    return code, variables


def build_qemu_command(qemu, platform_name=None):
    windows = is_windows(platform_name)
    if windows:
        accel = "tcg"
        cpu = "qemu64"
        print("QEMU acceleration: TCG (Windows host)")
    elif os.access("/dev/kvm", os.R_OK | os.W_OK):
        accel = "kvm"
        cpu = "host,+vmx"
        print("QEMU acceleration: KVM (VT-x/EPT exposed via -cpu host,+vmx)")
    else:
        accel = "tcg"
        cpu = "qemu64"
        print("QEMU acceleration: TCG (no VT-x; hardware acceleration unavailable)")

    image = BUILD_DIR / "strat9-os-uefi.img"
    if not image.is_file():
        raise ValueError(f"ERROR: missing UEFI image: {image}")
    disk = REPO_ROOT / "qemu-stuff" / "disk.img"
    if not disk.is_file():
        raise ValueError(f"ERROR: missing disk image: {disk}")
    code, vars_template = find_firmware(qemu)
    ovmf_vars = BUILD_DIR / "OVMF_VARS.fd"
    if not ovmf_vars.is_file():
        shutil.copyfile(vars_template, ovmf_vars)
    # QEMU on Windows crashes when the debugcon chardev uses an absolute
    # `file:C:\...` path; launch from REPO_ROOT with a relative path.
    debug_log = Path(os.path.relpath(BUILD_DIR / "qemu-debugcon.log", REPO_ROOT))
    net_mode = os.environ.get("STRAT9_NET_MODE", "auto")
    if net_mode != "user":
        print(
            "QEMU network: user-mode SLIRP; routed TAP networking is Linux-only."
        )
    return [
        str(qemu),
        "-accel",
        accel,
        "-machine",
        "q35",
        "-vga",
        "none",
        "-cpu",
        cpu,
        "-smp",
        "1",
        "-m",
        "2G",
        "-debugcon",
        "file:" + str(debug_log).replace(os.sep, "/"),
        "-global",
        "isa-debugcon.iobase=0xe9",
        "-drive",
        f"if=pflash,format=raw,readonly=on,file={code}",
        "-drive",
        f"if=pflash,format=raw,file={ovmf_vars}",
        "-drive",
        f"file={image},format=raw",
        "-drive",
        f"file={disk},if=none,id=drv0,format=raw",
        "-device",
        "virtio-blk-pci,drive=drv0",
        "-device",
        "virtio-gpu-pci,xres=1280,yres=720",
        "-display",
        "gtk,gl=off",
        "-device",
        "virtio-net-pci,netdev=net0",
        "-netdev",
        "user,id=net0,hostfwd=tcp::2222-:22",
        "-device",
        "e1000,netdev=net1",
        "-netdev",
        "user,id=net1,hostfwd=tcp::2323-:23,"
        "hostfwd=tcp:127.0.0.1:8080-:8080,hostfwd=tcp:127.0.0.1:8081-:8081",
        "-serial",
        "stdio",
        "-device",
        "intel-iommu",
        "-no-reboot",
    ]


def main():
    try:
        qemu = ensure_qemu()
        print(f"Using QEMU: {qemu}")
        command = build_qemu_command(qemu)
        return subprocess.run(command, cwd=REPO_ROOT, check=False).returncode
    except KeyboardInterrupt:
        return 0
    except (OSError, ValueError, subprocess.CalledProcessError) as error:
        print(error, file=sys.stderr)
        return 1


if __name__ == "__main__":
    raise SystemExit(main())
