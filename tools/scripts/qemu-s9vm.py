#!/usr/bin/env python3
"""Blocking s9vm QEMU gate (KVM with nested VT-x, or TCG via --accel tcg)."""
from __future__ import annotations

import argparse
import os
from pathlib import Path
import platform
import re
import shutil
import signal
import stat
import subprocess
import sys
import tempfile
import time

REPO = Path(__file__).resolve().parents[2]
BUILD = REPO / "build"
DEFAULT_ISO = "build/s9vm-test-uefi.iso"
SERIAL_LOG = BUILD / "s9vm-kvm.log"
QEMU_LOG = BUILD / "s9vm-kvm.log.qemu"

READY_MARKER = r"\[s9vm\] ready \([0-9]+ CPU activated\)"
PASS_MARKERS = (
    r"\[s9vm\] selftest PASS:",
    r"\[s9vm\] consoletest PASS:",
    r"\[s9vm\] nettest PASS:",
    r"\[s9vm\] blktest PASS:",
    r"\[s9vm\] irqtest PASS:",
    r"\[s9vm\] loadertest PASS:",
    r"\[s9vm\] acpitest PASS:",
    r"\[s9vm\] guestostest PASS:",
    r"\[s9vm\] smptest PASS:",
    r"\[s9vm-vmm\] RESULT: PASS",
    r"\[s9vm-vmm\] daemon selftest PASS",
)
FAIL_MARKER = r"\[s9vm\].* FAIL(?:[ \t:]|$)"
VMM_NON_PASS_MARKER = r"\[s9vm-vmm\] RESULT: (?:FAIL|BLOCKED|SKIP)(?:[ \t(]|$)"
NO_VTX_MARKER = (
    r"\[s9vm\] (?:VT-x absent|platform unusable|activation failed|ready on AMD-V)"
)
SGR = re.compile(r"\x1b\[[0-9;]*[A-Za-z]")
RUN_DIR_PREFIX = ".qemu-s9vm-kvm."


class GateError(Exception):
    """Environment or prerequisite failure (exit code 2)."""


def strip_sgr(text: str) -> str:
    return SGR.sub("", text)


def _search(text: str, pattern: str) -> bool:
    return re.search(pattern, text, re.MULTILINE) is not None


def failure_seen(text: str) -> bool:
    return any(
        _search(text, pattern)
        for pattern in (FAIL_MARKER, VMM_NON_PASS_MARKER, NO_VTX_MARKER)
    )


def all_markers_seen(text: str, markers: tuple[str, ...] | list[str] = PASS_MARKERS) -> bool:
    return _search(text, READY_MARKER) and all(_search(text, m) for m in markers)


def positive_int(value: str) -> int:
    if not re.fullmatch(r"[1-9][0-9]{0,6}", value):
        raise argparse.ArgumentTypeError("must be a positive integer")
    return int(value)


def find_qemu(env: dict | None = None, platform_name: str | None = None) -> Path:
    env = os.environ if env is None else env
    windows = (platform_name or platform.system()) == "Windows"
    explicit = env.get("QEMU")
    if explicit:
        path = Path(explicit)
        if path.is_file():
            return path
        raise GateError(f"QEMU not found: {explicit}")
    names = (
        ("qemu-system-x86_64.exe", "qemu-system-x86_64")
        if windows
        else ("qemu-system-x86_64",)
    )
    for name in names:
        found = shutil.which(name)
        if found:
            return Path(found)
    cache = BUILD / "tools" / "qemu"
    if cache.is_dir():
        for name in names:
            matches = sorted(cache.rglob(name))
            if matches:
                return matches[0]
    if windows:
        for base in (env.get("ProgramFiles"), env.get("ProgramFiles(x86)")):
            if not base:
                continue
            for folder in ("qemu", "QEMU"):
                candidate = Path(base) / folder / "qemu-system-x86_64.exe"
                if candidate.is_file():
                    return candidate
    raise GateError(
        "required tool 'qemu-system-x86_64' not found; install QEMU or set QEMU"
    )


def kvm_unavailable_reason(platform_name: str | None = None) -> str | None:
    if (platform_name or platform.system()) != "Linux":
        return "--accel kvm requires a Linux host with /dev/kvm"
    dev = Path("/dev/kvm")
    try:
        if not stat.S_ISCHR(dev.stat().st_mode):
            return "/dev/kvm is not a character device"
        fd = os.open(str(dev), os.O_RDWR)
        os.close(fd)
    except OSError as exc:
        return f"/dev/kvm is not readable and writable ({exc})"
    try:
        cpuinfo = Path("/proc/cpuinfo").read_text(encoding="utf-8", errors="replace")
    except OSError as exc:
        return f"cannot read /proc/cpuinfo ({exc})"
    if not re.search(r"^vendor_id\s*:\s*GenuineIntel$", cpuinfo, re.MULTILINE):
        return "VT-x gate requires an Intel GenuineIntel host"
    if not re.search(r"^flags\s*:.*[ \t]vmx(?:[ \t]|$)", cpuinfo, re.MULTILINE):
        return "VT-x is not exposed in /proc/cpuinfo (vmx flag missing)"
    return None


def nested_enabled() -> bool:
    try:
        value = Path("/sys/module/kvm_intel/parameters/nested").read_text(
            encoding="utf-8"
        ).strip()
    except OSError as exc:
        raise GateError(f"cannot verify nested VT-x: {exc}") from exc
    return value in ("Y", "y", "1")


def resolve_accel(
    requested: str,
    require_nested: bool,
    platform_name: str | None = None,
) -> tuple[str, str]:
    if requested not in ("auto", "kvm", "tcg"):
        raise GateError(f"unknown acceleration: {requested}")
    if requested == "tcg":
        if require_nested:
            raise GateError("nested VT-x gate requires --accel kvm")
        return "tcg", "qemu64"
    reason = kvm_unavailable_reason(platform_name)
    if requested == "auto":
        if reason is not None:
            if require_nested:
                raise GateError(f"nested VT-x required but KVM unavailable: {reason}")
            print(f"QEMU acceleration: TCG ({reason})")
            return "tcg", "qemu64"
        accel, cpu = "kvm", "host,+vmx"
    else:
        if reason is not None:
            raise GateError(reason)
        accel, cpu = "kvm", "host,+vmx"
    if require_nested and not nested_enabled():
        raise GateError("nested VT-x is disabled (/sys/module/kvm_intel/parameters/nested)")
    return accel, cpu


def _readable(path: Path) -> bool:
    return path.is_file() and os.access(path, os.R_OK)


def find_ovmf_pair(
    qemu: Path, env: dict | None = None, roots: list[Path] | None = None
) -> tuple[Path, Path]:
    env = os.environ if env is None else env
    code = env.get("OVMF_CODE")
    variables = env.get("OVMF_VARS")
    if code or variables:
        if not (code and variables):
            raise GateError("provide both OVMF_CODE and OVMF_VARS")
        pair = (Path(code), Path(variables))
        if not all(_readable(p) for p in pair):
            raise GateError("OVMF_CODE and OVMF_VARS must both be readable")
        return pair
    qemu_dir = Path(qemu).resolve().parent
    if roots is None:
        roots = [
            Path("/usr/share/OVMF"),
            Path("/usr/share/edk2/x64"),
            Path("/usr/share/edk2-ovmf/x64"),
            Path("/usr/share/edk2/ovmf"),
            qemu_dir / "share",
            qemu_dir,
            BUILD,
        ]
    code_names = (
        "OVMF_CODE_4M.fd",
        "OVMF_CODE.fd",
        "edk2-x86_64-code.fd",
        "edk2-x86_64-code*.fd",
    )
    vars_names = (
        "OVMF_VARS_4M.fd",
        "OVMF_VARS.fd",
        "edk2-i386-vars.fd",
        "edk2-x86_64-vars.fd",
    )
    for root in roots:
        if not root.is_dir():
            continue
        for cname in code_names:
            for vname in vars_names:
                codes = sorted(root.rglob(cname)) if "*" in cname else [root / cname]
                variables_files = [root / vname]
                for c in codes:
                    if "*" in cname and not _readable(c):
                        continue
                    for v in variables_files:
                        if _readable(c) and _readable(v):
                            return c, v
    raise GateError(
        "provide a readable OVMF CODE/VARS pair (OVMF_CODE and OVMF_VARS)"
    )


def qemu_path(path: Path) -> str:
    resolved = path.resolve()
    try:
        shown = resolved.relative_to(REPO.resolve()).as_posix()
    except ValueError:
        shown = resolved.as_posix()
    return shown.replace(",", ",,")


def build_qemu_args(
    qemu: Path,
    accel: str,
    cpu: str,
    iso: Path,
    code: Path,
    vars_copy: Path,
    serial_log: Path,
) -> list[str]:
    return [
        str(qemu),
        "-accel",
        accel,
        "-machine",
        "q35",
        "-cpu",
        cpu,
        "-smp",
        "2",
        "-m",
        "2G",
        "-drive",
        f"if=pflash,format=raw,readonly=on,file={qemu_path(code)}",
        "-drive",
        f"if=pflash,format=raw,file={qemu_path(vars_copy)}",
        "-cdrom",
        qemu_path(iso),
        "-display",
        "none",
        "-serial",
        f"file:{qemu_path(serial_log)}",
        "-monitor",
        "stdio",
        "-no-reboot",
        "-no-shutdown",
    ]


def run_gate(
    iso: Path,
    timeout: int,
    qemu: Path,
    accel: str,
    cpu: str,
    code: Path,
    vars_template: Path,
    markers: list[str],
    done_marker: str,
    serial_log: Path,
    qemu_log: Path,
) -> int:
    cleanup_path = None
    process = None
    qemu_log_fh = None
    controlled = False
    reason = ""
    last_size = -1
    clean_text = ""
    clean_log = None

    def quit_qemu() -> bool:
        nonlocal controlled
        if process is None or process.stdin is None:
            return False
        try:
            process.stdin.write(b"quit\n")
            process.stdin.flush()
            controlled = True
            return True
        except OSError:
            return False

    try:
        serial_log.parent.mkdir(parents=True, exist_ok=True)
        run_dir = Path(
            tempfile.mkdtemp(prefix=RUN_DIR_PREFIX, dir=str(BUILD))
        ).resolve()
        cleanup_path = run_dir
        clean_log = run_dir / "serial-clean.log"
        vars_copy = run_dir / "OVMF_VARS.fd"
        shutil.copyfile(vars_template, vars_copy)
        serial_log.write_bytes(b"")
        qemu_log_fh = qemu_log.open("wb")
        args = build_qemu_args(qemu, accel, cpu, iso, code, vars_copy, serial_log)
        print(
            f"==> Booting {iso} (QEMU, accel={accel}, cpu={cpu}, timeout={timeout}s)"
        )
        process = subprocess.Popen(
            args,
            cwd=str(REPO),
            stdin=subprocess.PIPE,
            stdout=qemu_log_fh,
            stderr=subprocess.STDOUT,
        )
        deadline = time.monotonic() + timeout

        def refresh() -> bool:
            nonlocal last_size, clean_text
            try:
                data = serial_log.read_bytes()
            except OSError:
                return False
            if len(data) == last_size and clean_log is not None and clean_log.is_file():
                return False
            last_size = len(data)
            clean_text = strip_sgr(data.decode("utf-8", "replace"))
            try:
                clean_log.write_text(clean_text, encoding="utf-8")
            except OSError:
                return False
            return True

        while process.poll() is None:
            changed = refresh()
            if changed:
                if done_marker:
                    if _search(clean_text, done_marker):
                        if failure_seen(clean_text):
                            reason = "failure marker observed"
                            break
                        if not quit_qemu():
                            reason = "MONITOR-ERROR"
                        break
                elif failure_seen(clean_text):
                    reason = "failure marker observed"
                    break
                elif all_markers_seen(clean_text, markers):
                    if not quit_qemu():
                        reason = "MONITOR-ERROR"
                    break
            if time.monotonic() >= deadline:
                reason = f"TIMEOUT ({timeout}s)"
                break
            time.sleep(0.2)

        if controlled and process.poll() is None:
            try:
                process.wait(timeout=5)
            except subprocess.TimeoutExpired:
                reason = "STOP-TIMEOUT"
        if process.poll() is not None:
            qemu_status = process.wait()
            if qemu_status != 0:
                reason = f"QEMU exited with status {qemu_status}"
        else:
            qemu_status = 0
        refresh()
        if not reason and qemu_status == 0 and not all_markers_seen(
            clean_text, markers
        ):
            reason = "QEMU exited before all PASS markers"

        print(f"==> Serial log: {serial_log}; QEMU diagnostics: {qemu_log}")
        if controlled and qemu_status == 0 and not reason and all_markers_seen(
            clean_text, markers
        ):
            print("S9VM-KVM RESULT: PASS")
            return 0
        print(f"S9VM-KVM RESULT: FAIL ({reason or 'incomplete run'})")
        return 1
    except KeyboardInterrupt:
        print("S9VM-KVM RESULT: FAIL (interrupted)")
        return 130
    finally:
        if process is not None:
            if process.poll() is None:
                try:
                    process.terminate()
                    process.wait(timeout=2)
                except (OSError, subprocess.TimeoutExpired):
                    try:
                        process.kill()
                        process.wait(timeout=2)
                    except (OSError, subprocess.TimeoutExpired):
                        pass
            if process.stdin is not None:
                try:
                    process.stdin.close()
                except OSError:
                    pass
        if qemu_log_fh is not None:
            qemu_log_fh.close()
        if cleanup_path is not None:
            if (
                cleanup_path.parent == BUILD.resolve()
                and cleanup_path.name.startswith(RUN_DIR_PREFIX)
            ):
                shutil.rmtree(cleanup_path, ignore_errors=True)


def environment_fail(message: str) -> int:
    print(f"ERROR: {message}", file=sys.stderr)
    try:
        QEMU_LOG.parent.mkdir(parents=True, exist_ok=True)
        with QEMU_LOG.open("a", encoding="utf-8") as fh:
            fh.write(f"S9VM-KVM RESULT: ENVIRONMENT-FAIL ({message})\n")
    except OSError:
        pass
    return 2


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(
        prog="qemu-s9vm.py",
        description=(
            "Blocking s9vm QEMU gate. KVM+nested VT-x is required by default when "
            "available; --accel tcg runs software emulation, which cannot execute "
            "the VMX selftests."
        ),
    )
    parser.add_argument("--iso", default=DEFAULT_ISO)
    parser.add_argument("--timeout", type=positive_int, default=180)
    parser.add_argument("--pass-marker", action="append", dest="pass_markers")
    parser.add_argument("--done-marker", default="")
    parser.add_argument(
        "--accel", choices=("auto", "kvm", "tcg"), default=None,
        help="KVM (nested VT-x), TCG (software, no VMX), or auto (default)",
    )
    args = parser.parse_args(argv)

    require_nested_env = os.environ.get("S9VM_REQUIRE_NESTED", "0")
    if require_nested_env not in ("0", "1"):
        print("ERROR: S9VM_REQUIRE_NESTED must be 0 or 1", file=sys.stderr)
        return 2
    require_nested = require_nested_env == "1"
    requested = args.accel or os.environ.get("S9VM_ACCEL", "auto")
    if requested not in ("auto", "kvm", "tcg"):
        print(f"ERROR: unknown acceleration: {requested}", file=sys.stderr)
        return 2

    os.chdir(REPO)
    BUILD.mkdir(parents=True, exist_ok=True)
    SERIAL_LOG.write_bytes(b"")
    QEMU_LOG.write_bytes(b"")
    markers = args.pass_markers or list(PASS_MARKERS)
    iso = Path(args.iso)
    try:
        qemu = find_qemu()
        if not iso.is_file() or iso.stat().st_size == 0:
            raise GateError(
                f"ISO missing or empty: {iso} (run cargo make s9vm-iso)"
            )
        code, vars_template = find_ovmf_pair(qemu)
        accel, cpu = resolve_accel(requested, require_nested)
        return run_gate(
            iso=iso,
            timeout=args.timeout,
            qemu=qemu,
            accel=accel,
            cpu=cpu,
            code=code,
            vars_template=vars_template,
            markers=markers,
            done_marker=args.done_marker,
            serial_log=SERIAL_LOG,
            qemu_log=QEMU_LOG,
        )
    except GateError as exc:
        return environment_fail(str(exc))
    except OSError as exc:
        return environment_fail(f"QEMU run failed: {exc}")


def _sigterm(_signum, _frame):
    raise SystemExit(143)


if __name__ == "__main__":
    if hasattr(signal, "SIGTERM"):
        signal.signal(signal.SIGTERM, _sigterm)
    sys.exit(main())
