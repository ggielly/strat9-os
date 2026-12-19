#!/usr/bin/env python3
"""CLI tests for the trace flamegraph shell wrapper using fake tools."""

import json
import os
from pathlib import Path
import subprocess
import sys
import tempfile
import unittest


SCRIPTS = Path(__file__).resolve().parents[1]
WRAPPER = SCRIPTS / "profile-flamegraph.sh"
PYTHON_TOOL = SCRIPTS / "trace_flamegraph.py"

FAKE_TOOL = r'''import json
import os
from pathlib import Path
import sys

name = Path(sys.argv[0]).name
args = sys.argv[1:]
with Path(os.environ["FAKE_TOOL_LOG"]).open("a", encoding="utf-8") as log:
    log.write(json.dumps([name, *args]) + "\n")

if name == "mktemp":
    status = int(os.environ.get("FAKE_MKTEMP_EXIT", "0"))
    if status:
        print("fake mktemp failure", file=sys.stderr)
        raise SystemExit(status)
    path = Path(os.environ["FAKE_MKTEMP_PATH"])
    path.touch()
    print(path)
elif name == "nm":
    status = int(os.environ.get("FAKE_NM_EXIT", "0"))
    if status:
        print("fake nm failure", file=sys.stderr)
        raise SystemExit(status)
    print("00001000 T kernel_start")
elif name == "python3" and args and args[0] == "-c":
    try:
        Path(args[-1]).unlink()
    except FileNotFoundError:
        pass
    raise SystemExit(int(os.environ.get("FAKE_CLEANUP_EXIT", "0")))
elif name == "python3":
    if "--symbols" in args:
        symbols = Path(args[args.index("--symbols") + 1])
        Path(os.environ["FAKE_SYMBOLS_SEEN"]).write_text(
            symbols.read_text(encoding="utf-8"), encoding="utf-8")
    raise SystemExit(int(os.environ.get("FAKE_PYTHON_EXIT", "0")))
'''


class ProfileFlamegraphTests(unittest.TestCase):
    def setUp(self):
        temporary = tempfile.TemporaryDirectory(prefix="profile-flamegraph-test-")
        self.addCleanup(temporary.cleanup)
        self.directory = Path(temporary.name).resolve()
        self.bin = self.directory / "fake bin"
        self.bin.mkdir()
        self.tmpdir = self.directory / "temp dir"
        self.tmpdir.mkdir()
        self.trace = self.directory / "trace log.txt"
        self.trace.write_text("seq=1 t=10 cpu=0 kind=mem_pf pid=1 tid=2 rip=0x1000\n",
                              encoding="utf-8")
        self.kernel = self.directory / "kernel image.elf"
        self.kernel.write_bytes(b"fake ELF")
        self.symbols = self.directory / "symbols file.txt"
        self.log = self.directory / "tool-calls.jsonl"
        self.symbols_seen = self.directory / "symbols-seen.txt"
        self.env = os.environ.copy()
        self.env.update({
            "PATH": str(self.bin),
            "TMPDIR": str(self.tmpdir),
            "PYTHONDONTWRITEBYTECODE": "1",
            "FAKE_TOOL_LOG": str(self.log),
            "FAKE_MKTEMP_PATH": str(self.symbols),
            "FAKE_SYMBOLS_SEEN": str(self.symbols_seen),
        })
        for name in ("python3", "nm", "mktemp"):
            self.make_tool(name)

    def make_tool(self, name):
        tool = self.bin / name
        tool.write_text(f"#!{sys.executable}\n{FAKE_TOOL}", encoding="utf-8")
        tool.chmod(0o755)

    def run_wrapper(self, *args):
        return subprocess.run([str(WRAPPER), *map(str, args)], cwd=self.directory,
                              env=self.env, capture_output=True, text=True,
                              timeout=10, check=False)

    def calls(self):
        if not self.log.exists():
            return []
        return [json.loads(line) for line in self.log.read_text(encoding="utf-8").splitlines()]

    def python_call(self):
        return ["python3", "-B", str(PYTHON_TOOL), "svg", "--input", str(self.trace)]

    def test_help(self):
        for flag in ("-h", "--help"):
            with self.subTest(flag=flag):
                result = self.run_wrapper(flag)
                self.assertEqual(result.returncode, 0, result.stderr)
                self.assertIn("Usage: profile-flamegraph.sh TRACE_LOG", result.stdout)
                self.assertIn("build/trace-flamegraph.svg", result.stdout)
                self.assertEqual(result.stderr, "")
        self.assertEqual(self.calls(), [])

    def test_missing_trace_argument(self):
        result = self.run_wrapper()
        self.assertEqual(result.returncode, 2)
        self.assertIn("TRACE_LOG", result.stderr)
        self.assertEqual(self.calls(), [])

    def test_too_many_arguments(self):
        result = self.run_wrapper(self.trace, self.kernel, "out.svg", "extra")
        self.assertEqual(result.returncode, 2)
        self.assertIn("expected TRACE_LOG", result.stderr)
        self.assertEqual(self.calls(), [])

    def test_invalid_trace_input(self):
        for path in (self.directory / "missing.log", self.directory):
            with self.subTest(path=path):
                result = self.run_wrapper(path)
                self.assertEqual(result.returncode, 1)
                self.assertIn("trace log", result.stderr)
        self.assertEqual(self.calls(), [])

    def test_invalid_kernel_input(self):
        result = self.run_wrapper(self.trace, self.directory / "missing.elf")
        self.assertEqual(result.returncode, 1)
        self.assertIn("kernel ELF", result.stderr)
        self.assertEqual(self.calls(), [])

    def test_missing_python3(self):
        (self.bin / "python3").unlink()
        result = self.run_wrapper(self.trace)
        self.assertEqual(result.returncode, 127)
        self.assertIn("required tool not found: python3", result.stderr)
        self.assertEqual(self.calls(), [])

    def test_missing_nm(self):
        (self.bin / "nm").unlink()
        result = self.run_wrapper(self.trace, self.kernel)
        self.assertEqual(result.returncode, 127)
        self.assertIn("required tool not found: nm", result.stderr)
        self.assertEqual(self.calls(), [])

    def test_missing_mktemp(self):
        (self.bin / "mktemp").unlink()
        result = self.run_wrapper(self.trace, self.kernel)
        self.assertEqual(result.returncode, 127)
        self.assertIn("required tool not found: mktemp", result.stderr)
        self.assertEqual(self.calls(), [])

    def test_default_output_without_kernel(self):
        result = self.run_wrapper(self.trace)
        self.assertEqual(result.returncode, 0, result.stderr)
        self.assertEqual(self.calls(), [
            self.python_call() + ["--output", "build/trace-flamegraph.svg"],
        ])

    def test_explicit_output_with_kernel(self):
        output = self.directory / "custom output.svg"
        result = self.run_wrapper(self.trace, self.kernel, output)
        self.assertEqual(result.returncode, 0, result.stderr)
        calls = self.calls()
        self.assertEqual(calls[2], self.python_call() + [
            "--output", str(output), "--symbols", str(self.symbols),
        ])
        self.assertFalse(self.symbols.exists())

    def test_kernel_symbols_are_passed_and_cleaned_up(self):
        result = self.run_wrapper(self.trace, self.kernel)
        self.assertEqual(result.returncode, 0, result.stderr)
        calls = self.calls()
        self.assertEqual(calls[0], [
            "mktemp", str(self.tmpdir / "profile-flamegraph.XXXXXX"),
        ])
        self.assertEqual(calls[1], ["nm", "-n", str(self.kernel)])
        self.assertEqual(calls[2], self.python_call() + [
            "--output", "build/trace-flamegraph.svg", "--symbols", str(self.symbols),
        ])
        self.assertEqual(calls[3][:2], ["python3", "-c"])
        self.assertEqual(len(calls), 4)
        self.assertEqual(self.symbols_seen.read_text(encoding="utf-8"),
                         "00001000 T kernel_start\n")
        self.assertFalse(self.symbols.exists())

    def test_nm_failure_is_preserved_and_cleaned_up(self):
        self.env["FAKE_NM_EXIT"] = "37"
        result = self.run_wrapper(self.trace, self.kernel)
        self.assertEqual(result.returncode, 37)
        self.assertIn("fake nm failure", result.stderr)
        calls = self.calls()
        self.assertEqual([call[0] for call in calls], ["mktemp", "nm", "python3"])
        self.assertEqual(calls[-1][1], "-c")
        self.assertFalse(self.symbols.exists())

    def test_python_failure_without_kernel_is_preserved(self):
        self.env["FAKE_PYTHON_EXIT"] = "23"
        result = self.run_wrapper(self.trace)
        self.assertEqual(result.returncode, 23)
        self.assertEqual(len(self.calls()), 1)

    def test_python_failure_with_kernel_is_preserved_and_cleaned_up(self):
        self.env["FAKE_PYTHON_EXIT"] = "23"
        self.env["FAKE_CLEANUP_EXIT"] = "29"
        result = self.run_wrapper(self.trace, self.kernel)
        self.assertEqual(result.returncode, 23)
        calls = self.calls()
        self.assertEqual(calls[-1][:2], ["python3", "-c"])
        self.assertFalse(self.symbols.exists())

    def test_mktemp_failure_is_preserved(self):
        self.env["FAKE_MKTEMP_EXIT"] = "31"
        result = self.run_wrapper(self.trace, self.kernel)
        self.assertEqual(result.returncode, 31)
        self.assertEqual(self.calls(), [[
            "mktemp", str(self.tmpdir / "profile-flamegraph.XXXXXX"),
        ]])
        self.assertFalse(self.symbols.exists())


if __name__ == "__main__":
    unittest.main()
