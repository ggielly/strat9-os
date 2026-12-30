#!/usr/bin/env python3
"""Non-regression checks for the s9vm phase-0 specification files."""
from pathlib import Path
import re
import tomllib
import unicodedata
import unittest

REPO = Path(__file__).resolve().parents[3]
PLAN = REPO / "docs/virtualisation/PHASE0-BOOT-BIOS-UEFI.md"
AGENTS = REPO / "AGENTS.md"
MAKEFILE = REPO / "Makefile.toml"
S9VM = REPO / "workspace/kernel/src/s9vm"
CONTROL_RS = S9VM / "control.rs"

EXPECTED_CONTROL_CONSTS = {
    "EXIT_INTERRUPT_INFO": 0x4404,
    "EXIT_INTERRUPT_ERROR_CODE": 0x4406,
    "IDT_VECTORING_INFO": 0x4408,
    "IDT_VECTORING_ERROR_CODE": 0x440A,
    "EXIT_INSTRUCTION_LENGTH": 0x440C,
    "EXIT_INSTRUCTION_INFO": 0x440E,
}


def read_text(path):
    text = path.read_text(encoding="utf-8")
    return unicodedata.normalize("NFC", text.replace("\r\n", "\n").replace("\r", "\n"))


def collapse(text):
    return re.sub(r"\s+", " ", text.replace("`", "").strip())


def table_rows(text, prefix):
    rows = {}
    for line in text.splitlines():
        line = line.strip()
        if not line.startswith("|"):
            continue
        cells = [c.strip().strip("*").strip() for c in line.strip("|").split("|")]
        if not cells:
            continue
        match = re.fullmatch(rf"{prefix}(\d+)", cells[0])
        if match:
            rows.setdefault(int(match.group(1)), []).append(cells)
    return rows


class Phase0SpecTest(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.plan_path = PLAN
        cls.agents_path = AGENTS
        cls.plan = read_text(PLAN) if PLAN.exists() else ""
        cls.agents = read_text(AGENTS) if AGENTS.exists() else ""

    def test_01_files_exist_utf8_nonempty_and_linked(self):
        for path in (PLAN, AGENTS):
            self.assertTrue(path.is_file(), f"missing {path}")
            self.assertTrue(path.read_bytes(), f"empty {path}")
            self.assertTrue(read_text(path).strip(), f"whitespace-only {path}")
        self.assertRegex(self.plan, r"(?m)^#\s+\S+")
        self.assertIn("docs/virtualisation/PHASE0-BOOT-BIOS-UEFI.md", self.agents)

    def test_02_plan_level2_sections_0_to_9(self):
        sections = {}
        for match in re.finditer(r"(?m)^##\s+(\d+)\.\s+(.+?)\s*$", self.plan):
            number = int(match.group(1))
            self.assertNotIn(number, sections, f"duplicate section {number}")
            sections[number] = match.group(2)
        self.assertEqual(sorted(sections), list(range(10)))
        for number in range(10):
            self.assertTrue(sections[number].strip())
        self.assertIn("Mode d'emploi", sections[0])
        self.assertIn("Questions au mainteneur", sections[9])

    def test_03_lots_l0_to_l8_and_barriers(self):
        headings = list(
            re.finditer(r"(?m)^###\s+(L[0-8])\b[^\n]*$", self.plan)
        )
        self.assertEqual(
            [m.group(1) for m in headings],
            [f"L{i}" for i in range(9)],
        )
        for index, match in enumerate(headings):
            start = match.end()
            next_boundary = len(self.plan)
            if index + 1 < len(headings):
                next_boundary = headings[index + 1].start()
            for boundary in re.finditer(r"(?m)^##\s+", self.plan[start:]):
                next_boundary = min(next_boundary, start + boundary.start())
            block = self.plan[start:next_boundary]
            self.assertTrue(block.strip(), f"empty body for {match.group(1)}")
            self.assertRegex(
                block,
                rf"\*\*Barri[èe]re\s+{match.group(1)}\b",
                f"missing barrier for {match.group(1)}",
            )
        order = r"\s*(?:→|->)\s*"
        pattern = r"L0" + "".join(order + f"L{i}" for i in range(1, 9))
        self.assertRegex(self.agents, pattern)

    def test_04_blockers_and_questions_tables(self):
        blockers = table_rows(self.plan, "B")
        self.assertEqual(sorted(blockers), list(range(1, 35)))
        for number, occurrences in blockers.items():
            self.assertEqual(len(occurrences), 1, f"duplicate B{number}")
            row = occurrences[0]
            self.assertGreaterEqual(len(row), 4, f"short B{number} row")
            self.assertRegex(row[-1], r"L[0-8](?:\.\d+)?", f"B{number} lacks lot")

        questions = table_rows(self.plan, "V")
        self.assertEqual(sorted(questions), list(range(1, 21)))
        for number, occurrences in questions.items():
            self.assertEqual(len(occurrences), 1, f"duplicate V{number}")
            row = occurrences[0]
            self.assertGreaterEqual(len(row), 3, f"short V{number} row")
            self.assertRegex(row[-1], r"L[0-8](?:\.\d+)?", f"V{number} lacks lot")

        maintainer = table_rows(self.plan, "Q")
        self.assertEqual(sorted(maintainer), list(range(1, 7)))
        for number, occurrences in maintainer.items():
            self.assertEqual(len(occurrences), 1, f"duplicate Q{number}")

    def test_05_firmware_decisions_frozen(self):
        for name, text in (("plan", self.plan), ("AGENTS", self.agents)):
            self.assertRegex(text, r"SeaBIOS\s+1\.17\.0", name)
            self.assertIn("OVMF", text, name)
            self.assertIn("OvmfPkgX64", text, name)
            self.assertRegex(text, r"4\s*(?:Mio|MiB)", name)

        rejection = re.compile(
            r"Pas de|jamais|Never use|interdit|not use|refus", re.IGNORECASE
        )
        for name, text in (("plan", self.plan), ("AGENTS", self.agents)):
            lines = [
                line for line in text.splitlines() if re.search(r"Bochs|coreboot", line, re.I)
            ]
            self.assertTrue(lines, f"{name} missing rejected firmware wording")
            for line in lines:
                self.assertRegex(line, rejection, f"{name} mentions rejected firmware without rejection: {line}")

    def test_06_iced_x86_decoder_not_emulator(self):
        self.assertIn("iced-x86", self.plan)
        self.assertIn("1.22.0", self.plan)
        self.assertRegex(self.plan, r"(?i)d[ée]codeur seulement[^.\n]*pas [ée]mulateur")

    def test_07_chipset_and_addresses(self):
        for token in ("i440FX", "PIIX3", "PIIX4", "0x1237"):
            self.assertIn(token, self.plan)
        for device_id in ("7000", "7010", "7113"):
            self.assertRegex(self.plan, rf"(?:0x|8086:){device_id}\b")

    def test_08_abi_syscalls_sizes_and_reserved_range(self):
        for name, text in (("plan", self.plan), ("AGENTS", self.agents)):
            flat = collapse(text)
            self.assertIn("605", flat, name)
            self.assertIn("606", flat, name)
            self.assertIn("SYS_VMM_CONFIGURE", flat, name)
            self.assertIn("SYS_VMM_ATTACH_DISK", flat, name)
            self.assertRegex(flat, r"v7\s*→\s*v8", name)
            self.assertRegex(flat, r"64\s*(?:octets|bytes|o)\b", name)
            self.assertRegex(flat, r"40\s*(?:octets|bytes|o)\b", name)
            self.assertRegex(flat, r"607\s*[-–]\s*609", name)
            self.assertRegex(flat, r"(?i)r[ée]serv", name)

    def test_09_anti_copy_rule_and_no_esx_dump(self):
        self.assertRegex(self.plan, r"(?i)sans recopie|inspiration ESXi")
        self.assertRegex(self.plan, r"(?i)interdit[^.\n]*coller des octets|pseudo-code d[ée]compil[ée]")
        self.assertRegex(self.plan, r"(?i)r[ée]impl[ée]menter le comportement|comportement seulement")
        for spec in ("SDM", "AMD APM", "SeaBIOS", "OVMF", "KVM"):
            self.assertIn(spec, self.agents)
        self.assertRegex(
            self.agents,
            r"(?is)never paste bytes,?\s+decompiled\s+pseudocode",
        )
        self.assertRegex(self.agents, r"(?i)behaviou?r")
        addresses = re.findall(r"0x[Ff]{8}[0-9A-Fa-f]{6,}", self.plan)
        self.assertLessEqual(len(addresses), 2, "plan contains long ESX address listings")

    def test_10_kernel_invariants(self):
        for name, text in (("plan", self.plan), ("AGENTS", self.agents)):
            flat = collapse(text)
            for token in ("no_std", "crate::sync", "#[repr(C)]"):
                self.assertIn(token, flat, f"{name} missing {token}")
            self.assertRegex(flat, r"//\s*SAFETY:", f"{name} missing SAFETY")
            self.assertRegex(flat, r"WORLDS\s*→\s*runtime\s*→\s*apic", f"{name} lock order")
            self.assertRegex(
                flat,
                r"(?i)(?:Aucune E/S bloquante, aucune allocation non born[ée]e dans run_vcpu"
                r"|No blocking I/O and no unbounded allocation in run_vcpu)",
                f"{name} run_vcpu constraint",
            )
            self.assertRegex(
                flat, r"(?i)ABI\s+(?:is\s+)?append-only", f"{name} append-only"
            )
            self.assertRegex(
                flat,
                r"(?i)(?:Toute donn[ée]e invit[ée]e est hostile|Guest data is hostile)",
                f"{name} hostile guest data",
            )
            self.assertIn("MachineProfile::Direct", flat, f"{name} Direct profile")
            self.assertRegex(
                flat,
                r"(?i)(?:Toute fonctionnalit[ée] annonc[ée]e par CPUID a un handler d'exit"
                r"|Every feature advertised by CPUID must have an exit/emulation handler)",
                f"{name} CPUID handler contract",
            )

    def test_11_plan_paths_resolve_and_important_files_exist(self):
        tokens = set(re.findall(r"`([^`\s]+)`", self.plan))
        planned_names = {
            "block.rs", "block_vfs.rs", "clock.rs", "piix.rs", "mmio_slow.rs",
            "ide.rs", "acpi_loader.rs", "pflash.rs",
        }
        ignored_exact = {
            "CLAUDE.md", "strat9-os/", "feat/s9vm-websocket", "/initfs",
            "ADMIN-LINUX-VMM-ANALYSE.md", "S9VM-vs-ESXI9-VMM-COMPARE.md",
            "TIMER-HRTIMER-STRAT9-vs-ESX.md",
        }
        ignored_prefixes = ("docs/virtualisation/", "docs-site/", "monitor/", "etc/", "vgaroms/")
        prefixes = (
            REPO,
            REPO / "workspace/kernel/src/s9vm",
            REPO / "workspace/kernel/src",
            REPO / "workspace/abi/src",
            REPO / "workspace/components",
            REPO / "workspace",
        )
        candidates = set()
        for raw in tokens:
            token = re.sub(r"(?::\d+(?:-\d+)?)+$", "", raw)
            if token in ignored_exact or token.startswith(ignored_prefixes):
                continue
            if token.startswith(("0x", "/")) or "::" in token:
                continue
            if not re.fullmatch(r"[A-Za-z0-9_./-]+", token):
                continue
            if not (token.endswith((".rs", ".md", ".toml", ".sh")) or token.endswith("/")
                    or token == "workspace/s9vm-tests"):
                continue
            if token.startswith("strat9-os/") or token in ignored_exact:
                continue
            candidates.add(token)

        self.assertIn("vm.rs", candidates)
        self.assertIn("workspace/s9vm-tests", candidates)
        for token in sorted(candidates):
            name = Path(token).name
            if name in planned_names or token.startswith("assets/firmware/"):
                continue
            resolved = any((prefix / token).exists() for prefix in prefixes)
            self.assertTrue(resolved, f"unresolved plan path: {token}")

        required = [
            "vm.rs", "vcpu.rs", "control.rs", "guest.rs", "cpuid.rs", "apic.rs",
            "machine.rs", "emulate.rs", "msr.rs", "decode.rs", "pci.rs", "acpi.rs",
            "virtio.rs", "virtio_blk.rs", "fwcfg.rs", "firmware.rs", "dosboot.rs",
        ]
        for name in required:
            self.assertTrue((S9VM / name).is_file(), f"missing s9vm/{name}")
        self.assertTrue((REPO / "workspace/abi/src/vmm.rs").is_file())
        self.assertTrue((REPO / "workspace/s9vm-tests/Cargo.toml").is_file())
        self.assertTrue(MAKEFILE.is_file())

    def test_12_make_tasks_and_unittest_discovery(self):
        data = tomllib.loads(read_text(MAKEFILE))
        tasks = data.get("tasks", {})
        self.assertIn("test-s9vm", tasks)
        self.assertIn("test-s9vm-kvm", tasks)
        self.assertEqual(tasks["test-s9vm"].get("cwd"), "workspace/s9vm-tests")
        self.assertIn("test-s9vm", self.agents)
        self.assertIn("test-s9vm-kvm", self.agents)
        discovered = False
        for task in tasks.values():
            args = [str(a) for a in task.get("args", [])]
            if "discover" in args and "tools/scripts/tests" in args and "test_*.py" in args:
                discovered = True
        self.assertTrue(discovered, "no unittest discovery for tools/scripts/tests test_*.py")

    def test_13_control_constants_match_plan_and_source(self):
        plan_consts = {
            name: int(value, 16)
            for name, value in re.findall(
                r"\b((?:EXIT_INTERRUPT_INFO|EXIT_INTERRUPT_ERROR_CODE|IDT_VECTORING_INFO"
                r"|IDT_VECTORING_ERROR_CODE|EXIT_INSTRUCTION_LENGTH|EXIT_INSTRUCTION_INFO))"
                r"\s*=\s*(0x[0-9A-Fa-f]+)",
                self.plan,
            )
        }
        self.assertEqual(plan_consts, EXPECTED_CONTROL_CONSTS)
        source = read_text(CONTROL_RS)
        source_consts = {}
        for name, value in re.findall(
            r"pub\s+const\s+(\w+)\s*:\s*u32\s*=\s*(0x[0-9A-Fa-f]+)\s*;", source
        ):
            if name in EXPECTED_CONTROL_CONSTS:
                source_consts[name] = int(value, 16)
        self.assertEqual(source_consts, EXPECTED_CONTROL_CONSTS)
        self.assertEqual(plan_consts, source_consts)

    def test_14_no_placeholders(self):
        for name, text in (("plan", self.plan), ("AGENTS", self.agents)):
            self.assertNotRegex(text, r"\bTODO\b", name)
            self.assertNotRegex(text, r"\bTBD\b", name)
        self.assertNotRegex(self.agents, r"\bFIXME\b")


if __name__ == "__main__":
    unittest.main()
