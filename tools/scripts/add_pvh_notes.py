#!/usr/bin/env python3
"""
Add PVH (Para-Virtualization Hardware) ELF notes to a kernel binary.

PVH boot allows QEMU to load a bare-metal ELF kernel directly via -kernel.
QEMU reads Xen PVH notes to set up initial page tables and jump to the entry point.

Usage:
    python3 tools/scripts/add_pvh_notes.py <kernel_elf>
"""

import os
import stat
import struct
import sys
import tempfile

ELF_HEADER_SIZE = 64
ELF64_PHDR_SIZE = 56
PT_LOAD = 1
PT_NOTE = 4
PT_PHDR = 6


def make_note(n_type, desc):
    """Create a Xen ELF note with proper alignment."""
    name = b"Xen\x00"
    namesz = 4
    descsz = len(desc)
    note = struct.pack("<III", namesz, descsz, n_type)
    note += name
    note += desc
    pad = (4 - (len(desc) % 4)) % 4
    note += b"\x00" * pad
    return note


def build_notes(entry, load_paddr):
    notes = bytearray()
    notes += make_note(0, b"generic\x00")  # XEN_ELFNOTE_ENTRY
    notes += make_note(1, struct.pack("<Q", entry))
    notes += make_note(2, struct.pack("<Q", load_paddr))
    notes += make_note(3, b"strat9-os\x00")
    notes += make_note(4, b"Xen version 3.0\x00")
    while len(notes) % 4096 != 0:
        notes += b"\x00"
    return bytes(notes)


def patch_elf(data):
    if len(data) < ELF_HEADER_SIZE:
        raise ValueError("truncated ELF header")
    if data[:4] != b"\x7fELF":
        raise ValueError("not an ELF file")
    if data[4] != 2 or data[5] != 1:
        raise ValueError("expected little-endian ELF64")
    e_entry = struct.unpack_from("<Q", data, 0x18)[0]
    e_phoff = struct.unpack_from("<Q", data, 0x20)[0]
    e_shoff = struct.unpack_from("<Q", data, 0x28)[0]
    e_phentsize = struct.unpack_from("<H", data, 0x36)[0]
    e_phnum = struct.unpack_from("<H", data, 0x38)[0]
    e_shentsize = struct.unpack_from("<H", data, 0x3A)[0]
    e_shnum = struct.unpack_from("<H", data, 0x3C)[0]
    if e_phentsize != ELF64_PHDR_SIZE or e_phnum == 0:
        raise ValueError("unsupported or empty ELF64 program header table")
    if e_phoff < ELF_HEADER_SIZE or e_phoff + e_phnum * e_phentsize > len(data):
        raise ValueError("program header table lies outside the file")
    old_table_end = e_phoff + e_phnum * e_phentsize
    new_table_end = old_table_end + ELF64_PHDR_SIZE
    if new_table_end > len(data):
        raise ValueError("truncated file after program header table")
    if e_shoff and e_shnum:
        section_table_end = e_shoff + e_shentsize * e_shnum
        if e_shoff < new_table_end and section_table_end > old_table_end:
            raise ValueError("no room for a new program header before section headers")

    phdrs = [
        list(struct.unpack_from("<IIQQQQQQ", data, e_phoff + i * e_phentsize))
        for i in range(e_phnum)
    ]
    first_paddr = None
    for index, phdr in enumerate(phdrs):
        p_type, _flags, p_offset, p_vaddr, p_paddr, p_filesz, p_memsz, _align = phdr
        if p_offset > len(data) or p_filesz > len(data) - p_offset:
            raise ValueError(f"program header {index} file range lies outside the file")
        if p_type == PT_LOAD and first_paddr is None:
            first_paddr = p_paddr
        if p_filesz and p_type != PT_PHDR:
            if p_offset < new_table_end and p_offset + p_filesz > old_table_end:
                raise ValueError("no free padding after the program header table")
    if first_paddr is None:
        raise ValueError("ELF contains no PT_LOAD segment")

    note_paddr = first_paddr + 0x1000000
    if note_paddr > 0xFFFFFFFFFFFFFFFF:
        raise ValueError("note physical address overflows 64 bits")
    notes = build_notes(e_entry, note_paddr)
    note_offset = len(data)
    if note_offset > 0xFFFFFFFFFFFFFFFF:
        raise ValueError("note file offset overflows 64 bits")
    if any(data[old_table_end:new_table_end]):
        raise ValueError("program header padding is not empty")

    result = bytearray(data)
    result += notes
    for index, phdr in enumerate(phdrs):
        if phdr[0] == PT_PHDR and phdr[5] >= e_phnum * e_phentsize:
            phdr[5] += ELF64_PHDR_SIZE
            phdr[6] += ELF64_PHDR_SIZE
            struct.pack_into(
                "<IIQQQQQQ", result, e_phoff + index * e_phentsize, *phdr
            )

    struct.pack_into("<H", result, 0x38, e_phnum + 1)
    new_phdr = struct.pack(
        "<IIQQQQQQ",
        PT_NOTE,
        0,
        note_offset,
        note_paddr,
        note_paddr,
        len(notes),
        len(notes),
        4,
    )
    result[old_table_end:new_table_end] = new_phdr
    return bytes(result)


def write_atomic(path, data):
    directory = os.path.dirname(os.path.abspath(path)) or "."
    mode = stat.S_IMODE(os.stat(path).st_mode)
    fd, temporary = tempfile.mkstemp(prefix=".pvh-notes-", dir=directory)
    try:
        with os.fdopen(fd, "wb") as handle:
            handle.write(data)
            handle.flush()
            os.fsync(handle.fileno())
        os.chmod(temporary, mode)
        os.replace(temporary, path)
    except BaseException:
        try:
            os.unlink(temporary)
        except OSError:
            pass
        raise


def main():
    if len(sys.argv) != 2:
        print(f"Usage: {sys.argv[0]} <kernel_elf>", file=sys.stderr)
        return 1

    elf_path = sys.argv[1]
    try:
        with open(elf_path, "rb") as handle:
            data = handle.read()
        patched = patch_elf(data)
        write_atomic(elf_path, patched)
    except (OSError, ValueError, struct.error) as error:
        print(f"error: {elf_path}: {error}", file=sys.stderr)
        return 1

    e_entry = struct.unpack_from("<Q", data, 0x18)[0]
    print(f"Entry: {hex(e_entry)}, PHDRs: {struct.unpack_from('<H', data, 0x38)[0] + 1}")
    print(f"Done! {len(data)} -> {len(patched)} bytes")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
