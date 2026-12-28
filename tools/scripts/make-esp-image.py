#!/usr/bin/env python3
"""Creates a UEFI disk image (MBR + FAT32 ESP) from a directory.

Goal: produce a bootable artifact for a host hypervisor that exposes
VT-x, without depending on formatting tools absent from the development
host (no WSL, no administrator privileges, no mtools/mkfs).

    python tools/scripts/make-esp-image.py --source build/qemu-esp \\
        --output build/s9vm-esp.img [--size-mb 280]

The image contains an MBR partition table (one FAT32 partition of type
0x0C, boot LBA 2048) and a complete FAT32 tree, long names (LFN)
included. The kernel bootloader reads the 8.3 entries and LFN.

No external dependency: standard Python 3 only.
"""

import argparse
import os
import struct
import sys
import tempfile

SECTOR = 512
PART_START_LBA = 2048
RESERVED_SECTORS = 32
NUM_FATS = 2
SECTORS_PER_CLUSTER = 8  # 4 KiB
CLUSTER_SIZE = SECTOR * SECTORS_PER_CLUSTER
EOC = 0x0FFFFFFF
FAT_ENTRIES_PER_SECTOR = SECTOR // 4
FAT_DATE = ((2026 - 1980) << 9) | (1 << 5) | 1
FAT_TIME = 0
SHORT_OK = set("$%'-_@~`!(){}^#&")
MIN_FAT32_CLUSTERS = 65525
MAX_FAT32_CLUSTERS = 0x0FFFFFF5
MAX_SIZE_MB = 2048
MAX_LFN_UTF16_UNITS = 255


def validate_entry_name(name):
    if not name or name in (".", "..") or "/" in name or "\\" in name or "\x00" in name:
        raise ValueError(f"invalid file name: {name!r}")
    try:
        encoded = name.encode("utf-16-le")
    except UnicodeEncodeError as error:
        raise ValueError(f"file name is not valid Unicode: {name!r}") from error
    if len(encoded) // 2 > MAX_LFN_UTF16_UNITS:
        raise ValueError(f"file name is too long for FAT: {name!r}")


def validate_source_tree(source):
    """Reject symlinks, special files and names that cannot be represented."""
    pending = [os.fspath(source)]
    while pending:
        directory = pending.pop()
        seen = set()
        with os.scandir(directory) as entries:
            for entry in entries:
                validate_entry_name(entry.name)
                key = entry.name.casefold()
                if key in seen:
                    raise ValueError(f"duplicate case-insensitive name: {entry.name!r}")
                seen.add(key)
                if entry.is_symlink():
                    raise ValueError(f"symlink not allowed in image source: {entry.path}")
                if entry.is_dir(follow_symlinks=False):
                    pending.append(entry.path)
                elif not entry.is_file(follow_symlinks=False):
                    raise ValueError(f"unsupported file type in image source: {entry.path}")


class Entry:
    def __init__(self, name, attr, cluster, size):
        self.name = name
        self.attr = attr
        self.cluster = cluster
        self.size = size


def split_name(name):
    base, dot, ext = name.rpartition(".")
    if not dot:
        return name, ""
    return base, ext


def is_plain_83(name):
    base, ext = split_name(name)
    if not (1 <= len(base) <= 8 and len(ext) <= 3):
        return False
    if name != name.upper():
        return False
    return all(
        (char.isascii() and char.isalnum()) or char in SHORT_OK
        for char in base + ext
    )


def natural_short(name):
    base, ext = split_name(name)
    return base.upper().ljust(8)[:8] + ext.upper().ljust(3)[:3]


def make_short(name, used):
    if is_plain_83(name):
        short = natural_short(name)
        used.add(short)
        return short
    base, ext = split_name(name)
    cleaned = "".join(
        char.upper() if char.isascii() and char.isalnum() else "_" for char in base
    )
    cleaned = cleaned[:6] or "FILE"
    ext_clean = "".join(
        char.upper() if char.isascii() and char.isalnum() else "_" for char in ext
    )[:3]
    for index in range(1, 10000):
        candidate = f"{cleaned}~{index}"[:8].ljust(8) + ext_clean.ljust(3)
        if candidate not in used:
            used.add(candidate)
            return candidate
    raise RuntimeError(f"cannot generate a short name for {name}")


def lfn_checksum(short_name):
    total = 0
    for byte in short_name.encode("ascii"):
        total = (((total & 1) << 7) + (total >> 1) + byte) & 0xFF
    return total


def lfn_entries(name, short_name):
    """Builds the LFN entries (disk order: last part first)."""
    checksum = lfn_checksum(short_name)
    encoded = name.encode("utf-16-le")
    units = [encoded[i : i + 2] for i in range(0, len(encoded), 2)]
    units.append(b"\x00\x00")
    while len(units) % 13 != 0:
        units.append(b"\xff\xff")
    chunks = [units[i : i + 13] for i in range(0, len(units), 13)]
    entries = []
    for index, chunk in enumerate(chunks):
        order = index + 1
        if index == len(chunks) - 1:
            order |= 0x40
        data = b"".join(chunk)
        entry = bytearray(32)
        entry[0] = order
        entry[1:11] = data[0:10]
        entry[11] = 0x0F
        entry[12] = 0
        entry[13] = checksum
        entry[14:26] = data[10:22]
        entry[26:28] = b"\x00\x00"
        entry[28:32] = data[22:26]
        entries.append(bytes(entry))
    entries.reverse()
    return entries


def short_entry(name, short_name, attr, cluster, size):
    entry = bytearray(32)
    entry[0:11] = short_name.encode("ascii")[:11]
    entry[11] = attr
    entry[12] = 0  # NT reserved
    entry[13] = 0  # creation tenths of a second
    struct.pack_into("<H", entry, 14, FAT_TIME)  # creation time
    struct.pack_into("<H", entry, 16, FAT_DATE)  # creation date
    struct.pack_into("<H", entry, 18, FAT_DATE)  # last access date
    struct.pack_into("<H", entry, 20, (cluster >> 16) & 0xFFFF)  # clusterHigh
    struct.pack_into("<H", entry, 22, FAT_TIME)  # modification time
    struct.pack_into("<H", entry, 24, FAT_DATE)  # modification date
    struct.pack_into("<H", entry, 26, cluster & 0xFFFF)  # clusterLow
    struct.pack_into("<I", entry, 28, size)
    return bytes(entry)


def dir_entries_for(name, cluster, size, used):
    short = make_short(name, used)
    entries = []
    if not is_plain_83(name):
        entries.extend(lfn_entries(name, short))
    entries.append(short_entry(name, short, 0x20 if size is not None else 0x10, cluster, size or 0))
    return entries


class Fat32Image:
    sectors_per_cluster = SECTORS_PER_CLUSTER

    def __init__(
        self,
        total_bytes,
        part_start_lba=PART_START_LBA,
        hidden_sectors=None,
        sectors_per_cluster=SECTORS_PER_CLUSTER,
    ):
        if total_bytes < 0 or total_bytes % SECTOR != 0:
            raise ValueError("image size must be a non-negative multiple of 512 bytes")
        self.part_start_lba = part_start_lba
        self.hidden_sectors = part_start_lba if hidden_sectors is None else hidden_sectors
        self.sectors_per_cluster = sectors_per_cluster
        self.cluster_size = SECTOR * sectors_per_cluster
        self.part_sectors = (total_bytes // SECTOR) - self.part_start_lba
        self.fat_sectors, self.clusters = self._layout()
        self.data_start_sector = RESERVED_SECTORS + NUM_FATS * self.fat_sectors
        self.image = bytearray((self.part_start_lba + self.part_sectors) * SECTOR)
        self.fat = [0] * (self.clusters + 2)
        self.next_cluster = 3
        self.root_cluster = 2
        self.fat[self.root_cluster] = EOC
        if self.part_start_lba:
            self._format_mbr()

    def _layout(self):
        if self.part_sectors <= RESERVED_SECTORS + NUM_FATS:
            raise ValueError("image is too small for a FAT32 partition")
        fat_sectors = 1
        while True:
            data_sectors = self.part_sectors - RESERVED_SECTORS - NUM_FATS * fat_sectors
            clusters = data_sectors // self.sectors_per_cluster
            needed = (clusters + 2 + FAT_ENTRIES_PER_SECTOR - 1) // FAT_ENTRIES_PER_SECTOR
            if needed <= fat_sectors:
                break
            fat_sectors = needed
        if clusters < MIN_FAT32_CLUSTERS:
            raise ValueError(
                f"image is too small for FAT32 ({clusters} clusters, "
                f"need at least {MIN_FAT32_CLUSTERS})"
            )
        if clusters >= MAX_FAT32_CLUSTERS:
            raise ValueError(f"image is too large for FAT32 ({clusters} clusters)")
        return fat_sectors, clusters

    def _format_mbr(self):
        entry = bytearray(16)
        entry[0] = 0x80
        entry[1:4] = b"\xfe\xff\xff"
        entry[4] = 0x0C
        entry[5:8] = b"\xfe\xff\xff"
        struct.pack_into("<I", entry, 8, self.part_start_lba)
        struct.pack_into("<I", entry, 12, self.part_sectors)
        self.image[446:462] = entry
        self.image[510:512] = b"\x55\xaa"

    def cluster_offset(self, cluster):
        sector = self.part_start_lba + self.data_start_sector + (cluster - 2) * self.sectors_per_cluster
        return sector * SECTOR

    def alloc_cluster(self):
        cluster = self.next_cluster
        if cluster >= self.clusters + 2:
            raise RuntimeError("image is full")
        self.next_cluster += 1
        return cluster

    def allocate_file(self, entries, name, data):
        first = 0
        if data:
            first_allocated = None
            previous = None
            offset = 0
            while offset < len(data):
                cluster = self.alloc_cluster()
                if first_allocated is None:
                    first_allocated = cluster
                if previous is not None:
                    self.fat[previous] = cluster
                chunk = data[offset : offset + self.cluster_size]
                start = self.cluster_offset(cluster)
                self.image[start : start + len(chunk)] = chunk
                previous = cluster
                offset += len(chunk)
            self.fat[previous] = EOC
            first = first_allocated
        entries.append(Entry(name, 0x20, first, len(data)))

    def build(self, source):
        root_entries = []
        self._populate(source, root_entries)
        self._write_directory(self.root_cluster, root_entries)
        self._write_fat()
        self._write_boot_sector()
        return bytes(self.image)

    def _populate(self, source, entries):
        names = sorted(os.listdir(source))
        seen = set()
        for name in names:
            path = os.path.join(source, name)
            validate_entry_name(name)
            key = name.casefold()
            if key in seen:
                raise ValueError(f"duplicate case-insensitive name: {name!r}")
            seen.add(key)
            if os.path.islink(path):
                raise ValueError(f"symlink not allowed in image source: {path}")
            if os.path.isdir(path):
                cluster = self.alloc_cluster()
                self.fat[cluster] = EOC
                child_entries = []
                self._populate(path, child_entries)
                self._write_directory(cluster, child_entries)
                entries.append(Entry(name, 0x10, cluster, 0))
            elif os.path.isfile(path):
                with open(path, "rb") as handle:
                    data = handle.read()
                self.allocate_file(entries, name, data)
            else:
                raise ValueError(f"unsupported file type in image source: {path}")

    def _write_directory(self, cluster, entries):
        # Reserve every plain 8.3 name before generating aliases so a
        # generated short name cannot collide with a later plain entry.
        used = {natural_short(entry.name) for entry in entries if is_plain_83(entry.name)}
        raw = bytearray()
        for entry in entries:
            raw.extend(b"".join(dir_entries_for(entry.name, entry.cluster, entry.size if entry.attr == 0x20 else None, used)))
        remaining = bytes(raw)
        previous = cluster
        first = True
        while remaining or first:
            if not first:
                next_cluster = self.alloc_cluster()
                self.fat[previous] = next_cluster
                self.fat[next_cluster] = EOC
                previous = next_cluster
            target = cluster if first else previous
            chunk = remaining[: self.cluster_size]
            remaining = remaining[self.cluster_size :]
            offset = self.cluster_offset(target)
            self.image[offset : offset + len(chunk)] = chunk
            first = False

    def _write_fat(self):
        primary_len = self.fat_sectors * SECTOR
        primary = bytearray(primary_len)
        for index, value in enumerate(self.fat):
            struct.pack_into("<I", primary, index * 4, value & 0x0FFFFFFF)
        start = (self.part_start_lba + RESERVED_SECTORS) * SECTOR
        self.image[start : start + primary_len] = primary
        self.image[start + primary_len : start + 2 * primary_len] = primary

    def _write_boot_sector(self):
        boot = bytearray(SECTOR)
        boot[0:3] = b"\xeb\x58\x90"
        boot[3:11] = b"S9VMESP "
        struct.pack_into("<H", boot, 11, SECTOR)
        boot[13] = self.sectors_per_cluster
        struct.pack_into("<H", boot, 14, RESERVED_SECTORS)
        boot[16] = NUM_FATS
        struct.pack_into("<H", boot, 17, 0)
        struct.pack_into("<H", boot, 19, 0)
        boot[21] = 0xF8
        struct.pack_into("<H", boot, 22, 0)
        struct.pack_into("<H", boot, 24, 63)
        struct.pack_into("<H", boot, 26, 255)
        struct.pack_into("<I", boot, 28, self.hidden_sectors)
        struct.pack_into("<I", boot, 32, self.part_sectors)
        struct.pack_into("<I", boot, 36, self.fat_sectors)
        struct.pack_into("<H", boot, 40, 0)
        struct.pack_into("<H", boot, 42, 0)
        struct.pack_into("<I", boot, 44, self.root_cluster)
        struct.pack_into("<H", boot, 48, 1)
        struct.pack_into("<H", boot, 50, 6)
        boot[52:64] = b"\x00" * 12
        boot[64] = 0x80
        boot[66] = 0x29
        struct.pack_into("<I", boot, 67, 0x53394D56)
        boot[71:82] = b"S9VMESP    "
        boot[82:90] = b"FAT32   "
        boot[510:512] = b"\x55\xaa"
        start = self.part_start_lba * SECTOR
        self.image[start : start + SECTOR] = boot
        self.image[start + 6 * SECTOR : start + 7 * SECTOR] = boot
        fsinfo = bytearray(SECTOR)
        struct.pack_into("<I", fsinfo, 0, 0x41615252)
        struct.pack_into("<I", fsinfo, 484, 0x61417272)
        struct.pack_into("<I", fsinfo, 488, max(0, self.clusters - (self.next_cluster - 3)))
        struct.pack_into("<I", fsinfo, 492, self.next_cluster)
        struct.pack_into("<I", fsinfo, 508, 0xAA550000)
        self.image[start + SECTOR : start + 2 * SECTOR] = fsinfo
        self.image[start + 7 * SECTOR : start + 8 * SECTOR] = fsinfo


def write_atomic(path, data):
    parent = os.path.dirname(os.path.abspath(path)) or "."
    os.makedirs(parent, exist_ok=True)
    fd, temporary = tempfile.mkstemp(prefix=".esp-image-", dir=parent)
    try:
        with os.fdopen(fd, "wb") as handle:
            handle.write(data)
            handle.flush()
            os.fsync(handle.fileno())
        os.chmod(temporary, 0o644)
        os.replace(temporary, path)
    except BaseException:
        try:
            os.unlink(temporary)
        except OSError:
            pass
        raise


def main():
    parser = argparse.ArgumentParser(description="Create a UEFI FAT32 disk image (MBR).")
    parser.add_argument("--source", required=True, help="directory to copy (ESP root)")
    parser.add_argument("--output", required=True, help="image file to write")
    parser.add_argument(
        "--size-mb",
        type=int,
        default=280,
        help=f"image size in MiB (default 280, max {MAX_SIZE_MB})",
    )
    args = parser.parse_args()

    if not os.path.isdir(args.source):
        print(f"source not found: {args.source}", file=sys.stderr)
        return 1
    if args.size_mb <= 0 or args.size_mb > MAX_SIZE_MB:
        print(f"invalid --size-mb: must be between 1 and {MAX_SIZE_MB}", file=sys.stderr)
        return 1
    try:
        validate_source_tree(args.source)
        image = Fat32Image(args.size_mb * 1024 * 1024)
        data = image.build(args.source)
        write_atomic(args.output, data)
    except (OSError, ValueError, RuntimeError, MemoryError, RecursionError) as error:
        print(f"error: {error}", file=sys.stderr)
        return 1
    print(f"image written: {args.output} ({len(data)} bytes, {image.clusters} FAT32 clusters)")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
