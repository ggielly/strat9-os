#!/usr/bin/env python3
"""Fold Strat9 kernel trace dumps into deterministic stacks and SVG flamegraphs."""

import argparse
from bisect import bisect_right
from collections import Counter
from dataclasses import dataclass, field
from html import escape
from pathlib import Path
import re
import sys


REQUIRED_FIELDS = frozenset(("seq", "t", "cpu", "kind", "pid", "tid", "rip"))
UINT_RE = re.compile(r"[0-9]+")
RIP_RE = re.compile(r"(?:0[xX][0-9a-fA-F]+|[0-9]+)")
SYMBOL_ADDRESS_RE = re.compile(r"(?:0[xX])?[0-9a-fA-F]+")
DUMP_HEADER_RE = re.compile(
    r"trace mem dump:\s+events=([0-9]+)\s+stored=([0-9]+)\s+dropped=([0-9]+)"
)

SVG_WIDTH = 1200
SVG_MARGIN = 10
ROW_HEIGHT = 20
RECT_HEIGHT = ROW_HEIGHT - 2
FRAME_COLORS = ("#59636e", "#e6a23c", "#ec7f57", "#d95f59", "#b84a62", "#8f4a6c")


@dataclass(frozen=True)
class TraceRecord:
    seq: int
    t: int
    cpu: int
    kind: str
    pid: int
    tid: int
    rip: int


@dataclass(frozen=True)
class TraceDumpHeader:
    events: int
    stored: int
    dropped: int


class SymbolTable:
    """Sorted nm symbols with nearest-lower-address lookup."""

    def __init__(self, entries=(), warnings=0):
        by_address = {}
        for address, name in entries:
            previous = by_address.get(address)
            if previous is None or name < previous:
                by_address[address] = name
        self.addresses = tuple(sorted(by_address))
        self.names = by_address
        self.warnings = warnings

    def lookup(self, address):
        index = bisect_right(self.addresses, address) - 1
        if index < 0:
            return None
        return self.names[self.addresses[index]]


@dataclass
class _Node:
    name: str
    count: int = 0
    children: dict = field(default_factory=dict)


def _parse_uint(value):
    if not UINT_RE.fullmatch(value):
        raise ValueError("expected an unsigned decimal integer")
    return int(value, 10)


def _parse_rip(value):
    if not RIP_RE.fullmatch(value):
        raise ValueError("expected a decimal or 0x-prefixed address")
    return int(value, 16 if value.lower().startswith("0x") else 10)


def parse_line(line):
    """Parse one shell ``trace mem dump`` record, or return None if malformed."""
    parts = line.strip().split()
    if not parts:
        return None
    fields = {}
    for part in parts:
        key, separator, value = part.partition("=")
        if not separator or not key or not value or key in fields:
            return None
        fields[key] = value
    if not REQUIRED_FIELDS.issubset(fields):
        return None
    try:
        seq = _parse_uint(fields["seq"])
        ticks = _parse_uint(fields["t"])
        cpu = _parse_uint(fields["cpu"])
        pid = _parse_uint(fields["pid"])
        tid = _parse_uint(fields["tid"])
        rip = _parse_rip(fields["rip"])
    except ValueError:
        return None
    return TraceRecord(seq, ticks, cpu, fields["kind"], pid, tid, rip)


def parse_header(line):
    """Parse a complete shell ``trace mem dump`` header, or return None."""
    match = DUMP_HEADER_RE.fullmatch(line.strip())
    if match is None:
        return None
    try:
        events, stored, dropped = (int(value, 10) for value in match.groups())
    except ValueError:
        return None
    return TraceDumpHeader(events, stored, dropped)


def parse_dump(lines):
    """Return (records, optional_header, malformed_nonblank_line_count)."""
    if isinstance(lines, str):
        lines = lines.splitlines()
    records = []
    header = None
    warnings = 0
    for line in lines:
        if not line.strip():
            continue
        parsed_header = parse_header(line)
        if parsed_header is not None:
            if header is None:
                header = parsed_header
            else:
                warnings += 1
            continue
        record = parse_line(line)
        if record is not None:
            records.append(record)
        else:
            warnings += 1
    return records, header, warnings


def parse_lines(lines):
    """Return (records, malformed_nonblank_line_count), ignoring a valid header."""
    records, _, warnings = parse_dump(lines)
    return records, warnings


def load_symbols(lines):
    """Load ``nm`` output (address, optional type, name) and count bad lines."""
    if isinstance(lines, str):
        lines = lines.splitlines()
    entries = []
    warnings = 0
    for raw_line in lines:
        line = raw_line.strip()
        if not line:
            continue
        parts = line.split(None, 2)
        if len(parts) < 2 or not SYMBOL_ADDRESS_RE.fullmatch(parts[0]):
            warnings += 1
            continue
        if len(parts) == 3 and len(parts[1]) == 1:
            name = parts[2].strip()
        else:
            name = line.split(None, 1)[1].strip()
        if not name:
            warnings += 1
            continue
        entries.append((int(parts[0], 16), name))
    return SymbolTable(entries, warnings)


def symbolize(address, symbols=None):
    """Return the containing symbol name, or a canonical hexadecimal address."""
    if symbols is not None:
        name = symbols.lookup(address)
        if name is not None:
            return name
    return hex(address)


def escape_frame(frame):
    """Escape a frame for semicolon-delimited folded-stack output."""
    return (str(frame).replace("\\", "\\\\").replace(";", "\\;")
            .replace("\r", "\\r").replace("\n", "\\n"))


def aggregate(records, symbols=None):
    """Aggregate records into escaped stack tuples and their sample counts."""
    stacks = Counter()
    for record in records:
        frames = (
            "root",
            f"pid={record.pid}",
            f"tid={record.tid}",
            escape_frame(record.kind),
            escape_frame(symbolize(record.rip, symbols)),
        )
        stacks[frames] += 1
    return stacks


def render_folded(stacks):
    """Serialize stacks in lexicographic order with a trailing newline each."""
    folded = []
    for frames, count in stacks.items():
        if count < 0:
            raise ValueError("stack counts cannot be negative")
        if count:
            folded.append((";".join(frames), count))
    return "".join(f"{stack} {count}\n" for stack, count in sorted(folded))


def _build_tree(stacks):
    root = _Node("root")
    for frames, count in stacks.items():
        if count < 0:
            raise ValueError("stack counts cannot be negative")
        if not count:
            continue
        root.count += count
        node = root
        if frames and frames[0] == "root":
            frames = frames[1:]
        for frame in frames:
            child = node.children.setdefault(frame, _Node(frame))
            child.count += count
            node = child
    return root


def _tree_depth(node):
    if not node.children:
        return 0
    deepest = 0
    stack = [(node, 0)]
    while stack:
        current, depth = stack.pop()
        if not current.children:
            deepest = max(deepest, depth)
            continue
        for child in current.children.values():
            stack.append((child, depth + 1))
    return deepest


def _truncate_label(label, width):
    # Seven pixels per character is conservative for the 11px monospace font.
    budget = int((width - 8) / 7)
    if budget <= 0:
        return None
    if len(label) <= budget:
        return label
    if budget == 1:
        return "…"
    return label[:budget - 1] + "…"


def _frame_svg(node, x, width, depth):
    lines = []
    stack = [(node, x, width, depth)]
    while stack:
        current, left, span, level = stack.pop()
        y = SVG_MARGIN + level * ROW_HEIGHT
        color = FRAME_COLORS[min(level, len(FRAME_COLORS) - 1)]
        lines.append(
            f'<rect class="frame" x="{left:.3f}" y="{y}" width="{span:.3f}" '
            f'height="{RECT_HEIGHT}" rx="2" fill="{color}" stroke="#5b4636"/>',
        )
        label = _truncate_label(f"{current.name} ({current.count} samples)", span)
        if label is not None:
            lines.append(f'<text x="{left + 4:.3f}" y="{y + 13:.3f}">{escape(label)}</text>')
        cursor = left
        cumulative = 0
        children = sorted(current.children.values(), key=lambda item: (-item.count, item.name))
        pending = []
        for index, child in enumerate(children):
            cumulative += child.count
            end = left + span if index == len(children) - 1 else left + span * cumulative / current.count
            pending.append((child, cursor, end - cursor, level + 1))
            cursor = end
        stack.extend(reversed(pending))
    return lines


def render_svg(stacks, title="Kernel trace flamegraph"):
    """Render a standalone, deterministic SVG without scripts or web assets."""
    root = _build_tree(stacks)
    rows = _tree_depth(root) + 1 if root.count else 1
    height = 2 * SVG_MARGIN + rows * ROW_HEIGHT
    lines = [
        '<?xml version="1.0" encoding="UTF-8"?>',
        f'<svg xmlns="http://www.w3.org/2000/svg" width="{SVG_WIDTH}" height="{height}" '
        f'viewBox="0 0 {SVG_WIDTH} {height}" role="img" aria-labelledby="chart-title chart-desc">',
        f'<title id="chart-title">{escape(title)}</title>',
        '<desc id="chart-desc">Kernel trace samples. Rectangle width is proportional to sample count.</desc>',
        f'<rect width="{SVG_WIDTH}" height="{height}" fill="#fffaf0"/>',
        '<g font-family="monospace" font-size="11" fill="#201a17">',
    ]
    if root.count:
        lines.extend(_frame_svg(root, SVG_MARGIN, SVG_WIDTH - 2 * SVG_MARGIN, 0))
    else:
        lines.append(f'<text class="empty" x="{SVG_WIDTH // 2}" y="30" '
                     'text-anchor="middle">No trace samples</text>')
    lines.extend(("</g>", "</svg>", ""))
    return "\n".join(lines)


def _read_text(path):
    if path == "-":
        return sys.stdin.read()
    return Path(path).read_text(encoding="utf-8", errors="replace")


def _write_text(path, text):
    if path == "-":
        sys.stdout.write(text)
        return
    with Path(path).open("w", encoding="utf-8", newline="\n") as output:
        output.write(text)


def _build_parser():
    common = argparse.ArgumentParser(add_help=False)
    common.add_argument("--input", default="-", help="trace dump path (default: stdin)")
    common.add_argument("--output", default="-", help="output path (default: stdout)")
    common.add_argument("--symbols", help="optional nm symbol file")
    common.add_argument("--title", default="Kernel trace flamegraph", help="SVG chart title")
    parser = argparse.ArgumentParser(description=__doc__)
    commands = parser.add_subparsers(dest="command", required=True)
    commands.add_parser("folded", parents=[common], help="write deterministic folded stacks")
    commands.add_parser("svg", parents=[common], help="write a standalone SVG flamegraph")
    return parser


def main(argv=None):
    args = _build_parser().parse_args(argv)
    try:
        records, header, warnings = parse_dump(_read_text(args.input))
        symbols = load_symbols(_read_text(args.symbols)) if args.symbols else None
        if warnings:
            print(f"warning: ignored {warnings} malformed trace line(s)", file=sys.stderr)
        if header is not None and header.events > len(records):
            print(f"warning: truncated trace dump: header reports {header.events} event(s), "
                  f"parsed {len(records)}", file=sys.stderr)
        if header is not None and header.dropped:
            print(f"warning: trace dump dropped {header.dropped} event(s)", file=sys.stderr)
        if symbols is not None and symbols.warnings:
            print(f"warning: ignored {symbols.warnings} malformed symbol line(s)", file=sys.stderr)
        stacks = aggregate(records, symbols)
        output = render_folded(stacks) if args.command == "folded" else render_svg(stacks, args.title)
        _write_text(args.output, output)
    except (OSError, ValueError) as error:
        print(f"error: {error}", file=sys.stderr)
        return 1
    return 0


if __name__ == "__main__":
    sys.exit(main())
