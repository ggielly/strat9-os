#!/usr/bin/env python3
"""Convert Strat9 kernel ``profile dump`` folded stacks into folded text or HTML.

Folded input is one stack per line: semicolon-separated frames followed by a
decimal sample count, for example::

    root;cpu=0;pid=42;tid=43;0xffffffff80123456;0xffffffff80120000 17

Frames may escape ``;`` as ``\\;`` and ``\\`` as ``\\\\``.  Hexadecimal frames
can optionally be symbolized with nearest-lower ``nm`` symbols.
"""

import argparse
from bisect import bisect_right
from collections import Counter
from dataclasses import dataclass, field
from html import escape
from pathlib import Path
import re
import sys


COUNT_RE = re.compile(r"[0-9]+")
HEX_FRAME_RE = re.compile(r"0[xX][0-9a-fA-F]+")
SYMBOL_ADDRESS_RE = re.compile(r"(?:0[xX])?[0-9a-fA-F]+")

SVG_WIDTH = 1200
SVG_MARGIN = 10
ROW_HEIGHT = 20
RECT_HEIGHT = ROW_HEIGHT - 2
MAX_LABEL = 80
FRAME_COLORS = ("#59636e", "#e6a23c", "#ec7f57", "#d95f59", "#b84a62", "#8f4a6c")

_DECODE_ESCAPE = {"\\": "\\", ";": ";", "r": "\r", "n": "\n"}


@dataclass(frozen=True)
class SymbolTable:
    """Sorted nm symbols with nearest-lower-address lookup."""

    addresses: tuple = ()
    names: dict = field(default_factory=dict)
    warnings: int = 0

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


def split_frames(text):
    """Split an escaped folded stack into unescaped frames.

    ``\\;`` becomes ``;``, ``\\\\`` becomes ``\\``, ``\\r``/``\\n`` become a
    carriage return / newline, and other backslash pairs are preserved.  A
    dangling backslash is rejected.
    """
    frames = []
    current = []
    index = 0
    while index < len(text):
        char = text[index]
        if char == "\\":
            if index + 1 >= len(text):
                raise ValueError("dangling escape in folded stack")
            following = text[index + 1]
            current.append(_DECODE_ESCAPE.get(following, "\\" + following))
            index += 2
            continue
        if char == ";":
            frames.append("".join(current))
            current = []
            index += 1
            continue
        current.append(char)
        index += 1
    frames.append("".join(current))
    return tuple(frames)


def parse_folded_line(line):
    """Parse one folded line into ``(frames, count)``.

    Raises ``ValueError`` for malformed input; use :func:`parse_line` for a
    tolerant variant that returns ``None`` instead.
    """
    stripped = line.strip()
    if not stripped:
        raise ValueError("empty folded line")
    parts = stripped.rsplit(None, 1)
    if len(parts) != 2:
        raise ValueError("missing sample count")
    stack_text, count_text = parts
    if not COUNT_RE.fullmatch(count_text):
        raise ValueError("sample count must be an unsigned decimal integer")
    frames = split_frames(stack_text)
    if not frames or any(frame == "" for frame in frames):
        raise ValueError("stack contains an empty frame")
    return frames, int(count_text, 10)


def parse_line(line):
    """Return ``(frames, count)`` for a valid folded line, else ``None``."""
    try:
        return parse_folded_line(line)
    except ValueError:
        return None


def parse_folded(lines):
    """Return ``(Counter of frame tuples, malformed nonblank line count)``."""
    if isinstance(lines, str):
        lines = lines.splitlines()
    stacks = Counter()
    warnings = 0
    for line in lines:
        if not line.strip():
            continue
        parsed = parse_line(line)
        if parsed is None:
            warnings += 1
            continue
        frames, count = parsed
        stacks[frames] += count
    return stacks, warnings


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
    by_address = {}
    for address, name in entries:
        previous = by_address.get(address)
        if previous is None or name < previous:
            by_address[address] = name
    return SymbolTable(tuple(sorted(by_address)), by_address, warnings)


def symbolize_frame(frame, symbols=None):
    """Replace a hexadecimal frame with its nearest-lower symbol if available."""
    if symbols is None or not HEX_FRAME_RE.fullmatch(frame):
        return frame
    name = symbols.lookup(int(frame, 16))
    return frame if name is None else name


def symbolize_stacks(stacks, symbols=None):
    """Return a new Counter with hexadecimal frames symbolized."""
    if symbols is None:
        return Counter(stacks)
    result = Counter()
    for frames, count in stacks.items():
        result[tuple(symbolize_frame(frame, symbols) for frame in frames)] += count
    return result


def escape_frame(frame):
    """Escape a frame for semicolon-delimited folded-stack output."""
    return (str(frame).replace("\\", "\\\\").replace(";", "\\;")
            .replace("\r", "\\r").replace("\n", "\\n"))


def render_folded(stacks):
    """Serialize stacks in lexicographic order with one trailing newline each."""
    rendered = []
    for frames, count in stacks.items():
        if count < 0:
            raise ValueError("stack counts cannot be negative")
        if count:
            rendered.append((";".join(escape_frame(frame) for frame in frames), count))
    return "".join(f"{stack} {count}\n" for stack, count in sorted(rendered))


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


def _cap_label(label):
    """Cap target-derived label text to a fixed, deterministic length."""
    if len(label) <= MAX_LABEL:
        return label
    return label[:MAX_LABEL - 1] + "…"


def _truncate_label(label, width):
    # Seven pixels per character is conservative for the 11px monospace font.
    budget = min(MAX_LABEL, int((width - 8) / 7))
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
            f'height="{RECT_HEIGHT}" rx="2" fill="{color}" stroke="#5b4636" '
            f'data-name="{escape(_cap_label(current.name), quote=True)}" '
            f'data-count="{current.count}"/>',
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


def render_svg(stacks, title="Kernel profile flamegraph", xml_declaration=True):
    """Render a deterministic standalone SVG without scripts or web assets."""
    root = _build_tree(stacks)
    rows = _tree_depth(root) + 1 if root.count else 1
    height = 2 * SVG_MARGIN + rows * ROW_HEIGHT
    lines = []
    if xml_declaration:
        lines.append('<?xml version="1.0" encoding="UTF-8"?>')
    lines.extend([
        f'<svg xmlns="http://www.w3.org/2000/svg" width="{SVG_WIDTH}" height="{height}" '
        f'viewBox="0 0 {SVG_WIDTH} {height}" role="img" '
        'aria-labelledby="chart-title chart-desc">',
        f'<title id="chart-title">{escape(title)}</title>',
        '<desc id="chart-desc">Kernel profile samples. Rectangle width is proportional '
        'to sample count.</desc>',
        f'<rect width="{SVG_WIDTH}" height="{height}" fill="#fffaf0"/>',
        '<g font-family="monospace" font-size="11" fill="#201a17">',
    ])
    if root.count:
        lines.extend(_frame_svg(root, SVG_MARGIN, SVG_WIDTH - 2 * SVG_MARGIN, 0))
    else:
        lines.append(f'<text class="empty" x="{SVG_WIDTH // 2}" y="30" '
                     'text-anchor="middle">No profile samples</text>')
    lines.extend(("</g>", "</svg>"))
    return "\n".join(lines) + "\n"


_HTML_STYLE = """\
body { margin: 0; padding: 16px; background: #f6f1e8; color: #201a17;
       font-family: system-ui, sans-serif; }
h1 { font-size: 1.25rem; margin: 0 0 4px; }
#status { color: #5b4636; font-family: monospace; margin: 0 0 10px; min-height: 1.2em; }
main { overflow-x: auto; }
svg { max-width: 100%; height: auto; display: block; }
.frame { cursor: pointer; }
.frame:hover { stroke: #111; stroke-width: 1.5; }
.frame.active { stroke: #111; stroke-width: 2.5; }
"""

_HTML_SCRIPT = """\
(function () {
  const svg = document.querySelector('svg');
  const status = document.getElementById('status');
  if (!svg || !status) return;
  const frames = Array.from(svg.querySelectorAll('rect.frame'));
  const idle = 'Hover a frame to inspect it; click to pin.';
  let pinned = null;
  function show(rect) {
    frames.forEach((item) => item.classList.remove('active'));
    if (!rect) {
      status.textContent = idle;
      return;
    }
    rect.classList.add('active');
    status.textContent = (rect.getAttribute('data-name') || '') +
      ' (' + (rect.getAttribute('data-count') || '0') + ' samples)';
  }
  frames.forEach((rect) => {
    rect.addEventListener('mouseenter', () => { if (!pinned) show(rect); });
    rect.addEventListener('mouseleave', () => { if (!pinned) show(null); });
    rect.addEventListener('click', () => {
      pinned = pinned === rect ? null : rect;
      show(pinned);
    });
  });
})();
"""


def render_html(stacks, title="Kernel profile flamegraph"):
    """Render a self-contained HTML page with an embedded interactive SVG."""
    svg = render_svg(stacks, title, xml_declaration=False).rstrip("\n")
    return "\n".join([
        "<!DOCTYPE html>",
        '<html lang="en">',
        "<head>",
        '<meta charset="utf-8">',
        '<meta name="viewport" content="width=device-width, initial-scale=1">',
        f"<title>{escape(title)}</title>",
        "<style>",
        _HTML_STYLE.rstrip("\n"),
        "</style>",
        "</head>",
        "<body>",
        f"<h1>{escape(title)}</h1>",
        '<p id="status">Hover a frame to inspect it; click to pin.</p>',
        '<main class="flamegraph">',
        svg,
        "</main>",
        "<script>",
        _HTML_SCRIPT.rstrip("\n"),
        "</script>",
        "</body>",
        "</html>",
        "",
    ])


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
    common.add_argument("--input", default="-", help="folded input path (default: stdin)")
    common.add_argument("--output", default="-", help="output path (default: stdout)")
    common.add_argument("--symbols", help="optional nm symbol file")
    common.add_argument("--title", default="Kernel profile flamegraph",
                        help="chart title")
    parser = argparse.ArgumentParser(description=__doc__)
    commands = parser.add_subparsers(dest="command", required=True)
    commands.add_parser("folded", parents=[common],
                        help="write deterministic folded stacks")
    commands.add_parser("html", parents=[common],
                        help="write a self-contained interactive HTML flamegraph")
    return parser


def main(argv=None):
    args = _build_parser().parse_args(argv)
    try:
        stacks, warnings = parse_folded(_read_text(args.input))
        symbols = load_symbols(_read_text(args.symbols)) if args.symbols else None
        if warnings:
            print(f"warning: ignored {warnings} malformed folded line(s)", file=sys.stderr)
        if symbols is not None and symbols.warnings:
            print(f"warning: ignored {symbols.warnings} malformed symbol line(s)",
                  file=sys.stderr)
        stacks = symbolize_stacks(stacks, symbols)
        if args.command == "folded":
            output = render_folded(stacks)
        else:
            output = render_html(stacks, args.title)
        _write_text(args.output, output)
    except (OSError, ValueError) as error:
        print(f"error: {error}", file=sys.stderr)
        return 1
    return 0


if __name__ == "__main__":
    sys.exit(main())
