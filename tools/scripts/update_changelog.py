#!/usr/bin/env python3
"""Regenerate the auto-generated changelog block in a Markdown file."""
from __future__ import annotations

import argparse
import subprocess
import sys
from pathlib import Path

START_MARKER = "<!-- AUTO-CHANGELOG:START -->"
END_MARKER = "<!-- AUTO-CHANGELOG:END -->"
REPO_URL = "https://git.strat9-os.org/strat9-os/strat9-os"
COMMIT_FORMAT = f"- %ad [`%h`]({REPO_URL}/-/commit/%H) %s"


class ChangelogError(Exception):
    pass


def _git(root: Path, *args: str) -> tuple[int, str]:
    try:
        proc = subprocess.run(
            ["git", *args],
            cwd=root,
            capture_output=True,
            text=True,
            encoding="utf-8",
            errors="replace",
        )
    except OSError as exc:
        raise ChangelogError(f"could not run git: {exc}") from exc
    return proc.returncode, proc.stdout.strip()


def build_block(root: Path, limit: int = 50) -> str:
    rc, total = _git(root, "rev-list", "--count", "HEAD")
    total = total if rc == 0 and total else "0"
    rc, tag = _git(root, "describe", "--tags", "--abbrev=0")
    tag = tag if rc == 0 and tag else "none"
    rc, commits = _git(
        root, "log", "--date=short", f"--pretty={COMMIT_FORMAT}", "-n", str(limit), "HEAD"
    )
    if rc != 0 or not commits:
        commits = "- No commits found yet."
    return (
        "## Project stats\n\n"
        f"- **Total commits:** `{total}`\n"
        f"- **Latest tag:** `{tag}`\n"
        f"- **Repository:** [git.strat9-os.org]({REPO_URL})\n\n"
        "## Recent commits (auto-generated)\n\n"
        f"{commits}"
    )


def update_changelog(root: Path, output: Path, limit: int = 50) -> Path:
    block = build_block(root, limit)
    if output.exists():
        text = output.read_text(encoding="utf-8")
        if text.count(START_MARKER) != 1 or text.count(END_MARKER) != 1:
            raise ChangelogError(
                f"expected exactly one {START_MARKER}/{END_MARKER} pair in {output}"
            )
        start = text.index(START_MARKER)
        end = text.index(END_MARKER)
        if end < start:
            raise ChangelogError(f"{END_MARKER} appears before {START_MARKER} in {output}")
        new_text = (
            f"{text[:start]}{START_MARKER}\n\n{block}\n\n{END_MARKER}"
            f"{text[end + len(END_MARKER):]}"
        )
    else:
        output.parent.mkdir(parents=True, exist_ok=True)
        new_text = f"# Changelog\n\n{START_MARKER}\n\n{block}\n\n{END_MARKER}\n"
    output.write_text(new_text, encoding="utf-8", newline="\n")
    return output


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument(
        "--root",
        type=Path,
        default=Path(__file__).resolve().parents[2],
        help="repository root used for git queries (default: repo root)",
    )
    parser.add_argument(
        "--output",
        type=Path,
        help="Markdown file to update (default: <root>/CHANGELOG.md)",
    )
    parser.add_argument("--limit", type=int, default=50, help="number of recent commits (default: 50)")
    args = parser.parse_args(argv)
    root = args.root.resolve()
    output = args.output if args.output is not None else root / "CHANGELOG.md"
    try:
        update_changelog(root, output, args.limit)
    except (ChangelogError, OSError) as exc:
        print(f"error: {exc}", file=sys.stderr)
        return 1
    print(f"Updated {output}")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
