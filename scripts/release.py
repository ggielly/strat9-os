#!/usr/bin/env python3
"""Publish a Strat9-OS release to GitLab and GitHub.

Cross-platform (Linux/Windows), standard library only.

Usage:
    python scripts/release.py --tag v0.1.0 [options]

Requires an annotated tag to be created at HEAD and pushed to both remotes,
then creates releases with the selected assets using `glab` and `gh`.
"""
from __future__ import annotations

import argparse
import re
import shlex
import shutil
import subprocess
import sys
import tempfile
from pathlib import Path

TAG_RE = re.compile(r"^[A-Za-z0-9][A-Za-z0-9._-]*$")
DEFAULT_ASSETS = ("build/strat9-os-uefi.iso", "build/strat9-os-uefi.img")
DEFAULT_GITHUB_REPO = "ggielly/strat9-os"
DEFAULT_GITLAB_REMOTE = "origin"


class ReleaseError(RuntimeError):
    pass


def validate_tag(tag: str) -> None:
    if not TAG_RE.fullmatch(tag):
        raise ReleaseError(
            f"unsafe tag {tag!r}: tags must match {TAG_RE.pattern}"
        )


def git_output(root: Path, *args: str) -> str:
    result = subprocess.run(
        ["git", *args], cwd=root, text=True, capture_output=True
    )
    if result.returncode != 0:
        detail = (result.stderr or result.stdout).strip()
        raise ReleaseError(
            f"git {' '.join(args)} failed (exit {result.returncode})"
            + (f": {detail}" if detail else "")
        )
    return result.stdout


def tag_exists_local(root: Path, tag: str) -> bool:
    result = subprocess.run(
        ["git", "rev-parse", "-q", "--verify", f"refs/tags/{tag}"],
        cwd=root,
        text=True,
        capture_output=True,
    )
    return result.returncode == 0


def github_push_url(root: Path, github_repo: str) -> str:
    output = git_output(root, "remote", "-v")
    for line in output.splitlines():
        parts = line.split()
        if len(parts) >= 2 and "github.com" in parts[1]:
            return parts[1]
    return f"https://github.com/{github_repo}.git"


def resolve_assets(root: Path, assets, require: bool = True) -> list[Path]:
    resolved_assets: list[Path] = []
    for raw in assets:
        asset = Path(raw)
        if not asset.is_absolute():
            asset = root / asset
        asset = asset.resolve()
        if require:
            if not asset.is_file():
                raise ReleaseError(f"asset not found: {raw}")
            if asset.stat().st_size == 0:
                raise ReleaseError(f"asset is empty: {raw}")
        resolved_assets.append(asset)
    return resolved_assets


def check_tool(name: str) -> None:
    if shutil.which(name) is None:
        raise ReleaseError(f"required tool not found in PATH: {name}")


class Runner:
    def __init__(self, root: Path, dry_run: bool):
        self.root = root
        self.dry_run = dry_run

    def run(self, command) -> str:
        command = [str(part) for part in command]
        rendered = shlex.join(command)
        if self.dry_run:
            print(f"[dry-run] {rendered}")
            return ""
        print(f"+ {rendered}")
        try:
            result = subprocess.run(
                command, cwd=self.root, text=True, capture_output=True
            )
        except FileNotFoundError as exc:
            raise ReleaseError(f"command not found: {command[0]}") from exc
        if result.returncode != 0:
            detail = (result.stderr or result.stdout).strip()
            raise ReleaseError(
                f"command failed (exit {result.returncode}): {rendered}"
                + (f": {detail}" if detail else "")
            )
        return result.stdout


def parse_args(argv=None) -> argparse.Namespace:
    parser = argparse.ArgumentParser(
        description="Publish a Strat9-OS release to GitLab and GitHub"
    )
    parser.add_argument("--tag", required=True, help="Release tag (e.g. v0.1.0)")
    parser.add_argument("--title", help="Release title (default: tag)")
    notes = parser.add_mutually_exclusive_group()
    notes.add_argument("--notes", help="Release notes text")
    notes.add_argument("--notes-file", help="Read release notes from a file")
    parser.add_argument(
        "--assets",
        action="append",
        metavar="PATH",
        help=(
            "Asset to upload; repeatable "
            f"(default: {', '.join(DEFAULT_ASSETS)})"
        ),
    )
    parser.add_argument(
        "--build",
        action="store_true",
        help="Run `cargo make iso-uefi-release` before releasing",
    )
    parser.add_argument(
        "--dry-run",
        action="store_true",
        help="Validate locally and print commands without running them",
    )
    parser.add_argument(
        "--allow-dirty",
        action="store_true",
        help="Allow a dirty working tree",
    )
    parser.add_argument(
        "--allow-non-main",
        action="store_true",
        help="Allow releasing from a branch other than main",
    )
    targets = parser.add_mutually_exclusive_group()
    targets.add_argument(
        "--gitlab-only",
        action="store_true",
        help="Skip GitHub push and release",
    )
    targets.add_argument(
        "--github-only",
        action="store_true",
        help="Skip GitLab push and release",
    )
    parser.add_argument(
        "--github-repo",
        default=DEFAULT_GITHUB_REPO,
        help=f"GitHub repository (default: {DEFAULT_GITHUB_REPO})",
    )
    parser.add_argument(
        "--gitlab-remote",
        default=DEFAULT_GITLAB_REMOTE,
        help=f"Git remote for GitLab (default: {DEFAULT_GITLAB_REMOTE})",
    )
    return parser.parse_args(argv)


def release(args: argparse.Namespace, root: Path) -> int:
    validate_tag(args.tag)
    if shutil.which("git") is None:
        raise ReleaseError("required tool not found in PATH: git")

    # Verify we are in a git work tree.
    inside = subprocess.run(
        ["git", "rev-parse", "--is-inside-work-tree"],
        cwd=root,
        text=True,
        capture_output=True,
    )
    if inside.returncode != 0:
        raise ReleaseError(f"not a git repository: {root}")

    branch = git_output(root, "rev-parse", "--abbrev-ref", "HEAD").strip()
    if branch != "main" and not args.allow_non_main:
        raise ReleaseError(
            f"refusing to release from branch {branch!r} "
            "(use --allow-non-main to override)"
        )

    if not args.allow_dirty:
        status = git_output(root, "status", "--porcelain")
        if status.strip():
            raise ReleaseError(
                "working tree is dirty (use --allow-dirty to override)"
            )

    if tag_exists_local(root, args.tag):
        raise ReleaseError(f"tag already exists locally: {args.tag}")

    if not args.dry_run:
        if not args.github_only:
            check_tool("glab")
        if not args.gitlab_only:
            check_tool("gh")
        if args.build:
            check_tool("cargo")

    github_url = None
    if not args.gitlab_only:
        github_url = github_push_url(root, args.github_repo)

    runner = Runner(root, args.dry_run)

    # Refuse if the tag already exists on either remote.
    if not args.github_only:
        if runner.dry_run:
            runner.run(
                ["git", "ls-remote", "--tags", args.gitlab_remote, f"refs/tags/{args.tag}"]
            )
        else:
            out = git_output(
                root, "ls-remote", "--tags", args.gitlab_remote, f"refs/tags/{args.tag}"
            )
            if out.strip():
                raise ReleaseError(
                    f"tag {args.tag} already exists on GitLab remote {args.gitlab_remote}"
                )
    if not args.gitlab_only:
        if runner.dry_run:
            runner.run(
                ["git", "ls-remote", "--tags", github_url, f"refs/tags/{args.tag}"]
            )
        else:
            out = git_output(
                root, "ls-remote", "--tags", github_url, f"refs/tags/{args.tag}"
            )
            if out.strip():
                raise ReleaseError(
                    f"tag {args.tag} already exists at {github_url}"
                )

    title = args.title or args.tag
    tag_message = args.title or f"Release {args.tag}"

    notes_temp = None
    try:
        if args.notes_file:
            notes_path = Path(args.notes_file)
            if not notes_path.is_absolute():
                notes_path = root / notes_path
            notes_path = notes_path.resolve()
            if not notes_path.is_file():
                raise ReleaseError(f"notes file not found: {args.notes_file}")
        else:
            notes_text = args.notes or f"Release {args.tag}"
            notes_temp = tempfile.TemporaryDirectory(prefix="strat9-release-")
            notes_path = Path(notes_temp.name) / "notes.md"
            notes_path.write_text(notes_text, encoding="utf-8")

        if args.build:
            runner.run(["cargo", "make", "iso-uefi-release"])

        assets = resolve_assets(
            root,
            args.assets if args.assets else DEFAULT_ASSETS,
            require=not (args.dry_run and args.build),
        )

        runner.run(["git", "tag", "-a", args.tag, "-m", tag_message])
        if not args.github_only:
            runner.run(
                ["git", "push", args.gitlab_remote, f"refs/tags/{args.tag}"]
            )
        if not args.gitlab_only:
            runner.run(["git", "push", github_url, f"refs/tags/{args.tag}"])

        asset_args = [str(asset) for asset in assets]
        if not args.github_only:
            runner.run(
                [
                    "glab",
                    "release",
                    "create",
                    args.tag,
                    *asset_args,
                    "--name",
                    title,
                    "--notes-file",
                    str(notes_path),
                ]
            )
        if not args.gitlab_only:
            runner.run(
                [
                    "gh",
                    "release",
                    "create",
                    args.tag,
                    *asset_args,
                    "--repo",
                    args.github_repo,
                    "--title",
                    title,
                    "--notes-file",
                    str(notes_path),
                ]
            )
    finally:
        if notes_temp is not None:
            notes_temp.cleanup()

    if not args.dry_run:
        print(f"Released {args.tag}")
    return 0


def main(argv=None, root=None) -> int:
    args = parse_args(argv)
    if root is None:
        root = Path(__file__).resolve().parents[1]
    try:
        return release(args, Path(root).resolve())
    except ReleaseError as exc:
        print(f"error: {exc}", file=sys.stderr)
        return 1


if __name__ == "__main__":
    sys.exit(main())
