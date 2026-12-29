#!/usr/bin/env python3
"""Publish a Strat9-OS release to GitLab and GitHub.

Cross-platform (Linux/Windows), standard library only.

Usage:
    python scripts/release.py --build

The default tag is `<version>-<build>` derived from the root Cargo.toml
workspace version and `git rev-list --count HEAD`. Releases are published to
GitHub first (assets uploaded there), then GitLab links to the GitHub asset
URLs so no direct file upload hits GitLab's nginx limits.
"""
from __future__ import annotations

import argparse
import json
import re
import shlex
import shutil
import subprocess
import sys
import tempfile
import urllib.parse
import zipfile
from pathlib import Path

TAG_RE = re.compile(r"^[A-Za-z0-9][A-Za-z0-9._-]*$")
DEFAULT_ASSETS = ("build/strat9-os-uefi.iso", "build/strat9-os-uefi.img")
DEFAULT_GITHUB_REPO = "ggielly/strat9-os"
DEFAULT_GITLAB_REMOTE = "origin"


class ReleaseError(RuntimeError):
    pass


class CommandError(ReleaseError):
    def __init__(self, message: str, returncode: int, output: str):
        super().__init__(message)
        self.returncode = returncode
        self.output = output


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


def workspace_version(root: Path) -> str:
    cargo = root / "Cargo.toml"
    if not cargo.is_file():
        raise ReleaseError(f"Cargo.toml not found: {cargo}")
    section = ""
    for line in cargo.read_text(encoding="utf-8").splitlines():
        stripped = line.strip()
        if stripped.startswith("[") and stripped.endswith("]"):
            section = stripped[1:-1].strip()
            continue
        if section == "workspace.package":
            match = re.match(r'version\s*=\s*"([^"]+)"', stripped)
            if match:
                return match.group(1)
    raise ReleaseError(
        f"workspace.package version not found in {cargo}"
    )


def build_number(root: Path) -> int:
    return int(git_output(root, "rev-list", "--count", "HEAD").strip())


def derive_tag(root: Path, version: str, build: int) -> str:
    return f"{version}-{build}"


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


def zip_asset_path(root: Path, asset: Path, version: str, build: int) -> Path:
    if asset.suffix.lower() == ".zip":
        return asset
    label = asset.suffix.lstrip(".").lower() or "asset"
    return root / "build" / f"strat9-os-{version}-{build}-{label}.zip"


def package_assets(root: Path, assets, version: str, build: int):
    """Zip non-zip assets into build/; returns (packaged, created, raw)."""
    packaged: list[Path] = []
    created: list[Path] = []
    raw: list[Path] = []
    for asset in assets:
        if asset.suffix.lower() == ".zip":
            packaged.append(asset)
            continue
        zip_path = zip_asset_path(root, asset, version, build)
        zip_path.parent.mkdir(parents=True, exist_ok=True)
        arcname = (
            f"strat9-os-{version}-{build}{asset.suffix}"
            if asset.suffix
            else f"strat9-os-{version}-{build}"
        )
        with zipfile.ZipFile(zip_path, "w", zipfile.ZIP_DEFLATED) as archive:
            archive.write(asset, arcname=arcname)
        packaged.append(zip_path)
        created.append(zip_path)
        raw.append(asset)
    return packaged, created, raw


def cleanup_assets(root: Path, created_zips, raw_sources) -> None:
    build_dir = (root / "build").resolve()
    for path in created_zips:
        try:
            path.unlink()
        except FileNotFoundError:
            pass
    for path in raw_sources:
        # Only remove generated build artifacts, never user-supplied files elsewhere.
        try:
            path.resolve().relative_to(build_dir)
        except ValueError:
            continue
        try:
            path.unlink()
        except FileNotFoundError:
            pass


def check_tool(name: str) -> None:
    if shutil.which(name) is None:
        raise ReleaseError(f"required tool not found in PATH: {name}")


def write_json_file(directory: Path, name: str, data) -> Path:
    path = directory / name
    path.write_text(json.dumps(data), encoding="utf-8")
    return path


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
            raise CommandError(
                f"command failed (exit {result.returncode}): {rendered}"
                + (f": {detail}" if detail else ""),
                result.returncode,
                detail,
            )
        return result.stdout


def parse_args(argv=None) -> argparse.Namespace:
    parser = argparse.ArgumentParser(
        description="Publish a Strat9-OS release to GitLab and GitHub"
    )
    parser.add_argument(
        "--tag",
        help=(
            "Release tag (default: <version>-<build> derived from "
            "Cargo.toml and git commit count)"
        ),
    )
    parser.add_argument("--title", help="Release title (default: tag or auto title)")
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
        "--keep-assets",
        action="store_true",
        help="Keep generated zips and raw build images after upload",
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
    if args.tag:
        validate_tag(args.tag)
    if shutil.which("git") is None:
        raise ReleaseError("required tool not found in PATH: git")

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

    version = workspace_version(root)
    build = build_number(root)
    if args.tag:
        tag = args.tag
        validate_tag(tag)
        default_title = tag
    else:
        tag = derive_tag(root, version, build)
        validate_tag(tag)
        default_title = f"Strat9-OS {version} (build {build})"

    if tag_exists_local(root, tag):
        if not args.dry_run:
            raise ReleaseError(f"tag already exists locally: {tag}")
        print(f"[dry-run] note: tag {tag} already exists locally")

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

    if not args.github_only:
        if runner.dry_run:
            runner.run(
                ["git", "ls-remote", "--tags", args.gitlab_remote, f"refs/tags/{tag}"]
            )
        else:
            out = git_output(
                root, "ls-remote", "--tags", args.gitlab_remote, f"refs/tags/{tag}"
            )
            if out.strip():
                raise ReleaseError(
                    f"tag {tag} already exists on GitLab remote {args.gitlab_remote}"
                )
    if not args.gitlab_only:
        if runner.dry_run:
            runner.run(
                ["git", "ls-remote", "--tags", github_url, f"refs/tags/{tag}"]
            )
        else:
            out = git_output(
                root, "ls-remote", "--tags", github_url, f"refs/tags/{tag}"
            )
            if out.strip():
                raise ReleaseError(
                    f"tag {tag} already exists at {github_url}"
                )

    title = args.title or default_title
    tag_message = args.title or f"Release {tag}"

    temp_dir = tempfile.TemporaryDirectory(prefix="strat9-release-")
    temp_path = Path(temp_dir.name)
    created_zips: list[Path] = []
    raw_sources: list[Path] = []
    success = False
    try:
        if args.notes_file:
            notes_path = Path(args.notes_file)
            if not notes_path.is_absolute():
                notes_path = root / notes_path
            notes_path = notes_path.resolve()
            if not notes_path.is_file():
                raise ReleaseError(f"notes file not found: {args.notes_file}")
        else:
            notes_text = args.notes or f"Release {tag}"
            notes_path = temp_path / "notes.md"
            notes_path.write_text(notes_text, encoding="utf-8")

        if args.build:
            runner.run(["cargo", "make", "iso-uefi-release"])

        assets = resolve_assets(
            root,
            args.assets if args.assets else DEFAULT_ASSETS,
            require=not (args.dry_run and args.build),
        )

        if args.dry_run:
            packaged = [
                zip_asset_path(root, asset, version, build) for asset in assets
            ]
            for asset, zip_path in zip(assets, packaged):
                if asset != zip_path:
                    print(f"[dry-run] package {asset} -> {zip_path}")
        else:
            packaged, created_zips, raw_sources = package_assets(
                root, assets, version, build
            )

        runner.run(["git", "tag", "-a", tag, "-m", tag_message])
        if not args.github_only:
            runner.run(
                ["git", "push", args.gitlab_remote, f"refs/tags/{tag}"]
            )
        if not args.gitlab_only:
            runner.run(["git", "push", github_url, f"refs/tags/{tag}"])

        asset_args = [str(asset) for asset in packaged]
        notes_text = notes_path.read_text(encoding="utf-8")

        # GitHub first so GitLab asset links can point at GitHub downloads.
        if not args.gitlab_only:
            runner.run(
                [
                    "gh",
                    "release",
                    "create",
                    tag,
                    *asset_args,
                    "--repo",
                    args.github_repo,
                    "--title",
                    title,
                    "--notes-file",
                    str(notes_path),
                ]
            )

        if not args.github_only:
            if args.gitlab_only:
                runner.run(
                    [
                        "glab",
                        "release",
                        "create",
                        tag,
                        *asset_args,
                        "--name",
                        title,
                        "--notes-file",
                        str(notes_path),
                    ]
                )
            else:
                _create_gitlab_linked_release(
                    runner,
                    temp_path,
                    tag,
                    title,
                    notes_text,
                    packaged,
                    args.github_repo,
                )

        success = True
    finally:
        temp_dir.cleanup()
        if success and not args.dry_run and not args.keep_assets:
            cleanup_assets(root, created_zips, raw_sources)

    if not args.dry_run:
        print(f"Released {tag}")
    return 0


def _create_gitlab_linked_release(
    runner: Runner,
    temp_path: Path,
    tag: str,
    title: str,
    notes_text: str,
    packaged,
    github_repo: str,
) -> None:
    links = []
    for asset in packaged:
        url = (
            f"https://github.com/{github_repo}/releases/download/"
            f"{tag}/{asset.name}"
        )
        links.append(
            {
                "name": asset.name,
                "url": url,
                "link_type": "package",
                "direct_asset_path": f"/{asset.name}",
            }
        )
    if runner.dry_run:
        for link in links:
            print(f"[dry-run] GitLab link {link['name']} -> {link['url']}")
    payload = {
        "name": title,
        "tag_name": tag,
        "description": notes_text,
        "assets": {"links": links},
    }
    payload_path = write_json_file(temp_path, "gitlab-release.json", payload)
    try:
        runner.run(
            [
                "glab",
                "api",
                "--method",
                "POST",
                "--header",
                "Content-Type: application/json",
                "--input",
                str(payload_path),
                "projects/:id/releases",
            ]
        )
    except CommandError as exc:
        if (
            exc.returncode != 409
            and "409" not in exc.output
            and "already exists" not in exc.output
        ):
            raise
        encoded_tag = urllib.parse.quote(tag, safe="")
        for index, link in enumerate(links):
            link_path = write_json_file(
                temp_path, f"gitlab-link-{index}.json", link
            )
            runner.run(
                [
                    "glab",
                    "api",
                    "--method",
                    "POST",
                    "--header",
                    "Content-Type: application/json",
                    "--input",
                    str(link_path),
                    f"projects/:id/releases/{encoded_tag}/assets/links",
                ]
            )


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
