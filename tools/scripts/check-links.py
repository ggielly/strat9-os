#!/usr/bin/env python3
"""
Dead link checker for the Strat9 docs site.

Crawls all HTML files in the built site directory and checks:
- Internal links (relative and absolute) point to existing files
- Fragment identifiers (#...) reference existing anchors
- External links are reachable (optional, slow)

Usage:
    python3 tools/scripts/check-links.py [--external] [--site-dir build/docs-site]

Exit code: 0 if no broken links, 1 if any found.
"""

import argparse
import re
import sys
from html.parser import HTMLParser
from pathlib import Path
from urllib.parse import unquote, urlsplit


class LinkExtractor(HTMLParser):
    """Extract href and src attributes from HTML tags."""

    def __init__(self):
        super().__init__()
        self.links: list[tuple[str, str]] = []  # (tag, url)

    def handle_starttag(self, tag, attrs):
        for attr_name, attr_val in attrs:
            if attr_name in ("href", "src") and attr_val:
                self.links.append((tag, attr_val))


def _anchor_ids(content: str) -> set[str]:
    anchors = set()
    for match in re.finditer(r"\b(?:id|name)\s*=\s*(?:\"([^\"]*)\"|'([^']*)')", content):
        anchors.add(match.group(1) if match.group(1) is not None else match.group(2))
    return anchors


def _read_site_files(html_files: list[Path]) -> dict[Path, str]:
    contents: dict[Path, str] = {}
    for html_file in html_files:
        try:
            contents[html_file] = html_file.read_text(encoding="utf-8", errors="replace")
        except OSError:
            continue
    return contents


def _is_rustdoc_line_anchor(fragment: str) -> bool:
    return bool(re.match(r"^L\d+-\d+$", fragment) or re.match(r".*-\d+$", fragment))


def check_internal_links(site_dir: Path) -> list[str]:
    """Check all internal links in HTML files under site_dir."""
    errors: list[str] = []
    site_root = site_dir.resolve()

    html_files = sorted(site_dir.rglob("*.html"))
    if not html_files:
        print(f"No HTML files found in {site_dir}")
        return errors

    contents = _read_site_files(html_files)
    anchor_index = {
        html_file: _anchor_ids(content) for html_file, content in contents.items()
    }
    checked = 0
    broken = 0

    for html_file, content in contents.items():
        # Skip rustdoc-generated source pages (they have line-range links
        # like #L25-30 that are valid in rustdoc but not resolvable as anchors)
        if "/src/" in str(html_file) or ".rs.html" in html_file.name:
            continue

        parser = LinkExtractor()
        try:
            parser.feed(content)
        except Exception:
            continue

        rel = html_file.relative_to(site_dir)
        for tag, url in parser.links:
            try:
                parsed = urlsplit(url)
            except ValueError:
                errors.append(f"  {rel}: malformed link -> {url}")
                broken += 1
                continue

            scheme = parsed.scheme.lower()
            # Skip external URLs and non-filesystem schemes.
            if scheme in ("http", "https", "mailto", "javascript", "data", "tel", "ftp") or parsed.netloc:
                continue
            if scheme:
                continue

            path_part = unquote(parsed.path)
            fragment = unquote(parsed.fragment)
            if path_part:
                checked += 1

            # Resolve relative to the HTML file's directory. Leading-slash
            # links are rooted at the built site, never at the host filesystem.
            if not path_part:
                target = html_file.resolve()
            elif path_part.startswith("/"):
                target = site_root / path_part.lstrip("/")
            else:
                target = html_file.parent / path_part
            target = target.resolve()

            try:
                target.relative_to(site_root)
            except ValueError:
                errors.append(f"  {rel}: broken link outside site -> {path_part or url}")
                broken += 1
                continue

            if not target.exists():
                errors.append(f"  {rel}: broken link -> {path_part or url}")
                broken += 1
            elif fragment:
                if _is_rustdoc_line_anchor(fragment):
                    continue
                if target.suffix == ".html" and target in anchor_index:
                    if fragment not in anchor_index[target]:
                        label = path_part or f"#{fragment}"
                        errors.append(f"  {rel}: broken anchor #{fragment} in {label}")
                        broken += 1

    return errors


def check_external_links(site_dir: Path) -> list[str]:
    """Check external links (slow, requires network)."""
    import urllib.request
    import urllib.error

    errors: list[str] = []
    html_files = sorted(site_dir.rglob("*.html"))
    seen: set[str] = set()

    for html_file in html_files:
        try:
            content = html_file.read_text(encoding="utf-8", errors="replace")
        except OSError:
            continue

        parser = LinkExtractor()
        try:
            parser.feed(content)
        except Exception:
            continue

        for tag, url in parser.links:
            if not url.startswith(("http://", "https://")):
                continue
            if url in seen:
                continue
            seen.add(url)

            try:
                req = urllib.request.Request(url, method="HEAD")
                req.add_header("User-Agent", "Strat9-Docs-Link-Checker/1.0")
                with urllib.request.urlopen(req, timeout=10):
                    pass
            except (urllib.error.URLError, OSError, ValueError) as e:
                rel = html_file.relative_to(site_dir)
                errors.append(f"  {rel}: external link broken -> {url} ({e})")

    return errors


def main():
    parser = argparse.ArgumentParser(description="Check for broken links in docs site")
    parser.add_argument(
        "--site-dir",
        default="build/docs-site",
        help="Path to built site directory (default: build/docs-site)",
    )
    parser.add_argument(
        "--external",
        action="store_true",
        help="Also check external links (slow, requires network)",
    )
    args = parser.parse_args()

    site_dir = Path(args.site_dir).resolve()
    if not site_dir.is_dir():
        print(f"Error: site directory not found: {site_dir}")
        sys.exit(1)

    print(f"Checking links in {site_dir} ...")

    errors = check_internal_links(site_dir)
    if errors:
        print(f"\nBroken internal links ({len(errors)} found):")
        for e in errors:
            print(e)
    else:
        print("  All internal links OK")

    ext_errors = []
    if args.external:
        print("\nChecking external links (this may take a while)...")
        ext_errors = check_external_links(site_dir)
        if ext_errors:
            print(f"\nBroken external links ({len(ext_errors)} found):")
            for e in ext_errors:
                print(e)
        else:
            print("  All external links OK")

    total = len(errors) + len(ext_errors)
    if total > 0:
        print(f"\nTotal broken links: {total}")
        sys.exit(1)
    else:
        print("\nAll links OK.")
        sys.exit(0)


if __name__ == "__main__":
    main()
