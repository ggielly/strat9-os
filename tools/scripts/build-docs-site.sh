#!/usr/bin/env bash
set -euo pipefail

# Build a publishable docs website that combines:
# - mdBook guide pages
# - rustdoc API reference for ABI/syscall crates

ROOT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")/../.." && pwd)"
SITE_DIR="${ROOT_DIR}/build/docs-site"
RUSTDOC_DIR="${ROOT_DIR}/target/doc"
ABI_LIB_RS="${ROOT_DIR}/workspace/abi/src/lib.rs"
ABI_CHANGELOG_MD="${ROOT_DIR}/docs-site/src/abi-changelog.md"
cd "${ROOT_DIR}"
TMP_DIR="$(mktemp -d "${TMPDIR:-/tmp}/strat9-docs.XXXXXXXX")"
trap 'rm -rf -- "${TMP_DIR}"' EXIT

echo "==> Refreshing ABI changelog page"
ABI_MAJOR="$(awk -F'= ' '/^pub const ABI_VERSION_MAJOR/ {gsub(/;| /, "", $2); print $2; exit}' "${ABI_LIB_RS}")"
ABI_MINOR="$(awk -F'= ' '/^pub const ABI_VERSION_MINOR/ {gsub(/;| /, "", $2); print $2; exit}' "${ABI_LIB_RS}")"
ABI_VERSION="${ABI_MAJOR}.${ABI_MINOR}"

ABI_COMMITS="$(
  git log \
    --date=short \
    --pretty='- %ad [`%h`](https://git.strat9-os.org/strat9-os/strat9-os/-/commit/%H) %s' \
    -- \
    workspace/abi \
    workspace/components/syscall \
    workspace/kernel/src/syscall \
    | sed -n '1,30p'
)"

if [[ -z "${ABI_COMMITS}" ]]; then
  ABI_COMMITS="- No ABI-related commit found yet."
fi

ABI_AUTO_BLOCK="$(cat <<EOF
## Current version

- \`ABI_VERSION_MAJOR = ${ABI_MAJOR}\`
- \`ABI_VERSION_MINOR = ${ABI_MINOR}\`
- Packed: \`${ABI_VERSION}\`

See:

- [crate root constants](./api/strat9_abi/index.html)
- [syscall numbers](./api/strat9_abi/syscall/index.html)
- [ABI data structs](./api/strat9_abi/data/index.html)

## Recent ABI updates (auto-generated)

${ABI_COMMITS}

EOF
)"

printf "%s" "${ABI_AUTO_BLOCK}" > "${TMP_DIR}/abi-auto-block.txt"
python3 - "${ABI_CHANGELOG_MD}" "${TMP_DIR}/abi-auto-block.txt" <<'PY'
import re
import sys
from pathlib import Path

md_path = Path(sys.argv[1])
auto_path = Path(sys.argv[2])
text = md_path.read_text(encoding="utf-8")
auto = auto_path.read_text(encoding="utf-8").rstrip()
start = "<!-- AUTO-ABI-CHANGELOG:START -->"
end = "<!-- AUTO-ABI-CHANGELOG:END -->"
pattern = re.compile(re.escape(start) + r".*?" + re.escape(end), re.S)
replacement = f"{start}\n\n{auto}\n\n{end}"
new_text, n = pattern.subn(lambda _match: replacement, text, count=1)
if n != 1:
    raise SystemExit(f"Could not replace auto block in {md_path}")
md_path.write_text(new_text, encoding="utf-8")
PY

# ---------------------------------------------------------------------------
# Global changelog (auto-generated from git log)
# ---------------------------------------------------------------------------
echo "==> Refreshing global changelog page"
CHANGELOG_MD="${ROOT_DIR}/docs-site/src/changelog.md"
TOTAL_COMMITS="$(git rev-list --count HEAD)"
LAST_TAG="$(git describe --tags --abbrev=0 2>/dev/null || echo "")"

GLOBAL_COMMITS="$(
  git log \
    --date=short \
    --pretty='- %ad [`%h`](https://git.strat9-os.org/strat9-os/strat9-os/-/commit/%H) %s' \
    | sed -n '1,50p'
)"

if [[ -z "${GLOBAL_COMMITS}" ]]; then
  GLOBAL_COMMITS="- No commits found yet."
fi

GLOBAL_AUTO_BLOCK="$(cat <<EOF
## Project stats

- **Total commits:** \`${TOTAL_COMMITS}\`
- **Latest tag:** \`${LAST_TAG:-none}\`
- **Repository:** [git.strat9-os.org](https://git.strat9-os.org/strat9-os/strat9-os)

## Recent commits (auto-generated)

${GLOBAL_COMMITS}

EOF
)"

printf "%s" "${GLOBAL_AUTO_BLOCK}" > "${TMP_DIR}/global-changelog-block.txt"
python3 - "${CHANGELOG_MD}" "${TMP_DIR}/global-changelog-block.txt" <<'PY'
import re, sys
from pathlib import Path
md_path = Path(sys.argv[1])
auto_path = Path(sys.argv[2])
text = md_path.read_text(encoding="utf-8")
auto = auto_path.read_text(encoding="utf-8").rstrip()
start = "<!-- AUTO-CHANGELOG:START -->"
end = "<!-- AUTO-CHANGELOG:END -->"
pattern = re.compile(re.escape(start) + r".*?" + re.escape(end), re.S)
replacement = f"{start}\n\n{auto}\n\n{end}"
new_text, n = pattern.subn(lambda _match: replacement, text, count=1)
if n != 1:
    raise SystemExit(f"Could not replace auto block in {md_path}")
md_path.write_text(new_text, encoding="utf-8")
PY

echo "==> Refreshing root CHANGELOG.md"
python3 "${ROOT_DIR}/tools/scripts/update_changelog.py"

echo "==> Building rustdoc (workspace, resilient mode)"
METADATA_JSON="$(mktemp "${TMP_DIR}/metadata.XXXXXX")"
METADATA_ERR="$(mktemp "${TMP_DIR}/metadata-err.XXXXXX")"
if ! cargo metadata \
    --manifest-path "${ROOT_DIR}/Cargo.toml" \
    --format-version 1 \
    --no-deps \
    > "${METADATA_JSON}" 2> "${METADATA_ERR}"; then
  cat "${METADATA_ERR}" >&2
  rm -f "${METADATA_JSON}" "${METADATA_ERR}"
  exit 1
fi
rm -f "${METADATA_ERR}"

mapfile -t WORKSPACE_PACKAGES < <(
  python3 - "${METADATA_JSON}" <<'PY'
import json
import sys
from pathlib import Path

data = json.loads(Path(sys.argv[1]).read_text(encoding="utf-8"))
id_to_name = {p["id"]: p["name"] for p in data["packages"]}
for pkg_id in data["workspace_members"]:
    print(id_to_name[pkg_id])
PY
)
rm -f "${METADATA_JSON}"

FAILED_PACKAGES=()
for pkg in "${WORKSPACE_PACKAGES[@]}"; do
  echo "   - doc ${pkg}"
  DOC_STDOUT="$(mktemp "${TMP_DIR}/doc-out.XXXXXX")"
  DOC_STDERR="$(mktemp "${TMP_DIR}/doc-err.XXXXXX")"
  if ! cargo doc \
      --manifest-path "${ROOT_DIR}/Cargo.toml" \
      -p "${pkg}" \
      --no-deps \
      --document-private-items \
      > "${DOC_STDOUT}" 2> "${DOC_STDERR}"; then
    echo "     error: rustdoc failed for ${pkg}, continuing"
    sed -n '1,200p' "${DOC_STDERR}" >&2
    sed -n '1,120p' "${DOC_STDOUT}" >&2
    FAILED_PACKAGES+=("${pkg}")
  fi
  rm -f "${DOC_STDOUT}" "${DOC_STDERR}"
done

if [[ "${#FAILED_PACKAGES[@]}" -gt 0 ]]; then
  echo "==> rustdoc skipped/failed packages:"
  for pkg in "${FAILED_PACKAGES[@]}"; do
    echo "   - ${pkg}"
  done
fi

echo "==> Building mdBook pages"
mdbook build "${ROOT_DIR}/docs-site"

echo "==> Assembling website"
# Remove old site dir (use find+delete for robustness with deep nesting)
if [[ -d "${SITE_DIR}" ]]; then
  find "${SITE_DIR}" -type f -exec chmod u+w {} + 2>/dev/null || true
  rm -rf "${SITE_DIR}"
fi
mkdir -p "${SITE_DIR}/api"
cp -r "${ROOT_DIR}/docs-site/book/." "${SITE_DIR}/"
# Every package can fail rustdoc (see FAILED_PACKAGES above); target/doc may
# then be absent, and the site must still publish the mdBook pages.
if [[ -d "${RUSTDOC_DIR}" ]]; then
  cp -r "${RUSTDOC_DIR}/." "${SITE_DIR}/api/"
else
  echo "==> WARNING: ${RUSTDOC_DIR} missing; publishing without rustdoc pages"
fi
touch "${SITE_DIR}/.nojekyll"

# Re-inject the live demo payload so the full-site rsync in publish-doc.sh
# (which uses --delete) does not drop it.
if [[ -f "${ROOT_DIR}/build/demo/build.json" ]]; then
  mkdir -p "${SITE_DIR}/demo"
  cp "${ROOT_DIR}"/build/demo/*.json "${SITE_DIR}/demo/"
  # Images are not re-injected here: the vhost is a 250 MiB tmpfs, so the
  # guest image is linked from the build reference instead (see publish-demo.sh).
  echo "==> Re-injected live demo build reference into ${SITE_DIR}/demo/"
fi

echo "==> Generating API index page"
python3 - "${SITE_DIR}/api" <<'PY'
import html
import os
import sys
from pathlib import Path

api_dir = Path(sys.argv[1])
entries = []

for child in sorted(api_dir.iterdir()):
    if not child.is_dir():
        continue
    index = child / "index.html"
    if not index.exists():
        continue
    name = child.name
    if name.startswith("."):
        continue
    entries.append((name, f"./{name}/index.html"))

body_items = "\n".join(
    f'      <li><a href="{href}">{html.escape(name)}</a></li>'
    for name, href in entries
)

doc = f"""<!doctype html>
<html lang="en">
  <head>
    <meta charset="utf-8">
    <meta name="viewport" content="width=device-width, initial-scale=1">
    <title>Strat9 API Index</title>
    <style>
      body {{ font-family: sans-serif; margin: 2rem; line-height: 1.5; }}
      h1 {{ margin-bottom: 0.5rem; }}
      p {{ color: #555; }}
    </style>
  </head>
  <body>
    <h1>Strat9 API Index</h1>
    <p>Rustdoc crates published under <code>/strat9-os-docs/api</code>.</p>
    <ul>
{body_items}
    </ul>
  </body>
</html>
"""

(api_dir / "index.html").write_text(doc, encoding="utf-8")
PY

echo ""
echo "Done. Website generated at:"
echo "  ${SITE_DIR}"
echo ""
echo "Open locally with:"
echo "  python3 -m http.server --directory ${SITE_DIR} 8000"

# ---------------------------------------------------------------------------
# Dead link check (best-effort, non-fatal)
# ---------------------------------------------------------------------------
LINK_CHECKER="${ROOT_DIR}/tools/scripts/check-links.py"
if [[ -f "${LINK_CHECKER}" ]]; then
  echo ""
  echo "==> Checking for broken links..."
  if python3 "${LINK_CHECKER}" --site-dir "${SITE_DIR}"; then
    echo "   All links OK"
  else
    echo "   Warning: some broken links found (see above)"
  fi
fi
