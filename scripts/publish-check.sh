#!/usr/bin/env bash
# Non-destructive publish readiness check: for every crate in the manifest,
# list the packaged files and run a full `cargo publish --dry-run`.
set -uo pipefail

ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
MANIFEST="${MANIFEST:-$ROOT/scripts/publish-manifest.txt}"

[[ -f "$MANIFEST" ]] || { echo "manifest not found: $MANIFEST" >&2; exit 1; }

names=()
paths=()
trim() {
    local value="$1"
    value="${value#"${value%%[![:space:]]*}"}"
    value="${value%"${value##*[![:space:]]}"}"
    printf '%s' "$value"
}
while IFS='|' read -r name relpath; do
    name="${name%%#*}"
    name="$(trim "$name")"
    relpath="$(trim "$relpath")"
    [[ -z "$name" ]] && continue
    [[ -n "$relpath" ]] || { echo "malformed manifest line: $name" >&2; exit 1; }
    [[ "$name" =~ ^[A-Za-z0-9._-]+$ ]] || { echo "invalid crate name in manifest: $name" >&2; exit 1; }
    if [[ "$relpath" == /* || "/$relpath/" == */../* ]]; then
        echo "invalid crate path in manifest: $relpath" >&2
        exit 1
    fi
    names+=("$name")
    paths+=("$relpath")
done < "$MANIFEST"

if ((${#names[@]} == 0)); then
    echo "manifest is empty: $MANIFEST" >&2
    exit 1
fi

results=()
failures=0

for i in "${!names[@]}"; do
    name="${names[$i]}"
    echo "==> $name"
    list_ok="FAIL"
    dry_ok="FAIL"

    if (cd "$ROOT" && cargo package --list -p "$name" --allow-dirty >/dev/null 2>&1); then
        list_ok="ok"
    fi
    if (cd "$ROOT" && cargo publish --dry-run -p "$name" --allow-dirty >/dev/null 2>&1); then
        dry_ok="ok"
    fi

    if [[ "$list_ok" != "ok" || "$dry_ok" != "ok" ]]; then
        failures=$((failures + 1))
    fi
    results+=("$(printf '%-20s package-list:%-5s publish-dry-run:%-5s' "$name" "$list_ok" "$dry_ok")")
done

echo
echo "================ publish readiness ================"
printf '%-20s %-13s %s\n' "crate" "package-list" "publish-dry-run"
printf '%-20s %-13s %s\n' "-----" "------------" "---------------"
for i in "${!names[@]}"; do
    printf '%-20s %-13s %s\n' "${names[$i]}" \
        "$(echo "${results[$i]}" | awk '{print $2}' | cut -d: -f2)" \
        "$(echo "${results[$i]}" | awk '{print $3}' | cut -d: -f2)"
done
echo "==================================================="

if ((failures > 0)); then
    echo "$failures crate(s) failed"
    exit 1
fi
echo "all ${#names[@]} crate(s) passed"
