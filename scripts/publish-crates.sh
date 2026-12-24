#!/usr/bin/env bash
# Publish (or dry-run publish) the crates listed in scripts/publish-manifest.txt.
#
# Default mode is --dry-run, which never uploads anything.
# Real publication requires both --publish and CRATES_IO_CONFIRM=publish.
set -euo pipefail

ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
MANIFEST="${MANIFEST:-$ROOT/scripts/publish-manifest.txt}"

MODE="dry-run"
ONLY=""
FROM=""
CONTINUE_ON_ERROR=0
SKIP_VERIFY=0

usage() {
    cat <<'EOF'
Usage: scripts/publish-crates.sh [options]

  --dry-run             Validate packaging only (default).
  --publish             Really upload to crates.io. Requires CRATES_IO_CONFIRM=publish.
  --only <name>         Process a single crate.
  --from <name>         Start at <name> in the manifest and continue to the end.
  --continue-on-error   Keep going after a failing crate (default: stop).
  --skip-verify         Pass --no-verify to cargo (skip build verification).
  -h, --help            Show this help.
EOF
}

while (($# > 0)); do
    case "$1" in
        --dry-run) MODE="dry-run" ;;
        --publish) MODE="publish" ;;
        --only) ONLY="${2:?--only requires a crate name}"; shift ;;
        --from) FROM="${2:?--from requires a crate name}"; shift ;;
        --continue-on-error) CONTINUE_ON_ERROR=1 ;;
        --skip-verify) SKIP_VERIFY=1 ;;
        -h|--help) usage; exit 0 ;;
        *) echo "unknown option: $1" >&2; usage >&2; exit 2 ;;
    esac
    shift
done

[[ -f "$MANIFEST" ]] || { echo "manifest not found: $MANIFEST" >&2; exit 1; }

NAMES=()
PATHS=()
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
    NAMES+=("$name")
    PATHS+=("$relpath")
done < "$MANIFEST"

if ((${#NAMES[@]} == 0)); then
    echo "manifest is empty: $MANIFEST" >&2
    exit 1
fi

if [[ "$MODE" == "publish" ]]; then
    if [[ "${CRATES_IO_CONFIRM:-}" != "publish" ]]; then
        echo "refusing to publish: set CRATES_IO_CONFIRM=publish to confirm" >&2
        exit 1
    fi
fi

# ---- preflight -------------------------------------------------------------
preflight_failed=0
if [[ -f "$HOME/.cargo/credentials.toml" || -f "$HOME/.cargo/credentials" ]]; then
    echo "preflight: cargo credentials found"
else
    echo "preflight: WARNING no $HOME/.cargo/credentials.toml (cargo login may be required)" >&2
fi

if [[ -n "$(git -C "$ROOT" status --porcelain 2>/dev/null)" ]]; then
    if [[ "$MODE" == "publish" && "${CRATES_IO_ALLOW_DIRTY:-0}" != "1" ]]; then
        echo "preflight: refusing to publish from a dirty working tree (set CRATES_IO_ALLOW_DIRTY=1 to override)" >&2
        preflight_failed=1
    else
        echo "preflight: WARNING working tree is dirty (--allow-dirty is used)"
    fi
fi

for i in "${!NAMES[@]}"; do
    name="${NAMES[$i]}"
    dir="$ROOT/${PATHS[$i]}"
    if [[ ! -f "$dir/LICENSE-APACHE" ]]; then
        echo "preflight: $name: missing $dir/LICENSE-APACHE" >&2
        preflight_failed=1
    fi
    if ! grep -Eq '^license[[:space:]]*=' "$dir/Cargo.toml"; then
        echo "preflight: $name: Cargo.toml has no explicit license field" >&2
        preflight_failed=1
    fi
    if ! grep -Eq '^description[[:space:]]*=' "$dir/Cargo.toml"; then
        echo "preflight: $name: Cargo.toml has no explicit description field" >&2
        preflight_failed=1
    fi
done
if ((preflight_failed)); then
    echo "preflight failed" >&2
    exit 1
fi
echo "preflight: ok"

# ---- selection -------------------------------------------------------------
selected_names=()
selected_dirs=()
started=0
for i in "${!NAMES[@]}"; do
    name="${NAMES[$i]}"
    [[ -n "$ONLY" && "$name" != "$ONLY" ]] && continue
    if [[ -n "$FROM" ]]; then
        if ((started == 0)); then
            [[ "$name" == "$FROM" ]] && started=1 || continue
        fi
    fi
    selected_names+=("$name")
    selected_dirs+=("$ROOT/${PATHS[$i]}")
done

if ((${#selected_names[@]} == 0)); then
    echo "no crate selected (only='$ONLY' from='$FROM')" >&2
    exit 1
fi

# ---- run -------------------------------------------------------------------
failures=0
total=${#selected_names[@]}
for i in "${!selected_names[@]}"; do
    name="${selected_names[$i]}"
    dir="${selected_dirs[$i]}"
    idx=$((i + 1))
    echo "+--------------------------------------------------------------+"
    printf '| [%d/%d] %-52s |\n' "$idx" "$total" "$name"
    echo "+--------------------------------------------------------------+"
    echo "  mode: $MODE  dir: ${dir#"$ROOT"/}"

    cmd=(cargo publish -p "$name" --allow-dirty)
    if [[ "$MODE" == "dry-run" ]]; then
        cmd+=(--dry-run)
    fi
    if ((SKIP_VERIFY)); then
        cmd+=(--no-verify)
    fi

    if (cd "$ROOT" && "${cmd[@]}"); then
        echo "  OK: $name"
    else
        rc=$?
        echo "  FAILED: $name (exit $rc)"
        failures=$((failures + 1))
        if ((CONTINUE_ON_ERROR == 0)); then
            echo "stopping after failure (use --continue-on-error to keep going)"
            exit 1
        fi
        continue
    fi

    if [[ "$MODE" == "publish" && $((i + 1)) -lt "$total" ]]; then
        echo "  waiting 30s for crates.io index propagation..."
        sleep 30
    fi
done

if ((failures > 0)); then
    echo "$failures crate(s) failed"
    exit 1
fi
echo "all $total crate(s) processed successfully ($MODE)"
