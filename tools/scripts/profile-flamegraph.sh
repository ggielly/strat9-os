#!/bin/bash
# Render a Strat9 trace dump as an SVG flamegraph.
set -euo pipefail

usage() {
    printf '%s\n' \
        'Usage: profile-flamegraph.sh TRACE_LOG [KERNEL_ELF] [OUTPUT_SVG]' \
        '' \
        'OUTPUT_SVG defaults to build/trace-flamegraph.svg.' \
        'When KERNEL_ELF is provided, symbols are resolved with nm -n.'
}

if [[ ${1:-} == -h || ${1:-} == --help ]]; then
    usage
    exit 0
fi

if (( $# < 1 || $# > 3 )); then
    printf 'error: expected TRACE_LOG [KERNEL_ELF] [OUTPUT_SVG]\n' >&2
    usage >&2
    exit 2
fi

trace_log=$1
kernel_elf=${2:-}
output=${3:-build/trace-flamegraph.svg}

if [[ ! -f $trace_log || ! -r $trace_log ]]; then
    printf 'error: trace log is not a readable file: %s\n' "$trace_log" >&2
    exit 1
fi
if [[ -n $kernel_elf && ( ! -f $kernel_elf || ! -r $kernel_elf ) ]]; then
    printf 'error: kernel ELF is not a readable file: %s\n' "$kernel_elf" >&2
    exit 1
fi

if ! python=$(command -v python3); then
    printf 'error: required tool not found: python3\n' >&2
    exit 127
fi

script_path=${BASH_SOURCE[0]}
script_dir=${script_path%/*}
if [[ $script_dir == "$script_path" ]]; then
    script_dir=.
fi
python_tool=$script_dir/trace_flamegraph.py
if [[ ! -f $python_tool || ! -r $python_tool ]]; then
    printf 'error: Python tool not found: %s\n' "$python_tool" >&2
    exit 1
fi

python_args=(-B "$python_tool" svg --input "$trace_log" --output "$output")
if [[ -n $kernel_elf ]]; then
    for tool in nm mktemp; do
        if ! command -v "$tool" >/dev/null 2>&1; then
            printf 'error: required tool not found: %s\n' "$tool" >&2
            exit 127
        fi
    done

    symbols=$(mktemp "${TMPDIR:-/tmp}/profile-flamegraph.XXXXXX")
    cleanup() {
        # Use the already-required Python tool rather than depending on rm.
        "$python" -c 'import os, sys; os.unlink(sys.argv[1])' "$symbols" 2>/dev/null || :
    }
    trap cleanup EXIT

    nm -n "$kernel_elf" > "$symbols"
    python_args+=(--symbols "$symbols")
fi

"$python" "${python_args[@]}"
