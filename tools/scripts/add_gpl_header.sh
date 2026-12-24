#!/bin/bash

# Add GPL header to Rust files

dry_run=false
path="."
exclude=("target" "build" ".git")
website="https://www.strat9-os.org"
repository="https://github.com/strat9-os/strat9-os"

while [[ $# -gt 0 ]]; do
    case $1 in
        -DryRun|--dry-run)
            dry_run=true
            shift
            ;;
        -Path|--path)
            [[ $# -ge 2 ]] || { echo "Missing value for $1" >&2; exit 2; }
            path="$2"
            shift 2
            ;;
        -Exclude|--exclude)
            [[ $# -ge 2 ]] || { echo "Missing value for $1" >&2; exit 2; }
            IFS=',' read -ra exclude <<< "$2"
            shift 2
            ;;
        -Website|--website)
            [[ $# -ge 2 ]] || { echo "Missing value for $1" >&2; exit 2; }
            website="$2"
            shift 2
            ;;
        -Repository|--repository)
            [[ $# -ge 2 ]] || { echo "Missing value for $1" >&2; exit 2; }
            repository="$2"
            shift 2
            ;;
        *)
            echo "Unknown option: $1"
            exit 1
            ;;
    esac
done

if [[ ! -e "$path" ]]; then
    echo "Path not found: $path" >&2
    exit 1
fi

header="/*
 * This file is part of strat9-os.
 *
 * strat9-os is free software: you can redistribute it and/or modify
 * it under the terms of the GNU General Public License as published by
 * the Free Software Foundation, either version 3 of the License, or
 * (at your option) any later version.
 *
 * strat9-os is distributed in the hope that it will be useful,
 * but WITHOUT ANY WARRANTY; without even the implied warranty of
 * MERCHANTABILITY or FITNESS FOR A PARTICULAR PURPOSE. See the
 * GNU General Public License for more details.
 *
 * You should have received a copy of the GNU General Public License
 * along with strat9-os. If not, see <https://www.gnu.org/licenses/>.
 *
 * Website: $website
 * Repository: $repository
 *
 * Copyright (C) 2023-26 Guillaume Gielly
 */"

has_header() {
    local file="$1"
    head -40 "$file" | grep -qi "This file is part of.*strat9-?os"
}

add_header() {
    local file="$1"
    if [ "$dry_run" = true ]; then
        echo "Dry-run: Would add header to $file"
        return
    fi
    # Never use `echo -e` here: it interprets backslash escapes in the file
    # content (\n, \t, \\, \x..), corrupting Rust literals. `printf` only
    # formats the header; `cat` copies the source byte-for-byte.
    local tmp
    tmp="$(mktemp "${file}.XXXXXX")" || return 1
    cp -p -- "$file" "$tmp" || { rm -f -- "$tmp"; return 1; }
    if { printf '%s\n\n' "$header"; cat -- "$file"; } > "$tmp"; then
        mv -- "$tmp" "$file"
        echo "Added header to $file"
    else
        rm -f -- "$tmp"
        echo "Failed to add header to $file" >&2
        return 1
    fi
}

scanned=0
added=0
already=0

find_args=("$path" -type f -name '*.rs')
for pattern in "${exclude[@]}"; do
    [[ -n "$pattern" ]] || continue
    find_args+=( ! -path "*/$pattern/*" )
done

while IFS= read -r -d '' file; do
    scanned=$((scanned + 1))
    if ! has_header "$file"; then
        add_header "$file"
        added=$((added + 1))
    else
        already=$((already + 1))
    fi
done < <(find "${find_args[@]}" -print0)

if [ "$dry_run" = true ]; then
    echo "Dry-run summary: scanned=$scanned would_add=$added already=$already"
else
    echo "Summary: scanned=$scanned added=$added already=$already"
fi