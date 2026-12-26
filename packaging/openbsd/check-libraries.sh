#!/bin/sh
# SPDX-License-Identifier: BSD-3-Clause
# Emit pkg_create -W values for the audited OpenBSD 8.0 amd64 package profile.
set -eu
prefix=$1
work=$2
cd "$(dirname "$0")"
set -- PLIST
if [ -f "$prefix/libexec/arxwall-network" ]; then set -- "$@" PLIST.commissioned; fi
if [ -f "$prefix/libexec/arxwall-readiness" ]; then set -- "$@" PLIST.observation; fi
awk '$1 == "@bin" { print $2 }' "$@"  > "$work/binaries"
while IFS= read -r binary; do
    objdump -p "$prefix/$binary"
done < "$work/binaries" > "$work/elf-headers"
awk '$1 == "NEEDED" { print $2 }' "$work/elf-headers" > "$work/needed"
LC_ALL=C sort -u "$work/needed" > "$work/needed.sorted"
for lib in c pthread; do echo "lib$lib.so"; done > "$work/needed.expected"
if ! diff -u "$work/needed.expected" "$work/needed.sorted" >&2; then
    echo "Packaged ELF dependencies differ from the reviewed base libraries." >&2
    exit 1
fi

for lib in c pthread; do
    set -- /usr/lib/lib"$lib".so.*
    if [ "$#" -ne 1 ] || [ ! -f "$1" ] || [ -L "$1" ]; then
        echo "Expected one regular base library for $lib" >&2
        exit 1
    fi
    version=${1##*.so.}
    major=${version%%.*}
    minor=${version#*.}
    case "$major" in ''|*[!0-9]*) exit 1 ;; esac
    case "$minor" in ''|*[!0-9]*) exit 1 ;; esac
    [ "$major" != "$version" ]
    printf '%s.%s.%s\n' "$lib" "$major" "$minor"
done
