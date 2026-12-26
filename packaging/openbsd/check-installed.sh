#!/bin/sh
# SPDX-License-Identifier: BSD-3-Clause
# Read-only inspection after signed pkg_add on a clean lab guest.
set -eu
test "$(uname -srm)" = 'OpenBSD 8.0 amd64'
case ${1-} in
    '') pkg_info -qe arxwall-core-0.0.0; set -- PLIST ;;
    --observation) pkg_info -qe arxwall-core-0.0.0-observation; set -- PLIST PLIST.observation ;;
    *) exit 78 ;;
esac

# Verify the source PLIST's real file types and permissions separately from
# the package database's checksum check. Never follow a final symlink.
cd "$(dirname "$0")"
for manifest do
while read -r entry arg _; do
    case $entry in
        @owner) owner=$arg; continue ;;
        @group) group=$arg; continue ;;
        @mode) mode=${arg#0}; continue ;;
        @comment|'') continue ;;
        @dir) kind=Directory; file=$arg ;;
        @bin) kind='Regular File'; file=$arg ;;
        @*) echo "Unsupported PLIST directive $entry" >&2; exit 1 ;;
        *) kind='Regular File'; file=$entry ;;
    esac
    path=/usr/local/$file
    actual=$(stat -f '%HT %Su %Sg %Lp' "$path")
    expected="$kind $owner $group $mode"
    if [ "$actual" != "$expected" ]; then
        echo "$path has '$actual', expected '$expected'" >&2
        exit 1
    fi
done < "$manifest"
done

# OpenBSD 8.0 pkg_check can report a checksum mismatch and still exit zero.
# With progress disabled, a clean noninteractive check is silent.
if ! report=$(pkg_check -Inx 2>&1) || [ -n "$report" ]; then
    printf '%s\n' "$report" >&2
    exit 1
fi
