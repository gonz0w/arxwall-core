#!/bin/sh
# SPDX-License-Identifier: BSD-3-Clause
# Run the sealed store against the existing synthetic V2 history vectors.
set -eu
cd "$(dirname "$0")/../.."
work=$(mktemp -d)
trap 'rm -f "$work/check"; rmdir "$work"' EXIT
compile() {
    cc -std=c11 -O2 -Wall -Wextra -Werror -ffunction-sections -Wl,--gc-sections -DARX_V2_PRIVATE_FIXTURE -DARX_COMMISSIONED_BOOT \
        "-DARX_RECOVERY_SELECTOR_SHA256=\"$1\"" native/guardian/tests/store-v2-test.c \
        native/guardian/pending.c native/guardian/initial.c \
        -o "$work/check"
}
pin=$(sha256 -q native/guardian/tests/testdata/v2/initial-boot-selector.bin)
compile "$pin"
"$work/check" commissioned-valid
"$work/check" commissioned-stale
compile "$(sha256 -q native/guardian/tests/testdata/v2/later-boot-selector.bin)"
"$work/check" commissioned-wrong-root
