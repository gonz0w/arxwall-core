#!/bin/sh
# SPDX-License-Identifier: BSD-3-Clause
# Emit C literals only from the strictly checked public profile.
set -eu
profile=${1:?missing per-install profile}
bin=$2
export LC_ALL=C
pin() {
    value=$2
    case $value in ''|*[!0-9a-f]*) exit 1 ;; esac
    [ "${#value}" -eq 64 ]
    printf '#define %s_SHA256 "%s"\n' "$1" "$value"
}
[ -f "$profile/recovery.rc" ] && [ ! -L "$profile/recovery.rc" ] || exit 1
size=$(stat -f %z "$profile/recovery.rc")
[ "$size" -gt 0 ] && [ "$size" -le 65536 ] || exit 1
/bin/ksh -n "$profile/recovery.rc"
printf '#define ARX_RECOVERY_RC_SIZE %s\n' "$size"
rc_digest=$(sha256 -q "$profile/recovery.rc")
# Output of render-recovery-rc.py --sealed-recovery for the admitted stock rc.
[ "$rc_digest" = 7051b1d921e80ef9e8d8bd6745dba705b31f82696001fa8227abc1cee3195f0b ]
pin ARX_RECOVERY_RC "$rc_digest"
for entry in ARX_COMMISSION_REQUEST ARX_COMMISSION_FRAME ARX_RECOVERY_ENROLLMENT ARX_RECOVERY_SELECTOR ARX_RUNTIME_CERT ARX_RUNTIME_KEY; do
    source=$profile/$entry.sha256
    [ -f "$source" ] && [ ! -L "$source" ] && [ "$(stat -f %z "$source")" -eq 65 ] || exit 1
    IFS= read -r value < "$source"
    pin "$entry" "$value"
done
compiler=$(sha256 -q "$bin/arxwall-policy-compiler")
pin ARX_RUNTIME_COMPILER "$compiler"
pin ARX_COMMISSION_COMPILER "$compiler"
pin ARX_RUNTIME_VERIFIER "$(sha256 -q "$bin/arxwall-lan-verifier")"
