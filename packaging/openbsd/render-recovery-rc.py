#!/usr/bin/env python3
# SPDX-License-Identifier: BSD-3-Clause
"""Render the recovery-first rc for the exact OpenBSD 8.0 amd64 base set."""

import hashlib
from pathlib import Path
import sys


STOCK_SHA256 = "be46291c25eb182a6a81e2004a468d2303002668caf74d316af87ffa1b76040c"
INITIAL_PF = b"# Set initial temporary pf rule set.\n"
LIBRARY_RELINK = b"reorder_libs 2>&1 |&\n"
RUNTIME_CLEANUP = b"(cd /var/run && { rm -rf -- *; install -c -m 664 -g utmp /dev/null utmp; })\n"
BLOCK_FIRST = b"""\
# Keep interfaces behind the boot policy until the installed guardian is ready.
if ! print -r -- 'block all' | /sbin/pfctl -f - || ! /sbin/pfctl -e; then
	print -u2 'Arxwall could not establish its boot block policy.'
	exit 78
fi
pf=NO
\n"""
START_GUARDIAN = b"""\
/usr/local/libexec/arxwall-guardian --early-boot |&
exec 8<&p 9>&p
exec 9>&-
if ! IFS= read -ru8 arxwall_boot || [[ $arxwall_boot != ARXBOOT01 ]]; then
	print -u2 'Arxwall recovery did not complete. Networking remains stopped.'
	exit 78
fi
exec 8<&-
\n"""


IDLE_WATCHDOG = b"""
if [[ $(/sbin/sysctl -n kern.watchdog.period) != 0 ]] ||
    ! /sbin/sysctl kern.watchdog.auto=0 >/dev/null; then
	print -u2 'Arxwall could not establish an idle boot watchdog.'
	exit 78
fi
"""


def render(stock: bytes, sealed_recovery: bool = False) -> bytes:
    if hashlib.sha256(stock).hexdigest() != STOCK_SHA256:
        raise ValueError("unsupported stock rc digest")
    # The guardian owns an actual /var/run socket before it releases rc to
    # start networking. Stock cleanup must therefore precede that first bind.
    return (
        stock.replace(RUNTIME_CLEANUP, b"")
        .replace(INITIAL_PF, BLOCK_FIRST + INITIAL_PF)
        .replace(LIBRARY_RELINK, RUNTIME_CLEANUP +
                 (IDLE_WATCHDOG if sealed_recovery else b"") +
                 START_GUARDIAN + LIBRARY_RELINK)
    )


if __name__ == "__main__":
    sealed = len(sys.argv) == 3 and sys.argv[1] == "--sealed-recovery"
    if not sealed and len(sys.argv) != 2:
        raise SystemExit("usage: render-recovery-rc.py [--sealed-recovery] stock-rc")
    try:
        rendered = render(Path(sys.argv[-1]).read_bytes(), sealed)
    except (OSError, ValueError) as error:
        raise SystemExit(str(error)) from None
    sys.stdout.buffer.write(rendered)
