# M1 aggregate PF composition Test Design

Status: Implementation candidate; native evidence recorded separately.
Related: [decision](../../adr/0010-pf-cache-management.md), [M1 matrix](TDD.md).

| Exercise | Required behavior | Trace |
|---|---|---|
| Private response mutations/fuzz | Wrong version/type, duplicate/unknown fields, trailing/oversized JSON and missing/error facts refused; uint64 precision and disabled/zero success preserved | PARSE-01, FAIL-01 |
| Client socket/peer/cancellation | Canonical explicit path; unsafe parents/socket/symlinks refused; kernel root bind identity verified before fixed request; stalled response closes within deadline | PRIV-01, LIMIT-01 |
| Expired client budget | Expire the parent deadline before timer delivery and require timeout without socket inspection. Cancel during successful peer lookup and require cancellation without sending request bytes. Neither case returns PF facts. | LIMIT-01, FAIL-01 |
| Native ancillary boundary | Repeated real seqpacket oversized and 64-FD responses rejected without descriptor growth; sender capability not imported | PRIV-01, LIMIT-01 |
| Cache failure and ownership | Ready, stale and missing stay distinct; successful timestamps/facts retained on outage; source/readers cannot mutate generations; late facts refused | FAIL-01, CONTRACT-01 |
| Public PF/API/CLI | Selected-generation parity, exact state-count strings, null absence and explicit expiry; page selectors denied; unconfigured behavior preserved | CONTRACT-01, AUTH-01 |
| Native composition oracle | Actual helper/native CGo Core/compiled CLI; public facts match stable independent pfctl readings, up to five churn retries; cached reads consistent | NATIVE-01, BUILD-01 |
| Helper outage and restart | Core stays running, other inventory remains ready, new generation retains explicit stale native-error PF facts, old generation unchanged; new helper recovers without Core restart | RESTART-01, FAIL-01 |
| Cleanup and baseline | Owned Core/listener/helper stop; VM teardown/base integrity and configuration/PF/forwarding/services/route-topology comparisons pass | NOCHANGE-01, BUILD-01 subset |

Portable Unix stream fixtures test protocol/identity-denial/cancellation without
claiming OpenBSD seqpacket or peer authorization. Actual native client tests use
root-owned synthetic sockets and separate UID/GID 32767 clients. The helper stays
on its existing root-start/permanent-worker-drop launcher; no product service is
installed. The independent composition probe imports only the standard library.

Run `make check lint test secrets go-check go-race go-fuzz`, then `make native-pf`
from a clean committed candidate. Every required probe and comparison must pass.
Private failure reports remain ignored. Publish reviewed source/toolchain/kernel/
header/executable hashes and fixed outcomes; exclude credentials and inventory.

The [native evidence](../../research/M1/pf-composition-2026-10-08.md) records
the passing clean candidate and all four mandatory probe groups, with sanitized
hashes and no-change/cleanup outcomes.

No claims for PF labels/rule counters, state contents, mutation, full process
startup/confinement, forwarding traffic continuity, Console/browser behavior,
native stress budgets or appliance performance are established by this increment.
