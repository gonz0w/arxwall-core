# Independent aggregate PF composition

Status: Implementation candidate. Date: 2026-10-10.
Related: [test design](../testing/M1-pf-composition.md).

Conformance independently decodes the public aggregate PF contract and checks
current Console HTTP presentation. Reuse only the pinned Core disposable VM
infrastructure and reviewed CGo helper fixture entry/launcher. Import no product
packages or DTOs and do not reuse Core's product assertions. A separately compiled
Conformance controller manages owned fixture processes and fixed pfctl reads.

The controller requires root on the exact OpenBSD 7.9 AMD64 profile and explicit
candidate paths/disposable consent. Product Core, Console, CLI and direct helper
request probes run as UID/GID 32767 with empty supplementary groups and a clean
environment. The helper uses its existing root bind and permanent worker drop.
Root remains trusted fixture orchestration; this is not packaged service startup.
No PF/interface/route/service/sysctl writes are performed.

First start Core with the owned socket absent: require missing PF facts in API,
CLI and HTML without inferred disabled/zero values. Start the actual helper;
root must receive unauthorized and configured-caller probes must reject unknown
fields, duplicate keys, unknown operations, trailing JSON, oversized requests
and a passed descriptor. Require successful fixed reads before and after denials.
These checks do not establish stress/descriptor-pressure acceptance.

Compare aggregate enabled/state-count facts against stable independent pfctl
before/after reads, with at most five explicit churn retries. The public selected
section, CLI and every PF HTML metric/timestamp must agree. Check cache stability,
selector refusal and authentication. Stop only the owned helper: a new generation
must retain explicit stale facts and their original timestamps; OS inventory
remains ready and the old generation stays unchanged. Restart the helper and
recover in the same Core process. Restart Core at its owned address and require
API/CLI/HTML expiry without fallback. Reap all owned processes and release sockets.

The ordinary unprivileged read composition also runs the compiled Console against
four pinned public synthetic PF vectors plus escaped future status and malformed
state-count responses. Exact uint64 strings, genuine disabled/zero, stale and null
absence stay distinct. No browser-engine or accessibility acceptance is inferred.
Required component tests/fuzz seeds, both composition groups, controller privilege
refusal, source hashes, native snapshots and teardown/baseline comparisons must
all pass. Failures print bounded stage names; raw diagnostics remain private.
