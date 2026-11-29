# ADR 0001: Independently check the public read composition

Status: Proposed with implementation candidate. Date: 2026-10-08.

Core and Console have component evidence; their shared assumptions cannot prove
that independent consumers receive consistent observations and errors. The next
M1 increment therefore uses a standalone standard-library Go executable with its
own public envelope decoder and HTTP/CLI clients. It consumes copied public
examples with provenance and imports no Core or Console packages.

The executable owns disposable credentials, state and loopback processes. It
does not accept a remote endpoint, operator credential or shell command. Native
qualification uses the existing reviewed Core VM bootstrap/build/snapshot
infrastructure, while observable contract assertions remain here. Source pairing,
native build profile and every mandatory check are recorded explicitly.

This keeps the product runtime dependency-free and permits portable regressions
without confusing them with native acceptance. The cost is deliberate maintenance
of independent contract validation. Additive fields remain compatible; unknown
states cannot qualify this known-state profile. This increment exercises HTTP
forms, leaving full browser semantics and the broader M1 acceptance matrix open.
