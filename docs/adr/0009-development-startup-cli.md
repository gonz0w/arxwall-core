# Explicit development startup and authenticated CLI

Status: Proposed implementation candidate. Date: 2026-10-08.
Related: [management contract](../contracts/management-v1.md),
[Test Design](../milestones/M1/startup-TDD.md),
[development commands](../engineering/development-startup.md).

Compose the existing fixed inventory collector, single observation scheduler and
authenticated loopback server in one explicitly unprivileged foreground process.
Require `serve --development`; create credentials only through a separate `init`
operation in an existing owner-only directory. Never create or replace authority
implicitly on startup. SIGINT/SIGTERM cancellation stops admission and joins both
owners before exit. Preserve the collector's default SIGCHLD/child ownership.

Add a standard-library backend client and `arxwallctl` consumer of the public JSON
contract. Share the exact private file validator with Core's verifier, but retain
the raw token only in the client, with redacted formatting. Accept literal
loopback transport and an independently validated optional Core Host authority
for SSH tunnels. Disable environment proxies, redirects, compression and cookie
storage; bound transport/request/header/body resources. Return one original JSON
body, preserving uint64 strings, nulls and API errors. Never retry or change a
generation on behalf of the operator. CLI refresh queues the existing scheduler.

No runtime dependencies or privileged operations are added. Root Core startup
fails before credential access or bind. Host development and pure-Go OpenBSD
builds may serve explicit unsupported/missing sections; they do not impersonate
native success. Native qualification builds CGo Core with the pinned guest Go
toolchain and executes the compiled CLI against actual inventory as nobody.

This is a development composition, not supported appliance startup. Package and
service identities, inherited descriptor/environment sanitation, saved identity
checks, resource limit installation, full pledge/unveil policy and hard process
containment remain unqualified. Start only from a controlled development shell
without inherited authority. The startup flag is a scope acknowledgement, not a
security control replacing those requirements. PF/helper integration, Console
browser protection, independent Conformance and forwarding tests remain open.
