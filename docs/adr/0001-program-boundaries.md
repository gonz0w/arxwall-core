# Program boundaries and native facilities

Status: Historical repository-layout proposal, superseded for repository layout
by [ADR 0028](0028-product-repository.md). Date: 2026-10-08.
All other program and platform boundaries below remain applicable.

## Context

The maintainer wants an independent open-source firewall using OpenBSD, Go and
HTMX, compatible in appearance with NAS/FWS. Native capabilities come first;
IDS/IPS and third-party applications come later under deliberate scrutiny.

## Proposed decision

Retain Core, Console and Conformance repositories. Core owns native policy and
public management contracts. Console and CLI are ordinary clients. Conformance
uses the public behavior and independent disposable network fixtures. Target
OpenBSD AMD64 first; the maintainer's lab is one profile. Retain BSD-3-Clause and
signed/DCO history. Repositories stay private until deliberate publication.

Prefer OpenBSD base daemons and Go's standard library. Do not fork the kernel or
replace native enforcement without concrete evidence and a separate decision.
Ship capabilities with appropriate profiles rather than enabling every daemon.
Keep DNS intelligence and general workloads outside the gateway. No product
requires another ecosystem project or a cloud service.

## Consequences and alternatives

Three repositories require explicit contract versions and coordinated acceptance
revisions. A single repository would simplify atomic changes but weaken the same
client/conformance boundaries intentionally used in FWS. A generic plugin host
would expand the privileged attack surface and is deferred. Native preference
leaves compatibility gaps requiring honest qualification and selective exceptions.
