# Arxwall Console

This is the console component of the OpenBSD Arxwall product repository. The maintainer
selected Arxwall as the product name on 2026-10-08. Current phase: M1 browser
authentication and read-only Console development; complete product
and native inventory/browser acceptance remain open.

Core holds the canonical product, architecture, security, roadmap and M1 PRD/EDD/
Test Design documents. From this directory, read the
[Core packet](../docs/milestones/M1/README.md) before implementation.
The [migration guide](../docs/engineering/repository-consolidation.md) explains
all-component checks, retained histories and separate native qualification.

The separate [firewall operator workflow](../docs/engineering/firewall-changes.md)
adds **Access → Firewall changes**. The default Console stays read-only.

In **Networks → Gateway setup**, [prepare a local gateway draft](../docs/engineering/gateway-setup.md)
or reopen an exported draft to edit DHCP and DNS. Download the reviewed JSON
for the offline CLI comparison. This page requires the matching Core review endpoint.
It changes no live settings.

From the product root:

```sh
cd console
make tools go-toolchain
make check lint test secrets go-check
```

Use Python 3.14.7 and pinned Go 1.27.2. The foundation smoke program checks build
wiring only. Local pinned tooling uses `.tools/`; no system service is installed.
See [development](docs/engineering/development.md), [architecture](docs/architecture.md)
and [test strategy](docs/testing/strategy.md). All changes use signed/DCO PRs;
leave them open for maintainer review. License: BSD-3-Clause.

Live work is tracked in the [shared GitHub project](https://github.com/users/gonz0w/projects/1)
and [roadmap index](https://github.com/gonz0w/arxwall-core/blob/main/docs/milestones/github-roadmap-index.md).
Reviewed specifications and candidate-specific evidence remain in Git.

Core's [dashboard roadmap](https://github.com/gonz0w/arxwall-core/blob/main/docs/milestones/dashboard-roadmap.md)
and [design/acceptance targets](https://github.com/gonz0w/arxwall-core/blob/main/docs/ui/dashboard-design.md) are
the basis for the [traffic chart preview](docs/research/M1/traffic-preview-2026-12-13.md).
The installed Console keeps the SVG and exact table. Only the isolated test
preview embeds the interactive chart assets.

[Bootstrap status](docs/engineering/bootstrap-status.md) records local CI runner setup and validation.

The [startup guide](docs/engineering/console-startup.md) runs the foreground
Console against Core's public API. [ADR 0001](docs/adr/0001-browser-boundary.md)
and [Test Design](docs/milestones/M1-TDD.md) describe separate browser/backend
authority, bounded sessions and generation-preserving full HTML views.
[Traffic history](docs/adr/0003-traffic-history.md) adds bounded server-rendered
SVG interval charts and an exact-value table. No configuration controls are delivered.
[Manual HTMX reload](docs/adr/0004-manual-htmx-reload.md) progressively enhances
the ordinary Reload view link with locally pinned, restricted HTMX 2.0.11.
Upstream license and integrity provenance are in `third_party/`.
The [PF view decision](docs/adr/0002-pf-observation-views.md) adds aggregate PF
readings to Overview, System and Access using Core's public contract. Retained
facts and unavailable collection remain explicit; enabled status is not a policy
or protection guarantee.
The [labelled rule view decision](docs/adr/0005-labelled-rule-views.md) adds an
Access subview with exact rule totals, explicit main-ruleset scope and bounded,
generation-preserving pages. Missing observations remain unavailable; these
totals are not rates or a complete effective-access view.
The [PF component evidence](docs/research/M1/console-pf-2026-10-09.md) records
native contract/HTML suites, synthetic browser layout review and portable
compatibility separately from actual native PF-to-browser acceptance.
The [native component evidence](docs/research/M1/console-2026-10-08.md) records
qualification results, browser verification and remaining acceptance work.

[Traffic component evidence](docs/research/M1/console-traffic-2026-10-09.md) records
the signed candidate, native assertions, host fuzz and scoped browser outcomes.

[Manual reload component evidence](docs/research/M1/console-htmx-2026-10-10.md)
records the signed candidate, native assertions and scoped browser checks.

[Labelled rule component evidence](docs/research/M1/console-rules-2026-10-10.md) records
the signed candidate, native consumer outcomes and scoped browser review.

[Ordinary traffic windows](docs/adr/0006-traffic-window-selection.md) add pinned
UTC window/source selection and exact duration-weighted summaries to the existing
HTML/SVG history view. Delivery and evidence are tracked in
[Console #14](https://github.com/gonz0w/arxwall-console/issues/14).

The [ordinary-window native receipt](docs/research/M1/console-window-2026-10-10.md)
records the scoped component pass and synthetic browser review.

[Process observations](docs/adr/0007-base-service-observations.md) adds a System
subview for twelve local accounting names. Exact process counts, source intervals
and missing/stale states remain separate from unknown health and enablement.

The [service consumer receipt](docs/research/M1/console-services-2026-10-10.md)
records scoped native/host qualification and browser coverage still outstanding.

The [combined service/traffic integration receipt](docs/research/M1/console-services-integration-2026-10-10.md)
records the signed merge candidate and restored service selector/fuzz guards.

[Named local service checks](docs/adr/0008-named-service-checks.md) adds a System
view for ntpd's synchronization report. Result, freshness, latest collection and
original fact times are separate; service-wide health and enablement remain unknown.

The [named-check component receipt](docs/research/M1/console-service-checks-2026-10-15.md)
records native consumer execution, bounded browser review and remaining acceptance.

## Shared standards pilot

The [advisory standards record](docs/standards/README.md) pins the existing BSD
Classic token reference without changing runtime presentation or acceptance gates.

## Development method

Read the pinned [Agent Temper method](.agent-temper/METHOD.md),
[local project policy](PROJECT.md) and [contribution guide](CONTRIBUTING.md).
The existing GitHub workflow owns live work; product/platform requirements,
verification and operational authority remain local to Arxwall Console.
